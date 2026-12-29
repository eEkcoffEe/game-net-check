use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::dns_wire::parse_dns_message;
use crate::interfaces::get_interfaces;
use crate::network::{Direction, FlowKey, PacketEvent, Protocol};
use crate::tls_sni::extract_sni_names;

/// Максимальный размер передаваемого UDP payload QUIC Initial.
pub const QUIC_INITIAL_MAX_LEN: usize = 8192;

/// Дешёвая предварительная проверка UDP payload на QUIC Long Header
/// и тип Initial (v1 или v2). Не выполняет криптографию.
fn looks_like_quic_initial(payload: &[u8]) -> bool {
    if payload.len() < 7 {
        return false;
    }
    let first = payload[0];
    if first & 0x80 == 0 || first & 0x40 == 0 {
        return false;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let expected_type: u8 = match version {
        0x0000_0001 => 0,
        0x6b33_43cf => 1,
        _ => return false,
    };
    (first >> 4) & 0x03 == expected_type
}

pub struct CaptureStats {
    pub interface_name: String,
    pub datalink: i32,
    pub packets: u64,
    pub bytes: u64,
    pub tcp_outbound: u64,
    pub tcp_inbound: u64,
    pub udp_outbound: u64,
    pub udp_inbound: u64,
    pub skipped: u64,
}

fn parse_packet(
    data: &[u8],
    datalink: i32,
    local_ip: Ipv4Addr,
    wire_len: usize,
    capture_time_us: u64,
) -> Option<PacketEvent> {
    let offset = match datalink {
        // Ethernet
        1 => {
            let header = data.get(..14)?;

            if u16::from_be_bytes([header[12], header[13]]) != 0x0800 {
                return None;
            }

            14
        }

        // Npcap loopback (DLT_NULL)
        0 => {
            let header = data.get(..4)?;

            if u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) != 2 {
                return None;
            }

            4
        }

        _ => return None,
    };

    let ip = data.get(offset..)?;
    let header = ip.get(..20)?;

    if header[0] >> 4 != 4 {
        return None;
    }

    let ihl = usize::from(header[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([header[2], header[3]]));

    if ihl < 20 || total_len < ihl {
        return None;
    }

    if total_len > wire_len.saturating_sub(offset) {
        return None;
    }

    // Не разбираем фрагментированные IPv4-пакеты.
    let fragment = u16::from_be_bytes([header[6], header[7]]);

    if fragment & 0x3fff != 0 {
        return None;
    }

    let src = Ipv4Addr::new(header[12], header[13], header[14], header[15]);

    let dst = Ipv4Addr::new(header[16], header[17], header[18], header[19]);

    let outgoing = match (src == local_ip, dst == local_ip) {
        (true, false) => true,
        (false, true) => false,
        _ => return None,
    };

    let transport_len = total_len - ihl;
    let transport = ip.get(ihl..total_len.min(ip.len()))?;

    let (protocol, tcp_flags, sport, dport, payload_len) = match header[9] {
        // TCP
        6 => {
            let tcp = transport.get(..20)?;

            let tcp_len = usize::from(tcp[12] >> 4) * 4;

            if tcp_len < 20 || tcp_len > transport_len || tcp_len > transport.len() {
                return None;
            }

            (
                Protocol::Tcp,
                tcp[13],
                u16::from_be_bytes([tcp[0], tcp[1]]),
                u16::from_be_bytes([tcp[2], tcp[3]]),
                transport_len - tcp_len,
            )
        }

        // UDP
        17 => {
            let udp = transport.get(..8)?;

            let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));

            if udp_len < 8 || udp_len > transport_len {
                return None;
            }

            (
                Protocol::Udp,
                0,
                u16::from_be_bytes([udp[0], udp[1]]),
                u16::from_be_bytes([udp[2], udp[3]]),
                udp_len - 8,
            )
        }

        _ => return None,
    };

    let (local_port, remote_ip, remote_port) = if outgoing {
        (sport, dst, dport)
    } else {
        (dport, src, sport)
    };

    let flow_key = FlowKey {
        protocol,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
    };

    let direction = if outgoing {
        Direction::Outbound
    } else {
        Direction::Inbound
    };

    let event = PacketEvent::new(
        flow_key,
        direction,
        capture_time_us,
        wire_len,
        payload_len,
        if protocol == Protocol::Tcp {
            Some(tcp_flags)
        } else {
            None
        },
    );

    // Разбираем DNS для UDP пакетов с портом 53
    let mut event = event;
    if protocol == Protocol::Udp && remote_port == 53 {
        // Извлекаем UDP payload
        let udp_payload_start = offset + ihl + 8;
        let udp_payload_end = udp_payload_start + payload_len;

        // Проверяем, что данные доступны (не обрезаны)
        if udp_payload_end <= data.len()
            && let Some(udp_payload) = data.get(udp_payload_start..udp_payload_end)
        {
            let dns_result = parse_dns_message(udp_payload);
            if let Some(dns_msg) = dns_result {
                // Проверяем соответствие QR направлению
                let direction_matches = match (outgoing, dns_msg.is_response) {
                    (true, false) => true, // Запрос наружу
                    (false, true) => true, // Ответ входящий
                    _ => false,            // Несовпадение
                };

                if direction_matches {
                    event.dns = Some(dns_msg);
                }
            }
        }
    }

    // Извлекаем SNI из TLS ClientHello для исходящих TCP пакетов
    if protocol == Protocol::Tcp && outgoing {
        // Извлекаем TCP payload
        let tcp_len = usize::from(data[offset + ihl + 12] >> 4) * 4;
        let tcp_payload_start = offset + ihl + tcp_len;
        let tcp_payload_end = tcp_payload_start + payload_len;

        // Проверяем, что данные доступны (не обрезаны)
        if tcp_payload_end <= data.len()
            && let Some(tcp_payload) = data.get(tcp_payload_start..tcp_payload_end)
        {
            let sni_names = extract_sni_names(tcp_payload);
            if let Some(first_name) = sni_names.first() {
                event.tls_sni = Some(first_name.clone());
            }
        }
    }

    // Извлекаем QUIC Initial payload для исходящих UDP пакетов на порт 443
    if protocol == Protocol::Udp && outgoing && remote_port == 443 {
        // Извлекаем UDP payload
        let udp_payload_start = offset + ihl + 8;
        let udp_payload_end = udp_payload_start + payload_len;

        // Проверяем, что данные доступны (не обрезаны)
        if udp_payload_end <= data.len()
            && let Some(udp_payload) = data.get(udp_payload_start..udp_payload_end)
        {
            // Дешёвая предварительная проверка QUIC Initial
            if looks_like_quic_initial(udp_payload) {
                // Ограничиваем размер до QUIC_INITIAL_MAX_LEN
                let limited_len = udp_payload.len().min(QUIC_INITIAL_MAX_LEN);
                event.quic_initial = Some(udp_payload[..limited_len].to_vec());
            }
        }
    }

    Some(event)
}

pub fn capture_with_callback(
    local_ip: Ipv4Addr,
    duration: Duration,
    callback: impl FnMut(PacketEvent),
) -> Result<CaptureStats, Box<dyn Error>> {
    capture_stoppable(
        local_ip,
        Some(duration),
        Arc::new(AtomicBool::new(false)),
        callback,
    )
}

/// Непрерывный захват с внешней остановкой по сигналу `stop`
/// и опциональной длительностью (`None` — без ограничения времени).
pub fn capture_stoppable(
    local_ip: Ipv4Addr,
    duration: Option<Duration>,
    stop: Arc<AtomicBool>,
    mut callback: impl FnMut(PacketEvent),
) -> Result<CaptureStats, Box<dyn Error>> {
    let mut devices = get_interfaces()?
        .into_iter()
        .filter(|device| device.ipv4_addresses.contains(&local_ip));

    let device = devices.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("No interface found for {local_ip}"),
        )
    })?;

    if devices.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Multiple interfaces match the local IP",
        )
        .into());
    }

    let mut capture = pcap::Capture::from_device(device.name.as_str())?
        .promisc(false)
        .snaplen(8192)
        .timeout(100)
        .open()?;

    let datalink = capture.get_datalink().0;

    if !matches!(datalink, 0 | 1) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("Unsupported datalink: {datalink}"),
        )
        .into());
    }

    capture.filter(&format!("ip and host {local_ip}"), true)?;

    let mut capture = capture.setnonblock()?;

    let mut stats = CaptureStats {
        interface_name: device.name,
        datalink,
        packets: 0,
        bytes: 0,
        tcp_outbound: 0,
        tcp_inbound: 0,
        udp_outbound: 0,
        udp_inbound: 0,
        skipped: 0,
    };

    let start = std::time::Instant::now();

    // Останавливаемся по сигналу или по истечении длительности (если задана).
    while !stop.load(Ordering::Relaxed) && duration.is_none_or(|limit| start.elapsed() < limit) {
        match capture.next_packet() {
            Ok(packet) => {
                stats.packets += 1;
                stats.bytes += u64::from(packet.header.len);

                let sec = packet.header.ts.tv_sec;
                let usec = packet.header.ts.tv_usec;

                if sec < 0 || !(0..=999_999).contains(&usec) {
                    stats.skipped += 1;
                    continue;
                }

                let Some(capture_time_us) = (sec as u64)
                    .checked_mul(1_000_000)
                    .and_then(|seconds| seconds.checked_add(usec as u64))
                else {
                    stats.skipped += 1;
                    continue;
                };

                let event = match parse_packet(
                    packet.data,
                    datalink,
                    local_ip,
                    packet.header.len as usize,
                    capture_time_us,
                ) {
                    Some(event) => event,
                    None => {
                        stats.skipped += 1;
                        continue;
                    }
                };

                match (event.flow_key.protocol, event.direction) {
                    (Protocol::Tcp, Direction::Outbound) => stats.tcp_outbound += 1,
                    (Protocol::Tcp, Direction::Inbound) => stats.tcp_inbound += 1,
                    (Protocol::Udp, Direction::Outbound) => stats.udp_outbound += 1,
                    (Protocol::Udp, Direction::Inbound) => stats.udp_inbound += 1,
                }

                callback(event);
            }

            Err(pcap::Error::TimeoutExpired) => {
                thread::sleep(Duration::from_millis(10));
            }

            Err(error) => return Err(error.into()),
        }
    }

    Ok(stats)
}

pub fn capture_for(local_ip: Ipv4Addr, duration: Duration) -> Result<CaptureStats, Box<dyn Error>> {
    let mut seen_count: std::collections::HashMap<(Protocol, Direction), u32> =
        std::collections::HashMap::new();
    let mut tcp_outbound_with_payload: u64 = 0;
    let mut tcp_with_sni: u64 = 0;
    let mut sni_names: Vec<(String, std::net::Ipv4Addr)> = Vec::new();

    let callback = |event: PacketEvent| {
        // Статистика TCP outbound с payload
        if event.flow_key.protocol == Protocol::Tcp
            && event.direction == Direction::Outbound
            && event.payload_size > 0
        {
            tcp_outbound_with_payload += 1;
        }

        // Статистика и вывод SNI
        if let Some(ref sni) = event.tls_sni {
            tcp_with_sni += 1;
            sni_names.push((sni.clone(), event.flow_key.remote_ip));
        }

        let key = (event.flow_key.protocol, event.direction);
        let count = seen_count.entry(key).or_insert(0);

        if *count < 3 {
            let protocol_str = match event.flow_key.protocol {
                Protocol::Tcp => String::from("TCP"),
                Protocol::Udp => String::from("UDP"),
            };

            let tcp_flags_str = match event.tcp_flags {
                Some(flags) => format!("flags=0x{:02x}", flags),
                None => String::from("flags=none"),
            };

            println!(
                "{} direction={} local={}:{} remote={}:{} payload={} original={} capture_time={}us {} {}",
                protocol_str,
                event.direction,
                event.flow_key.local_ip,
                event.flow_key.local_port,
                event.flow_key.remote_ip,
                event.flow_key.remote_port,
                event.payload_size,
                event.original_size,
                event.capture_time_us,
                tcp_flags_str,
                if event.dns.is_some() {
                    "dns=parsed"
                } else {
                    "dns=none"
                }
            );

            *count += 1;
        }
    };

    capture_with_callback(local_ip, duration, callback).and_then(|stats| {
        // Вывод диагностики SNI после захвата
        println!("\n=== TLS SNI Diagnostics ===");
        println!(
            "TCP outbound packets with payload: {}",
            tcp_outbound_with_payload
        );
        println!("Packets with SNI: {}", tcp_with_sni);
        if !sni_names.is_empty() {
            println!("Detected SNI names:");
            for (sni, remote_ip) in sni_names {
                println!("  {} -> {}", sni, remote_ip);
            }
        }
        Ok(stats)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ethernet_ipv4_udp(
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        sport: u16,
        dport: u16,
        udp_payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&[0xff; 6]);
        packet.extend_from_slice(&[0x00; 6]);
        packet.extend_from_slice(&0x0800u16.to_be_bytes());

        let ihl = 20;
        let udp_len = 8 + udp_payload.len();
        let total_len = ihl + udp_len;
        packet.push(0x45);
        packet.push(0x00);
        packet.extend_from_slice(&(total_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0; 4]);
        packet.push(64);
        packet.push(17);
        packet.extend_from_slice(&[0; 2]);
        packet.extend_from_slice(&local_ip.octets());
        packet.extend_from_slice(&remote_ip.octets());

        packet.extend_from_slice(&sport.to_be_bytes());
        packet.extend_from_slice(&dport.to_be_bytes());
        packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0; 2]);
        packet.extend_from_slice(udp_payload);

        packet
    }

    fn build_dns_query(name: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(&0x0100u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());

        for label in name.split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());

        payload
    }
    fn build_dns_response(name: &str, ips: &[std::net::Ipv4Addr]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(&0x8180u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&(ips.len() as u16).to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());

        for label in name.split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());

        for ip in ips {
            // Правильная структура DNS RR: owner_name (pointer), type, class, ttl, rdlength, rdata
            payload.extend_from_slice(&[0xC0, 0x0C]); // owner name: pointer to query name
            payload.extend_from_slice(&1u16.to_be_bytes()); // type: A record
            payload.extend_from_slice(&1u16.to_be_bytes()); // class: IN
            payload.extend_from_slice(&300u32.to_be_bytes()); // ttl
            payload.extend_from_slice(&4u16.to_be_bytes()); // rdlength: 4 bytes for IPv4
            payload.extend_from_slice(&ip.octets()); // rdata: IPv4 address
        }

        payload
    }

    #[test]
    fn test_dns_query_outbound() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        let dns_query = build_dns_query("example.com");
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 53, &dns_query);

        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();
        assert_eq!(event.flow_key.protocol, Protocol::Udp);
        assert_eq!(event.direction, Direction::Outbound);
        assert!(event.dns.is_some());
        let dns = event.dns.unwrap();
        assert!(!dns.is_response);
        assert_eq!(dns.query_name, "example.com");
    }
    #[test]
    fn test_dns_response_inbound() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        let ips = [std::net::Ipv4Addr::new(198, 18, 0, 1)];
        let dns_response = build_dns_response("example.com", &ips);
        let packet = build_ethernet_ipv4_udp(remote_ip, local_ip, 53, 5353, &dns_response);

        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();
        assert_eq!(event.flow_key.protocol, Protocol::Udp);
        assert_eq!(event.direction, Direction::Inbound);
        assert!(event.dns.is_some());
        let dns = event.dns.unwrap();
        assert!(dns.is_response);
        assert_eq!(dns.ipv4_addresses.len(), 1);
        assert_eq!(
            dns.ipv4_addresses[0],
            std::net::Ipv4Addr::new(198, 18, 0, 1)
        );
    }

    #[test]
    fn test_truncated_udp_payload() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);

        let dns_query = build_dns_query("example.com");
        let mut packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 53, &dns_query);

        // Сохраняем оригинальную длину
        let original_wire_len = packet.len();

        // Обрезаем последние 5 байт DNS payload, оставляя все заголовки целыми
        packet.truncate(packet.len() - 5);

        // Передаём обрезанный массив и оригинальный wire_len
        // Парсер отклонит DNS payload, но PacketEvent создастся
        let event = parse_packet(&packet, 1, local_ip, original_wire_len, 123456).unwrap();
        assert_eq!(event.flow_key.protocol, Protocol::Udp);
        assert!(event.dns.is_none());
    }

    #[test]
    fn test_invalid_wire_len_rejected() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);

        let dns_query = build_dns_query("example.com");
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 53, &dns_query);

        // Передаём слишком малый wire_len - парсер должен отклонить
        let event = parse_packet(&packet, 1, local_ip, 20, 123456);
        assert!(event.is_none());
    }

    #[test]
    fn test_wrong_direction_dns() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);

        let ips = [std::net::Ipv4Addr::new(198, 18, 0, 1)];
        let dns_response = build_dns_response("example.com", &ips);
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 53, &dns_response);

        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();
        assert_eq!(event.direction, Direction::Outbound);
        assert!(event.dns.is_none());
    }

    #[test]
    fn test_udp_on_different_port() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);

        let payload = vec![0x01, 0x02, 0x03, 0x04];
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 5353, &payload);

        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();
        assert_eq!(event.flow_key.protocol, Protocol::Udp);
        assert!(event.dns.is_none());
    }

    fn hex_to_vec(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    const RFC9001_HEX: &str = include_str!("../tests/quic/rfc9001-client-initial.hex");
    const RFC9369_HEX: &str = include_str!("../tests/quic/rfc9369-client-initial.hex");

    #[test]
    fn test_outbound_quic_v1_initial() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        let quic_payload = hex_to_vec(RFC9001_HEX);
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 443, &quic_payload);
        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();

        assert_eq!(event.flow_key.protocol, Protocol::Udp);
        assert_eq!(event.direction, Direction::Outbound);
        assert_eq!(event.flow_key.remote_port, 443);
        assert!(event.quic_initial.is_some());
        assert_eq!(event.quic_initial.unwrap(), quic_payload);
    }

    #[test]
    fn test_outbound_quic_v2_initial() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        let quic_payload = hex_to_vec(RFC9369_HEX);
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 443, &quic_payload);
        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();

        assert_eq!(event.flow_key.protocol, Protocol::Udp);
        assert_eq!(event.direction, Direction::Outbound);
        assert!(event.quic_initial.is_some());
    }

    #[test]
    fn test_inbound_udp_no_quic_initial() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        let quic_payload = hex_to_vec(RFC9001_HEX);
        // Inbound: remote -> local
        let packet = build_ethernet_ipv4_udp(remote_ip, local_ip, 443, 5353, &quic_payload);
        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();

        assert_eq!(event.direction, Direction::Inbound);
        assert!(event.quic_initial.is_none());
    }

    #[test]
    fn test_udp_443_not_quic() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        let payload = vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 443, &payload);
        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();

        assert_eq!(event.direction, Direction::Outbound);
        assert!(event.quic_initial.is_none());
    }

    #[test]
    fn test_quic_wrong_port() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        let quic_payload = hex_to_vec(RFC9001_HEX);
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 80, &quic_payload);
        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();

        assert!(event.quic_initial.is_none());
    }

    #[test]
    fn test_quic_truncated_payload() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        let mut quic_payload = hex_to_vec(RFC9001_HEX);
        quic_payload.truncate(6); // Too short (< 7 bytes minimum)
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 443, &quic_payload);
        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();

        assert!(event.quic_initial.is_none());
    }

    #[test]
    fn test_quic_unknown_version() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 100);
        let remote_ip = Ipv4Addr::new(8, 8, 8, 8);
        // Long Header, fixed bit set, но неизвестная версия 0x00000002
        let mut payload = vec![0xc0, 0x00, 0x00, 0x00, 0x02];
        payload.extend_from_slice(&[0x00; 30]);
        let packet = build_ethernet_ipv4_udp(local_ip, remote_ip, 5353, 443, &payload);
        let event = parse_packet(&packet, 1, local_ip, packet.len(), 123456).unwrap();

        assert!(event.quic_initial.is_none());
    }

    #[test]
    fn test_packet_event_serialization_compatibility() {
        let key = FlowKey {
            protocol: Protocol::Udp,
            local_ip: Ipv4Addr::new(192, 168, 1, 100),
            local_port: 5353,
            remote_ip: Ipv4Addr::new(8, 8, 8, 8),
            remote_port: 443,
        };
        let mut event = PacketEvent::new(key, Direction::Outbound, 123456, 100, 50, None);
        event.quic_initial = Some(vec![0xc0, 0x00, 0x00, 0x00, 0x01]);

        let json = serde_json::to_string(&event).expect("сериализация не удалась");
        let restored: PacketEvent = serde_json::from_str(&json).expect("десериализация не удалась");

        // quic_initial помечен #[serde(skip)] — в JSON не попадает
        assert!(restored.quic_initial.is_none());
        assert_eq!(restored.flow_key, event.flow_key);
        assert!(!json.contains("quic_initial"));
    }
}
