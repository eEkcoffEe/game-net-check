use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::interfaces::get_interfaces;
use crate::network::{Direction, FlowKey, PacketEvent, Protocol};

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
        .snaplen(256)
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

    let callback = |event: PacketEvent| {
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
                "{} direction={} local={}:{} remote={}:{} payload={} original={} capture_time={}us {}",
                protocol_str,
                event.direction,
                event.flow_key.local_ip,
                event.flow_key.local_port,
                event.flow_key.remote_ip,
                event.flow_key.remote_port,
                event.payload_size,
                event.original_size,
                event.capture_time_us,
                tcp_flags_str
            );

            *count += 1;
        }
    };

    capture_with_callback(local_ip, duration, callback)
}
