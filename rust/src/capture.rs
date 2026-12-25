use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant};

use crate::interfaces::get_interfaces;

#[derive(Clone, Copy)]
enum Transport {
    Tcp(u8),
    Udp,
}

struct PacketInfo {
    transport: Transport,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    outgoing: bool,
    payload_len: usize,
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
) -> Option<PacketInfo> {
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

    let (protocol, sport, dport, payload_len) = match header[9] {
        // TCP
        6 => {
            let tcp = transport.get(..20)?;

            let tcp_len = usize::from(tcp[12] >> 4) * 4;

            if tcp_len < 20 || tcp_len > transport_len || tcp_len > transport.len() {
                return None;
            }

            (
                Transport::Tcp(tcp[13]),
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
                Transport::Udp,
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

    Some(PacketInfo {
        transport: protocol,
        local_port,
        remote_ip,
        remote_port,
        outgoing,
        payload_len,
    })
}

pub fn capture_for(local_ip: Ipv4Addr, duration: Duration) -> Result<CaptureStats, Box<dyn Error>> {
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

    let start = Instant::now();

    while start.elapsed() < duration {
        match capture.next_packet() {
            Ok(packet) => {
                stats.packets += 1;
                stats.bytes += u64::from(packet.header.len);

                let Some(info) =
                    parse_packet(packet.data, datalink, local_ip, packet.header.len as usize)
                else {
                    stats.skipped += 1;
                    continue;
                };

                let counter = match (info.transport, info.outgoing) {
                    (Transport::Tcp(_), true) => &mut stats.tcp_outbound,
                    (Transport::Tcp(_), false) => &mut stats.tcp_inbound,
                    (Transport::Udp, true) => &mut stats.udp_outbound,
                    (Transport::Udp, false) => &mut stats.udp_inbound,
                };

                *counter += 1;

                if *counter <= 3 {
                    let direction = if info.outgoing { "outbound" } else { "inbound" };

                    let protocol = match info.transport {
                        Transport::Tcp(flags) => {
                            format!("TCP flags=0x{flags:02x}")
                        }
                        Transport::Udp => String::from("UDP"),
                    };

                    println!(
                        "{protocol} direction={direction} \
                         local={local_ip}:{} remote={}:{} payload={}",
                        info.local_port, info.remote_ip, info.remote_port, info.payload_len,
                    );
                }
            }

            Err(pcap::Error::TimeoutExpired) => {
                thread::sleep(Duration::from_millis(10));
            }

            Err(error) => return Err(error.into()),
        }
    }

    Ok(stats)
}
