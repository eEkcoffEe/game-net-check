use std::error::Error;
use std::io;
use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant};

use crate::interfaces::get_interfaces;

pub struct CaptureStats {
    pub interface_name: String,
    pub packets: u64,
    pub bytes: u64,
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
        .snaplen(128)
        .timeout(100)
        .open()?;

    capture.filter(&format!("ip and host {local_ip}"), true)?;

    let mut capture = capture.setnonblock()?;

    let mut stats = CaptureStats {
        interface_name: device.name,
        packets: 0,
        bytes: 0,
    };

    let start = Instant::now();

    while start.elapsed() < duration {
        match capture.next_packet() {
            Ok(packet) => {
                stats.packets += 1;
                stats.bytes += u64::from(packet.header.len);
            }
            Err(pcap::Error::TimeoutExpired) => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error.into()),
        }
    }

    Ok(stats)
}
