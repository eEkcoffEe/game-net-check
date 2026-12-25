use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug)]
pub struct InterfaceInfo {
    pub name: String,
    pub description: Option<String>,
    pub ipv4_addresses: Vec<Ipv4Addr>,
}

pub fn get_interfaces() -> Result<Vec<InterfaceInfo>, pcap::Error> {
    let devices = pcap::Device::list()?;

    Ok(devices
        .into_iter()
        .map(|device| InterfaceInfo {
            name: device.name,
            description: device.desc,
            ipv4_addresses: device
                .addresses
                .into_iter()
                .filter_map(|address| match address.addr {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                })
                .collect(),
        })
        .collect())
}
