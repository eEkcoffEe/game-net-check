use std::collections::HashMap;
use std::net::Ipv4Addr;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

/// Результат lookup для одного IP-адреса
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpNetworkInfo {
    pub ip: String,
    pub prefix: String,
    pub asn: Option<String>,
    pub org_name: Option<String>,
    pub is_public: bool,
}

/// Ответ RIPEstat network-info API
#[derive(Debug, Deserialize)]
struct NetworkInfoResponse {
    data: NetworkInfoData,
}

#[derive(Debug, Deserialize)]
struct NetworkInfoData {
    prefix: String,
    asns: Vec<String>,
}

/// Ответ RIPEstat as-overview API
#[derive(Debug, Deserialize)]
struct AsOverviewResponse {
    data: AsOverviewData,
}

#[derive(Debug, Deserialize)]
struct AsOverviewData {
    holder: String,
}

/// Проверяет, является ли IP публичным (не FakeIP, не private, не reserved)
pub fn is_public_ip(ip: &str) -> bool {
    let ip_str = ip.split('/').next().unwrap_or(ip);
    if let Ok(ipv4) = ip_str.parse::<Ipv4Addr>() {
        let ip_u32 = u32::from(ipv4);

        // FakeIP range 198.18.0.0/15
        let fake_start = u32::from(Ipv4Addr::new(198, 18, 0, 0));
        let fake_end = u32::from(Ipv4Addr::new(198, 19, 255, 255));
        if ip_u32 >= fake_start && ip_u32 <= fake_end {
            return false;
        }

        // Private ranges
        if (10..=10).contains(&ipv4.octets()[0]) {
            return false;
        }
        if ipv4.octets()[0] == 172 && (16..=31).contains(&ipv4.octets()[1]) {
            return false;
        }
        if ipv4.octets()[0] == 192 && ipv4.octets()[1] == 168 {
            return false;
        }
        if ipv4.octets()[0] == 127 {
            return false;
        }
        if ipv4.is_broadcast() {
            return false;
        }

        return true;
    }
    false
}

/// Запрашивает network-info для одного IP через RIPEstat API (blocking version)
pub fn lookup_ip_network_blocking(ip: &str) -> Result<IpNetworkInfo> {
    if !is_public_ip(ip) {
        return Err(anyhow!("IP is not public: {ip}"));
    }

    let ip_only = ip.split('/').next().unwrap_or(ip);
    let url = format!(
        "https://stat.ripe.net/data/network-info/data.json?resource={}",
        ip_only
    );

    let response = reqwest::blocking::get(&url)?;

    if !response.status().is_success() {
        return Err(anyhow!("RIPEstat returned status: {}", response.status()));
    }

    let network_info: NetworkInfoResponse = response.json()?;

    // Берем первый ASN если есть
    let asn = network_info.data.asns.first().cloned();

    Ok(IpNetworkInfo {
        ip: ip_only.to_string(),
        prefix: network_info.data.prefix,
        asn,
        org_name: None, // Will be filled separately via AS overview
        is_public: true,
    })
}

/// Запрашивает organization name для ASN через RIPEstat as-overview API (blocking version)
pub fn lookup_as_organization_blocking(asn: &str) -> Result<String> {
    let asn_num = asn.replace("AS", "");
    let url = format!(
        "https://stat.ripe.net/data/as-overview/data.json?resource=AS{}",
        asn_num
    );

    let response = reqwest::blocking::get(&url)?;

    if !response.status().is_success() {
        return Err(anyhow!("RIPEstat returned status: {}", response.status()));
    }

    let as_info: AsOverviewResponse = response.json()?;

    Ok(as_info.data.holder)
}

/// Проверяет, покрывает ли префикс указанный IP
pub fn prefix_covers_ip(prefix: &str, ip: &str) -> bool {
    let parts: Vec<&str> = prefix.split('/').collect();
    if parts.len() != 2 {
        return false;
    }

    if let (Ok(network), Ok(prefix_len), Ok(target_ip)) = (
        parts[0].parse::<Ipv4Addr>(),
        parts[1].parse::<u8>(),
        ip.parse::<Ipv4Addr>(),
    ) {
        if prefix_len > 32 {
            return false;
        }

        let mask = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };

        (u32::from(network) & mask) == (u32::from(target_ip) & mask)
    } else {
        false
    }
}

/// Собирает IP-кандидаты в группы по префиксу и ASN
pub fn group_candidates_by_network(
    infos: &[IpNetworkInfo],
) -> HashMap<(String, Option<String>), Vec<String>> {
    let mut groups: HashMap<(String, Option<String>), Vec<String>> = HashMap::new();

    for info in infos {
        if let Some(ref asn) = info.asn {
            let key = (info.prefix.clone(), Some(asn.clone()));
            groups
                .entry(key)
                .or_insert_with(Vec::new)
                .push(info.ip.clone());
        } else {
            // Без ASN - отдельный /32
            let key = (info.prefix.clone(), None);
            groups
                .entry(key)
                .or_insert_with(Vec::new)
                .push(info.ip.clone());
        }
    }

    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_public_ip_valid() {
        assert!(is_public_ip("8.8.8.8"));
        assert!(is_public_ip("1.1.1.1"));
        assert!(is_public_ip("93.184.216.34"));
    }

    #[test]
    fn test_is_public_ip_private_ranges() {
        assert!(!is_public_ip("10.0.0.1"));
        assert!(!is_public_ip("172.16.0.1"));
        assert!(!is_public_ip("172.31.255.255"));
        assert!(!is_public_ip("192.168.1.1"));
        assert!(!is_public_ip("127.0.0.1"));
    }

    #[test]
    fn test_is_public_ip_fakeip_range() {
        assert!(!is_public_ip("198.18.0.1"));
        assert!(!is_public_ip("198.19.255.255"));
        assert!(is_public_ip("198.20.0.1"));
    }

    #[test]
    fn test_is_public_ip_broadcast() {
        assert!(!is_public_ip("255.255.255.255"));
    }

    #[test]
    fn test_prefix_covers_ip_basic() {
        assert!(prefix_covers_ip("10.0.0.0/8", "10.1.2.3"));
        assert!(prefix_covers_ip("192.168.1.0/24", "192.168.1.100"));
        assert!(!prefix_covers_ip("192.168.1.0/24", "192.168.2.1"));
        assert!(prefix_covers_ip("8.8.8.8/32", "8.8.8.8"));
        assert!(!prefix_covers_ip("8.8.8.8/32", "8.8.8.9"));
    }

    #[test]
    fn test_prefix_covers_ip_invalid() {
        assert!(!prefix_covers_ip("invalid", "10.0.0.1"));
        assert!(!prefix_covers_ip("10.0.0.0/33", "10.0.0.1"));
        assert!(!prefix_covers_ip("10.0.0.0", "10.0.0.1"));
    }

    #[test]
    fn test_group_candidates_by_network_with_asn() {
        let infos = vec![
            IpNetworkInfo {
                ip: "8.8.8.8".to_string(),
                prefix: "8.8.8.0/24".to_string(),
                asn: Some("AS15169".to_string()),
                org_name: Some("Google LLC".to_string()),
                is_public: true,
            },
            IpNetworkInfo {
                ip: "8.8.4.4".to_string(),
                prefix: "8.8.4.0/24".to_string(),
                asn: Some("AS15169".to_string()),
                org_name: Some("Google LLC".to_string()),
                is_public: true,
            },
            IpNetworkInfo {
                ip: "1.1.1.1".to_string(),
                prefix: "1.1.1.0/24".to_string(),
                asn: Some("AS13335".to_string()),
                org_name: Some("Cloudflare".to_string()),
                is_public: true,
            },
        ];

        let groups = group_candidates_by_network(&infos);

        // Группа 8.8.8.0/24 + AS15169 должна содержать 8.8.8.8
        let key1 = ("8.8.8.0/24".to_string(), Some("AS15169".to_string()));
        assert!(groups.contains_key(&key1));
        assert!(groups[&key1].contains(&"8.8.8.8".to_string()));

        // Группа 8.8.4.0/24 + AS15169 должна содержать 8.8.4.4
        let key2 = ("8.8.4.0/24".to_string(), Some("AS15169".to_string()));
        assert!(groups.contains_key(&key2));
        assert!(groups[&key2].contains(&"8.8.4.4".to_string()));

        // Группа 1.1.1.0/24 + AS13335 должна содержать 1.1.1.1
        let key3 = ("1.1.1.0/24".to_string(), Some("AS13335".to_string()));
        assert!(groups.contains_key(&key3));
        assert!(groups[&key3].contains(&"1.1.1.1".to_string()));
    }

    #[test]
    fn test_group_candidates_by_network_without_asn() {
        let infos = vec![IpNetworkInfo {
            ip: "8.8.8.8".to_string(),
            prefix: "8.8.8.0/24".to_string(),
            asn: None,
            org_name: None,
            is_public: true,
        }];

        let groups = group_candidates_by_network(&infos);

        // Без ASN группа должна быть с None
        let key = ("8.8.8.0/24".to_string(), None);
        assert!(groups.contains_key(&key));
        assert_eq!(groups[&key], vec!["8.8.8.8".to_string()]);
    }

    #[test]
    fn test_deserialize_network_info_response() {
        let json = r#"{
            "data": {
                "asns": ["48448"],
                "prefix": "202.14.113.0/24"
            }
        }"#;

        let response: NetworkInfoResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.data.prefix, "202.14.113.0/24");
        assert_eq!(response.data.asns, vec!["48448"]);
    }

    #[test]
    fn test_group_candidates_multiple_ips_same_group() {
        let infos = vec![
            IpNetworkInfo {
                ip: "8.8.8.8".to_string(),
                prefix: "8.8.8.0/24".to_string(),
                asn: Some("AS15169".to_string()),
                org_name: Some("Google LLC".to_string()),
                is_public: true,
            },
            IpNetworkInfo {
                ip: "8.8.8.1".to_string(),
                prefix: "8.8.8.0/24".to_string(),
                asn: Some("AS15169".to_string()),
                org_name: Some("Google LLC".to_string()),
                is_public: true,
            },
            IpNetworkInfo {
                ip: "8.8.8.2".to_string(),
                prefix: "8.8.8.0/24".to_string(),
                asn: Some("AS15169".to_string()),
                org_name: Some("Google LLC".to_string()),
                is_public: true,
            },
        ];

        let groups = group_candidates_by_network(&infos);
        let key = ("8.8.8.0/24".to_string(), Some("AS15169".to_string()));

        assert_eq!(groups[&key].len(), 3);
        assert!(groups[&key].contains(&"8.8.8.8".to_string()));
        assert!(groups[&key].contains(&"8.8.8.1".to_string()));
        assert!(groups[&key].contains(&"8.8.8.2".to_string()));
    }
}
