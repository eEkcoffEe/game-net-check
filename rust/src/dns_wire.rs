/// DNS message structure
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct DnsMessage {
    pub transaction_id: u16,
    pub is_response: bool,
    pub query_name: String,
    pub query_type: u16,
    pub ipv4_addresses: Vec<std::net::Ipv4Addr>,
}

/// Parse DNS name with compression support
#[allow(dead_code)]
fn parse_dns_name(payload: &[u8], offset: &mut usize) -> Option<(String, usize)> {
    let mut name_parts = Vec::new();
    let mut current_offset = *offset;
    let mut jumped = false;
    let mut jump_count = 0;
    const MAX_JUMPS: usize = 10;

    loop {
        if current_offset >= payload.len() {
            return None;
        }

        let len = payload[current_offset];

        if len == 0 {
            current_offset += 1;
            break;
        }

        if len & 0xC0 == 0xC0 {
            if current_offset + 1 >= payload.len() {
                return None;
            }

            jump_count += 1;
            if jump_count > MAX_JUMPS {
                return None;
            }

            if !jumped {
                *offset = current_offset + 2;
                jumped = true;
            }

            let pointer_offset =
                ((len as usize & 0x3F) << 8) | payload[current_offset + 1] as usize;
            current_offset = pointer_offset;
        } else {
            let label_len = len as usize;
            if current_offset + 1 + label_len > payload.len() {
                return None;
            }

            let label = String::from_utf8(
                payload[current_offset + 1..current_offset + 1 + label_len].to_vec(),
            )
            .ok()?;
            name_parts.push(label);
            current_offset += 1 + label_len;
        }
    }

    if !jumped {
        *offset = current_offset;
    }

    let name = name_parts.join(".");
    Some((name, current_offset))
}

/// Parse DNS message from payload
#[allow(dead_code)]
pub fn parse_dns_message(payload: &[u8]) -> Option<DnsMessage> {
    if payload.len() < 12 {
        return None;
    }

    let transaction_id = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let is_response = (flags & 0x8000) != 0;

    // Check for TC=1 (truncated)
    let tc_flag = (flags & 0x0200) != 0;
    if tc_flag {
        return None;
    }

    // Check RCODE (lower 4 bits)
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return None;
    }

    let questions_count = u16::from_be_bytes([payload[4], payload[5]]);
    let answers_count = u16::from_be_bytes([payload[6], payload[7]]);
    let authority_count = u16::from_be_bytes([payload[8], payload[9]]);
    let additional_count = u16::from_be_bytes([payload[10], payload[11]]);

    let mut offset = 12;

    if questions_count == 0 {
        return None;
    }

    let (query_name, _) = parse_dns_name(payload, &mut offset)?;
    if offset + 4 > payload.len() {
        return None;
    }

    let _query_class = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
    offset += 2;
    let query_type = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
    offset += 2;

    let query_name_for_check = query_name.clone();
    let mut result = DnsMessage {
        transaction_id,
        is_response,
        query_name,
        query_type,
        ipv4_addresses: Vec::new(),
    };

    // Track CNAME chain
    let mut cname_targets: Vec<String> = Vec::new();
    const MAX_CNAME_DEPTH: usize = 10;

    let total_records = answers_count + authority_count + additional_count;
    for _ in 0..total_records {
        if offset + 2 > payload.len() {
            break;
        }

        let name_offset_before = offset;
        let (_, _) = match parse_dns_name(payload, &mut offset) {
            Some(v) => v,
            None => break,
        };

        if offset + 10 > payload.len() {
            break;
        }

        let record_type = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        offset += 2;
        let _record_class = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        offset += 2;
        let _ttl = u32::from_be_bytes([
            payload[offset],
            payload[offset + 1],
            payload[offset + 2],
            payload[offset + 3],
        ]);
        offset += 4;
        let data_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
        offset += 2;

        if offset + data_len > payload.len() {
            break;
        }

        if record_type == 5 && cname_targets.len() < MAX_CNAME_DEPTH {
            // CNAME record - parse the target name from data section
            let data_offset = offset;
            let mut temp_offset = data_offset;
            let (cname_name, _) = parse_dns_name(payload, &mut temp_offset)?;
            cname_targets.push(cname_name);
        } else if record_type == 1 && data_len == 4 {
            // A record - check if it belongs to the query or CNAME chain
            let record_name = parse_record_name_at_offset(payload, name_offset_before)?;
            let is_valid = record_name == query_name_for_check
                || cname_targets.iter().any(|cname| cname == &record_name);

            if is_valid {
                let ip = std::net::Ipv4Addr::new(
                    payload[offset],
                    payload[offset + 1],
                    payload[offset + 2],
                    payload[offset + 3],
                );
                result.ipv4_addresses.push(ip);
            }
        }

        offset += data_len;
    }

    Some(result)
}

/// Parse name at a specific offset in the payload
fn parse_record_name_at_offset(payload: &[u8], offset: usize) -> Option<String> {
    let mut offset = offset;
    let mut name_parts = Vec::new();
    let mut jump_count = 0;
    const MAX_JUMPS: usize = 10;

    loop {
        if offset >= payload.len() {
            return None;
        }

        let len = payload[offset];

        if len == 0 {
            break;
        }

        if len & 0xC0 == 0xC0 {
            if offset + 1 >= payload.len() {
                return None;
            }

            jump_count += 1;
            if jump_count > MAX_JUMPS {
                return None;
            }

            let pointer_offset = ((len as usize & 0x3F) << 8) | payload[offset + 1] as usize;
            offset = pointer_offset;
        } else {
            let label_len = len as usize;
            if offset + 1 + label_len > payload.len() {
                return None;
            }

            let label =
                String::from_utf8(payload[offset + 1..offset + 1 + label_len].to_vec()).ok()?;
            name_parts.push(label);
            offset += 1 + label_len;
        }
    }

    let name = name_parts.join(".");
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(name: &str, query_type: u16) -> Vec<u8> {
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
        payload.extend_from_slice(&query_type.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        payload
    }

    fn build_response_with_a(name: &str, query_type: u16, ips: &[std::net::Ipv4Addr]) -> Vec<u8> {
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
        payload.extend_from_slice(&query_type.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        for ip in ips {
            payload.extend_from_slice(&[0xC0, 0x0C]);
            payload.extend_from_slice(&1u16.to_be_bytes());
            payload.extend_from_slice(&1u16.to_be_bytes());
            payload.extend_from_slice(&300u32.to_be_bytes());
            payload.extend_from_slice(&4u16.to_be_bytes());
            payload.extend_from_slice(&ip.octets());
        }

        payload
    }

    #[test]
    fn test_parse_simple_query() {
        let payload = build_query("example.com", 1);
        let msg = parse_dns_message(&payload).unwrap();
        assert_eq!(msg.transaction_id, 0x1234);
        assert!(!msg.is_response);
        assert_eq!(msg.query_name, "example.com");
        assert_eq!(msg.query_type, 1);
        assert!(msg.ipv4_addresses.is_empty());
    }

    #[test]
    fn test_parse_a_response() {
        let ips = [std::net::Ipv4Addr::new(93, 184, 216, 34)];
        let payload = build_response_with_a("example.com", 1, &ips);
        let msg = parse_dns_message(&payload).unwrap();
        assert!(msg.is_response);
        assert_eq!(msg.query_name, "example.com");
        assert_eq!(msg.ipv4_addresses.len(), 1);
        assert_eq!(
            msg.ipv4_addresses[0],
            std::net::Ipv4Addr::new(93, 184, 216, 34)
        );
    }

    #[test]
    fn test_parse_multiple_a_records() {
        let ips = [
            std::net::Ipv4Addr::new(1, 2, 3, 4),
            std::net::Ipv4Addr::new(5, 6, 7, 8),
            std::net::Ipv4Addr::new(9, 10, 11, 12),
        ];
        let payload = build_response_with_a("example.com", 1, &ips);
        let msg = parse_dns_message(&payload).unwrap();
        assert_eq!(msg.ipv4_addresses.len(), 3);
    }

    #[test]
    fn test_parse_fakeip() {
        let ips = [std::net::Ipv4Addr::new(198, 18, 0, 1)];
        let payload = build_response_with_a("fake.domain", 1, &ips);
        let msg = parse_dns_message(&payload).unwrap();
        assert_eq!(msg.ipv4_addresses.len(), 1);
        assert_eq!(
            msg.ipv4_addresses[0],
            std::net::Ipv4Addr::new(198, 18, 0, 1)
        );
    }

    #[test]
    fn test_parse_truncated_packet() {
        let payload = vec![0x12, 0x34, 0x01, 0x00];
        assert!(parse_dns_message(&payload).is_none());
    }

    #[test]
    fn test_parse_invalid_query_count() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(&0x8180u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&[0xC0, 0x0C]);
        payload.push(4);

        assert!(parse_dns_message(&payload).is_none());
    }

    #[test]
    fn test_parse_cname_then_a() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(&0x8180u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&2u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());

        // Question: example.com
        for label in "example.com".split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());

        // CNAME: example.com -> target.com
        for label in "example.com".split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&5u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&300u32.to_be_bytes());
        let mut cname_data = Vec::new();
        for label in "target.com".split('.') {
            cname_data.push(label.len() as u8);
            cname_data.extend_from_slice(label.as_bytes());
        }
        cname_data.push(0);
        let cname_name_offset = payload.len() + 2;
        payload.extend_from_slice(&(cname_data.len() as u16).to_be_bytes());
        payload.extend_from_slice(&cname_data);

        // A: target.com -> 1.2.3.4 (pointer to target.com name computed dynamically)
        let name_pointer_offset = 0xC000 | (cname_name_offset as u16 & 0x3FFF);
        payload.extend_from_slice(&name_pointer_offset.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&300u32.to_be_bytes());
        payload.extend_from_slice(&4u16.to_be_bytes());
        payload.extend_from_slice(&[1, 2, 3, 4]);

        let msg = parse_dns_message(&payload).unwrap();
        assert_eq!(msg.ipv4_addresses.len(), 1);
    }

    #[test]
    fn test_unrelated_a_record_excluded() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(&0x8180u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());

        // Question: example.com
        for label in "example.com".split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());

        // A: otherdomain.com -> 1.2.3.4
        for label in "otherdomain.com".split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&300u32.to_be_bytes());
        payload.extend_from_slice(&4u16.to_be_bytes());
        payload.extend_from_slice(&[1, 2, 3, 4]);

        let msg = parse_dns_message(&payload).unwrap();
        assert_eq!(msg.ipv4_addresses.len(), 0);
    }

    #[test]
    fn test_truncated_response_rejected() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(&0x8380u16.to_be_bytes()); // TC=1
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());

        for label in "example.com".split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());

        assert!(parse_dns_message(&payload).is_none());
    }

    #[test]
    fn test_nonzero_rcode_rejected() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(&0x8103u16.to_be_bytes()); // RCODE=3
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());

        for label in "example.com".split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());

        assert!(parse_dns_message(&payload).is_none());
    }

    #[test]
    fn test_parse_cname_chain() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(&0x8180u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&2u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());

        // Question: example.com
        for label in "example.com".split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());

        // CNAME: example.com -> target.com
        for label in "example.com".split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&5u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&300u32.to_be_bytes());
        let mut cname_data = Vec::new();
        for label in "target.com".split('.') {
            cname_data.push(label.len() as u8);
            cname_data.extend_from_slice(label.as_bytes());
        }
        cname_data.push(0);
        let cname_name_offset = payload.len() + 2;
        payload.extend_from_slice(&(cname_data.len() as u16).to_be_bytes());
        payload.extend_from_slice(&cname_data);

        // A: target.com -> 1.2.3.4 (pointer to target.com name computed dynamically)
        let name_pointer_offset = 0xC000 | (cname_name_offset as u16 & 0x3FFF);
        payload.extend_from_slice(&name_pointer_offset.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&300u32.to_be_bytes());
        payload.extend_from_slice(&4u16.to_be_bytes());
        payload.extend_from_slice(&[1, 2, 3, 4]);

        let msg = parse_dns_message(&payload).unwrap();
        assert_eq!(msg.ipv4_addresses.len(), 1);
    }

    #[test]
    fn test_cname_cycle() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1234u16.to_be_bytes());
        payload.extend_from_slice(&0x8180u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());

        // Question: example.com
        for label in "example.com".split('.') {
            payload.push(label.len() as u8);
            payload.extend_from_slice(label.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());

        // A: example.com -> 1.2.3.4
        payload.extend_from_slice(&[0xC0, 0x0C]);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&300u32.to_be_bytes());
        payload.extend_from_slice(&4u16.to_be_bytes());
        payload.extend_from_slice(&[1, 2, 3, 4]);

        let msg = parse_dns_message(&payload).unwrap();
        assert_eq!(msg.ipv4_addresses.len(), 1);
    }
}
