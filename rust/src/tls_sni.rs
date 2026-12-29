/// Парсинг TLS ClientHello и извлечение Server Name Indication (SNI)
/// Based on Python implementation from scripts/names.py

/// Проверяет корректность hostname
fn is_valid_hostname(name: &str) -> bool {
    let name = name.trim().trim_end_matches('.').to_lowercase();
    if name.len() > 253 || !name.contains('.') {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

/// Извлекает SNI из необёрнутого TLS Handshake ClientHello
/// (без заголовков TLS Record, только Handshake payload)
/// Возвращает отсортированные уникальные имена
pub fn extract_sni_from_handshake(handshake_data: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let mut pos = 0;

    // Парсим Handshake messages
    while pos + 4 <= handshake_data.len() {
        let msg_type = handshake_data[pos];
        let length = ((handshake_data[pos + 1] as usize) << 16)
            | ((handshake_data[pos + 2] as usize) << 8)
            | (handshake_data[pos + 3] as usize);
        pos += 4;

        if pos + length > handshake_data.len() {
            break;
        }

        let body = &handshake_data[pos..pos + length];
        pos += length;

        // Type 1 = ClientHello
        if msg_type != 1 {
            continue;
        }

        // ClientHello structure
        let mut p = 34;
        if body.len() < p + 1 {
            continue;
        }

        // Skip session_id
        let session_id_len = body[p] as usize;
        p += 1 + session_id_len;

        // Skip cipher_suites
        if p + 2 > body.len() {
            continue;
        }
        let cipher_suites_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2 + cipher_suites_len;

        // Skip compression_methods
        if p >= body.len() {
            continue;
        }
        let compression_len = body[p] as usize;
        p += 1 + compression_len;

        // Read extensions
        if p + 2 > body.len() {
            continue;
        }
        let extensions_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2;

        let extensions_end = p + extensions_len;
        if extensions_end > body.len() {
            continue;
        }

        // Parse extensions
        while p + 4 <= extensions_end {
            let ext_type = u16::from_be_bytes([body[p], body[p + 1]]);
            let ext_len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            p += 4;

            if p + ext_len > body.len() {
                break;
            }

            let ext_data = &body[p..p + ext_len];
            p += ext_len;

            // Type 0 = Server Name Indication
            if ext_type != 0 || ext_data.len() < 2 {
                continue;
            }

            // Server Name list length (2 bytes)
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            if list_len > ext_data.len() - 2 {
                continue;
            }

            let mut q = 2;
            let list_end = 2 + list_len;

            while q + 3 <= list_end {
                let name_type = ext_data[q];
                let name_len = u16::from_be_bytes([ext_data[q + 1], ext_data[q + 2]]) as usize;
                q += 3;

                if q + name_len > list_end {
                    break;
                }

                // Type 0 = host_name
                if name_type == 0 {
                    if let Ok(name_bytes) = std::str::from_utf8(&ext_data[q..q + name_len]) {
                        if is_valid_hostname(name_bytes) {
                            names.push(name_bytes.to_lowercase());
                        }
                    }
                }
                q += name_len;
            }
        }
    }

    // Sort and deduplicate
    names.sort();
    names.dedup();
    names
}

/// Извлекает SNI из TLS ClientHello в одном TCP-пакете
/// Возвращает отсортированные уникальные имена
pub fn extract_sni_names(payload: &[u8]) -> Vec<String> {
    let mut handshake = Vec::new();
    let mut pos = 0;

    // Парсим TLS records
    while pos + 5 <= payload.len() {
        let content_type = payload[pos];
        let major = payload[pos + 1];
        let _minor = payload[pos + 2];
        let length = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
        pos += 5;

        if major != 3 || length > 18432 || pos + length > payload.len() {
            break;
        }

        // Type 22 = Handshake, Type 20 = Change Cipher Spec, Type 23 = Application Data
        if content_type == 22 {
            handshake.extend_from_slice(&payload[pos..pos + length]);
        } else if content_type != 20 {
            break;
        }
        pos += length;
    }

    // Use shared logic for handshake parsing
    extract_sni_from_handshake(&handshake)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_clienthello(sni: Option<&str>) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(22); // content type: handshake
        payload.push(3); // major version
        payload.push(1); // minor version
        payload.extend_from_slice(&[0, 0]); // length placeholder

        let mut handshake = Vec::new();
        handshake.push(1); // message type: ClientHello
        handshake.extend_from_slice(&[0, 0, 0]); // length placeholder

        let mut hello_body = Vec::new();
        hello_body.extend_from_slice(&[3, 3]); // TLS 1.2
        hello_body.extend_from_slice(&[0; 32]); // random
        hello_body.push(0); // no session ID
        hello_body.extend_from_slice(&[0, 2]); // cipher suites length
        hello_body.extend_from_slice(&[0, 1]);
        hello_body.push(1); // compression length
        hello_body.push(0);

        if let Some(name) = sni {
            let mut extensions = Vec::new();
            let mut sni_data = Vec::new();
            sni_data.push(0); // name type: host_name
            sni_data.push((name.len() as u16 >> 8) as u8);
            sni_data.push((name.len() & 0xff) as u8);
            sni_data.extend_from_slice(name.as_bytes());

            let mut sni_list = Vec::new();
            sni_list.push((sni_data.len() as u16 >> 8) as u8);
            sni_list.push((sni_data.len() & 0xff) as u8);
            sni_list.extend_from_slice(&sni_data);

            extensions.push(0);
            extensions.push(0); // type: 0 (SNI)
            extensions.push((sni_list.len() as u16 >> 8) as u8);
            extensions.push((sni_list.len() & 0xff) as u8);
            extensions.extend_from_slice(&sni_list);

            hello_body.push((extensions.len() as u16 >> 8) as u8);
            hello_body.push((extensions.len() & 0xff) as u8);
            hello_body.extend_from_slice(&extensions);
        } else {
            hello_body.extend_from_slice(&[0, 0]); // no extensions
        }

        let hello_len = hello_body.len();
        handshake[1] = (hello_len >> 16) as u8;
        handshake[2] = (hello_len >> 8) as u8;
        handshake[3] = (hello_len & 0xff) as u8;
        handshake.extend_from_slice(&hello_body);

        let record_len = handshake.len();
        payload[3] = (record_len >> 8) as u8;
        payload[4] = (record_len & 0xff) as u8;
        payload.extend_from_slice(&handshake);

        payload
    }

    #[test]
    fn test_valid_clienthello_with_sni() {
        let payload = build_test_clienthello(Some("example.com"));
        let result = extract_sni_names(&payload);
        assert_eq!(result, vec!["example.com"]);
    }

    #[test]
    fn test_clienthello_without_sni() {
        let payload = build_test_clienthello(None);
        let result = extract_sni_names(&payload);
        assert!(result.is_empty());
    }

    #[test]
    fn test_truncated_packet() {
        let payload = vec![22, 3, 1, 0, 10, 1, 0, 0, 5, 3];
        let result = extract_sni_names(&payload);
        assert!(result.is_empty());
    }

    #[test]
    fn test_extract_sni_from_handshake_with_sni() {
        let payload = build_test_clienthello(Some("example.com"));
        // Extract just the handshake part (skip TLS record header)
        let handshake = &payload[5..];
        let result = extract_sni_from_handshake(handshake);
        assert_eq!(result, vec!["example.com"]);
    }

    #[test]
    fn test_extract_sni_from_handshake_without_sni() {
        let payload = build_test_clienthello(None);
        let handshake = &payload[5..];
        let result = extract_sni_from_handshake(handshake);
        assert!(result.is_empty());
    }
}
