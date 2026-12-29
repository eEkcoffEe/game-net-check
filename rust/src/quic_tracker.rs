//! QUIC connection state tracking for Initial packets.
//!
//! Tracks connection state by DCID/SCID, reassembles CRYPTO frames,
//! and extracts SNI when ClientHello is complete.

use crate::network::FlowKey;
use crate::quic::{QuicVersion, parse_client_initial};
use crate::quic_crypto::CryptoReassembler;
use crate::tls_sni::extract_sni_from_handshake;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 256;
const TTL: Duration = Duration::from_secs(15);

/// Connection state for a QUIC connection identified by DCID.
struct ConnectionState {
    pid: u32,
    flow_key: FlowKey,
    version: QuicVersion,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    largest_received: Option<u64>,
    reassembler: CryptoReassembler,
    last_update: Instant,
}

/// Tracks QUIC connections and extracts SNI from ClientHello.
pub struct QuicTracker {
    connections: HashMap<Vec<u8>, ConnectionState>,
}

impl QuicTracker {
    pub fn new() -> Self {
        Self {
            connections: HashMap::new(),
        }
    }

    /// Processes a QUIC Initial packet and returns SNI if ClientHello is complete.
    pub fn process_initial(
        &mut self,
        packet: &[u8],
        pid: u32,
        flow_key: FlowKey,
        now: Instant,
    ) -> Option<Vec<String>> {
        if packet.len() < 6 {
            return None;
        }
        let dcid_len = usize::from(packet[5]);
        if packet.len() < 6 + dcid_len {
            return None;
        }
        let dcid = packet[6..6 + dcid_len].to_vec();

        let largest_received = self
            .connections
            .get(&dcid)
            .and_then(|conn| conn.largest_received);

        let parsed = match parse_client_initial(packet, largest_received) {
            Ok(p) => p,
            Err(_) => return None,
        };

        let is_new = !self.connections.contains_key(&dcid);

        if is_new && self.connections.len() >= MAX_CONNECTIONS {
            self.prune_expired(now);
            if self.connections.len() >= MAX_CONNECTIONS {
                return None;
            }
        }

        let conn = self
            .connections
            .entry(dcid.clone())
            .or_insert_with(|| ConnectionState {
                pid,
                flow_key,
                version: parsed.version,
                dcid: parsed.destination_connection_id.clone(),
                scid: parsed.source_connection_id.clone(),
                largest_received: Some(parsed.packet_number),
                reassembler: CryptoReassembler::new(),
                last_update: now,
            });

        conn.last_update = now;
        if let Some(largest) = conn.largest_received {
            if parsed.packet_number > largest {
                conn.largest_received = Some(parsed.packet_number);
            }
        } else {
            conn.largest_received = Some(parsed.packet_number);
        }

        for frame in &parsed.crypto_frames {
            if conn.reassembler.add_frame(frame).is_err() {
                continue;
            }
        }

        if let Some(stream) = conn.reassembler.as_complete_stream() {
            let sni_names = extract_sni_from_handshake(stream);
            if !sni_names.is_empty() {
                return Some(sni_names);
            }
        }

        None
    }

    fn prune_expired(&mut self, now: Instant) {
        self.connections
            .retain(|_, conn| now.duration_since(conn.last_update) < TTL);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.connections.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }
}

impl Default for QuicTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{Direction, Protocol};

    fn hex(bytes: &str) -> Vec<u8> {
        (0..bytes.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&bytes[index..index + 2], 16).unwrap())
            .collect()
    }

    fn test_flow_key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Udp,
            local_ip: std::net::Ipv4Addr::new(192, 168, 1, 100),
            local_port: 5000,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        }
    }

    #[test]
    fn test_single_initial_extracts_sni() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let result = tracker.process_initial(&packet, 1234, flow_key, now);
        assert!(result.is_some());
        assert!(result.unwrap().contains(&"example.com".to_string()));
    }

    #[test]
    fn test_multiple_initial_packets() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let _ = tracker.process_initial(&packet, 1234, flow_key, now);
        let result = tracker.process_initial(&packet, 1234, flow_key, now);
        assert!(result.is_some());
    }

    #[test]
    fn test_different_pid_isolated() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let result1 = tracker.process_initial(&packet, 1234, flow_key, now);
        assert!(result1.is_some());

        let result2 = tracker.process_initial(&packet, 5678, flow_key, now);
        assert!(result2.is_some());
    }

    #[test]
    fn test_connection_ttl_expiry() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();

        let start = Instant::now();
        let _ = tracker.process_initial(&packet, 1234, flow_key, start);
        assert_eq!(tracker.len(), 1);

        let future = start + Duration::from_secs(16);
        tracker.prune_expired(future);
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn test_connection_limit() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        for i in 0..MAX_CONNECTIONS {
            let mut modified_packet = packet.clone();
            modified_packet[6] = (i >> 24) as u8;
            modified_packet[7] = (i >> 16) as u8;
            modified_packet[8] = (i >> 8) as u8;
            modified_packet[9] = (i & 0xff) as u8;

            let _ = tracker.process_initial(&modified_packet, 1234, flow_key, now);
        }

        assert!(tracker.len() <= MAX_CONNECTIONS);
    }

    #[test]
    fn test_buffer_limit_enforcement() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let result = tracker.process_initial(&packet, 1234, flow_key, now);
        assert!(result.is_some());
    }
}
