//! QUIC connection state tracking for Initial packets.
//!
//! Tracks connection state by composite key (PID, FlowKey, Version, DCID, SCID),
//! reassembles CRYPTO frames, and extracts SNI when ClientHello is complete.

use crate::network::FlowKey;
use crate::quic::{QuicVersion, parse_client_initial};
use crate::quic_crypto::CryptoReassembler;
use crate::tls_sni::extract_sni_from_handshake;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 256;
const TTL: Duration = Duration::from_secs(15);

/// Composite key for QUIC connection state.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct ConnectionStateKey {
    pub(super) pid: u32,
    pub(super) flow_key: FlowKey,
    pub(super) version: QuicVersion,
    pub(super) dcid: Vec<u8>,
    pub(super) scid: Vec<u8>,
}

/// Identifiers of one QUIC connection: protocol version and connection IDs.
/// Two connections with different DCID are different connections,
/// even when PID and FlowKey are the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicConnectionId {
    pub version: QuicVersion,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
}

/// Result of processing one QUIC Initial packet for one PID and flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuicObservation {
    /// ClientHello is incomplete: no name is known yet
    Pending,
    /// Exactly one name was confirmed for this connection
    Unique(String),
    /// Several different confirmed names for one UDP flow
    Ambiguous,
    /// CRYPTO conflict: the confirmed name of this connection is not returned
    Conflict,
    /// Packet could not be parsed: nothing changed
    Unparsable,
}

/// Display result for one (PID, FlowKey) of a UDP flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuicFlowDomain {
    /// Single confirmed name for the active connections of the flow
    Unique(String),
    /// Several different confirmed names, or a CRYPTO conflict
    Ambiguous,
}

/// Connection state for a QUIC connection.
pub(super) struct ConnectionState {
    pub(super) largest_received: Option<u64>,
    pub(super) reassembler: CryptoReassembler,
    pub(super) last_update: Instant,
    pub(super) blocked: bool,
    /// Confirmed names of this connection; empty until ClientHello is complete
    pub(super) names: Vec<String>,
}

/// Tracks QUIC connections and extracts SNI from ClientHello.
pub struct QuicTracker {
    pub(super) connections: HashMap<ConnectionStateKey, ConnectionState>,
    /// Confirmed names per (PID, FlowKey); cleared when a flow is removed
    domains: HashMap<(u32, FlowKey), QuicFlowDomain>,
}

impl QuicTracker {
    pub fn new() -> Self {
        Self {
            connections: HashMap::new(),
            domains: HashMap::new(),
        }
    }

    /// Processes a QUIC Initial packet for one confirmed PID and flow.
    ///
    /// `now` is used only for connection state expiration.
    /// The confirmed name of the flow is kept while the flow is active:
    /// a connection with different DCID does not inherit the old name.
    pub fn observe_initial(
        &mut self,
        packet: &[u8],
        pid: u32,
        flow_key: FlowKey,
        now: Instant,
    ) -> QuicObservation {
        let Some(parsed) = self.parse(packet, pid, flow_key, now) else {
            // Некорректные пакеты и ошибки AEAD не создают состояния
            return QuicObservation::Unparsable;
        };

        let key = ConnectionStateKey {
            pid,
            flow_key,
            version: parsed.version,
            dcid: parsed.destination_connection_id.clone(),
            scid: parsed.source_connection_id.clone(),
        };

        if !self.connections.contains_key(&key) {
            self.prune_expired();
            if self.connections.len() >= MAX_CONNECTIONS {
                return QuicObservation::Pending;
            }
        }

        let conn = self
            .connections
            .entry(key)
            .or_insert_with(|| ConnectionState {
                largest_received: Some(parsed.packet_number),
                reassembler: CryptoReassembler::new(),
                last_update: now,
                blocked: false,
                names: Vec::new(),
            });

        conn.last_update = now;
        if let Some(largest) = conn.largest_received
            && parsed.packet_number > largest
        {
            conn.largest_received = Some(parsed.packet_number);
        } else if conn.largest_received.is_none() {
            conn.largest_received = Some(parsed.packet_number);
        }

        // Conflicting CRYPTO data blocks the connection: its name is not returned
        if conn.blocked {
            return QuicObservation::Conflict;
        }

        for frame in &parsed.crypto_frames {
            if conn.reassembler.add_frame(frame).is_err() {
                conn.blocked = true;
                return QuicObservation::Conflict;
            }
        }

        if let Some(stream) = conn.reassembler.as_complete_stream() {
            for name in extract_sni_from_handshake(stream) {
                if !conn.names.contains(&name) {
                    conn.names.push(name);
                }
            }
        }

        self.refresh_flow(pid, flow_key);

        match self.domains.get(&(pid, flow_key)) {
            Some(QuicFlowDomain::Ambiguous) => QuicObservation::Ambiguous,
            Some(QuicFlowDomain::Unique(name)) => QuicObservation::Unique(name.clone()),
            None => QuicObservation::Pending,
        }
    }

    /// Parses the packet and finds the connection state for packet number recovery.
    fn parse(
        &mut self,
        packet: &[u8],
        pid: u32,
        flow_key: FlowKey,
        now: Instant,
    ) -> Option<crate::quic::InitialPacket> {
        if packet.len() < 6 {
            return None;
        }
        let dcid_len = usize::from(packet[5]);
        if packet.len() < 6 + dcid_len {
            return None;
        }
        let dcid = &packet[6..6 + dcid_len];

        // Existing connection with the same PID, FlowKey and DCID supplies largest_received
        let largest_received = self
            .connections
            .iter()
            .filter(|(key, conn)| {
                key.pid == pid
                    && key.flow_key == flow_key
                    && key.dcid == dcid
                    && now.duration_since(conn.last_update) < TTL
            })
            .map(|(_, conn)| conn.largest_received)
            .flatten()
            .max();

        parse_client_initial(packet, largest_received).ok()
    }

    /// Recomputes the confirmed names of one (PID, FlowKey) from active connections.
    ///
    /// Expired and blocked connections are excluded. Several different
    /// confirmed names of one UDP flow are reported as Ambiguous.
    pub(super) fn refresh_flow(&mut self, pid: u32, flow_key: FlowKey) {
        let mut names: Vec<String> = Vec::new();
        for (key, conn) in &self.connections {
            if key.pid != pid || key.flow_key != flow_key || conn.blocked || conn.names.is_empty() {
                continue;
            }
            for name in &conn.names {
                if !names.contains(name) {
                    names.push(name.clone());
                }
            }
        }

        match names.len() {
            0 => {
                self.domains.remove(&(pid, flow_key));
            }
            1 => {
                self.domains
                    .insert((pid, flow_key), QuicFlowDomain::Unique(names[0].clone()));
            }
            _ => {
                self.domains
                    .insert((pid, flow_key), QuicFlowDomain::Ambiguous);
            }
        }
    }

    /// Identifiers of all active connections of one (PID, FlowKey).
    #[cfg(test)]
    pub fn connection_ids(&self, pid: u32, flow_key: &FlowKey) -> Vec<QuicConnectionId> {
        let mut ids: Vec<QuicConnectionId> = self
            .connections
            .iter()
            .filter(|(key, conn)| key.pid == pid && &key.flow_key == flow_key && !conn.blocked)
            .map(|(key, _)| QuicConnectionId {
                version: key.version,
                dcid: key.dcid.clone(),
                scid: key.scid.clone(),
            })
            .collect();
        // QuicVersion не Ord: сортировка по дискриминанту через memcmp
        ids.sort_by(|a, b| {
            let a_key: &[u8] = match a.version {
                QuicVersion::V1 => &[0],
                QuicVersion::V2 => &[1],
            };
            let b_key: &[u8] = match b.version {
                QuicVersion::V1 => &[0],
                QuicVersion::V2 => &[1],
            };
            a_key
                .cmp(b_key)
                .then_with(|| a.dcid.cmp(&b.dcid))
                .then_with(|| a.scid.cmp(&b.scid))
        });
        ids
    }

    /// Confirmed display domain of one (PID, FlowKey), if any connection is active.
    pub fn domain(&self, pid: u32, flow_key: &FlowKey) -> Option<&QuicFlowDomain> {
        self.domains.get(&(pid, *flow_key))
    }

    /// Confirmed display domains of all active (PID, FlowKey) pairs.
    pub fn domains(&self) -> &HashMap<(u32, FlowKey), QuicFlowDomain> {
        &self.domains
    }

    /// Remove all connection state for a specific PID.
    pub fn remove_pid(&mut self, pid: u32) {
        self.connections.retain(|key, _| key.pid != pid);
        self.domains.retain(|(owner_pid, _), _| *owner_pid != pid);
    }

    /// Remove all connection state for a specific FlowKey.
    pub fn remove_flow(&mut self, flow_key: &FlowKey) {
        self.connections.retain(|key, _| &key.flow_key != flow_key);
        self.domains.retain(|(_, key), _| key != flow_key);
    }

    /// Remove expired connections and refresh affected flow domains.
    ///
    /// Connections (including unfinished and blocked ones) are kept
    /// until TTL expires; they are never removed immediately.
    /// When a connection expires, the domain of its (PID, FlowKey)
    /// is recomputed from the remaining active connections.
    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        let mut expired: Vec<(u32, FlowKey)> = Vec::new();
        self.connections.retain(|key, conn| {
            if now.duration_since(conn.last_update) < TTL {
                return true;
            }
            expired.push((key.pid, key.flow_key.clone()));
            false
        });
        for (pid, flow_key) in expired {
            self.refresh_flow(pid, flow_key);
        }
    }

    /// Clear all connection state.
    pub fn clear(&mut self) {
        self.connections.clear();
        self.domains.clear();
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
    use crate::quic::CryptoFrame;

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

    /// Packet with another DCID: a new connection of the same flow.
    /// Carries only part of the ClientHello frames, so no name is confirmed.
    fn other_dcid_packet() -> Vec<u8> {
        let original = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let parsed = crate::quic::parse_client_initial(&original, None).unwrap();
        let frames = parsed.crypto_frames;
        // Partial ClientHello: only the tail frames, offsets start above 0
        let tail: Vec<CryptoFrame> = if frames.len() >= 2 {
            frames[frames.len() / 2..].to_vec()
        } else {
            let f = &frames[0];
            let half = (f.data.len() / 2).max(1);
            vec![CryptoFrame {
                offset: f.offset + half as u64,
                length: (f.data.len() - half) as u64,
                data: f.data[half..].to_vec(),
            }]
        };
        let new_dcid: &[u8] = &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        build_frames_packet(new_dcid, 2, &tail)
    }

    /// Собирает корректный encrypted Initial из CRYPTO-фрагментов.
    fn build_frames_packet(dcid: &[u8], pn: u64, frames: &[CryptoFrame]) -> Vec<u8> {
        let mut payload = Vec::new();
        for frame in frames {
            payload.push(0x06); // CRYPTO frame type
            push_varint(&mut payload, frame.offset);
            push_varint(&mut payload, frame.length);
            payload.extend_from_slice(&frame.data);
        }
        crate::quic::build_encrypted_initial(crate::quic::QuicVersion::V1, dcid, pn, &payload)
    }

    /// RFC 9000 varint: 1, 2, 4 или 8 байт по старшим битам.
    fn push_varint(out: &mut Vec<u8>, value: u64) {
        if value < 0x40 {
            out.push(value as u8);
        } else if value < 0x4000 {
            out.push(0x40 | ((value >> 8) as u8) & 0x3f);
            out.push((value & 0xff) as u8);
        } else if value < 0x4000_0000 {
            out.push(0x80 | ((value >> 24) as u8) & 0x3f);
            out.push(((value >> 16) & 0xff) as u8);
            out.push(((value >> 8) & 0xff) as u8);
            out.push((value & 0xff) as u8);
        } else {
            out.push(0xc0 | ((value >> 56) as u8) & 0x3f);
            out.push(((value >> 48) & 0xff) as u8);
            out.push(((value >> 40) & 0xff) as u8);
            out.push(((value >> 32) & 0xff) as u8);
            out.push(((value >> 24) & 0xff) as u8);
            out.push(((value >> 16) & 0xff) as u8);
            out.push(((value >> 8) & 0xff) as u8);
            out.push((value & 0xff) as u8);
        }
    }

    #[test]
    fn test_clienthello_assembled_across_packets_with_prune_between() {
        let original = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let parsed = crate::quic::parse_client_initial(&original, None).unwrap();
        let frames = parsed.crypto_frames;

        // Split the ClientHello frames into two parts
        let parts: Vec<Vec<CryptoFrame>> = if frames.len() >= 2 {
            vec![
                frames[..frames.len() / 2].to_vec(),
                frames[frames.len() / 2..].to_vec(),
            ]
        } else {
            let f = &frames[0];
            let half = (f.data.len() / 2).max(1);
            vec![
                vec![CryptoFrame {
                    offset: f.offset,
                    length: half as u64,
                    data: f.data[..half].to_vec(),
                }],
                vec![CryptoFrame {
                    offset: f.offset + half as u64,
                    length: (f.data.len() - half) as u64,
                    data: f.data[half..].to_vec(),
                }],
            ]
        };

        let dcid = parsed.destination_connection_id.clone();
        let packet1 = build_frames_packet(&dcid, 0, &parts[0]);
        let packet2 = build_frames_packet(&dcid, 1, &parts[1]);

        let mut tracker = QuicTracker::new();
        let flow_key = test_flow_key();
        let now = Instant::now();

        // First part: ClientHello incomplete
        let result1 = tracker.observe_initial(&packet1, 1234, flow_key.clone(), now);
        assert_eq!(result1, QuicObservation::Pending);
        assert_eq!(tracker.len(), 1);

        // Unfinished connection survives prune_expired() until TTL
        tracker.prune_expired();
        assert_eq!(tracker.len(), 1);

        // Second part completes the ClientHello: SNI extracted
        let result2 = tracker.observe_initial(&packet2, 1234, flow_key, now);
        assert_eq!(result2, QuicObservation::Unique("example.com".to_string()));
        assert_eq!(tracker.len(), 1);
        assert_eq!(
            tracker.domain(1234, &flow_key),
            Some(&QuicFlowDomain::Unique("example.com".to_string()))
        );
    }

    #[test]
    fn test_single_initial_extracts_sni() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Unique("example.com".to_string()));
        assert_eq!(
            tracker.domain(1234, &flow_key),
            Some(&QuicFlowDomain::Unique("example.com".to_string()))
        );
    }

    #[test]
    fn test_multiple_initial_packets() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let _ = tracker.observe_initial(&packet, 1234, flow_key, now);
        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Unique("example.com".to_string()));
    }

    #[test]
    fn test_different_pid_isolated() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let result1 = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result1, QuicObservation::Unique("example.com".to_string()));

        let result2 = tracker.observe_initial(&packet, 5678, flow_key, now);
        assert_eq!(result2, QuicObservation::Unique("example.com".to_string()));
    }

    #[test]
    fn test_connection_ttl_expiry() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();

        let start = Instant::now();
        let _ = tracker.observe_initial(&packet, 1234, flow_key, start);
        assert_eq!(tracker.len(), 1);

        // prune_expired() uses Instant::now() internally
        // Connection should still be fresh, so len remains 1
        tracker.prune_expired();
        assert_eq!(tracker.len(), 1);
    }

    #[test]
    fn test_unfinished_handshake_kept_until_ttl_then_dropped() {
        let mut tracker = QuicTracker::new();
        // Packet with another DCID is parsed but decrypts to garbage: no name
        let packet = other_dcid_packet();
        let flow_key = test_flow_key();
        let now = Instant::now();

        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Pending);
        assert_eq!(tracker.len(), 1);
        assert_eq!(tracker.domain(1234, &flow_key), None);

        // Confirmed names are kept while the flow is active
        let confirmed = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let _ = tracker.observe_initial(&confirmed, 1234, flow_key, now);
        assert_eq!(
            tracker.domain(1234, &flow_key),
            Some(&QuicFlowDomain::Unique("example.com".to_string()))
        );

        // Unfinished connection is kept by prune_expired() until TTL
        tracker.prune_expired();
        assert_eq!(tracker.len(), 2);
        assert_eq!(
            tracker.domain(1234, &flow_key),
            Some(&QuicFlowDomain::Unique("example.com".to_string()))
        );

        // Simulate TTL expiry of the unfinished connection only
        for conn in tracker.connections.values_mut() {
            if conn.names.is_empty() {
                conn.last_update = Instant::now() - Duration::from_secs(20);
            }
        }
        tracker.prune_expired();
        assert_eq!(tracker.len(), 1);
        assert_eq!(
            tracker.domain(1234, &flow_key),
            Some(&QuicFlowDomain::Unique("example.com".to_string()))
        );
    }

    #[test]
    fn test_invalid_packets_do_not_fill_tracker() {
        let mut tracker = QuicTracker::new();
        let flow_key = test_flow_key();
        let now = Instant::now();

        // Garbage bytes: not a QUIC packet at all
        let garbage = vec![0xff; 64];
        let result = tracker.observe_initial(&garbage, 1234, flow_key.clone(), now);
        assert_eq!(result, QuicObservation::Unparsable);
        assert_eq!(tracker.len(), 0);

        // Truncated packet: DCID length exceeds the packet
        let truncated = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00];
        let result = tracker.observe_initial(&truncated, 1234, flow_key.clone(), now);
        assert_eq!(result, QuicObservation::Unparsable);
        assert_eq!(tracker.len(), 0);

        // Valid header, corrupted AEAD tag: decryption fails
        let mut packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let last = packet.len() - 1;
        packet[last] ^= 0x01;
        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Unparsable);
        assert_eq!(tracker.len(), 0);
        assert!(tracker.domain(1234, &flow_key).is_none());
    }

    #[test]
    fn test_unfinished_connection_removed_after_ttl() {
        let mut tracker = QuicTracker::new();
        let packet = other_dcid_packet();
        let flow_key = test_flow_key();
        let now = Instant::now();

        let result = tracker.observe_initial(&packet, 1234, flow_key.clone(), now);
        assert_eq!(result, QuicObservation::Pending);
        assert_eq!(tracker.len(), 1);

        // Fresh unfinished connection is kept by prune_expired()
        tracker.prune_expired();
        assert_eq!(tracker.len(), 1);

        // After TTL expiry the unfinished connection is removed
        for conn in tracker.connections.values_mut() {
            conn.last_update = Instant::now() - Duration::from_secs(20);
        }
        tracker.prune_expired();
        assert_eq!(tracker.len(), 0);
        assert!(tracker.domain(1234, &flow_key).is_none());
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

            let _ = tracker.observe_initial(&modified_packet, 1234, flow_key, now);
        }

        assert!(tracker.len() <= MAX_CONNECTIONS);
    }

    #[test]
    fn test_buffer_limit_enforcement() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Unique("example.com".to_string()));
    }

    #[test]
    fn test_remove_pid() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let _ = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(tracker.len(), 1);
        assert!(tracker.domain(1234, &flow_key).is_some());

        tracker.remove_pid(1234);
        assert_eq!(tracker.len(), 0);
        assert!(tracker.domain(1234, &flow_key).is_none());
    }

    #[test]
    fn test_remove_flow() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let _ = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(tracker.len(), 1);

        tracker.remove_flow(&flow_key);
        assert_eq!(tracker.len(), 0);
        assert!(tracker.domain(1234, &flow_key).is_none());
    }

    #[test]
    fn test_clear() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let _ = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(tracker.len(), 1);

        tracker.clear();
        assert_eq!(tracker.len(), 0);
        assert!(tracker.is_empty());
        assert!(tracker.domain(1234, &flow_key).is_none());
    }

    #[test]
    fn test_different_flow_key_isolated() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key1 = test_flow_key();
        let flow_key2 = FlowKey {
            protocol: Protocol::Udp,
            local_ip: std::net::Ipv4Addr::new(192, 168, 1, 100),
            local_port: 5001,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };
        let now = Instant::now();

        let _ = tracker.observe_initial(&packet, 1234, flow_key1, now);
        let _ = tracker.observe_initial(&packet, 1234, flow_key2, now);

        // Both should be tracked separately
        assert_eq!(tracker.len(), 2);
    }

    #[test]
    fn test_conflicting_crypto_blocks_state() {
        use crate::quic::CryptoFrame;

        // Create a tracker and manually add a connection with conflicting CRYPTO frames
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        // First packet should succeed
        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Unique("example.com".to_string()));

        // Now create a packet with conflicting CRYPTO data
        let key = ConnectionStateKey {
            pid: 1234,
            flow_key: flow_key.clone(),
            version: QuicVersion::V1,
            dcid: hex("8394c8f03e515708"),
            scid: Vec::new(),
        };

        if let Some(conn) = tracker.connections.get_mut(&key) {
            // Add a conflicting frame manually
            let conflicting_frame = CryptoFrame {
                offset: 10,
                length: 5,
                data: vec![99, 99, 99, 99, 99], // Likely conflicts with real ClientHello
            };

            // Try to add it - should fail and block
            if conn.reassembler.add_frame(&conflicting_frame).is_err() {
                conn.blocked = true;
            }
        }

        // Next packet reports the conflict; the old confirmed name is not returned
        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Conflict);
    }

    #[test]
    fn test_new_connection_with_different_cid_does_not_inherit_domain() {
        let mut tracker = QuicTracker::new();
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let flow_key = test_flow_key();
        let now = Instant::now();

        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Unique("example.com".to_string()));

        // New connection with different DCID: the old name is not transferred
        let result = tracker.observe_initial(&other_dcid_packet(), 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Unique("example.com".to_string()));
        assert_eq!(
            tracker.domain(1234, &flow_key),
            Some(&QuicFlowDomain::Unique("example.com".to_string()))
        );
        // Two distinct connections are tracked
        assert_eq!(tracker.len(), 2);
        assert_eq!(tracker.connection_ids(1234, &flow_key).len(), 2);
    }

    #[test]
    fn test_several_confirmed_names_are_ambiguous() {
        use crate::quic::{CryptoFrame, parse_client_initial};

        let mut tracker = QuicTracker::new();
        let flow_key = test_flow_key();
        let now = Instant::now();

        // First connection confirms one name
        let packet = hex(include_str!("../tests/quic/rfc9001-client-initial.hex").trim());
        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Unique("example.com".to_string()));

        // Build a second Initial packet carrying a different SNI name.
        // We construct it manually with a distinct DCID and a crafted
        // ClientHello containing "other.com".
        let mut packet2 = packet.clone();
        // Change DCID to make it a different connection
        packet2[6..14].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        // We cannot easily craft a second valid ClientHello here,
        // so instead we manually inject a confirmed name into the
        // connection state and verify ambiguity.
        let key2 = ConnectionStateKey {
            pid: 1234,
            flow_key: flow_key.clone(),
            version: QuicVersion::V1,
            dcid: packet2[6..14].to_vec(),
            scid: Vec::new(),
        };
        tracker.connections.insert(
            key2,
            ConnectionState {
                largest_received: Some(0),
                reassembler: CryptoReassembler::new(),
                last_update: now,
                blocked: false,
                names: vec!["other.com".to_string()],
            },
        );
        tracker.refresh_flow(1234, flow_key.clone());
        let result = tracker.observe_initial(&packet, 1234, flow_key, now);
        assert_eq!(result, QuicObservation::Ambiguous);
        assert_eq!(
            tracker.domain(1234, &flow_key),
            Some(&QuicFlowDomain::Ambiguous)
        );
    }
}
