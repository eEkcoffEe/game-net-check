use std::collections::HashSet;

use crate::correlation::{CorrelationEvent, Correlator};
use crate::flow_stats::{FlowStats, FlowStatsAccumulator};
use crate::network::Direction;
use crate::tcp_diagnostics::{TcpCandidate, TcpDiagnostics};
use crate::udp_diagnostics::{UdpCandidate, UdpDiagnostics};

pub struct MonitorSnapshot {
    pub flows: Vec<FlowStats>,
    pub tcp_candidates: Vec<TcpCandidate>,
    pub udp_candidates: Vec<UdpCandidate>,
    pub etw_events: u64,
    pub total_packets: u64,
    pub known_pid_packets: u64,
    pub unknown_pid_packets: u64,
    pub target_inbound_packets: u64,
    pub target_outbound_packets: u64,
    pub flow_limit_rejections: u64,
    pub tcp_limit_rejections: u64,
    pub udp_limit_rejections: u64,
    pub complete: bool,
}

pub struct MonitorCore {
    correlator: Correlator,
    flows: FlowStatsAccumulator,
    tcp: TcpDiagnostics,
    udp: UdpDiagnostics,
    target_pids: HashSet<u32>,
    etw_events: u64,
    total_packets: u64,
    known_pid_packets: u64,
    unknown_pid_packets: u64,
    target_inbound_packets: u64,
    target_outbound_packets: u64,
    flow_limit_rejections: u64,
    tcp_limit_rejections: u64,
    udp_limit_rejections: u64,
}

impl MonitorCore {
    pub fn new(target_pids: HashSet<u32>, max_flows: usize) -> Self {
        Self {
            correlator: Correlator::new(),
            flows: FlowStatsAccumulator::new(max_flows),
            tcp: TcpDiagnostics::new(max_flows),
            udp: UdpDiagnostics::new(max_flows),
            target_pids,
            etw_events: 0,
            total_packets: 0,
            known_pid_packets: 0,
            unknown_pid_packets: 0,
            target_inbound_packets: 0,
            target_outbound_packets: 0,
            flow_limit_rejections: 0,
            tcp_limit_rejections: 0,
            udp_limit_rejections: 0,
        }
    }

    /// Обрабатывает очередное событие в хронологическом порядке.
    pub fn process_event(&mut self, event: CorrelationEvent) {
        let Some((packet, pid)) = self.correlator.process_event(event) else {
            self.etw_events += 1;
            return;
        };

        self.total_packets += 1;

        match pid {
            Some(pid) => {
                self.known_pid_packets += 1;

                if self.target_pids.contains(&pid) {
                    match packet.direction {
                        Direction::Inbound => self.target_inbound_packets += 1,
                        Direction::Outbound => self.target_outbound_packets += 1,
                    }
                }
            }
            None => self.unknown_pid_packets += 1,
        }

        if !self.flows.observe(&packet, pid, &self.target_pids) {
            self.flow_limit_rejections += 1;
        }

        if !self.tcp.observe(&packet, pid, &self.target_pids) {
            self.tcp_limit_rejections += 1;
        }

        if !self.udp.observe(&packet, pid, &self.target_pids) {
            self.udp_limit_rejections += 1;
        }
    }

    /// Возвращает текущую статистику без сброса накопленных данных.
    pub fn snapshot(&self, now_us: u64) -> MonitorSnapshot {
        let complete = self.flow_limit_rejections == 0
            && self.tcp_limit_rejections == 0
            && self.udp_limit_rejections == 0;

        MonitorSnapshot {
            flows: self.flows.snapshot(),

            tcp_candidates: if complete {
                self.tcp.snapshot(now_us)
            } else {
                Vec::new()
            },

            udp_candidates: if complete {
                self.udp.snapshot()
            } else {
                Vec::new()
            },

            etw_events: self.etw_events,
            total_packets: self.total_packets,
            known_pid_packets: self.known_pid_packets,
            unknown_pid_packets: self.unknown_pid_packets,
            target_inbound_packets: self.target_inbound_packets,
            target_outbound_packets: self.target_outbound_packets,
            flow_limit_rejections: self.flow_limit_rejections,
            tcp_limit_rejections: self.tcp_limit_rejections,
            udp_limit_rejections: self.udp_limit_rejections,
            complete,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{EtwEvent, EtwEventKind, FlowKey, PacketEvent, Protocol};
    use std::net::Ipv4Addr;

    fn key(protocol: Protocol, port: u16) -> FlowKey {
        FlowKey {
            protocol,
            local_ip: Ipv4Addr::new(192, 168, 1, 100),
            local_port: port,
            remote_ip: Ipv4Addr::new(203, 0, 113, 10),
            remote_port: 443,
        }
    }

    fn etw(core: &mut MonitorCore, key: FlowKey, pid: u32, kind: EtwEventKind, time: u64) {
        core.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid,
            kind,
            size: 0,
            capture_time_us: time,
        }));
    }

    fn packet(
        core: &mut MonitorCore,
        key: FlowKey,
        direction: Direction,
        time: u64,
        flags: Option<u8>,
    ) {
        core.process_event(CorrelationEvent::Packet(PacketEvent::new(
            key, direction, time, 100, 60, flags,
        )));
    }

    #[test]
    fn test_monitor_counters_and_flow_stats() {
        let mut core = MonitorCore::new(HashSet::from([1111]), 10);
        let target = key(Protocol::Tcp, 10000);
        let other = key(Protocol::Tcp, 10001);
        let unknown = key(Protocol::Tcp, 10002);

        etw(&mut core, target, 1111, EtwEventKind::Connect, 1000);

        packet(&mut core, target, Direction::Outbound, 2000, None);
        packet(&mut core, target, Direction::Inbound, 3000, None);

        etw(&mut core, other, 2222, EtwEventKind::Connect, 4000);

        packet(&mut core, other, Direction::Outbound, 5000, None);
        packet(&mut core, unknown, Direction::Outbound, 6000, None);

        let snapshot = core.snapshot(6000);

        assert!(snapshot.complete);
        assert_eq!(snapshot.etw_events, 2);
        assert_eq!(snapshot.total_packets, 4);
        assert_eq!(snapshot.known_pid_packets, 3);
        assert_eq!(snapshot.unknown_pid_packets, 1);
        assert_eq!(snapshot.target_outbound_packets, 1);
        assert_eq!(snapshot.target_inbound_packets, 1);

        assert_eq!(snapshot.flow_limit_rejections, 0);
        assert_eq!(snapshot.tcp_limit_rejections, 0);
        assert_eq!(snapshot.udp_limit_rejections, 0);

        assert_eq!(snapshot.flows.len(), 1);
        assert_eq!(snapshot.flows[0].pid, 1111);
        assert_eq!(snapshot.flows[0].flow_key, target);
        assert_eq!(snapshot.flows[0].outbound_packets, 1);
        assert_eq!(snapshot.flows[0].inbound_packets, 1);
        assert_eq!(snapshot.flows[0].outbound_bytes, 100);
        assert_eq!(snapshot.flows[0].inbound_bytes, 100);

        assert!(snapshot.tcp_candidates.is_empty());
        assert!(snapshot.udp_candidates.is_empty());
    }

    #[test]
    fn test_monitor_tcp_candidate_and_reply() {
        let mut core = MonitorCore::new(HashSet::from([1111]), 10);
        let flow = key(Protocol::Tcp, 10000);

        etw(&mut core, flow, 1111, EtwEventKind::Connect, 1_000_000);

        packet(&mut core, flow, Direction::Outbound, 1_000_000, Some(0x02));
        packet(&mut core, flow, Direction::Outbound, 2_000_000, Some(0x02));

        let snapshot = core.snapshot(6_000_000);
        assert!(snapshot.complete);
        assert_eq!(snapshot.tcp_candidates.len(), 1);

        // После Disconnect PID становится неизвестным.
        etw(&mut core, flow, 1111, EtwEventKind::Disconnect, 6_000_000);

        // Даже ответ с неизвестным PID снимает TCP-кандидата.
        packet(&mut core, flow, Direction::Inbound, 6_000_001, Some(0x12));

        let snapshot = core.snapshot(6_000_001);
        assert_eq!(snapshot.unknown_pid_packets, 1);
        assert!(snapshot.tcp_candidates.is_empty());
        assert!(snapshot.complete);
    }

    #[test]
    fn test_monitor_udp_candidate_and_reply() {
        let mut core = MonitorCore::new(HashSet::from([1111]), 10);
        let flow = key(Protocol::Udp, 10000);

        etw(&mut core, flow, 1111, EtwEventKind::Receive, 1_000_000);

        packet(&mut core, flow, Direction::Inbound, 1_000_000, None);

        for i in 0..20 {
            packet(
                &mut core,
                flow,
                Direction::Outbound,
                2_000_000 + i * 500_000,
                None,
            );
        }

        let snapshot = core.snapshot(12_000_000);
        assert!(snapshot.complete);
        assert_eq!(snapshot.udp_candidates.len(), 1);

        packet(&mut core, flow, Direction::Inbound, 12_000_000, None);

        let snapshot = core.snapshot(12_000_000);
        assert!(snapshot.udp_candidates.is_empty());
        assert!(snapshot.complete);
    }

    #[test]
    fn test_monitor_limit_suppresses_candidates() {
        let mut core = MonitorCore::new(HashSet::from([1111]), 1);
        let first = key(Protocol::Tcp, 10000);
        let second = key(Protocol::Tcp, 10001);

        etw(&mut core, first, 1111, EtwEventKind::Connect, 1_000_000);

        packet(&mut core, first, Direction::Outbound, 1_000_000, Some(0x02));
        packet(&mut core, first, Direction::Outbound, 2_000_000, Some(0x02));

        let before = core.snapshot(6_000_000);
        assert!(before.complete);
        assert_eq!(before.tcp_candidates.len(), 1);

        // Второй поток превышает установленный лимит.
        etw(&mut core, second, 1111, EtwEventKind::Connect, 6_000_000);

        packet(
            &mut core,
            second,
            Direction::Outbound,
            6_000_000,
            Some(0x02),
        );

        let after = core.snapshot(6_000_000);

        assert!(!after.complete);
        assert_eq!(after.flow_limit_rejections, 1);
        assert_eq!(after.tcp_limit_rejections, 1);
        assert_eq!(after.udp_limit_rejections, 0);
        assert_eq!(after.flows.len(), 1);
        assert_eq!(after.total_packets, 3);

        assert!(after.tcp_candidates.is_empty());
        assert!(after.udp_candidates.is_empty());
    }
}
