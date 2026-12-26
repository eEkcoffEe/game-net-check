use std::collections::HashSet;

use crate::correlation::{CorrelationEvent, Correlator};
use crate::flow_stats::{FlowStats, FlowStatsAccumulator};
use crate::network::Direction;
use crate::tcp_diagnostics::{TcpCandidate, TcpDiagnostics};
use crate::udp_diagnostics::{UdpCandidate, UdpDiagnostics};

/// Минимальный интервал между очистками устаревших записей (5 секунд)
const PRUNE_INTERVAL_US: u64 = 5_000_000;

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
    last_prune_us: Option<u64>,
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
            last_prune_us: None,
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

    /// Динамически обновляет набор целевых PID.
    ///
    /// PID=0 исключается из набора. Для добавленных и удалённых PID
    /// накопленные данные очищаются во всех четырёх накопителях:
    /// Correlator, FlowStatsAccumulator, TcpDiagnostics, UdpDiagnostics.
    /// Состояние неизменившихся PID, общие счётчики и признаки потерь
    /// сохраняются. Пустой набор допустим. После обновления учитывается
    /// только новый набор PID.
    #[cfg(test)]
    pub fn update_target_pids(&mut self, new_target_pids: HashSet<u32>) {
        let new_pids: HashSet<u32> = new_target_pids
            .into_iter()
            .filter(|pid| *pid != 0)
            .collect();

        let removed: HashSet<u32> = self.target_pids.difference(&new_pids).copied().collect();
        let added: HashSet<u32> = new_pids.difference(&self.target_pids).copied().collect();

        for pid in removed.union(&added) {
            self.correlator.remove_pid(*pid);
            self.flows.remove_pid(*pid);
            self.tcp.remove_pid(*pid);
            self.udp.remove_pid(*pid);
        }

        self.target_pids = new_pids;
    }

    /// Обрабатывает очередное событие в хронологическом порядке.
    ///
    /// Перед обработкой выполняет периодическую очистку
    /// устаревших записей по timestamp текущего события.
    pub fn process_event(&mut self, event: CorrelationEvent) {
        let now_us = match &event {
            CorrelationEvent::Etw(etw) => etw.capture_time_us,
            CorrelationEvent::Packet(packet) => packet.capture_time_us,
        };

        self.prune(now_us);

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

    /// Выполняет периодическую очистку устаревших записей.
    ///
    /// now_us — время в микросекундах в той же системе времени,
    /// что и временные метки событий. Между очистками интервалом
    /// PRUNE_INTERVAL_US метод возвращает без изменений; уменьшение
    /// now_us очистку не выполняет и last_prune_us не сбрасывает.
    /// Счётчики событий и признаки потерь очисткой не сбрасываются.
    pub fn advance_time(&mut self, now_us: u64) {
        self.prune(now_us);
    }

    /// Периодическая очистка с гейтом PRUNE_INTERVAL_US
    fn prune(&mut self, now_us: u64) {
        if let Some(last) = self.last_prune_us
            && (now_us < last || now_us - last < PRUNE_INTERVAL_US)
        {
            return;
        }

        self.last_prune_us = Some(now_us);

        self.correlator.advance_time(now_us);
        self.flows.prune_expired(now_us);
        self.tcp.prune_expired(now_us);
        self.udp.prune_expired(now_us);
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

    #[test]
    fn test_advance_time_prunes_stale_records_without_new_events() {
        let mut core = MonitorCore::new(HashSet::from([1111]), 10);
        let tcp_flow = key(Protocol::Tcp, 10000);
        let udp_flow = key(Protocol::Udp, 10001);

        // События в хронологическом порядке:
        // сначала всё, что происходит на первой секунде.
        etw(&mut core, tcp_flow, 1111, EtwEventKind::Connect, 1_000_000);
        packet(
            &mut core,
            tcp_flow,
            Direction::Outbound,
            1_000_000,
            Some(0x02),
        );
        etw(&mut core, udp_flow, 1111, EtwEventKind::Receive, 1_000_000);
        packet(&mut core, udp_flow, Direction::Inbound, 1_000_000, None);

        // Затем вторая секунда и далее.
        packet(
            &mut core,
            tcp_flow,
            Direction::Outbound,
            2_000_000,
            Some(0x02),
        );
        for i in 0..20 {
            packet(
                &mut core,
                udp_flow,
                Direction::Outbound,
                2_000_000 + i * 500_000,
                None,
            );
        }

        let before = core.snapshot(12_000_000);
        assert!(before.complete);
        assert_eq!(before.flows.len(), 2);
        assert_eq!(before.tcp_candidates.len(), 1);
        assert_eq!(before.udp_candidates.len(), 1);

        // Без новых событий: очистка по устаревшим записям.
        core.advance_time(132_000_000);

        let after = core.snapshot(132_000_000);
        assert!(after.flows.is_empty());
        assert!(after.tcp_candidates.is_empty());
        assert!(after.udp_candidates.is_empty());

        // Счётчики не сбрасываются очисткой.
        assert_eq!(after.etw_events, 2);
        assert_eq!(after.total_packets, 23);
    }

    #[test]
    fn test_advance_time_prune_frees_capacity_before_processing() {
        let mut core = MonitorCore::new(HashSet::from([1111]), 1);
        let first = key(Protocol::Tcp, 10000);
        let second = key(Protocol::Tcp, 10001);

        etw(&mut core, first, 1111, EtwEventKind::Connect, 1_000_000);
        packet(&mut core, first, Direction::Outbound, 1_000_000, Some(0x02));

        // Второй поток отклоняется из-за лимита.
        etw(&mut core, second, 1111, EtwEventKind::Connect, 6_000_000);
        packet(
            &mut core,
            second,
            Direction::Outbound,
            6_000_000,
            Some(0x02),
        );

        let before = core.snapshot(12_000_000);
        assert_eq!(before.flow_limit_rejections, 1);
        assert_eq!(before.flows.len(), 1);
        assert_eq!(before.flows[0].flow_key, first);

        // Ручной advance_time не вызывается: обработка нового события
        // автоматически очищает устаревшую запись и освобождает ёмкость.
        etw(&mut core, second, 1111, EtwEventKind::Connect, 121_000_001);
        packet(
            &mut core,
            second,
            Direction::Outbound,
            121_000_002,
            Some(0x02),
        );

        let after = core.snapshot(121_000_002);
        assert_eq!(after.flows.len(), 1);
        assert_eq!(after.flows[0].flow_key, second);
        // Признак потери не сбрасывается очисткой.
        assert_eq!(after.flow_limit_rejections, 1);
    }

    #[test]
    fn test_update_target_pids_removed_pid_clears_data_and_keeps_other() {
        let mut core = MonitorCore::new(HashSet::from([1111, 2222]), 10);
        let first = key(Protocol::Tcp, 10000);
        let second = key(Protocol::Tcp, 10001);

        // Оба PID целевые: данные накапливаются во всех накопителях.
        etw(&mut core, first, 1111, EtwEventKind::Connect, 1_000_000);
        packet(&mut core, first, Direction::Outbound, 1_000_000, Some(0x02));
        packet(&mut core, first, Direction::Outbound, 1_000_001, Some(0x02));
        etw(&mut core, second, 2222, EtwEventKind::Connect, 2_000_000);
        packet(&mut core, second, Direction::Inbound, 2_000_000, None);

        let before = core.snapshot(6_000_000);
        assert_eq!(before.flows.len(), 2);
        assert_eq!(before.tcp_candidates.len(), 1);

        // Удаление 1111 очищает его данные, состояние 2222 сохраняется.
        core.update_target_pids(HashSet::from([2222]));

        let after = core.snapshot(6_000_000);
        assert_eq!(after.flows.len(), 1);
        assert_eq!(after.flows[0].pid, 2222);
        assert_eq!(after.flows[0].flow_key, second);
        assert_eq!(after.flows[0].inbound_packets, 1);
        // Попытка TCP удалённого PID также очищена.
        assert!(after.tcp_candidates.is_empty());

        // Общие счётчики и признаки потерь не сброшены.
        assert_eq!(after.etw_events, 2);
        assert_eq!(after.total_packets, 3);
        assert_eq!(after.known_pid_packets, 3);
        assert_eq!(after.target_outbound_packets, 2);
        assert_eq!(after.flow_limit_rejections, 0);
        assert!(after.complete);
    }

    #[test]
    fn test_update_target_pids_added_pid_does_not_inherit_old_owner() {
        let mut core = MonitorCore::new(HashSet::from([1111]), 10);
        let flow = key(Protocol::Tcp, 10000);

        // 2222 ещё не целевой: пакет получает известный PID,
        // но не учитывается как целевой.
        etw(&mut core, flow, 2222, EtwEventKind::Connect, 1_000_000);
        packet(&mut core, flow, Direction::Outbound, 2_000_000, None);

        let before = core.snapshot(6_000_000);
        assert_eq!(before.known_pid_packets, 1);
        assert_eq!(before.unknown_pid_packets, 0);
        assert_eq!(before.target_outbound_packets, 0);
        assert!(before.flows.is_empty());

        // Обновление набора: PID=0 исключается, 2222 становится целевым.
        core.update_target_pids(HashSet::from([0, 1111, 2222]));

        // Добавленный 2222 очищен из корреляции: пакет по старому
        // соединению получает неизвестный PID.
        packet(&mut core, flow, Direction::Outbound, 3_000_000, None);

        let middle = core.snapshot(6_000_000);
        assert_eq!(middle.unknown_pid_packets, 1);
        assert_eq!(middle.total_packets, 2);
        assert_eq!(middle.target_outbound_packets, 0);
        assert!(middle.flows.is_empty());

        // Новое ETW-событие восстанавливает корреляцию, статистика
        // нового целевого процесса накапливается.
        etw(&mut core, flow, 2222, EtwEventKind::Connect, 4_000_000);
        packet(&mut core, flow, Direction::Outbound, 5_000_000, None);

        let after = core.snapshot(6_000_000);
        assert!(after.complete);
        assert_eq!(after.etw_events, 2);
        assert_eq!(after.total_packets, 3);
        assert_eq!(after.known_pid_packets, 2);
        assert_eq!(after.unknown_pid_packets, 1);
        assert_eq!(after.target_outbound_packets, 1);
        assert_eq!(after.target_inbound_packets, 0);

        assert_eq!(after.flows.len(), 1);
        assert_eq!(after.flows[0].pid, 2222);
        assert_eq!(after.flows[0].flow_key, flow);
        assert_eq!(after.flows[0].outbound_packets, 1);
        assert_eq!(after.flows[0].outbound_bytes, 100);

        assert!(after.tcp_candidates.is_empty());
        assert!(after.udp_candidates.is_empty());
        assert_eq!(after.flow_limit_rejections, 0);
    }

    #[test]
    fn test_update_target_pids_unchanged_set_preserves_state() {
        let mut core = MonitorCore::new(HashSet::from([1111]), 1);
        let first = key(Protocol::Tcp, 10000);
        let second = key(Protocol::Tcp, 10001);

        etw(&mut core, first, 1111, EtwEventKind::Connect, 1_000_000);
        packet(&mut core, first, Direction::Outbound, 1_000_000, Some(0x02));

        // Второй поток отклоняется из-за лимита: признак потери установлен.
        etw(&mut core, second, 1111, EtwEventKind::Connect, 6_000_000);
        packet(
            &mut core,
            second,
            Direction::Outbound,
            6_000_000,
            Some(0x02),
        );

        let before = core.snapshot(12_000_000);
        assert!(!before.complete);
        assert_eq!(before.flows.len(), 1);
        assert_eq!(before.flows[0].outbound_packets, 1);
        assert_eq!(before.flow_limit_rejections, 1);
        assert_eq!(before.tcp_limit_rejections, 1);

        // Обновление тем же набором: ничего не добавляется и не удаляется.
        core.update_target_pids(HashSet::from([1111]));

        let after = core.snapshot(12_000_000);
        assert_eq!(after.flows.len(), 1);
        assert_eq!(after.flows[0].pid, 1111);
        assert_eq!(after.flows[0].flow_key, first);
        assert_eq!(after.flows[0].outbound_packets, 1);
        assert_eq!(after.flows[0].outbound_bytes, 100);
        assert_eq!(after.etw_events, 2);
        assert_eq!(after.total_packets, 2);
        assert_eq!(after.known_pid_packets, 2);
        // Статистика и признаки потерь сохранены.
        assert_eq!(after.flow_limit_rejections, 1);
        assert_eq!(after.tcp_limit_rejections, 1);
        assert_eq!(after.udp_limit_rejections, 0);
        assert!(!after.complete);
    }
}
