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
mod tests;
