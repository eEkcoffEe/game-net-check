use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;

use crate::correlation::{CorrelationEvent, Correlator};
use crate::dns_display_cache::DnsDisplayCache;
use crate::dns_mapping::{DnsMapping, DnsStorage};
use crate::dns_transactions::DnsTransactionTracker;
use crate::flow_stats::{FlowStats, FlowStatsAccumulator};
use crate::network::{Direction, FlowKey, Protocol};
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
    pub dns_mappings: Vec<DnsMapping>,
    pub domain_map:
        std::collections::HashMap<std::net::Ipv4Addr, crate::dns_display_cache::DisplayDomain>,
    pub sni_cache: HashMap<(u32, FlowKey), (String, u64)>,
    #[allow(dead_code)]
    pub dns_tracker_disabled: bool,
    #[allow(dead_code)]
    pub dns_storage_count: usize,
    pub dns_npcap_requests: u64,
    pub dns_npcap_responses: u64,
    pub dns_requests_with_pid: u64,
    pub dns_target_requests: u64,
    pub dns_target_responses: u64,
    pub dns_successful_mappings: u64,
    pub complete: bool,
}

pub struct MonitorCore {
    correlator: Correlator,
    flows: FlowStatsAccumulator,
    tcp: TcpDiagnostics,
    udp: UdpDiagnostics,
    dns_tracker: DnsTransactionTracker,
    dns_storage: DnsStorage,
    dns_display_cache: DnsDisplayCache,
    sni_cache: HashMap<(u32, FlowKey), (String, u64)>,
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
    dns_npcap_requests: u64,
    dns_npcap_responses: u64,
    dns_requests_with_pid: u64,
    dns_target_requests: u64,
    dns_target_responses: u64,
    dns_successful_mappings: u64,
    dns_debug_packets_logged: usize,
}

impl MonitorCore {
    pub fn new(target_pids: HashSet<u32>, max_flows: usize) -> Self {
        Self {
            correlator: Correlator::new(),
            flows: FlowStatsAccumulator::new(max_flows),
            tcp: TcpDiagnostics::new(max_flows),
            udp: UdpDiagnostics::new(max_flows),
            dns_tracker: DnsTransactionTracker::new(),
            dns_storage: DnsStorage::new(),
            dns_display_cache: DnsDisplayCache::new(),
            sni_cache: HashMap::new(),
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
            dns_npcap_requests: 0,
            dns_npcap_responses: 0,
            dns_requests_with_pid: 0,
            dns_target_requests: 0,
            dns_target_responses: 0,
            dns_successful_mappings: 0,
            dns_debug_packets_logged: 0,
        }
    }

    /// Динамически обновляет набор целевых PID.
    ///
    /// PID=0 исключается из набора. Для добавленных и удалённых PID
    /// накопленные данные очищаются во всех накопителях:
    /// Correlator, FlowStatsAccumulator, TcpDiagnostics, UdpDiagnostics,
    /// DnsTransactionTracker, DnsStorage.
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
            self.dns_tracker.remove_pid(*pid);
            self.dns_storage.remove_pid(*pid);
            // Удаляем SNI записи для удалённых PID
            self.sni_cache
                .retain(|(cached_pid, _), _| cached_pid == pid);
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

        // Удаляем SNI при Disconnect
        if let CorrelationEvent::Etw(etw) = &event {
            if etw.kind == crate::network::EtwEventKind::Disconnect {
                self.sni_cache
                    .retain(|(pid, key), _| !(pid == &etw.pid && key == &etw.flow_key));
            }
        }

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

        // Заполняем DNS-кэш для отображения из packet.dns (независимо от PID)
        if let Some(dns) = &packet.dns {
            if dns.is_response && dns.query_type == 1 && !dns.ipv4_addresses.is_empty() {
                for ipv4 in &dns.ipv4_addresses {
                    self.dns_display_cache
                        .record(&dns.query_name, *ipv4, 300, now_us);
                }
            }
        }

        // Обновляем SNI для исходящих TCP-пакетов целевых PID
        if let Some(sni) = &packet.tls_sni {
            if let Some(pid) = pid.filter(|p| self.target_pids.contains(p)) {
                self.sni_cache
                    .insert((pid, packet.flow_key), (sni.clone(), now_us));
            }
        }

        // Удаляем старый SNI при новом SYN без ACK (новое соединение)
        if packet.flow_key.protocol == Protocol::Tcp
            && packet.direction == Direction::Outbound
            && packet
                .tcp_flags
                .map_or(false, |f| f & 0x02 != 0 && f & 0x10 == 0)
        {
            if let Some(pid) = pid.filter(|p| self.target_pids.contains(p)) {
                self.sni_cache.remove(&(pid, packet.flow_key));
            }
        }

        // DNS-обработка: передаём целевой PID, остальные - None
        let dns_pid = pid.filter(|p| self.target_pids.contains(p));
        let mappings = self.dns_tracker.observe(&packet, dns_pid);

        // Временная диагностика для первых 40 DNS-пакетов
        if (packet.flow_key.remote_port == 53 || packet.flow_key.local_port == 53)
            && self.dns_debug_packets_logged < 40
        {
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(
                std::env::var("TEMP").unwrap_or_else(|_| ".".to_string()) + "\\gnc-dns-debug.txt",
            ) {
                let protocol = match packet.flow_key.protocol {
                    crate::network::Protocol::Tcp => "TCP",
                    crate::network::Protocol::Udp => "UDP",
                };
                let direction = match packet.direction {
                    Direction::Inbound => "Inbound",
                    Direction::Outbound => "Outbound",
                };
                let pid_str = pid.map_or("None".to_string(), |p| p.to_string());
                let dns_str = match &packet.dns {
                    Some(dns) => format!(
                        "Some(tx_id={}, name={}, type={}, ipv4={:?})",
                        dns.transaction_id, dns.query_name, dns.query_type, dns.ipv4_addresses
                    ),
                    None => "None".to_string(),
                };
                let mappings_count = mappings.len();

                writeln!(
                    file,
                    "[{}] {} {} PID={} FlowKey={} packet.dns={} mappings_after={}",
                    self.dns_debug_packets_logged + 1,
                    protocol,
                    direction,
                    pid_str,
                    packet.flow_key,
                    dns_str,
                    mappings_count
                )
                .ok();
            }
            self.dns_debug_packets_logged += 1;
        }

        // Подсчёт DNS-событий
        if packet.flow_key.remote_port == 53 || packet.flow_key.local_port == 53 {
            if packet.direction == Direction::Outbound {
                self.dns_npcap_requests += 1;
                if pid.is_some() {
                    self.dns_requests_with_pid += 1;
                }
                if dns_pid.is_some() {
                    self.dns_target_requests += 1;
                }
            } else if packet.direction == Direction::Inbound {
                self.dns_npcap_responses += 1;
                if dns_pid.is_some() {
                    self.dns_target_responses += 1;
                }
            }
        }

        for mapping in mappings {
            self.dns_storage.record(mapping);
            self.dns_successful_mappings += 1;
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

        // Получаем потоки до очистки для синхронизации SNI
        let flows_before = self.flows.snapshot();
        self.flows.prune_expired(now_us);
        let flows_after = self.flows.snapshot();

        // Удаляем SNI для потоков, удалённых из FlowStats
        for flow in &flows_before {
            if !flows_after
                .iter()
                .any(|f| f.pid == flow.pid && f.flow_key == flow.flow_key)
            {
                self.sni_cache.remove(&(flow.pid, flow.flow_key));
            }
        }

        self.tcp.prune_expired(now_us);
        self.udp.prune_expired(now_us);
        self.dns_tracker.cleanup_expired(now_us);
        self.dns_storage.cleanup_expired(now_us);
        self.dns_display_cache.cleanup_expired(now_us);
        // SNI удаляется вместе с потоками в update_target_pids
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
            dns_mappings: self.dns_storage.lookup_all(),
            domain_map: self.dns_display_cache.snapshot(now_us),
            sni_cache: self.sni_cache.clone(),
            dns_tracker_disabled: self.dns_tracker.is_disabled(),
            dns_storage_count: self.dns_storage.len(),
            dns_npcap_requests: self.dns_npcap_requests,
            dns_npcap_responses: self.dns_npcap_responses,
            dns_requests_with_pid: self.dns_requests_with_pid,
            dns_target_requests: self.dns_target_requests,
            dns_target_responses: self.dns_target_responses,
            dns_successful_mappings: self.dns_successful_mappings,
            complete,
        }
    }

    /// Возвращает ссылку на DNS-кэш для отображения доменов
    #[allow(dead_code)]
    pub fn dns_display_cache(&self) -> &DnsDisplayCache {
        &self.dns_display_cache
    }
}

#[cfg(test)]
mod tests;
