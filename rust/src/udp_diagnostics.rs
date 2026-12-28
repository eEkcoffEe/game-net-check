use std::collections::{HashMap, HashSet};

use crate::network::{Direction, FlowKey, PacketEvent, Protocol};

/// Минимальное число исходящих пакетов всего для кандидата
pub const UDP_MIN_TOTAL_OUTBOUND: u64 = 20;
/// Минимальная продолжительность активности в микросекундах
pub const UDP_MIN_ACTIVITY_US: u64 = 5_000_000;
/// Минимальное число пакетов в хвосте для Warning
pub const UDP_WARN_MIN_TAIL_PACKETS: u64 = 10;
/// Минимальная длительность хвоста в микросекундах для Warning
pub const UDP_WARN_MIN_TAIL_US: u64 = 3_000_000;
/// Минимальное число пакетов в хвосте для Strong
pub const UDP_STRONG_MIN_TAIL_PACKETS: u64 = 50;
/// Минимальная длительность хвоста в микросекундах для Strong
pub const UDP_STRONG_MIN_TAIL_US: u64 = 10_000_000;

/// Степень серьёзности кандидата
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpSeverity {
    Warning,
    Strong,
}

/// Кандидат на прекращение UDP-ответов
#[derive(Clone, Debug)]
pub struct UdpCandidate {
    pub pid: u32,
    pub flow_key: FlowKey,
    pub out_packets: u64,
    pub tail_packets: u64,
    pub tail_us: u64,
    pub severity: UdpSeverity,
}

/// Состояние одного UDP-потока (FlowKey) одного процесса (PID)
struct State {
    flow_key: FlowKey,
    pid: u32,
    /// Был ли входящий пакет целевого PID
    replies_confirmed: bool,
    /// Всего исходящих пакетов целевого PID
    total_outbound: u64,
    first_activity_us: u64,
    last_activity_us: u64,
    /// Время последней учтённой активности для очистки по TTL
    last_seen_us: u64,
    /// Хвост: исходящие пакеты после последнего ответа
    tail_count: u64,
    tail_first_us: u64,
    tail_last_us: u64,
}

/// UDP-диагностика для непрерывного мониторинга: накапливает состояние
/// потоков инкрементально через observe() и выдаёт кандидатов через
/// snapshot() без сброса состояния.
pub struct UdpDiagnostics {
    states: HashMap<FlowKey, State>,
    /// Максимум отслеживаемых потоков; при достижении лимита
    /// отклоняются только новые ключи.
    max_flows: usize,
}

impl UdpDiagnostics {
    pub fn new(max_flows: usize) -> Self {
        Self {
            states: HashMap::new(),
            max_flows,
        }
    }

    /// Обрабатывает один пакет. Возвращает false только при отказе
    /// новому ключу потока из-за лимита max_flows.
    ///
    /// Только UDP; состояния разных PID не смешиваются. Исходящий пакет
    /// известного нецелевого или неизвестного PID удаляет состояние.
    /// Входящий пакет целевого PID подтверждает наличие ответов и сбрасывает
    /// хвост; входящий пакет неизвестного PID сбрасывает хвост, но не
    /// подтверждает ответы.
    pub fn observe(
        &mut self,
        packet: &PacketEvent,
        pid: Option<u32>,
        target_pids: &HashSet<u32>,
    ) -> bool {
        if packet.flow_key.protocol != Protocol::Udp {
            return true;
        }

        match packet.direction {
            Direction::Outbound => match pid {
                Some(pid) if target_pids.contains(&pid) => {
                    // Состояния разных PID не смешиваем
                    if self
                        .states
                        .get(&packet.flow_key)
                        .is_some_and(|state| state.pid != pid)
                    {
                        self.states.remove(&packet.flow_key);
                    }
                    // При достижении лимита отклоняем только новые ключи;
                    // существующие состояния и смена PID работают
                    if !self.states.contains_key(&packet.flow_key)
                        && self.states.len() >= self.max_flows
                    {
                        return false;
                    }
                    let state = self.states.entry(packet.flow_key).or_insert_with(|| State {
                        flow_key: packet.flow_key,
                        pid,
                        replies_confirmed: false,
                        total_outbound: 0,
                        first_activity_us: packet.capture_time_us,
                        last_activity_us: packet.capture_time_us,
                        last_seen_us: packet.capture_time_us,
                        tail_count: 0,
                        tail_first_us: 0,
                        tail_last_us: 0,
                    });
                    state.total_outbound += 1;
                    state.last_activity_us = state.last_activity_us.max(packet.capture_time_us);
                    state.last_seen_us = state.last_seen_us.max(packet.capture_time_us);
                    if state.tail_count == 0 {
                        state.tail_first_us = packet.capture_time_us;
                    }
                    state.tail_count += 1;
                    state.tail_last_us = packet.capture_time_us;
                }
                // Известный нецелевой или неизвестный исходящий PID
                // удаляет состояние
                _ => {
                    self.states.remove(&packet.flow_key);
                }
            },
            Direction::Inbound => match pid {
                // Входящий пакет целевого PID подтверждает ответы
                // и сбрасывает хвост; при отсутствии состояния или
                // смене PID создаёт новое состояние с временем пакета
                Some(pid) if target_pids.contains(&pid) => {
                    if self
                        .states
                        .get(&packet.flow_key)
                        .is_none_or(|state| state.pid != pid)
                    {
                        // Отклоняем только новые ключи; смена PID
                        // заменяет состояние и лимитом не отклоняется
                        if !self.states.contains_key(&packet.flow_key)
                            && self.states.len() >= self.max_flows
                        {
                            return false;
                        }
                        self.states.insert(
                            packet.flow_key,
                            State {
                                flow_key: packet.flow_key,
                                pid,
                                replies_confirmed: false,
                                total_outbound: 0,
                                first_activity_us: packet.capture_time_us,
                                last_activity_us: packet.capture_time_us,
                                last_seen_us: packet.capture_time_us,
                                tail_count: 0,
                                tail_first_us: 0,
                                tail_last_us: 0,
                            },
                        );
                    }
                    if let Some(state) = self.states.get_mut(&packet.flow_key) {
                        state.replies_confirmed = true;
                        state.tail_count = 0;
                        state.last_seen_us = state.last_seen_us.max(packet.capture_time_us);
                    }
                }
                // Известный нецелевой входящий PID удаляет состояние
                Some(_) => {
                    self.states.remove(&packet.flow_key);
                }
                // Входящий пакет неизвестного PID сбрасывает хвост,
                // но не подтверждает наличие ответов
                None => {
                    if let Some(state) = self.states.get_mut(&packet.flow_key) {
                        state.tail_count = 0;
                        state.last_seen_us = state.last_seen_us.max(packet.capture_time_us);
                    }
                }
            },
        }
        true
    }

    /// Возвращает кандидатов без сброса состояния.
    pub fn snapshot(&self) -> Vec<UdpCandidate> {
        let mut candidates: Vec<UdpCandidate> = self
            .states
            .values()
            .filter_map(|state| {
                if !state.replies_confirmed || state.total_outbound < UDP_MIN_TOTAL_OUTBOUND {
                    return None;
                }
                if state
                    .last_activity_us
                    .saturating_sub(state.first_activity_us)
                    < UDP_MIN_ACTIVITY_US
                {
                    return None;
                }
                if state.tail_count < UDP_WARN_MIN_TAIL_PACKETS {
                    return None;
                }
                let tail_us = state.tail_last_us.saturating_sub(state.tail_first_us);
                if tail_us < UDP_WARN_MIN_TAIL_US {
                    return None;
                }
                let severity = if state.tail_count >= UDP_STRONG_MIN_TAIL_PACKETS
                    && tail_us >= UDP_STRONG_MIN_TAIL_US
                {
                    UdpSeverity::Strong
                } else {
                    UdpSeverity::Warning
                };
                Some(UdpCandidate {
                    pid: state.pid,
                    flow_key: state.flow_key,
                    out_packets: state.total_outbound,
                    tail_packets: state.tail_count,
                    tail_us,
                    severity,
                })
            })
            .collect();

        // Strong перед Warning, затем по числу пакетов в хвосте по убыванию
        candidates.sort_by(|a, b| {
            let rank = |candidate: &UdpCandidate| match candidate.severity {
                UdpSeverity::Strong => 0u8,
                UdpSeverity::Warning => 1u8,
            };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| b.tail_packets.cmp(&a.tail_packets))
        });

        candidates
    }

    /// Удаляет состояния без активности UDP_STATE_TTL_US от last_seen_us.
    /// Возвращает число удалённых состояний.
    pub fn prune_expired(&mut self, now_us: u64) -> usize {
        let before = self.states.len();
        self.states
            .retain(|_, state| now_us.saturating_sub(state.last_seen_us) < UDP_STATE_TTL_US);
        before - self.states.len()
    }

    /// Удаляет все состояния указанного PID и освобождает ёмкость.
    /// Возвращает количество удалённых состояний.
    /// PID=0 не удаляет состояния, записи остальных PID сохраняются.
    pub fn remove_pid(&mut self, pid: u32) -> usize {
        if pid == 0 {
            return 0;
        }

        let before = self.states.len();
        self.states.retain(|_, state| state.pid != pid);
        before.saturating_sub(self.states.len())
    }
}

/// TTL состояний для очистки по последней активности
const UDP_STATE_TTL_US: u64 = 120_000_000;

/// Ищет UDP-потоки, в которых ответы целевого PID прекратились,
/// а исходящие пакеты продолжают идти.
///
/// Коррелированные пакеты должны быть отсортированы по времени.
pub fn detect_udp_candidates(
    correlated: &[(PacketEvent, Option<u32>)],
    target_pids: &HashSet<u32>,
) -> Vec<UdpCandidate> {
    let mut diagnostics = UdpDiagnostics::new(correlated.len());
    for (packet, pid) in correlated {
        diagnostics.observe(packet, *pid, target_pids);
    }
    diagnostics.snapshot()
}

#[cfg(test)]
mod tests;
