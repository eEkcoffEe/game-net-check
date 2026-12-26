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
    #[cfg(test)]
    pub fn prune_expired(&mut self, now_us: u64) -> usize {
        let before = self.states.len();
        self.states
            .retain(|_, state| now_us.saturating_sub(state.last_seen_us) < UDP_STATE_TTL_US);
        before - self.states.len()
    }

    /// Удаляет все состояния указанного PID и освобождает ёмкость.
    /// Возвращает количество удалённых состояний.
    /// PID=0 не удаляет состояния, записи остальных PID сохраняются.
    #[cfg(test)]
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
#[cfg(test)]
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
mod tests {
    use super::*;

    const TARGET_PID: u32 = 4242;

    fn key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Udp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 5353,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        }
    }

    fn pkt(direction: Direction, t_us: u64) -> PacketEvent {
        PacketEvent::new(key(), direction, t_us, 100, 60, None)
    }

    fn targets() -> HashSet<u32> {
        HashSet::from([TARGET_PID])
    }

    fn detect(items: &[(PacketEvent, Option<u32>)]) -> Vec<UdpCandidate> {
        detect_udp_candidates(items, &targets())
    }

    #[test]
    fn warning_at_exact_thresholds() {
        // 10 исходящих в момент 0, ответ целевого PID в 1_000_000,
        // затем 10 исходящих с 2_000_000 до 5_000_000 мкс.
        // Хвост ровно на границах: 10 пакетов и 3_000_000 мкс.
        let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
        for _ in 0..10 {
            events.push((pkt(Direction::Outbound, 0), Some(TARGET_PID)));
        }
        events.push((pkt(Direction::Inbound, 1_000_000), Some(TARGET_PID)));
        for i in 0..10 {
            let t = 2_000_000 + (i as u64 * 3_000_000) / 9; // 2_000_000..5_000_000
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }

        let candidates = detect(&events);
        assert_eq!(candidates.len(), 1);
        let c = &candidates[0];
        assert_eq!(c.out_packets, 20);
        assert_eq!(c.tail_packets, 10);
        assert_eq!(c.tail_us, 3_000_000);
        assert_eq!(c.severity, UdpSeverity::Warning);
    }

    #[test]
    fn strong_candidate_after_inbound_and_long_tail() {
        // Первый пакет входящий с целевым PID в 0, затем 50 исходящих
        // за ровно 10 секунд: хвост 50 пакетов и 10_000_000 мкс.
        let mut events: Vec<(PacketEvent, Option<u32>)> =
            vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
        for i in 0..50 {
            let t = (i as u64 * 10_000_000) / 49; // ровно до 10_000_000
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }

        let candidates = detect(&events);
        assert_eq!(candidates.len(), 1);
        let c = &candidates[0];
        assert_eq!(c.severity, UdpSeverity::Strong);
        assert_eq!(c.tail_packets, 50);
        assert_eq!(c.tail_us, 10_000_000);
    }

    #[test]
    fn no_candidate_without_confirmed_inbound() {
        // Длительная отправка без ответа: ни одного кандидата.
        let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
        for i in 0..60 {
            let t = (i as u64 * 10_000_000) / 59;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        assert!(detect(&events).is_empty());

        // Входящий пакет с неизвестным PID сбрасывает хвост,
        // но не подтверждает ответы: кандидата по-прежнему нет.
        events.push((pkt(Direction::Inbound, 10_500_000), None));
        for i in 0..10 {
            let t = 11_000_000 + i * 300_000;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        assert!(detect(&events).is_empty());
    }

    #[test]
    fn short_burst_with_same_timestamp_has_no_candidate() {
        // Входящий пакет целевого PID, затем 50 исходящих
        // с одинаковой временной меткой: хвост нулевой длительности.
        let mut events: Vec<(PacketEvent, Option<u32>)> =
            vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
        for _ in 0..50 {
            events.push((pkt(Direction::Outbound, 0), Some(TARGET_PID)));
        }
        assert!(detect(&events).is_empty());
    }

    #[test]
    fn replies_resume_clears_candidate() {
        // Подтверждённый кандидат: ответ целевого PID, затем 20 исходящих.
        let base: Vec<(PacketEvent, Option<u32>)> = {
            let mut events = vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
            for i in 0..20 {
                let t = 500_000 + i * 300_000;
                events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
            }
            events
        };
        assert_eq!(detect(&base).len(), 1);

        // Входящий пакет целевого PID подтверждает ответы и сбрасывает
        // хвост: кандидат исчезает.
        let mut resumed = base.clone();
        resumed.push((pkt(Direction::Inbound, 7_000_000), Some(TARGET_PID)));
        assert!(detect(&resumed).is_empty());

        // Входящий пакет неизвестного PID сбрасывает хвост: кандидат
        // также исчезает.
        let mut unknown_inbound = base.clone();
        unknown_inbound.push((pkt(Direction::Inbound, 7_000_000), None));
        assert!(detect(&unknown_inbound).is_empty());
    }

    #[test]
    fn below_thresholds_have_no_candidate() {
        // 19 исходящих: меньше UDP_MIN_TOTAL_OUTBOUND.
        let mut events: Vec<(PacketEvent, Option<u32>)> =
            vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
        for i in 0..19 {
            let t = 500_000 + i * 300_000;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        assert!(detect(&events).is_empty());

        // Активность короче UDP_MIN_ACTIVITY_US.
        let mut events = vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
        for i in 0..20 {
            let t = i * 200_000;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        assert!(detect(&events).is_empty());

        // Хвост короче UDP_WARN_MIN_TAIL_PACKETS: ответ целевого PID
        // разделяет отправку, хвост — 9 пакетов.
        let mut events = Vec::new();
        for i in 0..11 {
            let t = i * 300_000;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        events.push((pkt(Direction::Inbound, 3_500_000), Some(TARGET_PID)));
        for i in 0..9 {
            let t = 4_000_000 + i * 400_000;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        assert!(detect(&events).is_empty());

        // Длительность хвоста короче UDP_WARN_MIN_TAIL_US: после ответа
        // 10 исходящих за 0.9 секунды.
        let mut events = Vec::new();
        for i in 0..10 {
            let t = i * 500_000;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        events.push((pkt(Direction::Inbound, 5_000_000), Some(TARGET_PID)));
        for i in 0..10 {
            let t = 5_500_000 + i * 100_000;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        assert!(detect(&events).is_empty());
    }

    #[test]
    fn owner_reset_on_non_target_or_unknown_pid() {
        const OTHER_PID: u32 = 7777;
        let base: Vec<(PacketEvent, Option<u32>)> = {
            let mut events = vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
            for i in 0..20 {
                let t = 500_000 + i * 300_000;
                events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
            }
            events
        };
        assert_eq!(detect(&base).len(), 1);

        // Неизвестный исходящий PID удаляет состояние.
        let mut unknown_outbound = base.clone();
        unknown_outbound.push((pkt(Direction::Outbound, 7_000_000), None));
        assert!(detect(&unknown_outbound).is_empty());

        // Известный нецелевой исходящий PID удаляет состояние.
        let mut foreign_outbound = base.clone();
        foreign_outbound.push((pkt(Direction::Outbound, 7_000_000), Some(OTHER_PID)));
        assert!(detect(&foreign_outbound).is_empty());

        // Нецелевой входящий PID удаляет состояние.
        let mut foreign_inbound = base.clone();
        foreign_inbound.push((pkt(Direction::Inbound, 7_000_000), Some(OTHER_PID)));
        assert!(detect(&foreign_inbound).is_empty());
    }

    #[test]
    fn target_pid_switch_resets_state_and_tcp_is_ignored() {
        const PID_A: u32 = 4242;
        const PID_B: u32 = 9999;
        let pids: HashSet<u32> = HashSet::from([PID_A, PID_B]);

        fn switch_events(
            old_pid: u32,
            new_pid: u32,
            protocol: Protocol,
        ) -> Vec<(PacketEvent, Option<u32>)> {
            let flow = FlowKey { protocol, ..key() };
            let mut events = Vec::new();
            for i in 0..20 {
                let t = i * 300_000;
                events.push((
                    PacketEvent::new(flow, Direction::Outbound, t, 100, 60, None),
                    Some(old_pid),
                ));
            }
            events.push((
                PacketEvent::new(flow, Direction::Inbound, 6_500_000, 100, 60, None),
                Some(new_pid),
            ));
            for i in 0..20 {
                let t = 7_000_000 + i * 300_000;
                events.push((
                    PacketEvent::new(flow, Direction::Outbound, t, 100, 60, None),
                    Some(new_pid),
                ));
            }
            events
        }

        // Смена PID A -> B: старый кандидат сбрасывается, новый
        // подтверждённый ответ и достаточный хвост дают кандидата
        // только для нового PID.
        let events = switch_events(PID_A, PID_B, Protocol::Udp);
        assert!(detect_udp_candidates(&events[..20], &pids).is_empty());
        let candidates = detect_udp_candidates(&events, &pids);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].pid, PID_B);

        // Смена PID B -> A: аналогично, кандидат только для нового PID.
        let candidates = detect_udp_candidates(&switch_events(PID_B, PID_A, Protocol::Udp), &pids);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].pid, PID_A);

        // Та же последовательность с Protocol::Tcp игнорируется.
        assert!(
            detect_udp_candidates(&switch_events(PID_A, PID_B, Protocol::Tcp), &pids).is_empty()
        );
    }

    #[test]
    fn test_incremental_udp_candidate() {
        let mut diagnostics = UdpDiagnostics::new(16);
        // Кандидат формируется отдельными вызовами observe()
        assert!(diagnostics.observe(&pkt(Direction::Inbound, 0), Some(TARGET_PID), &targets()));
        for i in 0..20 {
            let t = 500_000 + i * 300_000;
            assert!(diagnostics.observe(
                &pkt(Direction::Outbound, t),
                Some(TARGET_PID),
                &targets()
            ));
        }
        assert_eq!(diagnostics.snapshot().len(), 1);
        // Повторный snapshot не сбрасывает состояние
        assert_eq!(diagnostics.snapshot().len(), 1);
        assert_eq!(diagnostics.snapshot().len(), 1);
        // Хвост продолжает расти без сброса
        for i in 0..10 {
            let t = 7_000_000 + i * 300_000;
            assert!(diagnostics.observe(
                &pkt(Direction::Outbound, t),
                Some(TARGET_PID),
                &targets()
            ));
        }
        let candidates = diagnostics.snapshot();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].tail_packets, 30);
        assert_eq!(candidates[0].out_packets, 30);
    }

    #[test]
    fn test_incremental_udp_reply_resumes() {
        let mut diagnostics = UdpDiagnostics::new(16);
        assert!(diagnostics.observe(&pkt(Direction::Inbound, 0), Some(TARGET_PID), &targets()));
        for i in 0..20 {
            let t = 500_000 + i * 300_000;
            assert!(diagnostics.observe(
                &pkt(Direction::Outbound, t),
                Some(TARGET_PID),
                &targets()
            ));
        }
        assert_eq!(diagnostics.snapshot().len(), 1);
        // Входящий пакет с неизвестным PID сбрасывает хвост и убирает
        // ранее сформированный кандидат
        assert!(diagnostics.observe(&pkt(Direction::Inbound, 7_000_000), None, &targets()));
        assert!(diagnostics.snapshot().is_empty());
    }

    #[test]
    fn test_udp_capacity_limit() {
        const PID_B: u32 = 9999;
        let pids: HashSet<u32> = HashSet::from([TARGET_PID, PID_B]);
        let other_flow = FlowKey {
            remote_port: 444,
            ..key()
        };
        let mut diagnostics = UdpDiagnostics::new(1);

        // Первый ключ принят и накапливает состояние
        assert!(diagnostics.observe(&pkt(Direction::Outbound, 0), Some(TARGET_PID), &targets()));
        assert!(diagnostics.observe(
            &pkt(Direction::Outbound, 100_000),
            Some(TARGET_PID),
            &targets()
        ));

        // Новый ключ отклоняется при достигнутом лимите
        let other_pkt = PacketEvent::new(other_flow, Direction::Outbound, 0, 100, 60, None);
        assert!(!diagnostics.observe(&other_pkt, Some(TARGET_PID), &targets()));
        // Отказ не влияет на существующее состояние
        assert!(diagnostics.observe(
            &pkt(Direction::Outbound, 200_000),
            Some(TARGET_PID),
            &targets()
        ));
        assert_eq!(diagnostics.states.len(), 1);

        // Смена PID существующего ключа работает при лимите
        assert!(diagnostics.observe(&pkt(Direction::Outbound, 300_000), Some(PID_B), &pids));
        assert_eq!(diagnostics.states.len(), 1);
        assert_eq!(diagnostics.states.values().next().unwrap().pid, PID_B);

        // Удаление работает при лимите: неизвестный исходящий PID
        // удаляет состояние
        assert!(diagnostics.observe(&pkt(Direction::Outbound, 400_000), None, &targets()));
        assert!(diagnostics.states.is_empty());
        // После удаления новый ключ принимается
        let other_pkt = PacketEvent::new(other_flow, Direction::Outbound, 500_000, 100, 60, None);
        assert!(diagnostics.observe(&other_pkt, Some(TARGET_PID), &targets()));
        assert_eq!(diagnostics.states.len(), 1);
    }

    #[test]
    fn test_udp_prune_expired() {
        let mut diagnostics = UdpDiagnostics::new(4);
        // Активность в момент 0
        assert!(diagnostics.observe(&pkt(Direction::Inbound, 0), Some(TARGET_PID), &targets()));
        // До границы TTL запись сохраняется
        assert_eq!(diagnostics.prune_expired(UDP_STATE_TTL_US - 1), 0);
        // Новая входящая активность продлевает жизнь записи
        let t = UDP_STATE_TTL_US - 1;
        assert!(diagnostics.observe(&pkt(Direction::Inbound, t), Some(TARGET_PID), &targets()));
        // За одну микросекунду до истечения обновлённого TTL запись сохраняется
        assert_eq!(diagnostics.prune_expired(2 * UDP_STATE_TTL_US - 2), 0);
        // На границе TTL от новой активности запись удаляется
        assert_eq!(diagnostics.prune_expired(2 * UDP_STATE_TTL_US - 1), 1);
        assert!(diagnostics.states.is_empty());
    }

    #[test]
    fn test_remove_pid_deletes_only_target_pid_and_frees_capacity() {
        const PID_B: u32 = 9999;
        let pids: HashSet<u32> = HashSet::from([TARGET_PID, PID_B]);
        let other_flow = FlowKey {
            remote_port: 444,
            ..key()
        };
        let third_flow = FlowKey {
            remote_port: 445,
            ..key()
        };
        let mut diagnostics = UdpDiagnostics::new(2);

        // Ёмкость заполняется двумя состояниями
        assert!(diagnostics.observe(&pkt(Direction::Inbound, 0), Some(TARGET_PID), &pids));
        for i in 0..20 {
            let t = 500_000 + i * 300_000;
            assert!(diagnostics.observe(&pkt(Direction::Outbound, t), Some(TARGET_PID), &pids));
        }
        assert!(diagnostics.observe(
            &PacketEvent::new(other_flow, Direction::Inbound, 0, 100, 60, None),
            Some(PID_B),
            &pids
        ));
        for i in 0..20 {
            let t = 500_000 + i * 300_000;
            assert!(diagnostics.observe(
                &PacketEvent::new(other_flow, Direction::Outbound, t, 100, 60, None),
                Some(PID_B),
                &pids
            ));
        }
        assert_eq!(diagnostics.snapshot().len(), 2);

        // Ёмкость занята: новый ключ отклоняется
        assert!(!diagnostics.observe(
            &PacketEvent::new(third_flow, Direction::Outbound, 0, 100, 60, None),
            Some(TARGET_PID),
            &pids
        ));

        // PID=0 не удаляет состояния
        assert_eq!(diagnostics.remove_pid(0), 0);
        assert_eq!(diagnostics.states.len(), 2);

        // Удаление убирает только состояния указанного PID
        assert_eq!(diagnostics.remove_pid(TARGET_PID), 1);
        let candidates = diagnostics.snapshot();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].pid, PID_B);
        assert_eq!(candidates[0].out_packets, 20);
        assert_eq!(candidates[0].tail_packets, 20);

        // Ёмкость освобождена: состояние TARGET_PID принимается заново
        assert!(diagnostics.observe(&pkt(Direction::Inbound, 9_000_000), Some(TARGET_PID), &pids));
        for i in 0..19 {
            let t = 9_500_000 + i * 300_000;
            assert!(diagnostics.observe(&pkt(Direction::Outbound, t), Some(TARGET_PID), &pids));
        }
        let state = diagnostics.states.get(&key()).unwrap();
        assert_eq!(state.pid, TARGET_PID);
        assert_eq!(state.total_outbound, 19);
        assert_eq!(state.first_activity_us, 9_000_000);

        // 19 исходящих меньше UDP_MIN_TOTAL_OUTBOUND: кандидата нет
        assert_eq!(diagnostics.snapshot().len(), 1);
    }
}
