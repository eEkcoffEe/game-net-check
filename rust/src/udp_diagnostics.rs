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
    /// Хвост: исходящие пакеты после последнего ответа
    tail_count: u64,
    tail_first_us: u64,
    tail_last_us: u64,
}

/// Ищет UDP-потоки, в которых ответы целевого PID прекратились,
/// а исходящие пакеты продолжают идти.
///
/// Коррелированные пакеты должны быть отсортированы по времени.
/// Только UDP; состояния разных PID не смешиваются. Исходящий пакет
/// известного нецелевого или неизвестного PID удаляет состояние.
/// Входящий пакет целевого PID подтверждает наличие ответов и сбрасывает
/// хвост; входящий пакет неизвестного PID сбрасывает хвост, но не
/// подтверждает ответы.
pub fn detect_udp_candidates(
    correlated: &[(PacketEvent, Option<u32>)],
    target_pids: &HashSet<u32>,
) -> Vec<UdpCandidate> {
    let mut states: HashMap<FlowKey, State> = HashMap::new();

    for (packet, pid) in correlated {
        if packet.flow_key.protocol != Protocol::Udp {
            continue;
        }

        match packet.direction {
            Direction::Outbound => match pid {
                Some(pid) if target_pids.contains(pid) => {
                    // Состояния разных PID не смешиваем
                    if states
                        .get(&packet.flow_key)
                        .is_some_and(|state| state.pid != *pid)
                    {
                        states.remove(&packet.flow_key);
                    }
                    let state = states.entry(packet.flow_key).or_insert_with(|| State {
                        flow_key: packet.flow_key,
                        pid: *pid,
                        replies_confirmed: false,
                        total_outbound: 0,
                        first_activity_us: packet.capture_time_us,
                        last_activity_us: packet.capture_time_us,
                        tail_count: 0,
                        tail_first_us: 0,
                        tail_last_us: 0,
                    });
                    state.total_outbound += 1;
                    state.last_activity_us = state.last_activity_us.max(packet.capture_time_us);
                    if state.tail_count == 0 {
                        state.tail_first_us = packet.capture_time_us;
                    }
                    state.tail_count += 1;
                    state.tail_last_us = packet.capture_time_us;
                }
                // Известный нецелевой или неизвестный исходящий PID
                // удаляет состояние
                _ => {
                    states.remove(&packet.flow_key);
                }
            },
            Direction::Inbound => match pid {
                // Входящий пакет целевого PID подтверждает ответы
                // и сбрасывает хвост; при отсутствии состояния или
                // смене PID создаёт новое состояние с временем пакета
                Some(pid) if target_pids.contains(pid) => {
                    if states
                        .get(&packet.flow_key)
                        .is_none_or(|state| state.pid != *pid)
                    {
                        states.insert(
                            packet.flow_key,
                            State {
                                flow_key: packet.flow_key,
                                pid: *pid,
                                replies_confirmed: false,
                                total_outbound: 0,
                                first_activity_us: packet.capture_time_us,
                                last_activity_us: packet.capture_time_us,
                                tail_count: 0,
                                tail_first_us: 0,
                                tail_last_us: 0,
                            },
                        );
                    }
                    if let Some(state) = states.get_mut(&packet.flow_key) {
                        state.replies_confirmed = true;
                        state.tail_count = 0;
                    }
                }
                // Известный нецелевой входящий PID удаляет состояние
                Some(_) => {
                    states.remove(&packet.flow_key);
                }
                // Входящий пакет неизвестного PID сбрасывает хвост,
                // но не подтверждает наличие ответов
                None => {
                    if let Some(state) = states.get_mut(&packet.flow_key) {
                        state.tail_count = 0;
                    }
                }
            },
        }
    }

    let mut candidates: Vec<UdpCandidate> = states
        .into_values()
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
}
