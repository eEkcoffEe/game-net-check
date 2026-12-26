use std::collections::{HashMap, HashSet};

use crate::network::{Direction, FlowKey, PacketEvent, Protocol};

/// Минимальное число SYN-пакетов для кандидата
pub const TCP_MIN_SYN_PACKETS: u64 = 2;
/// Минимальное время ожидания ответа в микросекундах
pub const TCP_MIN_WAIT_US: u64 = 5_000_000;

// Биты флагов TCP
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;

/// Время жизни попытки в TCP-диагностике в микросекундах
#[cfg(test)]
const TCP_PRUNE_TTL_US: u64 = 120_000_000;

/// Кандидат на TCP-соединение без ответа
#[derive(Clone, Debug)]
pub struct TcpCandidate {
    pub pid: u32,
    pub flow_key: FlowKey,
    pub syn_count: u64,
    pub first_syn_us: u64,
    pub last_syn_us: u64,
    pub wait_us: u64,
}

/// Текущая попытка соединения по FlowKey
struct Attempt {
    flow_key: FlowKey,
    pid: u32,
    syn_count: u64,
    first_syn_us: u64,
    last_syn_us: u64,
}

/// Состояние TCP-диагностики для непрерывного мониторинга.
///
/// Хранит только параметры попыток, сами пакеты не сохраняются.
/// При достижении лимита отклоняются только новые FlowKey:
/// обновление существующих попыток, смена PID и удаление работают.
pub struct TcpDiagnostics {
    attempts: HashMap<FlowKey, Attempt>,
    max_attempts: usize,
}

impl TcpDiagnostics {
    pub fn new(max_attempts: usize) -> Self {
        TcpDiagnostics {
            attempts: HashMap::new(),
            max_attempts,
        }
    }

    /// Наблюдает пакет и обновляет попытки.
    /// Возвращает false только при отказе нового FlowKey из-за лимита.
    ///
    /// Исходящий SYN без ACK и RST от целевого PID начинает попытку
    /// или увеличивает счётчик повторных SYN. Ответ (входящий SYN+ACK
    /// или RST в любом направлении) удаляет попытку по FlowKey,
    /// в том числе если PID неизвестен. Неизвестный или чужой PID
    /// при исходящем SYN сбрасывает попытку.
    pub fn observe(
        &mut self,
        packet: &PacketEvent,
        pid: Option<u32>,
        target_pids: &HashSet<u32>,
    ) -> bool {
        let flags = match packet.tcp_flags {
            Some(flags) => flags,
            None => return true,
        };
        if packet.flow_key.protocol != Protocol::Tcp {
            return true;
        }

        let syn = flags & TCP_FLAG_SYN != 0;
        let ack = flags & TCP_FLAG_ACK != 0;
        let rst = flags & TCP_FLAG_RST != 0;

        if packet.direction == Direction::Outbound && syn && !ack && !rst {
            match pid {
                Some(pid) if target_pids.contains(&pid) => {
                    match self.attempts.get_mut(&packet.flow_key) {
                        Some(attempt) if attempt.pid == pid => {
                            attempt.syn_count += 1;
                            attempt.last_syn_us = packet.capture_time_us;
                        }
                        _ => {
                            if self.attempts.len() >= self.max_attempts
                                && !self.attempts.contains_key(&packet.flow_key)
                            {
                                return false;
                            }
                            self.attempts.insert(
                                packet.flow_key,
                                Attempt {
                                    flow_key: packet.flow_key,
                                    pid,
                                    syn_count: 1,
                                    first_syn_us: packet.capture_time_us,
                                    last_syn_us: packet.capture_time_us,
                                },
                            );
                        }
                    }
                }
                // SYN с неизвестным или чужим PID сбрасывает попытку
                _ => {
                    self.attempts.remove(&packet.flow_key);
                }
            }
        } else if rst || (packet.direction == Direction::Inbound && syn && ack) {
            self.attempts.remove(&packet.flow_key);
        }
        true
    }

    /// Возвращает текущих кандидатов. Состояние не сбрасывает.
    pub fn snapshot(&self, now_us: u64) -> Vec<TcpCandidate> {
        let mut candidates: Vec<TcpCandidate> = self
            .attempts
            .values()
            .filter(|attempt| {
                attempt.syn_count >= TCP_MIN_SYN_PACKETS
                    && now_us.saturating_sub(attempt.first_syn_us) >= TCP_MIN_WAIT_US
            })
            .map(|attempt| TcpCandidate {
                pid: attempt.pid,
                flow_key: attempt.flow_key,
                syn_count: attempt.syn_count,
                first_syn_us: attempt.first_syn_us,
                last_syn_us: attempt.last_syn_us,
                wait_us: now_us.saturating_sub(attempt.first_syn_us),
            })
            .collect();
        candidates.sort_by_key(|candidate| {
            (candidate.first_syn_us, candidate.last_syn_us, candidate.pid)
        });
        candidates
    }

    /// Удаляет попытки, чья последняя SYN была старше TTL.
    /// Возвращает число удалённых попыток.
    #[cfg(test)]
    pub fn prune_expired(&mut self, now_us: u64) -> usize {
        let before = self.attempts.len();
        self.attempts
            .retain(|_, attempt| now_us.saturating_sub(attempt.last_syn_us) < TCP_PRUNE_TTL_US);
        before - self.attempts.len()
    }

    /// Удаляет все попытки указанного PID и освобождает ёмкость.
    /// Возвращает количество удалённых попыток.
    /// PID=0 не удаляет попытки, записи остальных PID сохраняются.
    #[cfg(test)]
    pub fn remove_pid(&mut self, pid: u32) -> usize {
        if pid == 0 {
            return 0;
        }

        let before = self.attempts.len();
        self.attempts.retain(|_, attempt| attempt.pid != pid);
        before.saturating_sub(self.attempts.len())
    }
}

/// Ищет незавершённые TCP-попытки соединения целевых PID без ответа.
///
/// Коррелированные пакеты должны быть отсортированы по времени.
pub fn detect_tcp_candidates(
    correlated: &[(PacketEvent, Option<u32>)],
    target_pids: &HashSet<u32>,
    now_us: u64,
) -> Vec<TcpCandidate> {
    let mut diagnostics = TcpDiagnostics::new(correlated.len());
    for (packet, pid) in correlated {
        diagnostics.observe(packet, *pid, target_pids);
    }
    diagnostics.snapshot(now_us)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Protocol;

    fn sample_key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        }
    }

    fn other_key() -> FlowKey {
        FlowKey {
            remote_port: 8443,
            ..sample_key()
        }
    }

    fn syn_packet(time_us: u64) -> PacketEvent {
        PacketEvent::new(
            sample_key(),
            Direction::Outbound,
            time_us,
            60,
            0,
            Some(0x02),
        )
    }

    fn other_syn_packet(time_us: u64) -> PacketEvent {
        PacketEvent::new(other_key(), Direction::Outbound, time_us, 60, 0, Some(0x02))
    }

    fn syn_ack_packet(time_us: u64, direction: Direction) -> PacketEvent {
        PacketEvent::new(sample_key(), direction, time_us, 60, 0, Some(0x12))
    }

    fn rst_packet(time_us: u64, direction: Direction) -> PacketEvent {
        PacketEvent::new(sample_key(), direction, time_us, 60, 0, Some(0x04))
    }

    fn targets() -> HashSet<u32> {
        HashSet::from([1111])
    }

    #[test]
    fn two_syn_and_exactly_five_seconds_wait_is_candidate() {
        let packets = vec![
            (syn_packet(1_000_000), Some(1111)),
            (syn_packet(1_500_000), Some(1111)),
        ];
        let candidates = detect_tcp_candidates(&packets, &targets(), 6_000_000);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].pid, 1111);
        assert_eq!(candidates[0].syn_count, 2);
        assert_eq!(candidates[0].first_syn_us, 1_000_000);
        assert_eq!(candidates[0].wait_us, 5_000_000);
    }

    #[test]
    fn single_syn_is_not_candidate() {
        let packets = vec![(syn_packet(1_000_000), Some(1111))];
        let candidates = detect_tcp_candidates(&packets, &targets(), 10_000_000);
        assert!(candidates.is_empty());
    }

    #[test]
    fn two_syn_with_short_wait_is_not_candidate() {
        let packets = vec![
            (syn_packet(1_000_000), Some(1111)),
            (syn_packet(1_200_000), Some(1111)),
        ];
        let candidates = detect_tcp_candidates(&packets, &targets(), 5_000_000);
        assert!(candidates.is_empty());
    }

    #[test]
    fn syn_ack_removes_attempt_even_with_unknown_pid() {
        let packets = vec![
            (syn_packet(1_000_000), Some(1111)),
            (syn_packet(1_100_000), Some(1111)),
            (syn_ack_packet(1_200_000, Direction::Inbound), None),
            (syn_packet(5_000_000), Some(1111)),
            (syn_packet(5_100_000), Some(1111)),
        ];
        let candidates = detect_tcp_candidates(&packets, &targets(), 10_000_000);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].syn_count, 2);
        assert_eq!(candidates[0].first_syn_us, 5_000_000);
    }

    #[test]
    fn rst_removes_attempt() {
        // RST входящий
        let inbound_packets = vec![
            (syn_packet(1_000_000), Some(1111)),
            (syn_packet(1_100_000), Some(1111)),
            (rst_packet(1_200_000, Direction::Inbound), None),
        ];
        let candidates = detect_tcp_candidates(&inbound_packets, &targets(), 10_000_000);
        assert!(candidates.is_empty());

        // RST исходящий
        let outbound_packets = vec![
            (syn_packet(1_000_000), Some(1111)),
            (syn_packet(1_100_000), Some(1111)),
            (rst_packet(1_200_000, Direction::Outbound), Some(1111)),
        ];
        let candidates = detect_tcp_candidates(&outbound_packets, &targets(), 10_000_000);
        assert!(candidates.is_empty());
    }

    #[test]
    fn udp_unknown_pid_and_other_pid_do_not_create_candidates() {
        let udp_key = FlowKey {
            protocol: Protocol::Udp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        };
        let udp = PacketEvent::new(udp_key, Direction::Outbound, 500_000, 100, 50, None);
        let packets = vec![
            (udp, Some(1111)),
            (syn_packet(1_000_000), None),
            (syn_packet(1_100_000), None),
            (syn_packet(2_000_000), Some(9999)),
            (syn_packet(2_100_000), Some(9999)),
        ];
        let candidates = detect_tcp_candidates(&packets, &targets(), 10_000_000);
        assert!(candidates.is_empty());
    }

    #[test]
    fn syn_from_two_pids_with_same_flow_key_do_not_sum() {
        let packets = vec![
            (syn_packet(1_000_000), Some(1111)),
            (syn_packet(1_100_000), Some(2222)),
        ];
        let targets = HashSet::from([1111, 2222]);
        let candidates = detect_tcp_candidates(&packets, &targets, 10_000_000);
        assert!(candidates.is_empty());
    }

    #[test]
    fn test_incremental_tcp_candidate() {
        let mut diagnostics = TcpDiagnostics::new(2);
        let targets = targets();
        assert!(diagnostics.observe(&syn_packet(1_000_000), Some(1111), &targets));
        assert!(diagnostics.observe(&syn_packet(1_500_000), Some(1111), &targets));
        // До 5 секунд ожидания кандидата нет
        assert!(diagnostics.snapshot(5_000_000).is_empty());
        // При достижении 5 секунд кандидат появляется
        let candidates = diagnostics.snapshot(6_000_000);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].pid, 1111);
        assert_eq!(candidates[0].syn_count, 2);
        assert_eq!(candidates[0].first_syn_us, 1_000_000);
        assert_eq!(candidates[0].wait_us, 5_000_000);
        // Повторный snapshot не сбрасывает состояние
        let again = diagnostics.snapshot(6_000_000);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].syn_count, 2);
        assert_eq!(again[0].wait_us, 5_000_000);
    }

    #[test]
    fn test_incremental_reply_clears_candidate() {
        let mut diagnostics = TcpDiagnostics::new(2);
        let targets = targets();
        assert!(diagnostics.observe(&syn_packet(1_000_000), Some(1111), &targets));
        assert!(diagnostics.observe(&syn_packet(1_500_000), Some(1111), &targets));
        assert_eq!(diagnostics.snapshot(6_000_000).len(), 1);
        // Входящий SYN/ACK с неизвестным PID удаляет попытку
        assert!(diagnostics.observe(
            &syn_ack_packet(2_000_000, Direction::Inbound),
            None,
            &targets
        ));
        assert!(diagnostics.snapshot(6_000_000).is_empty());
    }

    #[test]
    fn test_tcp_capacity_limit() {
        let mut diagnostics = TcpDiagnostics::new(1);
        let targets = HashSet::from([1111, 2222]);
        // Существующая попытка обновляется даже при достигнутом лимите
        assert!(diagnostics.observe(&syn_packet(1_000_000), Some(1111), &targets));
        assert!(diagnostics.observe(&syn_packet(1_200_000), Some(1111), &targets));
        // Новый FlowKey отклоняется из-за лимита
        assert!(!diagnostics.observe(&other_syn_packet(2_000_000), Some(1111), &targets));
        // Смена PID на существующем ключе сбрасывает счётчик
        assert!(diagnostics.observe(&syn_packet(1_300_000), Some(2222), &targets));
        assert!(diagnostics.observe(&syn_packet(1_400_000), Some(2222), &targets));
        let candidates = diagnostics.snapshot(6_500_000);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].pid, 2222);
        assert_eq!(candidates[0].syn_count, 2);
        assert_eq!(candidates[0].first_syn_us, 1_300_000);
        // Удаление работает при достигнутом лимите
        assert!(diagnostics.observe(&rst_packet(1_500_000, Direction::Inbound), None, &targets));
        assert!(diagnostics.snapshot(6_000_000).is_empty());
    }

    #[test]
    fn test_tcp_prune_expired() {
        let mut diagnostics = TcpDiagnostics::new(1);
        let targets = targets();
        assert!(diagnostics.observe(&syn_packet(1_000_000), Some(1111), &targets));
        // До границы TTL попытка сохраняется
        assert_eq!(diagnostics.prune_expired(120_999_999), 0);
        // На границе TTL попытка удаляется и ёмкость освобождается
        assert_eq!(diagnostics.prune_expired(121_000_000), 1);
        assert!(diagnostics.observe(&other_syn_packet(2_000_000), Some(1111), &targets));
    }

    #[test]
    fn test_remove_pid_deletes_only_target_pid_and_frees_capacity() {
        let mut diagnostics = TcpDiagnostics::new(2);
        let targets = HashSet::from([1111, 2222]);

        // Ёмкость заполняется двумя попытками
        assert!(diagnostics.observe(&syn_packet(1_000_000), Some(1111), &targets));
        assert!(diagnostics.observe(&syn_packet(1_200_000), Some(1111), &targets));
        assert!(diagnostics.observe(&other_syn_packet(1_300_000), Some(2222), &targets));
        assert!(diagnostics.observe(&other_syn_packet(1_400_000), Some(2222), &targets));

        // Ёмкость занята: новый ключ отклоняется
        let third_flow = FlowKey {
            remote_port: 8444,
            ..sample_key()
        };
        assert!(!diagnostics.observe(
            &PacketEvent::new(
                third_flow,
                Direction::Outbound,
                1_500_000,
                60,
                0,
                Some(0x02)
            ),
            Some(1111),
            &targets,
        ));

        // PID=0 не удаляет попытки
        assert_eq!(diagnostics.remove_pid(0), 0);

        // Удаление убирает только попытки указанного PID
        assert_eq!(diagnostics.remove_pid(1111), 1);
        let candidates = diagnostics.snapshot(7_000_000);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].pid, 2222);
        assert_eq!(candidates[0].syn_count, 2);
        assert_eq!(candidates[0].first_syn_us, 1_300_000);
        assert_eq!(candidates[0].wait_us, 5_700_000);

        // Ёмкость освобождена: попытка 1111 принимается заново
        assert!(diagnostics.observe(&syn_packet(2_000_000), Some(1111), &targets));
        assert!(diagnostics.observe(&syn_packet(2_100_000), Some(1111), &targets));
        let candidates = diagnostics.snapshot(7_000_000);
        assert_eq!(candidates.len(), 2);
        let candidate_1111 = candidates.iter().find(|c| c.pid == 1111).unwrap();
        assert_eq!(candidate_1111.syn_count, 2);
        assert_eq!(candidate_1111.first_syn_us, 2_000_000);
        assert_eq!(candidate_1111.wait_us, 5_000_000);

        // Повторное удаление работает
        assert_eq!(diagnostics.remove_pid(1111), 1);
        assert_eq!(diagnostics.snapshot(7_000_000).len(), 1);
    }
}
