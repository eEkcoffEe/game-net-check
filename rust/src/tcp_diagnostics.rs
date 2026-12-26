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

/// Кандидат на TCP-соединение без ответа на SYN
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

/// Ищет незавершённые TCP-попытки соединения целевых PID без ответа.
///
/// Коррелированные пакеты должны быть отсортированы по времени.
/// Исходящий SYN без ACK и RST от целевого PID начинает попытку
/// или увеличивает счётчик повторных SYN. Ответ (входящий SYN+ACK
/// или RST в любом направлении) удаляет попытку по FlowKey,
/// в том числе если PID неизвестен. Неизвестный или чужой PID
/// при исходящем SYN сбрасывает попытку и кандидата не создаёт.
pub fn detect_tcp_candidates(
    correlated: &[(PacketEvent, Option<u32>)],
    target_pids: &HashSet<u32>,
    now_us: u64,
) -> Vec<TcpCandidate> {
    let mut attempts: HashMap<FlowKey, Attempt> = HashMap::new();

    for (packet, pid) in correlated {
        let flags = match packet.tcp_flags {
            Some(flags) => flags,
            None => continue,
        };
        if packet.flow_key.protocol != Protocol::Tcp {
            continue;
        }

        let syn = flags & TCP_FLAG_SYN != 0;
        let ack = flags & TCP_FLAG_ACK != 0;
        let rst = flags & TCP_FLAG_RST != 0;

        if packet.direction == Direction::Outbound && syn && !ack && !rst {
            match pid {
                Some(pid) if target_pids.contains(pid) => {
                    match attempts.get_mut(&packet.flow_key) {
                        Some(attempt) if attempt.pid == *pid => {
                            attempt.syn_count += 1;
                            attempt.last_syn_us = packet.capture_time_us;
                        }
                        _ => {
                            attempts.insert(
                                packet.flow_key,
                                Attempt {
                                    flow_key: packet.flow_key,
                                    pid: *pid,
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
                    attempts.remove(&packet.flow_key);
                }
            }
        } else if rst || (packet.direction == Direction::Inbound && syn && ack) {
            attempts.remove(&packet.flow_key);
        }
    }

    let mut candidates: Vec<TcpCandidate> = attempts
        .into_values()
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
    candidates
        .sort_by_key(|candidate| (candidate.first_syn_us, candidate.last_syn_us, candidate.pid));
    candidates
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
}
