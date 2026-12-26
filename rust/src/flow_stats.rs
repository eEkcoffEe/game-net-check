use std::collections::{HashMap, HashSet};

use crate::network::{Direction, FlowKey, PacketEvent};

/// Статистика по одному соединению (FlowKey) одного процесса (PID)
#[derive(Clone, Debug)]
pub struct FlowStats {
    pub pid: u32,
    pub flow_key: FlowKey,
    pub outbound_packets: u64,
    pub inbound_packets: u64,
    pub outbound_bytes: u64,
    pub inbound_bytes: u64,
    pub last_outbound_us: Option<u64>,
    pub last_inbound_us: Option<u64>,
}

impl FlowStats {
    fn new(pid: u32, flow_key: FlowKey) -> Self {
        Self {
            pid,
            flow_key,
            outbound_packets: 0,
            inbound_packets: 0,
            outbound_bytes: 0,
            inbound_bytes: 0,
            last_outbound_us: None,
            last_inbound_us: None,
        }
    }

    /// Учитывает один пакет в статистике соединения
    fn record(&mut self, packet: &PacketEvent) {
        let bytes = packet.original_size as u64;
        match packet.direction {
            Direction::Outbound => {
                self.outbound_packets += 1;
                self.outbound_bytes += bytes;
                self.last_outbound_us = Some(match self.last_outbound_us {
                    Some(last) => last.max(packet.capture_time_us),
                    None => packet.capture_time_us,
                });
            }
            Direction::Inbound => {
                self.inbound_packets += 1;
                self.inbound_bytes += bytes;
                self.last_inbound_us = Some(match self.last_inbound_us {
                    Some(last) => last.max(packet.capture_time_us),
                    None => packet.capture_time_us,
                });
            }
        }
    }
}

/// Срок жизни записи о потоке без активности (120 секунд в микросекундах).
/// Пока непрерывный мониторинг не интегрирован, используется только в тестах.
#[cfg(test)]
pub const FLOW_STATS_TTL_US: u64 = 120_000_000;

/// Накопительная статистика по соединениям для непрерывного мониторинга.
///
/// Ключом является пара (PID, FlowKey). Пакеты с неизвестным PID и PID,
/// не входящим в target_pids, игнорируются и не занимают ёмкость.
/// При достижении max_flows создание новых потоков запрещено,
/// но уже существующие потоки продолжают обновляться.
pub struct FlowStatsAccumulator {
    max_flows: usize,
    flows: HashMap<(u32, FlowKey), FlowStats>,
}

impl FlowStatsAccumulator {
    pub fn new(max_flows: usize) -> Self {
        Self {
            max_flows,
            flows: HashMap::new(),
        }
    }

    /// Учитывает один пакет. Возвращает false только при отказе из-за лимита,
    /// иначе true (включая случаи, когда пакет проигнорирован).
    pub fn observe(
        &mut self,
        packet: &PacketEvent,
        pid: Option<u32>,
        target_pids: &HashSet<u32>,
    ) -> bool {
        let pid = match pid {
            Some(pid) if target_pids.contains(&pid) => pid,
            _ => return true,
        };

        let key = (pid, packet.flow_key);
        if !self.flows.contains_key(&key) && self.flows.len() >= self.max_flows {
            return false;
        }

        let entry = self
            .flows
            .entry(key)
            .or_insert_with(|| FlowStats::new(pid, packet.flow_key));
        entry.record(packet);
        true
    }

    /// Текущая статистика без сброса накопленных данных
    pub fn snapshot(&self) -> Vec<FlowStats> {
        self.flows.values().cloned().collect()
    }

    /// Удаляет потоки, последняя активность которых старше TTL.
    ///
    /// Последняя активность потока — максимальная из last_outbound_us и
    /// last_inbound_us. Записи с будущими временными метками сохраняются
    /// (saturating_sub даёт возраст 0). Возвращает число удалённых потоков.
    #[cfg(test)]
    pub fn prune_expired(&mut self, now_us: u64) -> usize {
        let mut removed = 0;
        self.flows.retain(|_, stats| {
            let last_us = stats
                .last_outbound_us
                .max(stats.last_inbound_us)
                .unwrap_or(now_us);
            if now_us.saturating_sub(last_us) >= FLOW_STATS_TTL_US {
                removed += 1;
                false
            } else {
                true
            }
        });
        removed
    }

    /// Удаляет все потоки указанного PID и освобождает ёмкость накопителей.
    /// Возвращает количество удалённых потоков.
    /// PID=0 не удаляет потоки, записи остальных PID сохраняются.
    #[cfg(test)]
    pub fn remove_pid(&mut self, pid: u32) -> usize {
        if pid == 0 {
            return 0;
        }

        let before = self.flows.len();
        self.flows.retain(|(owner_pid, _), _| *owner_pid != pid);
        before.saturating_sub(self.flows.len())
    }
}

/// Агрегирует коррелированные пакеты по соединениям целевых PID.
pub fn aggregate_flows(
    correlated: &[(PacketEvent, Option<u32>)],
    target_pids: &HashSet<u32>,
) -> Vec<FlowStats> {
    let mut accumulator = FlowStatsAccumulator::new(correlated.len());

    for (packet, pid) in correlated {
        accumulator.observe(packet, *pid, target_pids);
    }

    accumulator.snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Protocol;
    use std::net::Ipv4Addr;

    fn key(local_port: u16) -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_ip: Ipv4Addr::new(127, 0, 0, 1),
            local_port,
            remote_ip: Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        }
    }

    #[test]
    fn test_counts_packets_bytes_and_time_both_directions() {
        let target_pids: HashSet<u32> = [1111].into_iter().collect();
        let correlated = vec![
            (
                PacketEvent::new(key(8080), Direction::Outbound, 100, 500, 460, None),
                Some(1111),
            ),
            (
                PacketEvent::new(key(8080), Direction::Inbound, 300, 1500, 1460, None),
                Some(1111),
            ),
            (
                PacketEvent::new(key(8080), Direction::Outbound, 50, 700, 660, None),
                Some(1111),
            ),
        ];

        let flows = aggregate_flows(&correlated, &target_pids);

        assert_eq!(flows.len(), 1);
        let flow = &flows[0];
        assert_eq!(flow.pid, 1111);
        assert_eq!(flow.flow_key, key(8080));
        assert_eq!(flow.outbound_packets, 2);
        assert_eq!(flow.inbound_packets, 1);
        assert_eq!(flow.outbound_bytes, 1200);
        assert_eq!(flow.inbound_bytes, 1500);
        // Последний timestamp исходящего — максимальный, а не порядок обработки
        assert_eq!(flow.last_outbound_us, Some(100));
        assert_eq!(flow.last_inbound_us, Some(300));
    }

    #[test]
    fn test_ignores_unknown_pid_and_other_process() {
        let target_pids: HashSet<u32> = [1111].into_iter().collect();
        let correlated = vec![
            // Неизвестный PID
            (
                PacketEvent::new(key(8080), Direction::Outbound, 100, 500, 460, None),
                None,
            ),
            // PID другого процесса
            (
                PacketEvent::new(key(8080), Direction::Outbound, 200, 600, 560, None),
                Some(2222),
            ),
        ];

        let flows = aggregate_flows(&correlated, &target_pids);

        assert!(flows.is_empty());
    }

    #[test]
    fn test_same_flow_key_separate_for_two_target_pids() {
        let target_pids: HashSet<u32> = [1111, 2222].into_iter().collect();
        let correlated = vec![
            (
                PacketEvent::new(key(8080), Direction::Outbound, 100, 500, 460, None),
                Some(1111),
            ),
            (
                PacketEvent::new(key(8080), Direction::Outbound, 200, 700, 660, None),
                Some(2222),
            ),
            (
                PacketEvent::new(key(8080), Direction::Inbound, 300, 1500, 1460, None),
                Some(1111),
            ),
        ];

        let flows = aggregate_flows(&correlated, &target_pids);

        assert_eq!(flows.len(), 2);

        let flow_1111 = flows.iter().find(|f| f.pid == 1111).unwrap();
        assert_eq!(flow_1111.outbound_packets, 1);
        assert_eq!(flow_1111.inbound_packets, 1);
        assert_eq!(flow_1111.outbound_bytes, 500);
        assert_eq!(flow_1111.inbound_bytes, 1500);

        let flow_2222 = flows.iter().find(|f| f.pid == 2222).unwrap();
        assert_eq!(flow_2222.outbound_packets, 1);
        assert_eq!(flow_2222.inbound_packets, 0);
        assert_eq!(flow_2222.outbound_bytes, 700);
        assert_eq!(flow_2222.inbound_bytes, 0);
        assert_eq!(flow_2222.last_inbound_us, None);
    }

    #[test]
    fn test_incremental_flow_stats() {
        let target_pids: HashSet<u32> = [1111].into_iter().collect();
        let mut accumulator = FlowStatsAccumulator::new(10);

        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 100, 500, 460, None),
            Some(1111),
            &target_pids,
        ));
        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Inbound, 300, 1500, 1460, None),
            Some(1111),
            &target_pids,
        ));

        let snapshot = accumulator.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].outbound_packets, 1);
        assert_eq!(snapshot[0].inbound_packets, 1);
        assert_eq!(snapshot[0].outbound_bytes, 500);
        assert_eq!(snapshot[0].inbound_bytes, 1500);

        // Повторный snapshot не сбрасывает накопленную статистику
        let snapshot_again = accumulator.snapshot();
        assert_eq!(snapshot_again.len(), 1);
        assert_eq!(snapshot_again[0].outbound_packets, 1);
        assert_eq!(snapshot_again[0].inbound_packets, 1);

        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 500, 70, 30, None),
            Some(1111),
            &target_pids,
        ));
        let final_snapshot = accumulator.snapshot();
        assert_eq!(final_snapshot[0].outbound_packets, 2);
        assert_eq!(final_snapshot[0].outbound_bytes, 570);
        assert_eq!(final_snapshot[0].last_outbound_us, Some(500));
    }

    #[test]
    fn test_ignored_packets_do_not_consume_capacity() {
        let target_pids: HashSet<u32> = [1111].into_iter().collect();
        let mut accumulator = FlowStatsAccumulator::new(1);

        // Неизвестный и нецелевой PID игнорируются и не занимают ёмкость
        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 100, 500, 460, None),
            None,
            &target_pids,
        ));
        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 200, 600, 560, None),
            Some(2222),
            &target_pids,
        ));
        assert!(accumulator.snapshot().is_empty());

        // Целевой поток всё ещё может быть создан
        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 300, 700, 660, None),
            Some(1111),
            &target_pids,
        ));
        let snapshot = accumulator.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].pid, 1111);
        assert_eq!(snapshot[0].outbound_packets, 1);
    }

    #[test]
    fn test_flow_capacity_limit() {
        let target_pids: HashSet<u32> = [1111].into_iter().collect();
        let mut accumulator = FlowStatsAccumulator::new(1);

        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 100, 500, 460, None),
            Some(1111),
            &target_pids,
        ));

        // Новый поток отклоняется при переполнении
        assert!(!accumulator.observe(
            &PacketEvent::new(key(9090), Direction::Outbound, 200, 600, 560, None),
            Some(1111),
            &target_pids,
        ));

        // Существующий поток продолжает обновляться
        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 300, 700, 660, None),
            Some(1111),
            &target_pids,
        ));

        let snapshot = accumulator.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].flow_key, key(8080));
        assert_eq!(snapshot[0].outbound_packets, 2);
        assert_eq!(snapshot[0].outbound_bytes, 1200);
    }

    #[test]
    fn test_prune_uses_latest_direction() {
        let target_pids: HashSet<u32> = [1111].into_iter().collect();
        let mut accumulator = FlowStatsAccumulator::new(4);

        // Исходящий пакет со старым timestamp
        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 1_000, 500, 460, None),
            Some(1111),
            &target_pids,
        ));
        // Входящий пакет с более поздним timestamp
        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Inbound, 2_000, 1500, 1460, None),
            Some(1111),
            &target_pids,
        ));

        // Возраст последней активности (входящей, t=2000) равен TTL-1 → сохраняем
        let now = 2_000 + FLOW_STATS_TTL_US - 1;
        assert_eq!(accumulator.prune_expired(now), 0);
        assert_eq!(accumulator.snapshot().len(), 1);

        // Возраст исходящей активности (t=1000) достиг бы TTL,
        // но более поздняя входящая активность сохраняет поток
        let now2 = 1_000 + FLOW_STATS_TTL_US;
        assert_eq!(accumulator.prune_expired(now2), 0);
        assert_eq!(accumulator.snapshot().len(), 1);

        // Возраст последней активности (входящей) превышает TTL → удаляем
        let now3 = 2_000 + FLOW_STATS_TTL_US;
        assert_eq!(accumulator.prune_expired(now3), 1);
        assert!(accumulator.snapshot().is_empty());
    }

    #[test]
    fn test_prune_expired_and_reuse_capacity() {
        let target_pids: HashSet<u32> = [1111].into_iter().collect();
        let mut accumulator = FlowStatsAccumulator::new(1);

        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 0, 500, 460, None),
            Some(1111),
            &target_pids,
        ));

        // Ёмкость занята: новый поток отклоняется
        assert!(!accumulator.observe(
            &PacketEvent::new(key(9090), Direction::Outbound, 0, 500, 460, None),
            Some(1111),
            &target_pids,
        ));

        // Возраст последней активности ровно равен TTL → удаляем
        assert_eq!(accumulator.prune_expired(FLOW_STATS_TTL_US), 1);
        assert!(accumulator.snapshot().is_empty());

        // Ёмкость освобождена: новый поток принимается
        assert!(accumulator.observe(
            &PacketEvent::new(key(9090), Direction::Outbound, 100, 700, 660, None),
            Some(1111),
            &target_pids,
        ));
        let snapshot = accumulator.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].flow_key, key(9090));
    }

    #[test]
    fn test_prune_future_timestamp() {
        let target_pids: HashSet<u32> = [1111].into_iter().collect();
        let mut accumulator = FlowStatsAccumulator::new(4);
        let now = 5_000_000_000;

        // Пакет с будущей временной меткой
        assert!(accumulator.observe(
            &PacketEvent::new(
                key(8080),
                Direction::Outbound,
                now + 1_000_000,
                500,
                460,
                None,
            ),
            Some(1111),
            &target_pids,
        ));

        // Будущая метка даёт возраст 0 (saturating_sub) → запись сохраняется
        assert_eq!(accumulator.prune_expired(now), 0);
        let snapshot = accumulator.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].last_outbound_us, Some(now + 1_000_000));
    }

    #[test]
    fn test_remove_pid_deletes_only_target_pid_and_frees_capacity() {
        let target_pids: HashSet<u32> = HashSet::from([1111, 2222]);
        let mut accumulator = FlowStatsAccumulator::new(2);

        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 100, 500, 460, None),
            Some(1111),
            &target_pids,
        ));
        assert!(accumulator.observe(
            &PacketEvent::new(key(9090), Direction::Outbound, 200, 700, 660, None),
            Some(2222),
            &target_pids,
        ));

        // Ёмкость занята: новый поток отклоняется
        assert!(!accumulator.observe(
            &PacketEvent::new(key(8443), Direction::Outbound, 300, 500, 460, None),
            Some(1111),
            &target_pids,
        ));

        // PID=0 не удаляет потоки
        assert_eq!(accumulator.remove_pid(0), 0);
        assert_eq!(accumulator.snapshot().len(), 2);

        // Удаление убирает только потоки указанного PID
        assert_eq!(accumulator.remove_pid(1111), 1);
        let snapshot = accumulator.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].pid, 2222);
        assert_eq!(snapshot[0].outbound_packets, 1);
        assert_eq!(snapshot[0].outbound_bytes, 700);

        // Ёмкость освобождена: поток 1111 принимается заново
        assert!(accumulator.observe(
            &PacketEvent::new(key(8080), Direction::Outbound, 400, 500, 460, None),
            Some(1111),
            &target_pids,
        ));
        let snapshot = accumulator.snapshot();
        assert_eq!(snapshot.len(), 2);
        let flow_1111 = snapshot.iter().find(|f| f.pid == 1111).unwrap();
        assert_eq!(flow_1111.outbound_packets, 1);
        assert_eq!(flow_1111.outbound_bytes, 500);
        assert_eq!(flow_1111.last_outbound_us, Some(400));

        // Повторное удаление работает
        assert_eq!(accumulator.remove_pid(1111), 1);
        assert!(accumulator.snapshot().iter().all(|f| f.pid == 2222));
    }
}
