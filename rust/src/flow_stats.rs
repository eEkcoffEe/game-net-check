use std::collections::{HashMap, HashSet};

use crate::network::{Direction, FlowKey, PacketEvent};

/// Статистика по одному соединению (FlowKey) одного процесса (PID)
#[derive(Debug)]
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

/// Агрегирует коррелированные пакеты по соединениям целевых PID.
///
/// Ключом агрегации является пара (PID, FlowKey), поэтому соединения
/// разных PID никогда не смешиваются. Пакеты с неизвестным PID и PID,
/// не входящего в target_pids, игнорируются.
pub fn aggregate_flows(
    correlated: &[(PacketEvent, Option<u32>)],
    target_pids: &HashSet<u32>,
) -> Vec<FlowStats> {
    let mut map: HashMap<(u32, FlowKey), FlowStats> = HashMap::new();

    for (packet, pid) in correlated {
        let pid = match pid {
            Some(pid) if target_pids.contains(pid) => *pid,
            _ => continue,
        };

        let entry = map
            .entry((pid, packet.flow_key))
            .or_insert_with(|| FlowStats::new(pid, packet.flow_key));
        entry.record(packet);
    }

    map.into_values().collect()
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
}
