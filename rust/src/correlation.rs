use crate::network::{EtwEvent, PacketEvent};
use crate::ownership::FlowOwners;

/// Тип события корреляции
#[derive(Clone, Debug)]
pub enum CorrelationEvent {
    Etw(EtwEvent),
    Packet(PacketEvent),
}

/// Корреляция пакетов с событиями ETW
///
/// Алгоритм:
/// 1. Сортировка событий по capture_time_us
/// 2. При одинаковом timestamp сначала ETW, затем Packet
/// 3. Для ETW вызываем owners.observe()
/// 4. Для Packet определяем PID через owners.owner_at()
pub fn correlate_batch(mut events: Vec<CorrelationEvent>) -> Vec<(PacketEvent, Option<u32>)> {
    let mut owners = FlowOwners::new();

    // Сортируем исходный вектор по capture_time_us, при равенстве — ETW перед Packet
    const ETW_PRIORITY: u8 = 0;
    const PACKET_PRIORITY: u8 = 1;

    events.sort_by_key(|e| {
        let (time, priority) = match e {
            CorrelationEvent::Etw(etw) => (etw.capture_time_us, ETW_PRIORITY),
            CorrelationEvent::Packet(packet) => (packet.capture_time_us, PACKET_PRIORITY),
        };
        (time, priority)
    });

    let mut result = Vec::with_capacity(events.len());
    for event in events {
        match event {
            CorrelationEvent::Etw(etw) => {
                owners.observe(&etw);
            }
            CorrelationEvent::Packet(packet) => {
                let pid = owners.owner_at(&packet.flow_key, packet.capture_time_us);
                result.push((packet, pid));
            }
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{Direction, FlowKey, Protocol};

    fn sample_key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        }
    }

    #[test]
    fn test_packet_before_etw_but_later_timestamp() {
        // Пакет находится во входном списке раньше ETW Connect,
        // но его timestamp больше timestamp Connect
        let key = sample_key();

        let packet = PacketEvent::new(
            key,
            Direction::Inbound,
            1_500_000, // timestamp больше Connect
            100,
            50,
            None,
        );

        let etw = EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        let events = vec![CorrelationEvent::Packet(packet), CorrelationEvent::Etw(etw)];

        let result = correlate_batch(events);

        // После сортировки пакет получает правильный PID
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].1, Some(1111));
    }

    #[test]
    fn test_packet_before_etw_timestamp() {
        // Timestamp пакета меньше timestamp ETW Connect.
        // Пакет получает None.
        let key = sample_key();

        let packet = PacketEvent::new(
            key,
            Direction::Inbound,
            999_999, // timestamp меньше Connect
            100,
            50,
            None,
        );

        let etw = EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        };

        let events = vec![CorrelationEvent::Packet(packet), CorrelationEvent::Etw(etw)];

        let result = correlate_batch(events);

        // Пакет получает None, так как владелец ещё не установлен
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].1, None);
    }

    #[test]
    fn test_multiple_connections_same_flow() {
        // Один FlowKey:
        // Connect PID=1111 в 1_000_000;
        // Packet в 2_000_000;
        // Connect PID=2222 в 3_000_000;
        // Packet в 4_000_000.
        // Первый пакет получает PID=1111,
        // второй пакет получает PID=2222.
        let key = sample_key();

        let events = vec![
            CorrelationEvent::Etw(EtwEvent {
                flow_key: key,
                pid: 1111,
                kind: crate::network::EtwEventKind::Connect,
                size: 64,
                capture_time_us: 1_000_000,
            }),
            CorrelationEvent::Packet(PacketEvent::new(
                key,
                Direction::Inbound,
                2_000_000,
                100,
                50,
                None,
            )),
            CorrelationEvent::Etw(EtwEvent {
                flow_key: key,
                pid: 2222,
                kind: crate::network::EtwEventKind::Connect,
                size: 64,
                capture_time_us: 3_000_000,
            }),
            CorrelationEvent::Packet(PacketEvent::new(
                key,
                Direction::Inbound,
                4_000_000,
                100,
                50,
                None,
            )),
        ];

        let result = correlate_batch(events);

        assert_eq!(result.len(), 2);
        assert_eq!(result[0].1, Some(1111));
        assert_eq!(result[1].1, Some(2222));
    }
}
