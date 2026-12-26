use crate::network::{EtwEvent, PacketEvent};
use crate::ownership::FlowOwners;

/// Тип события корреляции
#[derive(Clone, Debug)]
pub enum CorrelationEvent {
    Etw(EtwEvent),
    Packet(PacketEvent),
}

/// Минимальный интервал между очистками устаревших владельцев (5 секунд)
const PRUNE_INTERVAL_US: u64 = 5_000_000;

/// Корреляция пакетов с событиями ETW
///
/// Хранит таблицу владельцев потоков и обрабатывает события
/// в хронологическом порядке.
pub struct Correlator {
    owners: FlowOwners,
    /// Временная метка последней очистки устаревших владельцев
    last_prune_us: Option<u64>,
}

impl Correlator {
    /// Создание коррелятора с пустой таблицей владельцев
    pub fn new() -> Self {
        Self {
            owners: FlowOwners::new(),
            last_prune_us: None,
        }
    }

    /// Периодическая очистка устаревших владельцев по времени событий
    ///
    /// Вызывает owners.prune_expired() не чаще одного раза за
    /// PRUNE_INTERVAL_US. Возвращает количество удалённых записей.
    /// Между очистками возвращает 0.
    /// Уменьшение now_us не уменьшает last_prune_us.
    pub fn advance_time(&mut self, now_us: u64) -> usize {
        if let Some(last) = self.last_prune_us {
            // При уменьшении now_us очистку не выполняем и last_prune_us не трогаем
            if now_us < last || now_us - last < PRUNE_INTERVAL_US {
                return 0;
            }
        }
        self.last_prune_us = Some(now_us);
        self.owners.prune_expired(now_us)
    }

    /// Удаление всех владельцев с указанным PID
    ///
    /// Делегирует удаление в FlowOwners::remove_pid().
    /// Возвращает количество удалённых записей.
    /// PID=0 не удаляет записи.
    #[cfg(test)]
    pub fn remove_pid(&mut self, pid: u32) -> usize {
        self.owners.remove_pid(pid)
    }

    /// Обработка события корреляции
    ///
    /// События должны поступать в хронологическом порядке.
    /// Перед обработкой выполняет периодическую очистку устаревших
    /// владельцев по временной метке события.
    /// Для ETW обновляет таблицу владельцев и возвращает None.
    /// Для Packet возвращает пакет вместе с PID владельца (Option<u32>).
    pub fn process_event(&mut self, event: CorrelationEvent) -> Option<(PacketEvent, Option<u32>)> {
        let now_us = match &event {
            CorrelationEvent::Etw(etw) => etw.capture_time_us,
            CorrelationEvent::Packet(packet) => packet.capture_time_us,
        };
        self.advance_time(now_us);
        match event {
            CorrelationEvent::Etw(etw) => {
                self.owners.observe(&etw);
                None
            }
            CorrelationEvent::Packet(packet) => {
                let pid = self
                    .owners
                    .owner_at(&packet.flow_key, packet.capture_time_us);
                Some((packet, pid))
            }
        }
    }
}

/// Корреляция пакетов с событиями ETW
///
/// Алгоритм:
/// 1. Сортировка событий по capture_time_us
/// 2. При одинаковом timestamp сначала ETW, затем Packet
/// 3. Для ETW вызываем owners.observe()
/// 4. Для Packet определяем PID через owners.owner_at()
///
/// События обрабатываются через Correlator::process_event()
/// в хронологическом порядке после сортировки.
pub fn correlate_batch(mut events: Vec<CorrelationEvent>) -> Vec<(PacketEvent, Option<u32>)> {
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

    let mut correlator = Correlator::new();
    let mut result = Vec::with_capacity(events.len());
    for event in events {
        if let Some(correlated) = correlator.process_event(event) {
            result.push(correlated);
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

    #[test]
    fn test_incremental_correlation() {
        // Непрерывный мониторинг: события поступают отдельными вызовами
        let key = sample_key();

        let mut correlator = Correlator::new();

        // ETW Connect
        let etw = CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        });
        assert!(correlator.process_event(etw).is_none());

        // Packet позже Connect — получает PID
        let packet = CorrelationEvent::Packet(PacketEvent::new(
            key,
            Direction::Inbound,
            1_500_000,
            100,
            50,
            None,
        ));
        let result = correlator
            .process_event(packet)
            .expect("пакет должен вернуть результат");
        assert_eq!(result.1, Some(1111));
    }

    #[test]
    fn test_incremental_disconnect_reconnect() {
        // После Disconnect пакет получает None,
        // после нового Connect — новый PID
        let key = sample_key();

        let mut correlator = Correlator::new();

        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        }));

        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Disconnect,
            size: 0,
            capture_time_us: 2_000_000,
        }));

        // После Disconnect владелец сброшен
        let result = correlator
            .process_event(CorrelationEvent::Packet(PacketEvent::new(
                key,
                Direction::Inbound,
                2_500_000,
                100,
                50,
                None,
            )))
            .expect("пакет должен вернуть результат");
        assert_eq!(result.1, None);

        // Новый Connect назначает новый PID
        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 2222,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 3_000_000,
        }));

        let result = correlator
            .process_event(CorrelationEvent::Packet(PacketEvent::new(
                key,
                Direction::Inbound,
                3_500_000,
                100,
                50,
                None,
            )))
            .expect("пакет должен вернуть результат");
        assert_eq!(result.1, Some(2222));
    }

    #[test]
    fn test_prune_on_advance_time() {
        // Запись удаляется при достижении TTL
        let key = sample_key();
        let mut correlator = Correlator::new();

        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        }));

        // Достижение TTL (120_000_000) — запись удалена
        assert_eq!(correlator.advance_time(121_000_000), 1);

        // Между очистками возвращает 0
        assert_eq!(correlator.advance_time(122_000_000), 0);
    }

    #[test]
    fn test_automatic_prune_before_event() {
        // После истечения TTL новая активность может установить
        // владельца вместо устаревшей записи с PID=0
        let key = sample_key();
        let mut correlator = Correlator::new();

        // Connect PID=1111, затем Disconnect — устаревшая запись с PID=0
        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        }));
        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Disconnect,
            size: 0,
            capture_time_us: 2_000_000,
        }));

        // Новый Send после истечения TTL: process_event сначала
        // очищает устаревшую запись, затем устанавливает нового владельца
        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 2222,
            kind: crate::network::EtwEventKind::Send,
            size: 64,
            capture_time_us: 200_000_000,
        }));

        let result = correlator
            .process_event(CorrelationEvent::Packet(PacketEvent::new(
                key,
                Direction::Inbound,
                200_500_000,
                100,
                50,
                None,
            )))
            .expect("пакет должен вернуть результат");
        assert_eq!(result.1, Some(2222));
    }

    #[test]
    fn test_prune_interval() {
        // Очистка не выполняется слишком часто,
        // время последней очистки не уменьшается
        let key = sample_key();
        let mut correlator = Correlator::new();

        // Событие в t=0: process_event выполняет первую очистку (таблица пуста),
        // last_prune_us = 0
        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 0,
        }));
        assert_eq!(correlator.last_prune_us, Some(0));

        // По истечении интервала очистка выполняется:
        // возраст записи 120_000_000 >= TTL — запись удалена
        assert_eq!(correlator.advance_time(120_000_000), 1);
        assert_eq!(correlator.last_prune_us, Some(120_000_000));

        // Уменьшение now_us игнорируется, last_prune_us остаётся 120_000_000
        assert_eq!(correlator.advance_time(50_000_000), 0);
        assert_eq!(correlator.last_prune_us, Some(120_000_000));

        // now_us = 124_000_000: интервал от last_prune_us (4_000_000) не достигнут —
        // очистка не выполняется.
        // Если бы last_prune_us уменьшилось до 50_000_000, интервал был бы достигнут
        // и очистка выполнилась бы.
        assert_eq!(correlator.advance_time(124_000_000), 0);
        assert_eq!(correlator.last_prune_us, Some(120_000_000));

        // Новая запись после очистки; process_event в t=125_500_000
        // выполняет очистку по интервалу (таблица пуста) и устанавливает владельца
        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 2222,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 125_500_000,
        }));
        assert_eq!(correlator.last_prune_us, Some(125_500_000));

        // В пределах интервала — очистка не выполняется
        assert_eq!(correlator.advance_time(129_000_000), 0);
        assert_eq!(correlator.last_prune_us, Some(125_500_000));

        // По достижении интервала очистка выполняется:
        // возраст записи 5_000_000 < TTL — запись сохраняется
        assert_eq!(correlator.advance_time(130_500_000), 0);
        assert_eq!(correlator.last_prune_us, Some(130_500_000));

        // По истечении TTL запись удаляется
        assert_eq!(correlator.advance_time(245_500_000), 1);
        assert_eq!(correlator.last_prune_us, Some(245_500_000));
    }

    #[test]
    fn test_remove_pid_delegates_to_owners() {
        let key = sample_key();
        let mut correlator = Correlator::new();

        // Два владельца: 1111 и 2222
        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 1111,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        }));

        let other = FlowKey {
            local_port: 8081,
            ..sample_key()
        };
        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: other,
            pid: 2222,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 1_000_000,
        }));

        // PID=0 не удаляет записи
        assert_eq!(correlator.remove_pid(0), 0);

        // Удаляется только владелец 1111; 2222 сохраняется
        assert_eq!(correlator.remove_pid(1111), 1);

        // Повторное удаление того же PID ничего не находит
        assert_eq!(correlator.remove_pid(1111), 0);

        // Пакет по удалённому ключу не получает PID
        let result = correlator
            .process_event(CorrelationEvent::Packet(PacketEvent::new(
                key,
                Direction::Inbound,
                2_000_000,
                100,
                50,
                None,
            )))
            .expect("пакет должен вернуть результат");
        assert_eq!(result.1, None);

        // Пакет второго потока кореллируется с владельцем 2222
        let result = correlator
            .process_event(CorrelationEvent::Packet(PacketEvent::new(
                other,
                Direction::Inbound,
                2_500_000,
                100,
                50,
                None,
            )))
            .expect("пакет должен вернуть результат");
        assert_eq!(result.1, Some(2222));

        // Удалённое соединение регистрируется заново новым владельцем
        correlator.process_event(CorrelationEvent::Etw(EtwEvent {
            flow_key: key,
            pid: 2222,
            kind: crate::network::EtwEventKind::Connect,
            size: 64,
            capture_time_us: 3_000_000,
        }));

        let result = correlator
            .process_event(CorrelationEvent::Packet(PacketEvent::new(
                key,
                Direction::Inbound,
                4_000_000,
                100,
                50,
                None,
            )))
            .expect("пакет должен вернуть результат");
        assert_eq!(result.1, Some(2222));
    }
}
