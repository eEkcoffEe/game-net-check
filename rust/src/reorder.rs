use std::collections::BTreeMap;
use std::fmt;

use crate::correlation::CorrelationEvent;

/// Приоритет ETW при одинаковом timestamp: ETW идёт перед Packet
const ETW_PRIORITY: u8 = 0;
/// Приоритет Packet при одинаковом timestamp
const PACKET_PRIORITY: u8 = 1;

/// Ошибка ограниченного буфера переупорядочивания
#[derive(Debug, PartialEq, Eq)]
pub enum ReorderError {
    /// Событие с timestamp не больше уже обработанного времени
    LateEvent,
    /// Буфер достиг max_events
    BufferFull,
}

impl fmt::Display for ReorderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReorderError::LateEvent => write!(f, "позднее событие"),
            ReorderError::BufferFull => write!(f, "буфер переполнен"),
        }
    }
}

impl std::error::Error for ReorderError {}

/// Ограниченный буфер переупорядочивания событий корреляции
///
/// Хранит события в BTreeMap с ключом (capture_time_us, priority, sequence).
/// При одинаковом timestamp ETW идёт перед Packet; для одинакового
/// timestamp и типа сохраняется порядок поступления.
/// События выдаются через drain_ready() после задержки delay_us
/// или через drain_all().
pub struct ReorderBuffer {
    events: BTreeMap<(u64, u8, u64), CorrelationEvent>,
    delay_us: u64,
    max_events: usize,
    sequence: u64,
    boundary_us: Option<u64>,
}

impl ReorderBuffer {
    /// Создание буфера с задержкой и максимумом событий
    pub fn new(delay_us: u64, max_events: usize) -> Self {
        Self {
            events: BTreeMap::new(),
            delay_us,
            max_events,
            sequence: 0,
            boundary_us: None,
        }
    }

    /// Возвращает безопасную временную границу (watermark)
    pub fn watermark_us(&self) -> Option<u64> {
        self.boundary_us
    }

    /// Добавление события в буфер
    ///
    /// Отклоняет LateEvent, если timestamp не больше границы
    /// уже обработанного времени, и BufferFull при достижении
    /// max_events. Ранее принятые события при переполнении
    /// не удаляются.
    pub fn push(&mut self, event: CorrelationEvent) -> Result<(), ReorderError> {
        let (timestamp, priority) = match &event {
            CorrelationEvent::Etw(etw) => (etw.capture_time_us, ETW_PRIORITY),
            CorrelationEvent::Packet(packet) => (packet.capture_time_us, PACKET_PRIORITY),
        };
        if self
            .boundary_us
            .is_some_and(|boundary_us| timestamp <= boundary_us)
        {
            return Err(ReorderError::LateEvent);
        }
        if self.events.len() >= self.max_events {
            return Err(ReorderError::BufferFull);
        }
        self.events
            .insert((timestamp, priority, self.sequence), event);
        self.sequence += 1;
        Ok(())
    }

    /// Выдача событий с timestamp не больше now_us - delay_us
    ///
    /// При now_us < delay_us вычитание checked_sub даёт None:
    /// возвращается пустой Vec, граница не меняется.
    /// Граница уже обработанного времени не уменьшается.
    pub fn drain_ready(&mut self, now_us: u64) -> Vec<CorrelationEvent> {
        let cutoff_us = match now_us.checked_sub(self.delay_us) {
            Some(cutoff_us) => cutoff_us,
            None => return Vec::new(),
        };
        let mut ready = Vec::new();
        // Копируем timestamp из ключа, чтобы освободить заимствование
        // карты перед pop_first()
        while let Some((&(time_us, _, _), _)) = self.events.iter().next() {
            if time_us > cutoff_us {
                break;
            }
            if let Some((_, event)) = self.events.pop_first() {
                ready.push(event);
            }
        }
        self.boundary_us = Some(
            self.boundary_us
                .map_or(cutoff_us, |boundary| boundary.max(cutoff_us)),
        );
        ready
    }

    /// Выдача всех оставшихся событий в правильном порядке
    pub fn drain_all(self) -> Vec<CorrelationEvent> {
        self.events.into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{Direction, EtwEvent, EtwEventKind, FlowKey, PacketEvent, Protocol};
    use std::net::Ipv4Addr;

    fn sample_key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_ip: Ipv4Addr::new(127, 0, 0, 1),
            local_port: 8080,
            remote_ip: Ipv4Addr::new(93, 184, 216, 34),
            remote_port: 443,
        }
    }

    fn etw_with(timestamp_us: u64, pid: u32) -> CorrelationEvent {
        CorrelationEvent::Etw(EtwEvent {
            flow_key: sample_key(),
            pid,
            kind: EtwEventKind::Connect,
            size: 64,
            capture_time_us: timestamp_us,
        })
    }

    fn packet_with(timestamp_us: u64, payload_size: usize) -> CorrelationEvent {
        CorrelationEvent::Packet(PacketEvent::new(
            sample_key(),
            Direction::Inbound,
            timestamp_us,
            100,
            payload_size,
            None,
        ))
    }

    fn event_time(event: &CorrelationEvent) -> u64 {
        match event {
            CorrelationEvent::Etw(etw) => etw.capture_time_us,
            CorrelationEvent::Packet(packet) => packet.capture_time_us,
        }
    }

    fn is_etw(event: &CorrelationEvent) -> bool {
        matches!(event, CorrelationEvent::Etw(_))
    }

    #[test]
    fn test_sort_priority_and_stable_order() {
        let mut buffer = ReorderBuffer::new(0, 10);
        assert!(buffer.push(packet_with(50, 10)).is_ok());
        // Packet с timestamp 100 поступил раньше ETW,
        // но при одинаковом timestamp ETW идёт перед Packet
        assert!(buffer.push(packet_with(100, 20)).is_ok());
        assert!(buffer.push(etw_with(100, 777)).is_ok());

        let ready = buffer.drain_ready(200);
        assert_eq!(ready.len(), 3);
        assert_eq!(event_time(&ready[0]), 50);
        assert!(is_etw(&ready[1]));
        assert_eq!(event_time(&ready[1]), 100);
        assert!(!is_etw(&ready[2]));
        assert_eq!(event_time(&ready[2]), 100);

        // Стабильность порядка при одинаковом timestamp и типе
        let mut stable = ReorderBuffer::new(0, 10);
        assert!(stable.push(etw_with(100, 1111)).is_ok());
        assert!(stable.push(etw_with(100, 2222)).is_ok());
        let ready = stable.drain_ready(200);
        assert_eq!(ready.len(), 2);
        match &ready[0] {
            CorrelationEvent::Etw(etw) => assert_eq!(etw.pid, 1111),
            other => panic!("ожидалось ETW, получено {other:?}"),
        }
        match &ready[1] {
            CorrelationEvent::Etw(etw) => assert_eq!(etw.pid, 2222),
            other => panic!("ожидалось ETW, получено {other:?}"),
        }
    }

    #[test]
    fn test_drain_at_delay_boundary() {
        let mut buffer = ReorderBuffer::new(50, 10);
        assert!(buffer.push(packet_with(100, 10)).is_ok());
        assert!(buffer.push(packet_with(200, 20)).is_ok());

        // now - delay = 150: доступно только событие с timestamp 100
        let ready = buffer.drain_ready(150);
        assert_eq!(ready.len(), 1);
        assert_eq!(event_time(&ready[0]), 100);

        // now - delay = 200: событие ровно на границе задержки выдаётся
        let ready = buffer.drain_ready(250);
        assert_eq!(ready.len(), 1);
        assert_eq!(event_time(&ready[0]), 200);

        // Защита вычитания от переполнения: now < delay
        let mut buffer = ReorderBuffer::new(50, 10);
        assert!(buffer.push(packet_with(10, 10)).is_ok());
        assert!(buffer.drain_ready(10).is_empty());
    }

    #[test]
    fn test_late_event_rejected() {
        let mut buffer = ReorderBuffer::new(50, 10);
        // Пустой буфер: событие принимается
        assert!(buffer.push(packet_with(100, 10)).is_ok());

        // Выдача двигает границу обработанного времени до 150
        let ready = buffer.drain_ready(200);
        assert_eq!(ready.len(), 1);

        // Буфер пуст, но событие не больше границы отклоняется
        assert_eq!(
            buffer.push(packet_with(120, 10)),
            Err(ReorderError::LateEvent)
        );
        assert_eq!(
            buffer.push(packet_with(150, 10)),
            Err(ReorderError::LateEvent)
        );

        // Событие позже границы принимается
        assert!(buffer.push(packet_with(160, 10)).is_ok());
    }

    #[test]
    fn test_buffer_full_keeps_events() {
        let mut buffer = ReorderBuffer::new(0, 2);
        assert!(buffer.push(packet_with(10, 10)).is_ok());
        assert!(buffer.push(etw_with(20, 1111)).is_ok());

        // Переполнение: новое событие отклоняется
        assert_eq!(
            buffer.push(packet_with(30, 30)),
            Err(ReorderError::BufferFull)
        );

        // Ранее принятые события сохранены и выдаются в порядке
        let ready = buffer.drain_ready(100);
        assert_eq!(ready.len(), 2);
        assert_eq!(event_time(&ready[0]), 10);
        assert_eq!(event_time(&ready[1]), 20);
    }

    #[test]
    fn test_drain_all_order() {
        let mut buffer = ReorderBuffer::new(1_000, 10);
        assert!(buffer.push(packet_with(300, 30)).is_ok());
        assert!(buffer.push(etw_with(100, 1111)).is_ok());
        assert!(buffer.push(packet_with(100, 10)).is_ok());

        // Ничего не готово к выдаче: now - delay = 0
        assert!(buffer.drain_ready(200).is_empty());

        let all = buffer.drain_all();
        assert_eq!(all.len(), 3);
        assert_eq!(event_time(&all[0]), 100);
        // При одинаковом timestamp ETW идёт перед Packet
        assert!(is_etw(&all[0]));
        assert_eq!(event_time(&all[1]), 100);
        assert!(!is_etw(&all[1]));
        assert_eq!(event_time(&all[2]), 300);
    }

    #[test]
    fn test_zero_timestamp() {
        let mut buffer = ReorderBuffer::new(50, 10);
        // Граница не установлена: событие с timestamp=0 принимается
        assert!(buffer.push(etw_with(0, 1111)).is_ok());

        // До истечения задержки событие не выдаётся, граница не меняется
        assert!(buffer.drain_ready(10).is_empty());
        assert!(buffer.drain_ready(49).is_empty());

        // На границе задержки событие с timestamp=0 выдаётся
        let ready = buffer.drain_ready(50);
        assert_eq!(ready.len(), 1);
        assert_eq!(event_time(&ready[0]), 0);

        // Граница установлена: события с timestamp=0 отклоняются
        assert_eq!(buffer.push(etw_with(0, 2222)), Err(ReorderError::LateEvent));
    }

    #[test]
    fn test_boundary_monotonic() {
        let mut buffer = ReorderBuffer::new(50, 10);
        // Пустой буфер: граница всё равно устанавливается до cutoff = 50
        assert!(buffer.drain_ready(100).is_empty());

        // Событие не больше границы 50 отклоняется
        assert_eq!(
            buffer.push(packet_with(50, 10)),
            Err(ReorderError::LateEvent)
        );

        // Уменьшение now_us не уменьшает границу до cutoff = 10
        assert!(buffer.drain_ready(60).is_empty());
        assert_eq!(
            buffer.push(packet_with(49, 10)),
            Err(ReorderError::LateEvent)
        );

        // Событие позже границы принимается
        assert!(buffer.push(packet_with(60, 10)).is_ok());
    }
}
