use std::collections::HashSet;

use crate::correlation::CorrelationEvent;
use crate::monitor_core::{MonitorCore, MonitorSnapshot};
use crate::reorder::{ReorderBuffer, ReorderError};

pub struct PipelineSnapshot {
    pub monitor: MonitorSnapshot,
    pub watermark_us: Option<u64>,
    pub late_events: u64,
    pub buffer_full_events: u64,
}

/// Принимает события в произвольном порядке и передаёт
/// их ядру мониторинга после переупорядочивания.
pub struct MonitorPipeline {
    core: MonitorCore,
    buffer: ReorderBuffer,
    late_events: u64,
    buffer_full_events: u64,
}

impl MonitorPipeline {
    pub fn new(
        target_pids: HashSet<u32>,
        max_flows: usize,
        delay_us: u64,
        max_events: usize,
    ) -> Self {
        Self {
            core: MonitorCore::new(target_pids, max_flows),
            buffer: ReorderBuffer::new(delay_us, max_events),
            late_events: 0,
            buffer_full_events: 0,
        }
    }

    /// Принимает событие без немедленной обработки.
    pub fn push(&mut self, event: CorrelationEvent) -> Result<(), ReorderError> {
        let result = self.buffer.push(event);

        match &result {
            Ok(()) => {}
            Err(ReorderError::LateEvent) => {
                self.late_events += 1;
            }
            Err(ReorderError::BufferFull) => {
                self.buffer_full_events += 1;
            }
        }

        result
    }

    /// Обрабатывает события, для которых истекла задержка.
    pub fn advance_time(&mut self, now_us: u64) -> usize {
        let ready = self.buffer.drain_ready(now_us);
        let count = ready.len();

        // Сначала обрабатываются все готовые события: только после
        // этого очистка привязана к безопасной временной границе,
        // а не к now_us — записи, которые ещё могут получить
        // поздние события, не удаляются.
        for event in ready {
            self.core.process_event(event);
        }

        if let Some(watermark) = self.buffer.watermark_us() {
            self.core.advance_time(watermark);
        }

        count
    }

    /// Возвращает статистику по безопасной временной границе.
    pub fn snapshot(&self) -> PipelineSnapshot {
        Self::build_snapshot(
            &self.core,
            self.buffer.watermark_us(),
            self.late_events,
            self.buffer_full_events,
        )
    }

    /// Завершает мониторинг после остановки сборщиков,
    /// обрабатывая все оставшиеся события.
    ///
    /// now_us — время завершения захвата в той же
    /// системе времени, что и временные метки событий.
    pub fn finish(mut self, now_us: u64) -> PipelineSnapshot {
        let mut final_us = self
            .buffer
            .watermark_us()
            .map_or(now_us, |watermark| watermark.max(now_us));

        for event in self.buffer.drain_all() {
            let time_us = match &event {
                CorrelationEvent::Etw(etw) => etw.capture_time_us,
                CorrelationEvent::Packet(packet) => packet.capture_time_us,
            };

            final_us = final_us.max(time_us);
            self.core.process_event(event);
        }

        // После завершения сборщиков поздние события невозможны,
        // поэтому устаревшие записи удаляются по итоговой границе.
        self.core.advance_time(final_us);

        Self::build_snapshot(
            &self.core,
            Some(final_us),
            self.late_events,
            self.buffer_full_events,
        )
    }

    fn build_snapshot(
        core: &MonitorCore,
        watermark_us: Option<u64>,
        late_events: u64,
        buffer_full_events: u64,
    ) -> PipelineSnapshot {
        let mut monitor = core.snapshot(watermark_us.unwrap_or(0));

        if late_events > 0 || buffer_full_events > 0 {
            monitor.complete = false;
            monitor.tcp_candidates.clear();
            monitor.udp_candidates.clear();
        }

        PipelineSnapshot {
            monitor,
            watermark_us,
            late_events,
            buffer_full_events,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{Direction, EtwEvent, EtwEventKind, FlowKey, PacketEvent, Protocol};
    use std::net::Ipv4Addr;

    fn key() -> FlowKey {
        FlowKey {
            protocol: Protocol::Tcp,
            local_ip: Ipv4Addr::new(192, 168, 1, 100),
            local_port: 10000,
            remote_ip: Ipv4Addr::new(203, 0, 113, 10),
            remote_port: 443,
        }
    }

    fn etw(time: u64) -> CorrelationEvent {
        CorrelationEvent::Etw(EtwEvent {
            flow_key: key(),
            pid: 1111,
            kind: EtwEventKind::Connect,
            size: 0,
            capture_time_us: time,
        })
    }

    fn packet(time: u64, direction: Direction, flags: Option<u8>) -> CorrelationEvent {
        CorrelationEvent::Packet(PacketEvent::new(key(), direction, time, 100, 60, flags))
    }

    #[test]
    fn test_pipeline_reorders_events() {
        let mut pipeline = MonitorPipeline::new(HashSet::from([1111]), 10, 50, 10);

        // Пакет поступает раньше ETW с тем же timestamp.
        pipeline
            .push(packet(100, Direction::Outbound, None))
            .unwrap();
        pipeline.push(etw(100)).unwrap();

        // Этот пакет действительно предшествует Connect.
        pipeline
            .push(packet(99, Direction::Outbound, None))
            .unwrap();

        let initial = pipeline.snapshot();
        assert_eq!(initial.watermark_us, None);
        assert_eq!(initial.monitor.total_packets, 0);

        // Граница 99: обрабатывается только ранний пакет.
        assert_eq!(pipeline.advance_time(149), 1);

        let early = pipeline.snapshot();
        assert_eq!(early.watermark_us, Some(99));
        assert_eq!(early.monitor.unknown_pid_packets, 1);

        // Граница 100: сначала ETW, затем Packet.
        assert_eq!(pipeline.advance_time(150), 2);

        let snapshot = pipeline.snapshot();

        assert_eq!(snapshot.watermark_us, Some(100));
        assert_eq!(snapshot.monitor.etw_events, 1);
        assert_eq!(snapshot.monitor.total_packets, 2);
        assert_eq!(snapshot.monitor.known_pid_packets, 1);
        assert_eq!(snapshot.monitor.unknown_pid_packets, 1);
        assert_eq!(snapshot.monitor.target_outbound_packets, 1);
        assert_eq!(snapshot.monitor.flows.len(), 1);
        assert!(snapshot.monitor.complete);
    }

    #[test]
    fn test_pipeline_tcp_wait_uses_watermark() {
        let mut pipeline = MonitorPipeline::new(HashSet::from([1111]), 10, 500_000, 10);

        pipeline.push(etw(1_000_000)).unwrap();

        pipeline
            .push(packet(1_000_000, Direction::Outbound, Some(0x02)))
            .unwrap();

        pipeline
            .push(packet(2_000_000, Direction::Outbound, Some(0x02)))
            .unwrap();

        assert_eq!(pipeline.advance_time(6_000_000), 3);

        // Реальное время — 6 секунд, но безопасная
        // граница — 5,5 секунды. Кандидата ещё нет.
        let before = pipeline.snapshot();
        assert_eq!(before.watermark_us, Some(5_500_000));
        assert!(before.monitor.tcp_candidates.is_empty());

        // Безопасная граница достигла порога ожидания.
        assert_eq!(pipeline.advance_time(6_500_000), 0);

        let after = pipeline.snapshot();
        assert_eq!(after.watermark_us, Some(6_000_000));
        assert_eq!(after.monitor.tcp_candidates.len(), 1);

        // Временная граница не должна уменьшаться.
        pipeline.advance_time(6_100_000);

        let stable = pipeline.snapshot();
        assert_eq!(stable.watermark_us, Some(6_000_000));
        assert_eq!(stable.monitor.tcp_candidates.len(), 1);
    }

    #[test]
    fn test_pipeline_late_event_suppresses_candidates() {
        let mut pipeline = MonitorPipeline::new(HashSet::from([1111]), 10, 500_000, 10);

        pipeline.push(etw(1_000_000)).unwrap();

        pipeline
            .push(packet(1_000_000, Direction::Outbound, Some(0x02)))
            .unwrap();

        pipeline
            .push(packet(2_000_000, Direction::Outbound, Some(0x02)))
            .unwrap();

        pipeline.advance_time(6_500_000);

        let before = pipeline.snapshot();
        assert!(before.monitor.complete);
        assert_eq!(before.monitor.tcp_candidates.len(), 1);

        // Запоздавший ответ на уже обработанной границе.
        assert_eq!(
            pipeline.push(packet(6_000_000, Direction::Inbound, Some(0x12),)),
            Err(ReorderError::LateEvent)
        );

        let after = pipeline.snapshot();

        assert_eq!(after.late_events, 1);
        assert_eq!(after.buffer_full_events, 0);
        assert!(!after.monitor.complete);
        assert!(after.monitor.tcp_candidates.is_empty());
        assert!(after.monitor.udp_candidates.is_empty());
        assert_eq!(after.monitor.total_packets, 2);

        // Последующие успешные события не отменяют потерю.
        pipeline
            .push(packet(7_000_000, Direction::Outbound, None))
            .unwrap();

        pipeline.advance_time(7_500_000);

        let final_snapshot = pipeline.snapshot();
        assert!(!final_snapshot.monitor.complete);
        assert_eq!(final_snapshot.late_events, 1);
        assert_eq!(final_snapshot.monitor.total_packets, 3);
    }

    #[test]
    fn test_pipeline_buffer_full_preserves_events() {
        let mut pipeline = MonitorPipeline::new(HashSet::from([1111]), 10, 50, 2);

        pipeline
            .push(packet(100, Direction::Outbound, None))
            .unwrap();
        pipeline.push(etw(100)).unwrap();

        assert_eq!(
            pipeline.push(packet(200, Direction::Inbound, None)),
            Err(ReorderError::BufferFull)
        );

        let before = pipeline.snapshot();
        assert_eq!(before.buffer_full_events, 1);
        assert!(!before.monitor.complete);

        // Оба ранее принятых события должны сохраниться.
        assert_eq!(pipeline.advance_time(150), 2);

        let after = pipeline.snapshot();
        assert_eq!(after.monitor.etw_events, 1);
        assert_eq!(after.monitor.total_packets, 1);
        assert_eq!(after.monitor.known_pid_packets, 1);
        assert_eq!(after.buffer_full_events, 1);
        assert_eq!(after.late_events, 0);
        assert!(!after.monitor.complete);

        // После освобождения буфера новые события принимаются.
        pipeline
            .push(packet(200, Direction::Inbound, None))
            .unwrap();
        assert_eq!(pipeline.advance_time(250), 1);

        let final_snapshot = pipeline.snapshot();
        assert_eq!(final_snapshot.monitor.total_packets, 2);
        assert_eq!(final_snapshot.monitor.known_pid_packets, 2);
        assert_eq!(final_snapshot.buffer_full_events, 1);
        assert!(!final_snapshot.monitor.complete);
    }

    #[test]
    fn test_pipeline_finish_drains_remaining_events() {
        let mut pipeline = MonitorPipeline::new(HashSet::from([1111]), 10, 1000, 10);

        pipeline
            .push(packet(300, Direction::Inbound, None))
            .unwrap();
        pipeline
            .push(packet(100, Direction::Outbound, None))
            .unwrap();
        pipeline.push(etw(100)).unwrap();

        // Задержка ещё не истекла.
        assert_eq!(pipeline.advance_time(200), 0);
        assert_eq!(pipeline.snapshot().monitor.total_packets, 0);

        // При завершении обрабатываются все принятые события.
        let snapshot = pipeline.finish(400);

        assert_eq!(snapshot.watermark_us, Some(400));
        assert_eq!(snapshot.monitor.etw_events, 1);
        assert_eq!(snapshot.monitor.total_packets, 2);
        assert_eq!(snapshot.monitor.known_pid_packets, 2);
        assert_eq!(snapshot.monitor.unknown_pid_packets, 0);
        assert_eq!(snapshot.monitor.target_outbound_packets, 1);
        assert_eq!(snapshot.monitor.target_inbound_packets, 1);
        assert_eq!(snapshot.monitor.flows.len(), 1);
        assert_eq!(snapshot.late_events, 0);
        assert_eq!(snapshot.buffer_full_events, 0);
        assert!(snapshot.monitor.complete);
    }

    #[test]
    fn test_pipeline_prune_uses_watermark_not_now() {
        let mut pipeline = MonitorPipeline::new(HashSet::from([1111]), 10, 500_000, 10);

        pipeline.push(etw(400_000)).unwrap();
        pipeline
            .push(packet(400_000, Direction::Outbound, None))
            .unwrap();

        assert_eq!(pipeline.advance_time(120_400_000), 2);

        // Очистка по границе 119_900_000: активность 400_000 ещё не
        // старше TTL. По now_us = 120_400_000 поток был бы удалён.
        let snapshot = pipeline.snapshot();
        assert_eq!(snapshot.watermark_us, Some(119_900_000));
        assert_eq!(snapshot.monitor.flows.len(), 1);

        // Граница 125_000_000: интервал 5_600_000 мкс истёк,
        // очистка выполняется даже без новых событий.
        assert_eq!(pipeline.advance_time(125_500_000), 0);

        let after = pipeline.snapshot();
        assert_eq!(after.watermark_us, Some(125_000_000));
        assert!(after.monitor.flows.is_empty());
    }

    #[test]
    fn test_pipeline_finish_prunes_stale_records() {
        let mut pipeline = MonitorPipeline::new(HashSet::from([1111]), 10, 500_000, 10);

        pipeline.push(etw(1_500_000)).unwrap();
        pipeline
            .push(packet(1_500_000, Direction::Outbound, None))
            .unwrap();

        assert_eq!(pipeline.advance_time(2_000_000), 2);
        assert_eq!(pipeline.snapshot().monitor.flows.len(), 1);

        // После завершения поздние события невозможны,
        // поэтому очистка по итоговой границе удаляет записи.
        let snapshot = pipeline.finish(130_000_000);

        assert_eq!(snapshot.watermark_us, Some(130_000_000));
        assert!(snapshot.monitor.flows.is_empty());
        assert!(snapshot.monitor.complete);
    }

    #[test]
    fn test_pipeline_prune_keeps_owner_for_packet_at_119s() {
        let mut pipeline = MonitorPipeline::new(HashSet::from([1111]), 10, 500_000, 10);

        // Первая секунда: ETW и пакет, владелец PID=1111.
        pipeline.push(etw(1_000_000)).unwrap();
        pipeline
            .push(packet(1_000_000, Direction::Outbound, None))
            .unwrap();

        // Граница 1_000_000 обрабатывает оба события:
        // пакет получает PID владельца.
        assert_eq!(pipeline.advance_time(1_500_000), 2);

        let after_first = pipeline.snapshot();
        assert_eq!(after_first.watermark_us, Some(1_000_000));
        assert_eq!(after_first.monitor.known_pid_packets, 1);
        assert_eq!(after_first.monitor.flows.len(), 1);
        assert_eq!(after_first.monitor.flows[0].pid, 1111);

        // Следующий пакет — на 119-й секунде.
        pipeline
            .push(packet(119_000_000, Direction::Outbound, None))
            .unwrap();

        // Водительская граница 130_000_000 выдаёт пакет:
        // возраст владельца на момент пакета 119_000_000 < TTL 120_000_000,
        // поэтому очистка сохраняет владельца и учитывает пакет.
        assert_eq!(pipeline.advance_time(130_500_000), 1);

        let snapshot = pipeline.snapshot();
        assert_eq!(snapshot.watermark_us, Some(130_000_000));
        assert_eq!(snapshot.monitor.known_pid_packets, 2);
        assert_eq!(snapshot.monitor.unknown_pid_packets, 0);
        assert_eq!(snapshot.monitor.flows.len(), 1);
        assert_eq!(snapshot.monitor.flows[0].pid, 1111);
        assert_eq!(snapshot.monitor.flows[0].outbound_packets, 2);
    }
}
