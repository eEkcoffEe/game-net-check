use std::collections::{BTreeMap, HashSet};

use crate::correlation::CorrelationEvent;
use crate::monitor_core::{MonitorCore, MonitorSnapshot};
use crate::reorder::{ReorderBuffer, ReorderError};

const MAX_PENDING_PID_UPDATES: usize = 64;

/// Локальные приоритеты обработки: обновление целевых PID
/// выполняется раньше событий с той же временной меткой.
const UPDATE_PRIORITY: u8 = 0;
const ETW_PRIORITY: u8 = 1;
const PACKET_PRIORITY: u8 = 2;

/// Элемент отложенной обработки: обновление целевых PID
/// или событие переупорядоченного буфера.
enum PipelineItem {
    Update(HashSet<u32>),
    Event(CorrelationEvent),
}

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
    pending_updates: BTreeMap<(u64, u64), HashSet<u32>>,
    update_sequence: u64,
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
            pending_updates: BTreeMap::new(),
            update_sequence: 0,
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

    /// Отложенно обновляет целевые PID для последующей
    /// хронологически упорядоченной обработки.
    pub fn push_target_pids(
        &mut self,
        timestamp: u64,
        target_pids: HashSet<u32>,
    ) -> Result<(), ReorderError> {
        if self
            .buffer
            .watermark_us()
            .is_some_and(|watermark| timestamp <= watermark)
        {
            self.late_events += 1;
            return Err(ReorderError::LateEvent);
        }

        if self.pending_updates.len() >= MAX_PENDING_PID_UPDATES {
            self.buffer_full_events += 1;
            return Err(ReorderError::BufferFull);
        }

        self.pending_updates
            .insert((timestamp, self.update_sequence), target_pids);
        self.update_sequence += 1;

        Ok(())
    }

    /// Забирает обновления целевых PID с временной меткой
    /// не позже безопасной временной границы.
    fn take_updates_upto(&mut self, watermark_us: u64) -> Vec<(u64, HashSet<u32>)> {
        let mut updates = Vec::new();

        while let Some((&(time_us, _), _)) = self.pending_updates.iter().next() {
            if time_us > watermark_us {
                break;
            }

            if let Some((_, target_pids)) = self.pending_updates.pop_first() {
                updates.push((time_us, target_pids));
            }
        }

        updates
    }

    /// Временная метка события переупорядоченного буфера.
    fn event_time_us(event: &CorrelationEvent) -> u64 {
        match event {
            CorrelationEvent::Etw(etw) => etw.capture_time_us,
            CorrelationEvent::Packet(packet) => packet.capture_time_us,
        }
    }

    /// Обрабатывает обновления целевых PID и события,
    /// для которых истекла задержка, в хронологическом порядке.
    pub fn advance_time(&mut self, now_us: u64) -> usize {
        let ready = self.buffer.drain_ready(now_us);
        let count = ready.len();

        let Some(watermark) = self.buffer.watermark_us() else {
            return count;
        };

        // Сначала обрабатываются все готовые события и обновления
        // целевых PID до безопасной временной границы: только после
        // этого очистка привязана к безопасной временной границе,
        // а не к now_us — записи, которые ещё могут получить
        // поздние события, не удаляются.
        let mut items: Vec<(u64, u8, PipelineItem)> = Vec::new();

        for (time_us, target_pids) in self.take_updates_upto(watermark) {
            items.push((time_us, UPDATE_PRIORITY, PipelineItem::Update(target_pids)));
        }

        for event in ready {
            let time_us = Self::event_time_us(&event);
            let priority = match event {
                CorrelationEvent::Etw(_) => ETW_PRIORITY,
                CorrelationEvent::Packet(_) => PACKET_PRIORITY,
            };
            items.push((time_us, priority, PipelineItem::Event(event)));
        }

        items.sort_by_key(|(time_us, priority, _)| (*time_us, *priority));

        for (_, _, item) in items {
            match item {
                PipelineItem::Update(target_pids) => self.core.update_target_pids(target_pids),
                PipelineItem::Event(event) => self.core.process_event(event),
            }
        }

        self.core.advance_time(watermark);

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

    /// Возвращает ссылку на DNS-кэш для отображения доменов
    pub fn dns_display_cache(&self) -> &crate::dns_display_cache::DnsDisplayCache {
        self.core.dns_display_cache()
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

        let mut items: Vec<(u64, u8, PipelineItem)> = Vec::new();

        for ((time_us, _), target_pids) in self.pending_updates {
            final_us = final_us.max(time_us);
            items.push((time_us, UPDATE_PRIORITY, PipelineItem::Update(target_pids)));
        }

        for event in self.buffer.drain_all() {
            let time_us = Self::event_time_us(&event);
            let priority = match event {
                CorrelationEvent::Etw(_) => ETW_PRIORITY,
                CorrelationEvent::Packet(_) => PACKET_PRIORITY,
            };

            final_us = final_us.max(time_us);
            items.push((time_us, priority, PipelineItem::Event(event)));
        }

        items.sort_by_key(|(time_us, priority, _)| (*time_us, *priority));

        for (_, _, item) in items {
            match item {
                PipelineItem::Update(target_pids) => self.core.update_target_pids(target_pids),
                PipelineItem::Event(event) => self.core.process_event(event),
            }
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
mod tests;
