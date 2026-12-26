use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::capture::{CaptureStats, capture_stoppable};
use crate::correlation::CorrelationEvent;
use crate::etw::{EtwCallback, probe_stoppable};
use crate::monitor_pipeline::{MonitorPipeline, PipelineSnapshot};
use crate::network::{EtwEvent, PacketEvent};
use crate::processes::get_processes;
use crate::reorder::ReorderError;
use crate::target_pids::TargetPidTracker;

/// Размер очереди событий между сборщиками и обработчиком
const QUEUE_CAPACITY: usize = 100_000;

/// Задержка переупорядочивания MonitorPipeline (3 секунды)
const PIPELINE_DELAY_US: u64 = 3_000_000;

/// Лимит потоков MonitorPipeline
const MAX_FLOWS: usize = 16_384;

/// Период обновления целевых PID и вывода статистики
const TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Интервал опроса очереди в главном цикле
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Максимум событий, вычитываемых из очереди за одну итерацию
/// главного цикла: не даёт циклу голодать при плотном трафике
const DRAIN_BATCH_LIMIT: usize = 10_000;

/// Итог непрерывного мониторинга
pub struct LiveMonitorResult {
    pub snapshot: PipelineSnapshot,
    pub dropped_etw: u64,
    pub dropped_packets: u64,
    pub capture_stats: Option<CaptureStats>,
    pub etw_error: Option<String>,
    pub capture_error: Option<String>,
}

/// Текущее время Unix в микросекундах — общая шкала
/// для событий ETW, пакетов Npcap и обновлений целевых PID
fn unix_now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_micros() as u64)
        .unwrap_or(0)
}

/// Забирает не более limit событий из очереди без блокирования,
/// считает поздние события отдельно для ETW и Npcap
/// и возвращает число вычитанных событий
fn drain_queue(
    receiver: &Receiver<CorrelationEvent>,
    pipeline: &mut MonitorPipeline,
    limit: usize,
    late_etw: &AtomicU64,
    late_packets: &AtomicU64,
) -> usize {
    let mut drained = 0;
    for _ in 0..limit {
        match receiver.try_recv() {
            Ok(event) => {
                let is_etw = matches!(event, CorrelationEvent::Etw(_));
                if let Err(ReorderError::LateEvent) = pipeline.push(event) {
                    if is_etw {
                        late_etw.fetch_add(1, Ordering::Relaxed);
                    } else {
                        late_packets.fetch_add(1, Ordering::Relaxed);
                    }
                }
                drained += 1;
            }
            Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
        }
    }
    drained
}

/// Непрерывный мониторинг: параллельные сборщики ETW и Npcap
/// пишут события в очередь через неблокирующий try_send,
/// главный поток обрабатывает их через MonitorPipeline,
/// обновляет целевые PID и выводит статистику каждую секунду.
/// Мониторинг продолжается при отсутствии целевого процесса
/// и завершается по истечении длительности или сигналу остановки.
pub fn run_live_monitor(
    local_ip: Ipv4Addr,
    exe: &str,
    duration: Option<Duration>,
) -> Result<LiveMonitorResult, String> {
    // Снимок целевых PID до запуска коллекторов:
    // начальный набор известен с первой секунды мониторинга
    let mut tracker = TargetPidTracker::new(exe);
    let initial_processes =
        get_processes().map_err(|error| format!("Process enumeration error: {error}"))?;
    let (added, removed) = tracker.update(&initial_processes);
    if !added.is_empty() || !removed.is_empty() {
        println!("target pids: added={added:?} removed={removed:?}");
    }

    let stop = Arc::new(AtomicBool::new(false));
    let dropped_etw = Arc::new(AtomicU64::new(0));
    let dropped_packets = Arc::new(AtomicU64::new(0));
    let late_etw = Arc::new(AtomicU64::new(0));
    let late_packets = Arc::new(AtomicU64::new(0));
    let max_etw_delay_us = Arc::new(AtomicU64::new(0));
    let max_packet_delay_us = Arc::new(AtomicU64::new(0));
    let (sender, receiver) = mpsc::sync_channel::<CorrelationEvent>(QUEUE_CAPACITY);

    // Сборщик ETW: события через неблокирующий try_send,
    // потери считаются отдельно от Npcap
    let etw_sender = sender.clone();
    let etw_dropped = Arc::clone(&dropped_etw);
    let etw_max_delay = Arc::clone(&max_etw_delay_us);
    let etw_stop = Arc::clone(&stop);
    let etw_task = thread::spawn(move || -> Result<(), String> {
        let callback: EtwCallback = Arc::new(move |event: EtwEvent| {
            // Максимальная задержка поступления события относительно
            // его временной метки, без логирования каждого события
            etw_max_delay.fetch_max(
                unix_now_us().saturating_sub(event.capture_time_us),
                Ordering::Relaxed,
            );
            if etw_sender.try_send(CorrelationEvent::Etw(event)).is_err() {
                etw_dropped.fetch_add(1, Ordering::Relaxed);
            }
        });

        probe_stoppable(Some(local_ip), None, etw_stop, Some(callback))
            .map_err(|error| format!("ETW error: {error}"))
    });

    // Сборщик Npcap: события через неблокирующий try_send,
    // потери считаются отдельно от ETW
    let pcap_sender = sender.clone();
    let pcap_dropped = Arc::clone(&dropped_packets);
    let pcap_max_delay = Arc::clone(&max_packet_delay_us);
    let pcap_stop = Arc::clone(&stop);
    let pcap_task = thread::spawn(move || -> Result<CaptureStats, String> {
        capture_stoppable(local_ip, None, pcap_stop, move |event: PacketEvent| {
            // Максимальная задержка поступления пакета относительно
            // его временной метки, без логирования каждого события
            pcap_max_delay.fetch_max(
                unix_now_us().saturating_sub(event.capture_time_us),
                Ordering::Relaxed,
            );
            if pcap_sender
                .try_send(CorrelationEvent::Packet(event))
                .is_err()
            {
                pcap_dropped.fetch_add(1, Ordering::Relaxed);
            }
        })
        .map_err(|error| format!("Npcap error: {error}"))
    });

    // Главный поток не отправляет события
    drop(sender);

    let mut pipeline = MonitorPipeline::new(
        tracker.pids().clone(),
        MAX_FLOWS,
        PIPELINE_DELAY_US,
        QUEUE_CAPACITY,
    );

    let start = Instant::now();
    let mut last_tick = Instant::now();
    let mut etw_error: Option<String> = None;
    let mut capture_error: Option<String> = None;
    let mut capture_stats: Option<CaptureStats> = None;
    let mut process_refresh_error = false;
    let mut pid_update_rejected = false;
    let mut late_pid_updates: u64 = 0;
    let mut collector_early_exit = false;

    // Основной цикл: длительность, состояние рабочих потоков,
    // обработка очереди и ежесекундный тик
    while !stop.load(Ordering::Relaxed) {
        if duration.is_some_and(|limit| start.elapsed() >= limit) {
            break;
        }

        // Преждевременное завершение сборщика: остановить мониторинг,
        // результат считается неполным
        if etw_task.is_finished() || pcap_task.is_finished() {
            collector_early_exit = true;
            stop.store(true, Ordering::Relaxed);
            break;
        }

        // Ограниченная партия: не даёт циклу голодать при плотном трафике
        let drained = drain_queue(
            &receiver,
            &mut pipeline,
            DRAIN_BATCH_LIMIT,
            &late_etw,
            &late_packets,
        );
        let queue_may_hold_events = drained >= DRAIN_BATCH_LIMIT;

        // Watermark продвигается только при пустой очереди: после
        // ограниченной партии в очереди могут оставаться необработанные
        // события, и продвижение границы пометило бы их поздними
        if !queue_may_hold_events {
            pipeline.advance_time(unix_now_us());
        }

        if last_tick.elapsed() >= TICK_INTERVAL {
            last_tick = Instant::now();
            let now_us = unix_now_us();

            // Обновление целевых PID; отсутствие целевого
            // процесса не прерывает мониторинг
            match get_processes() {
                Ok(processes) => {
                    let (added, removed) = tracker.update(&processes);

                    if !added.is_empty() || !removed.is_empty() {
                        println!("target pids: added={added:?} removed={removed:?}");
                        match pipeline.push_target_pids(now_us, tracker.pids().clone()) {
                            Ok(()) => {}
                            Err(ReorderError::LateEvent) => {
                                late_pid_updates += 1;
                                pid_update_rejected = true;
                            }
                            Err(ReorderError::BufferFull) => {
                                pid_update_rejected = true;
                            }
                        }
                    }
                }
                Err(error) => {
                    eprintln!("process list error: {error}");
                    process_refresh_error = true;
                }
            }

            let mut snapshot = pipeline.snapshot();

            // Потери очереди и неполные обновления PID отражаются
            // в промежуточном снимке: кандидаты скрываются,
            // пока данные неполны
            if dropped_etw.load(Ordering::Relaxed) > 0
                || dropped_packets.load(Ordering::Relaxed) > 0
                || process_refresh_error
                || pid_update_rejected
            {
                snapshot.monitor.complete = false;
                snapshot.monitor.tcp_candidates.clear();
                snapshot.monitor.udp_candidates.clear();
            }

            let monitor = &snapshot.monitor;

            let mut pids: Vec<u32> = tracker.pids().iter().copied().collect();
            pids.sort_unstable();

            println!(
                "monitor: flows={} tcp_candidates={} udp_candidates={} packets={} etw={} target_in={} target_out={} dropped_etw={} dropped_packets={} pids={pids:?}",
                monitor.flows.len(),
                monitor.tcp_candidates.len(),
                monitor.udp_candidates.len(),
                monitor.total_packets,
                monitor.etw_events,
                monitor.target_inbound_packets,
                monitor.target_outbound_packets,
                dropped_etw.load(Ordering::Relaxed),
                dropped_packets.load(Ordering::Relaxed),
            );
        }

        // Без лишнего ожидания при непустой очереди:
        // следующая партия обрабатывается сразу
        if !queue_may_hold_events {
            thread::sleep(POLL_INTERVAL);
        }
    }

    stop.store(true, Ordering::Relaxed);

    // Join обоих потоков и разбор результатов
    match etw_task.join() {
        Ok(result) => {
            if let Err(error) = result {
                etw_error = Some(error);
            }
        }
        Err(_) => etw_error = Some("ETW worker panicked".to_string()),
    }

    match pcap_task.join() {
        Ok(result) => match result {
            Ok(stats) => capture_stats = Some(stats),
            Err(error) => capture_error = Some(error),
        },
        Err(_) => capture_error = Some("Npcap worker panicked".to_string()),
    }

    // Обработка остатка очереди и итоговый снимок
    drain_queue(
        &receiver,
        &mut pipeline,
        QUEUE_CAPACITY,
        &late_etw,
        &late_packets,
    );

    let mut snapshot = pipeline.finish(unix_now_us());

    // Потери событий, ошибки сборщиков и неполные обновления PID
    // делают результат неполным: кандидаты не выдаются как достоверные
    let dropped_etw = dropped_etw.load(Ordering::Relaxed);
    let dropped_packets = dropped_packets.load(Ordering::Relaxed);
    let late_etw = late_etw.load(Ordering::Relaxed);
    let late_packets = late_packets.load(Ordering::Relaxed);
    let max_etw_delay_us = max_etw_delay_us.load(Ordering::Relaxed);
    let max_packet_delay_us = max_packet_delay_us.load(Ordering::Relaxed);

    if dropped_etw > 0
        || dropped_packets > 0
        || etw_error.is_some()
        || capture_error.is_some()
        || process_refresh_error
        || pid_update_rejected
        || collector_early_exit
    {
        snapshot.monitor.complete = false;
        snapshot.monitor.tcp_candidates.clear();
        snapshot.monitor.udp_candidates.clear();
    }

    println!(
        "final: complete={} flows={} tcp_candidates={} udp_candidates={} packets={} etw={} known_pid={} unknown_pid={} dropped_etw={} dropped_packets={} late_events={} late_etw={} late_packets={} late_pid_updates={} buffer_full_events={} flow_limit_rejections={} tcp_limit_rejections={} udp_limit_rejections={} watermark_us={:?} max_etw_delay_us={} max_packet_delay_us={} etw_error={} capture_error={}",
        snapshot.monitor.complete,
        snapshot.monitor.flows.len(),
        snapshot.monitor.tcp_candidates.len(),
        snapshot.monitor.udp_candidates.len(),
        snapshot.monitor.total_packets,
        snapshot.monitor.etw_events,
        snapshot.monitor.known_pid_packets,
        snapshot.monitor.unknown_pid_packets,
        dropped_etw,
        dropped_packets,
        snapshot.late_events,
        late_etw,
        late_packets,
        late_pid_updates,
        snapshot.buffer_full_events,
        snapshot.monitor.flow_limit_rejections,
        snapshot.monitor.tcp_limit_rejections,
        snapshot.monitor.udp_limit_rejections,
        snapshot.watermark_us,
        max_etw_delay_us,
        max_packet_delay_us,
        etw_error.as_deref().unwrap_or("-"),
        capture_error.as_deref().unwrap_or("-"),
    );
    println!("system-level losses: unknown (ETW/Npcap internal buffers are not measured)");

    Ok(LiveMonitorResult {
        snapshot,
        dropped_etw,
        dropped_packets,
        capture_stats,
        etw_error,
        capture_error,
    })
}
