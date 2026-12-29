use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::capture::{CaptureStats, capture_stoppable};
use crate::correlation::CorrelationEvent;
use crate::dns_eventlog::{DnsCollectorStats, DnsCounts, DnsObservation, collect_stoppable};
use crate::dns_mapping::{DnsMapping, DnsStorage, LookupResult};
use crate::etw::{EtwCallback, probe_stoppable};
use crate::flow_stats::{FLOW_STATS_TTL_US, FlowStats};
use crate::monitor_pipeline::{MonitorPipeline, PipelineSnapshot};
use crate::network::{EtwEvent, FlowKey, PacketEvent};
use crate::processes::get_processes;
use crate::quic_tracker::QuicFlowDomain;
use crate::reorder::ReorderError;
use crate::target_pids::TargetPidTracker;
use crate::tcp_diagnostics::TcpCandidate;
use crate::udp_diagnostics::UdpCandidate;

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

/// Максимум DNS-событий, обрабатываемых за одну итерацию
const DNS_DRAIN_LIMIT: usize = 256;

/// Ёмкость DNS-очереди
const DNS_QUEUE_CAPACITY: usize = 1024;

/// Снимок статистики мониторинга, передаваемый callback каждую секунду
pub struct LiveMonitorSnapshot {
    pub flows: Vec<FlowStats>,
    pub domain_map: std::collections::HashMap<(u32, FlowKey), LookupResult>,
    pub target_pids: Vec<u32>,
    pub tcp_candidates: Vec<TcpCandidate>,
    pub udp_candidates: Vec<UdpCandidate>,
    pub total_packets: u64,
    pub etw_events: u64,
    pub target_inbound_packets: u64,
    pub target_outbound_packets: u64,
    pub dropped_etw: u64,
    pub dropped_packets: u64,
    pub complete: bool,
    pub dns_events: u64,
    pub dns_mapped: u64,
    pub dns_records: u64,
    pub dns_running: bool,
    pub dns_counts: DnsCounts,
    pub dropped_dns: u64,
    pub dns_error: Option<String>,
}

/// Итог непрерывного мониторинга
pub struct LiveMonitorResult {
    pub snapshot: PipelineSnapshot,
    pub dropped_etw: u64,
    pub dropped_packets: u64,
    pub late_etw: u64,
    pub late_packets: u64,
    pub late_pid_updates: u64,
    pub max_etw_delay_us: u64,
    pub max_packet_delay_us: u64,
    pub capture_stats: Option<CaptureStats>,
    pub etw_error: Option<String>,
    pub capture_error: Option<String>,
    pub dns_target_events: u64,
    pub dns_records: u64,
    pub dropped_dns: u64,
    pub dns_error: Option<String>,
    pub dns_counts: DnsCounts,
    pub domain_map: std::collections::HashMap<(u32, FlowKey), LookupResult>,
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

/// Считаем все разобранные целевые события, но записываем только
/// успешные ответы с IPv4. Выбор целевого PID строго по снимку процессов.
fn record_dns_observation(
    observation: DnsObservation,
    tracker: &TargetPidTracker,
    storage: &mut DnsStorage,
    target_events: &AtomicU64,
    records: &AtomicU64,
) {
    let Some(pid) = observation
        .client_pid
        .filter(|pid| tracker.pids().contains(pid))
    else {
        return;
    };
    target_events.fetch_add(1, Ordering::Relaxed);
    if observation.status != Some(0) || !matches!(observation.query_type, 1 | 28) {
        return;
    }
    for ipv4 in observation.ipv4_addresses {
        if storage.record(DnsMapping {
            pid,
            ipv4,
            domain: observation.query_name.clone(),
            timestamp_us: observation.timestamp_us,
        }) {
            records.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Сопоставляем подтверждённые PID, IP и время последнего исходящего пакета.
/// Объединяет DNS-данные из Event Log, Npcap и DNS-кэша для отображения.
/// Приоритет: TLS SNI (TCP), QUIC SNI (UDP); DNS — резервный источник.
/// При Ambiguous результат DNS-кэшем не подменяется.
fn matched_domains(
    event_log_storage: &DnsStorage,
    npcap_mappings: &[DnsMapping],
    dns_cache: &crate::dns_display_cache::DnsDisplayCache,
    sni_cache: &std::collections::HashMap<(u32, FlowKey), (String, u64)>,
    quic_domains: &std::collections::HashMap<(u32, FlowKey), QuicFlowDomain>,
    flows: &[FlowStats],
    now_us: u64,
) -> std::collections::HashMap<(u32, FlowKey), LookupResult> {
    let mut domains = std::collections::HashMap::new();

    for flow in flows {
        if let Some(last_outbound) = flow.last_outbound_us
            && now_us.saturating_sub(last_outbound) <= FLOW_STATS_TTL_US
        {
            // Приоритет: SNI из TLS (TCP-потоки)
            if let Some((sni_name, _)) = sni_cache.get(&(flow.pid, flow.flow_key)) {
                domains.insert(
                    (flow.pid, flow.flow_key),
                    LookupResult::Unique(sni_name.clone()),
                );
                continue;
            }

            // Приоритет: QUIC SNI (UDP-потоки); при Ambiguous
            // результат DNS-кэшем не подменяем
            if let Some(quic_domain) = quic_domains.get(&(flow.pid, flow.flow_key)) {
                match quic_domain {
                    QuicFlowDomain::Unique(name) => {
                        domains.insert(
                            (flow.pid, flow.flow_key),
                            LookupResult::Unique(name.clone()),
                        );
                    }
                    QuicFlowDomain::Ambiguous => {
                        domains.insert((flow.pid, flow.flow_key), LookupResult::Ambiguous);
                    }
                }
                continue;
            }

            // Резервные источники: Event Log и Npcap
            let event_log_result =
                event_log_storage.lookup(flow.pid, flow.flow_key.remote_ip, last_outbound);

            // Ищем в Npcap
            let mut npcap_domains = Vec::new();
            for mapping in npcap_mappings {
                if mapping.pid == flow.pid
                    && mapping.ipv4 == flow.flow_key.remote_ip
                    && mapping.timestamp_us <= last_outbound
                    && last_outbound.saturating_sub(mapping.timestamp_us) <= 60_000_000
                {
                    npcap_domains.push(mapping.domain.clone());
                }
            }
            npcap_domains.sort();
            npcap_domains.dedup();
            let npcap_result = match npcap_domains.len() {
                0 => LookupResult::Unknown,
                1 => LookupResult::Unique(npcap_domains.into_iter().next().unwrap()),
                _ => LookupResult::Ambiguous,
            };

            // Объединяем результаты Event Log и Npcap
            let mut result = match (event_log_result, npcap_result) {
                (LookupResult::Unknown, LookupResult::Unknown) => LookupResult::Unknown,
                (LookupResult::Unique(d1), LookupResult::Unknown)
                | (LookupResult::Unknown, LookupResult::Unique(d1)) => LookupResult::Unique(d1),
                (LookupResult::Unique(d1), LookupResult::Unique(d2)) => {
                    if d1 == d2 {
                        LookupResult::Unique(d1)
                    } else {
                        LookupResult::Ambiguous
                    }
                }
                _ => LookupResult::Ambiguous,
            };

            // Если нет результата из Event Log/Npcap, используем DNS-кэш для отображения
            if matches!(result, LookupResult::Unknown) {
                if let Some(display_domain) =
                    dns_cache_lookup(&dns_cache, flow.flow_key.remote_ip, now_us)
                {
                    result = display_domain;
                }
            }

            if !matches!(result, LookupResult::Unknown) {
                domains.insert((flow.pid, flow.flow_key), result);
            }
        }
    }
    domains
}

/// Преобразует DisplayDomain из DNS-кэша в LookupResult
fn dns_cache_lookup(
    cache: &crate::dns_display_cache::DnsDisplayCache,
    ip: std::net::Ipv4Addr,
    now_us: u64,
) -> Option<LookupResult> {
    use crate::dns_display_cache::DisplayDomain;

    match cache.lookup(ip, now_us) {
        DisplayDomain::Unique(domain) => Some(LookupResult::Unique(domain)),
        DisplayDomain::Ambiguous => Some(LookupResult::Ambiguous),
        DisplayDomain::Unknown => None,
    }
}

/// Непрерывный мониторинг: параллельные сборщики ETW и Npcap
/// пишут события в очередь через неблокирующий try_send,
/// главный поток обрабатывает их через MonitorPipeline
/// и обновляет целевые PID. Статистика каждую секунду передаётся
/// в callback; консольный вывод полностью принадлежит вызывающему коду.
/// Мониторинг продолжается при отсутствии целевого процесса
/// и завершается по истечении длительности или по внешнему
/// сигналу остановки.
pub fn run_live_monitor(
    local_ip: Ipv4Addr,
    exe: &str,
    duration: Option<Duration>,
    stop: Option<Arc<AtomicBool>>,
    on_stats: Option<&dyn Fn(&LiveMonitorSnapshot)>,
) -> Result<LiveMonitorResult, String> {
    // Снимок целевых PID до запуска коллекторов:
    // начальный набор известен с первой секунды мониторинга
    let mut tracker = TargetPidTracker::new(exe);
    let initial_processes =
        get_processes().map_err(|error| format!("Process enumeration error: {error}"))?;
    tracker.update(&initial_processes);

    let stop = stop.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let dropped_etw = Arc::new(AtomicU64::new(0));
    let dropped_packets = Arc::new(AtomicU64::new(0));
    let late_etw = Arc::new(AtomicU64::new(0));
    let late_packets = Arc::new(AtomicU64::new(0));
    let max_etw_delay_us = Arc::new(AtomicU64::new(0));
    let max_packet_delay_us = Arc::new(AtomicU64::new(0));
    let dropped_dns = Arc::new(AtomicU64::new(0));
    let dns_stats = Arc::new(DnsCollectorStats::default());
    let dns_target_events = Arc::new(AtomicU64::new(0));
    let dns_records = Arc::new(AtomicU64::new(0));
    let (dns_sender, dns_receiver) =
        mpsc::sync_channel::<crate::dns_eventlog::DnsObservation>(DNS_QUEUE_CAPACITY);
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

    // Сборщик DNS: события через неблокирующий try_send,
    // потери считаются отдельно от ETW и Npcap
    let dns_sender_for_task = dns_sender.clone();
    let dns_dropped_for_task = Arc::clone(&dropped_dns);
    let dns_stop = Arc::clone(&stop);
    let dns_stats_for_task = Arc::clone(&dns_stats);
    let dns_task = thread::spawn(move || -> Result<(), String> {
        let dns_sender = dns_sender_for_task;
        let dns_dropped = dns_dropped_for_task;

        collect_stoppable(
            &dns_stop,
            &mut |observation| {
                if dns_sender.try_send(observation).is_err() {
                    dns_dropped.fetch_add(1, Ordering::Relaxed);
                }
            },
            &dns_stats_for_task,
        )
        .map_err(|error| format!("DNS error: {error}"))
    });

    // Главный поток не отправляет события
    drop(sender);
    drop(dns_sender);

    let mut dns_storage = DnsStorage::new();
    let mut dns_error: Option<String> = None;
    let mut dns_disabled = false;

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

        // Преждевременное завершение ETW или Npcap сборщика: остановить мониторинг,
        // результат считается неполным
        if etw_task.is_finished() || pcap_task.is_finished() {
            collector_early_exit = true;
            stop.store(true, Ordering::Relaxed);
            break;
        }

        // DNS может завершиться независимо от ETW/Npcap.
        // Не публикуем домены из неполного DNS-потока.
        if !dns_disabled && dns_task.is_finished() {
            dns_storage.clear();
            dns_disabled = true;
            dns_error = Some("DNS worker ended unexpectedly".to_string());
        }
        if !dns_disabled && dropped_dns.load(Ordering::Relaxed) > 0 {
            dns_storage.clear();
            dns_disabled = true;
            dns_error = Some("DNS queue overflow".to_string());
        }

        // Даже после отключения сопоставления освобождаем очередь,
        // чтобы не считать намеренно отброшенные события переполнением.
        for _ in 0..DNS_DRAIN_LIMIT {
            match dns_receiver.try_recv() {
                Ok(observation) if !dns_disabled => record_dns_observation(
                    observation,
                    &tracker,
                    &mut dns_storage,
                    &dns_target_events,
                    &dns_records,
                ),
                Ok(_) => {}
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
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

            // Очистка устаревших DNS-записей для исторических событий
            dns_storage.cleanup_expired(now_us.saturating_sub(FLOW_STATS_TTL_US));

            // Проверка переполнения DNS-очереди
            if !dns_disabled && dropped_dns.load(Ordering::Relaxed) > 0 {
                dns_storage.clear();
                dns_disabled = true;
                dns_error = Some("DNS queue overflow".to_string());
            }

            // Обновление целевых PID; отсутствие целевого
            // процесса не прерывает мониторинг
            match get_processes() {
                Ok(processes) => {
                    let (added, removed) = tracker.update(&processes);

                    // Удаление DNS-записей для завершённых PID
                    for pid in &removed {
                        dns_storage.remove_pid(*pid);
                    }

                    if !added.is_empty() || !removed.is_empty() {
                        match pipeline.push_target_pids(now_us, tracker.pids().clone()) {
                            Ok(()) => {}
                            Err(ReorderError::LateEvent) => {
                                late_pid_updates += 1;
                                pid_update_rejected = true;
                                // При ошибке обновления PID очищаем DNS-хранилище
                                dns_storage.clear();
                                dns_disabled = true;
                                dns_error = Some("PID update rejected".to_string());
                            }
                            Err(ReorderError::BufferFull) => {
                                pid_update_rejected = true;
                                // При ошибке обновления PID очищаем DNS-хранилище
                                dns_storage.clear();
                                dns_disabled = true;
                                dns_error = Some("PID update rejected".to_string());
                            }
                        }
                    }
                }
                Err(error) => {
                    eprintln!("process list error: {error}");
                    process_refresh_error = true;
                    dns_storage.clear();
                    dns_disabled = true;
                    dns_error = Some(format!("DNS PID refresh error: {error}"));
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

            if let Some(on_stats) = on_stats {
                let mut pids: Vec<u32> = tracker.pids().iter().copied().collect();
                pids.sort_unstable();

                let domain_map = matched_domains(
                    &dns_storage,
                    &snapshot.monitor.dns_mappings,
                    pipeline.dns_display_cache(),
                    &snapshot.monitor.sni_cache,
                    &snapshot.monitor.quic_domains,
                    &snapshot.monitor.flows,
                    now_us,
                );

                on_stats(&LiveMonitorSnapshot {
                    flows: snapshot.monitor.flows.clone(),
                    domain_map,
                    target_pids: pids,
                    tcp_candidates: snapshot.monitor.tcp_candidates.clone(),
                    udp_candidates: snapshot.monitor.udp_candidates.clone(),
                    total_packets: snapshot.monitor.total_packets,
                    etw_events: snapshot.monitor.etw_events,
                    target_inbound_packets: snapshot.monitor.target_inbound_packets,
                    target_outbound_packets: snapshot.monitor.target_outbound_packets,
                    dropped_etw: dropped_etw.load(Ordering::Relaxed),
                    dropped_packets: dropped_packets.load(Ordering::Relaxed),
                    complete: snapshot.monitor.complete,
                    dns_events: dns_target_events.load(Ordering::Relaxed),
                    dns_mapped: dns_storage.len() as u64,
                    dns_records: dns_records.load(Ordering::Relaxed),
                    dns_running: !dns_disabled,
                    dns_counts: DnsCounts {
                        received: dns_stats.counts().received,
                        parsed: dns_stats.counts().parsed,
                        parse_errors: dns_stats.counts().parse_errors,
                        storage_count: dns_storage.len() as u64,
                        tracker_disabled: dns_disabled,
                        npcap_requests: snapshot.monitor.dns_npcap_requests,
                        npcap_responses: snapshot.monitor.dns_npcap_responses,
                        requests_with_pid: snapshot.monitor.dns_requests_with_pid,
                        target_requests: snapshot.monitor.dns_target_requests,
                        target_responses: snapshot.monitor.dns_target_responses,
                        successful_mappings: snapshot.monitor.dns_successful_mappings,
                    },
                    dropped_dns: dropped_dns.load(Ordering::Relaxed),
                    dns_error: dns_error.clone(),
                });
            }
        }

        // Без лишнего ожидания при непустой очереди:
        // следующая партия обрабатывается сразу
        if !queue_may_hold_events {
            thread::sleep(POLL_INTERVAL);
        }
    }

    stop.store(true, Ordering::Relaxed);

    // Ожидание завершения всех потоков
    match dns_task.join() {
        Ok(result) => {
            if let Err(error) = result {
                dns_error = Some(error);
                dns_storage.clear();
                dns_disabled = true;
            }
        }
        Err(_) => {
            dns_error = Some("DNS worker panicked".to_string());
            dns_storage.clear();
            dns_disabled = true;
        }
    }

    // После завершения DNS-потока очередь больше не пополняется.
    if !dns_disabled && dropped_dns.load(Ordering::Relaxed) == 0 {
        while let Ok(observation) = dns_receiver.try_recv() {
            record_dns_observation(
                observation,
                &tracker,
                &mut dns_storage,
                &dns_target_events,
                &dns_records,
            );
        }
    }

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

    // Получаем DNS-кэш до завершения pipeline
    let dns_display_cache = pipeline.dns_display_cache().clone();
    let mut snapshot = pipeline.finish(unix_now_us());

    // Потери событий, ошибки сборщиков и неполные обновления PID
    // делают результат неполным: кандидаты не выдаются как достоверные
    let dropped_etw = dropped_etw.load(Ordering::Relaxed);
    let dropped_packets = dropped_packets.load(Ordering::Relaxed);
    let dropped_dns = dropped_dns.load(Ordering::Relaxed);
    let dns_target_events = dns_target_events.load(Ordering::Relaxed);
    let dns_records = dns_records.load(Ordering::Relaxed);
    let late_etw = late_etw.load(Ordering::Relaxed);
    let late_packets = late_packets.load(Ordering::Relaxed);
    let max_etw_delay_us = max_etw_delay_us.load(Ordering::Relaxed);
    let max_packet_delay_us = max_packet_delay_us.load(Ordering::Relaxed);

    // При ошибке DNS или переполнении DNS-очереди
    // отключаем DNS-сопоставление
    if dropped_dns > 0 && dns_error.is_none() {
        dns_error = Some("DNS queue overflow".to_string());
    }
    if dns_error.is_some() || dns_disabled || dropped_dns > 0 {
        dns_storage.clear();
    }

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

    let domain_map = matched_domains(
        &dns_storage,
        &snapshot.monitor.dns_mappings,
        &dns_display_cache,
        &snapshot.monitor.sni_cache,
        &snapshot.monitor.quic_domains,
        &snapshot.monitor.flows,
        unix_now_us(),
    );

    // Извлекаем DNS-счётчики до перемещения snapshot
    let final_dns_counts = DnsCounts {
        received: dns_stats.counts().received,
        parsed: dns_stats.counts().parsed,
        parse_errors: dns_stats.counts().parse_errors,
        storage_count: dns_storage.len() as u64,
        tracker_disabled: dns_disabled,
        npcap_requests: snapshot.monitor.dns_npcap_requests,
        npcap_responses: snapshot.monitor.dns_npcap_responses,
        requests_with_pid: snapshot.monitor.dns_requests_with_pid,
        target_requests: snapshot.monitor.dns_target_requests,
        target_responses: snapshot.monitor.dns_target_responses,
        successful_mappings: snapshot.monitor.dns_successful_mappings,
    };

    Ok(LiveMonitorResult {
        snapshot,
        dropped_etw,
        dropped_packets,
        late_etw,
        late_packets,
        late_pid_updates,
        max_etw_delay_us,
        max_packet_delay_us,
        capture_stats,
        etw_error,
        capture_error,
        dns_target_events,
        dns_records,
        dropped_dns,
        dns_error,
        dns_counts: final_dns_counts,
        domain_map,
    })
}

#[cfg(test)]
mod dns_tests {
    use super::*;
    use crate::network::Protocol;
    use crate::processes::ProcessInfo;

    fn target() -> TargetPidTracker {
        let mut tracker = TargetPidTracker::new("game.exe");
        tracker.update(&[ProcessInfo {
            pid: 42,
            name: "game.exe".to_string(),
        }]);
        tracker
    }

    fn observation(pid: Option<u32>, status: Option<u32>, query_type: u32) -> DnsObservation {
        DnsObservation {
            event_id: 3008,
            event_version: 0,
            timestamp: String::new(),
            timestamp_us: 1_000_000,
            client_pid: pid,
            query_name: "example.com".to_string(),
            query_type,
            status,
            ipv4_addresses: vec![Ipv4Addr::new(198, 18, 15, 95)],
        }
    }

    #[test]
    fn counts_target_events_but_records_only_successful_address_answers() {
        let tracker = target();
        let mut storage = DnsStorage::new();
        let events = AtomicU64::new(0);
        let records = AtomicU64::new(0);
        for obs in [
            observation(Some(42), Some(0), 28),
            observation(Some(42), Some(9501), 1),
            observation(Some(42), Some(0), 12),
            observation(Some(42), None, 1),
            observation(Some(43), Some(0), 1),
            observation(None, Some(0), 1),
        ] {
            record_dns_observation(obs, &tracker, &mut storage, &events, &records);
        }
        assert_eq!(events.load(Ordering::Relaxed), 4);
        assert_eq!(records.load(Ordering::Relaxed), 1);
        assert_eq!(
            storage.lookup(42, Ipv4Addr::new(198, 18, 15, 95), 1_000_001),
            LookupResult::Unique("example.com".to_string()),
        );
        assert_eq!(
            storage.lookup(43, Ipv4Addr::new(198, 18, 15, 95), 1_000_001),
            LookupResult::Unknown,
        );
    }

    #[test]
    fn domain_matching_respects_outbound_time_and_flow_expiry() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(198, 18, 15, 95);
        assert!(storage.record(DnsMapping {
            pid: 42,
            ipv4: ip,
            domain: "example.com".to_string(),
            timestamp_us: 1_000_000,
        }));
        let key = FlowKey {
            protocol: Protocol::Tcp,
            local_ip: Ipv4Addr::new(192, 168, 10, 185),
            local_port: 50000,
            remote_ip: ip,
            remote_port: 443,
        };
        let mut flow = FlowStats {
            pid: 42,
            flow_key: key,
            outbound_packets: 1,
            inbound_packets: 0,
            outbound_bytes: 64,
            inbound_bytes: 0,
            last_outbound_us: Some(999_999),
            last_inbound_us: None,
        };
        let empty_cache = crate::dns_display_cache::DnsDisplayCache::new();
        let empty_sni_cache = std::collections::HashMap::new();
        let empty_quic_domains = std::collections::HashMap::new();
        assert!(
            matched_domains(
                &storage,
                &[],
                &empty_cache,
                &empty_sni_cache,
                &empty_quic_domains,
                &[flow.clone()],
                2_000_000
            )
            .is_empty()
        );
        flow.last_outbound_us = Some(1_000_001);
        assert_eq!(
            matched_domains(
                &storage,
                &[],
                &empty_cache,
                &empty_sni_cache,
                &empty_quic_domains,
                &[flow.clone()],
                2_000_000
            )
            .get(&(42, key)),
            Some(&LookupResult::Unique("example.com".to_string())),
        );
        assert!(
            matched_domains(
                &storage,
                &[],
                &empty_cache,
                &empty_sni_cache,
                &empty_quic_domains,
                &[flow.clone()],
                1_000_001 + FLOW_STATS_TTL_US + 1,
            )
            .is_empty()
        );
        flow.last_outbound_us = None;
        assert!(
            matched_domains(
                &storage,
                &[],
                &empty_cache,
                &empty_sni_cache,
                &empty_quic_domains,
                &[flow],
                2_000_000
            )
            .is_empty()
        );
    }
}
