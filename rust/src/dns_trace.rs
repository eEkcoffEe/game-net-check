use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceTrait, UserTrace};

use crate::processes::get_processes;

const DNS_CLIENT_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
const MAX_EVENTS: usize = 30;
const FILETIME_1601_TO_UNIX_NANOS: i128 = 11_644_473_600_000_000_000;
const PID_UPDATE_INTERVAL_MS: u64 = 500;

#[derive(Debug)]
pub struct TraceError(String);

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug)]
struct DnsEvent {
    event_id: u16,
    event_version: u8,
    etw_time: String,
    query_name: String,
    query_results: String,
    query_type: u32,
    status: u32,
    client_pid: Option<u32>,
    header_pid: u32,
    ipv4_addresses: Vec<Ipv4Addr>,
    is_target: bool,
}

#[derive(Default)]
struct Counters {
    events: AtomicU64,
    parsed: AtomicU64,
    errors: AtomicU64,
    printed: AtomicU64,
    target_events: AtomicU64,
    no_client_pid_events: AtomicU64,
}

fn extract_ipv4_from_results(results: &str) -> Vec<Ipv4Addr> {
    let mut addresses = Vec::new();

    if let Ok(ip) = results.trim().parse::<Ipv4Addr>() {
        addresses.push(ip);
        return addresses;
    }

    // DNS Client события могут содержать результаты, разделённые
    // запятыми или точкой с запятой, иногда с завершающим ';'
    for part in results.split([',', ';']) {
        let trimmed = part.trim();
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            addresses.push(ip);
        }
    }

    addresses
}

fn format_etw_timestamp(raw_timestamp: i64) -> String {
    // ETW TimeStamp — FILETIME: 100-наносекундные интервалы с 1601-01-01 UTC.
    let nanos = raw_timestamp as i128 * 100 - FILETIME_1601_TO_UNIX_NANOS;
    let secs = div_euclid(nanos, 1_000_000_000);
    let nanos_part = nanos - secs * 1_000_000_000;

    let days = div_euclid(secs, 86_400);
    let secs_of_day = secs - days * 86_400;

    // Приведение civil-даты из дней с эпохи Unix (алгоритм Hinnant).
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = day_of_year;
    let month_candidate = (5 * shifted + 2) / 153;
    let day = shifted - (153 * month_candidate + 2) / 5 + 1;
    let month = if month_candidate < 10 {
        month_candidate + 3
    } else {
        month_candidate - 9
    };
    let year = if month <= 2 { year + 1 } else { year };

    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} UTC",
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos_part / 1_000_000
    )
}

fn div_euclid(a: i128, b: i128) -> i128 {
    let q = a / b;
    let r = a % b;
    if r < 0 { q - 1 } else { q }
}

fn dns_provider(
    counters: Arc<Counters>,
    target_pids: Arc<RwLock<HashSet<u32>>>,
    printed: Arc<AtomicU64>,
    limit_reached: Arc<AtomicBool>,
) -> Provider {
    Provider::by_guid(DNS_CLIENT_GUID)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            // Счётчик всех входящих событий — до любой фильтрации и парсинга
            counters.events.fetch_add(1, Ordering::Relaxed);

            let event_id = record.event_id();

            if event_id != 3008 && event_id != 3013 && event_id != 3018 && event_id != 3020 {
                return;
            }

            let schema = match locator.event_schema(record) {
                Ok(schema) => schema,
                Err(_) => {
                    if counters.errors.fetch_add(1, Ordering::Relaxed) < 3 {
                        eprintln!("DNS schema error");
                    }
                    return;
                }
            };

            let parser = Parser::create(record, &schema);

            let query_name = parser.try_parse::<String>("QueryName");
            let query_results = parser.try_parse::<String>("QueryResults");
            let query_type = parser.try_parse::<u32>("QueryType");

            let status = parser
                .try_parse::<u32>("QueryStatus")
                .or_else(|_| parser.try_parse::<u32>("Status"));

            let client_pid = parser.try_parse::<u32>("ClientPID").ok();
            let header_pid = record.process_id();

            match (query_name, query_results, query_type, status) {
                (Ok(name), Ok(results), Ok(qtype), Ok(stat)) => {
                    counters.parsed.fetch_add(1, Ordering::Relaxed);

                    // IPv4 извлекаем только при успешном DNS-ответе
                    // (Status == 0) и прямом запросе (QueryType == 1).
                    let ipv4s = if stat == 0 && qtype == 1 {
                        extract_ipv4_from_results(&results)
                    } else {
                        Vec::new()
                    };

                    // Отслеживаем события без ClientPID
                    if client_pid.is_none() {
                        counters
                            .no_client_pid_events
                            .fetch_add(1, Ordering::Relaxed);
                    }

                    // Список целевых PID обновляется отдельным потоком каждые
                    // 500 мс; write-lock удерживается только на мутацию,
                    // обработку ETW-событий это не блокирует.
                    let is_target = client_pid
                        .map(|pid| {
                            target_pids
                                .read()
                                .map(|pids| pids.contains(&pid))
                                .unwrap_or(false)
                        })
                        .unwrap_or(false);

                    // Отслеживаем целевые события
                    if is_target {
                        counters.target_events.fetch_add(1, Ordering::Relaxed);
                    }

                    // Показываем только целевые события
                    if !is_target {
                        return;
                    }

                    // Лимит применяется только к целевым событиям
                    if printed.fetch_add(1, Ordering::Relaxed) >= MAX_EVENTS as u64 {
                        limit_reached.store(true, Ordering::Relaxed);
                        return;
                    }

                    let dns_event = DnsEvent {
                        event_id,
                        event_version: record.version(),
                        etw_time: format_etw_timestamp(record.raw_timestamp()),
                        query_name: name,
                        query_results: results,
                        query_type: qtype,
                        status: stat,
                        client_pid,
                        header_pid,
                        ipv4_addresses: ipv4s,
                        is_target,
                    };

                    print_dns_event(&dns_event);
                    counters.printed.fetch_add(1, Ordering::Relaxed);
                }
                _ => {
                    if counters.errors.fetch_add(1, Ordering::Relaxed) < 3 {
                        eprintln!("DNS parse error for event {}", event_id);
                    }
                }
            }
        })
        .build()
}

fn print_dns_event(event: &DnsEvent) {
    println!("=== DNS Event ===");
    println!("Event ID: {}", event.event_id);
    println!("Event Version: {}", event.event_version);
    println!("ETW Time: {}", event.etw_time);
    println!("Query Name: {}", event.query_name);
    println!("Query Results: {}", event.query_results);
    println!("Query Type: {}", event.query_type);
    println!("Status: {}", event.status);

    match event.client_pid {
        Some(pid) => println!("Client PID: {}", pid),
        None => println!("Client PID: (missing) — event not confirmed"),
    }

    println!("Header PID: {}", event.header_pid);

    if !event.ipv4_addresses.is_empty() {
        println!("IPv4 Addresses: {:?}", event.ipv4_addresses);
    }

    println!(
        "Belongs to target process: {}",
        if event.is_target { "YES" } else { "NO" }
    );
    println!();
}

pub fn monitor_dns(exe: &str, duration_secs: u64) -> Result<(), TraceError> {
    if !(1..=60).contains(&duration_secs) {
        return Err(TraceError(
            "Duration must be between 1 and 60 seconds".into(),
        ));
    }

    let processes =
        get_processes().map_err(|e| TraceError(format!("Process enumeration error: {}", e)))?;

    let target_pids: HashSet<u32> = processes
        .iter()
        .filter(|p| p.pid != 0 && p.name.eq_ignore_ascii_case(exe))
        .map(|p| p.pid)
        .collect();

    if target_pids.is_empty() {
        eprintln!("Warning: No processes found matching '{}'", exe);
    }

    let counters = Arc::new(Counters::default());
    let target_pids_arc = Arc::new(RwLock::new(target_pids));
    let printed = Arc::new(AtomicU64::new(0));
    let limit_reached = Arc::new(AtomicBool::new(false));

    let provider = dns_provider(
        Arc::clone(&counters),
        Arc::clone(&target_pids_arc),
        Arc::clone(&printed),
        Arc::clone(&limit_reached),
    );

    let session_name = format!("GameNetCheck-DNS-{}", std::process::id());
    println!("DNS monitor session: {}", session_name);
    println!("Duration: {} seconds", duration_secs);
    println!("Target executable: {}", exe);
    println!("Target PIDs: {:?}", target_pids_arc);
    println!();

    let (trace, handle) = UserTrace::new()
        .named(session_name)
        .enable(provider)
        .start()
        .map_err(|e| TraceError(format!("ETW start failed: {:?}", e)))?;

    // start() включает провайдера Microsoft-Windows-DNS-Client через
    // EnableTraceEx2; ошибка вернулась бы выше, значит провайдер включён
    println!("ETW provider enabled: Microsoft-Windows-DNS-Client");

    let worker = thread::spawn(move || {
        println!("ETW processing started");
        UserTrace::process_from_handle(handle)
            .map_err(|e| TraceError(format!("ETW processing failed: {:?}", e)))
    });

    const POLL_INTERVAL: Duration = Duration::from_millis(100);
    let pid_update_interval = Duration::from_millis(PID_UPDATE_INTERVAL_MS);
    let start = Instant::now();
    let duration = Duration::from_secs(duration_secs);
    let mut stopped = false;
    let mut last_pid_update = Instant::now();
    let exe_owned = exe.to_string();
    let mut pid_updates: u64 = 0;

    loop {
        if worker.is_finished() {
            break;
        }

        let elapsed = start.elapsed();
        if elapsed >= duration {
            stopped = true;
            break;
        }

        // Обновляем список PID каждые 500 мс
        if last_pid_update.elapsed() >= pid_update_interval {
            if let Ok(processes) = get_processes() {
                let new_pids: HashSet<u32> = processes
                    .iter()
                    .filter(|p| p.pid != 0 && p.name.eq_ignore_ascii_case(&exe_owned))
                    .map(|p| p.pid)
                    .collect();

                // Обновление через RwLock: write-lock удерживается только на
                // мутацию, потоки ETW-обработки не блокируются.
                if let Ok(mut pids) = target_pids_arc.write() {
                    pids.clear();
                    pids.extend(new_pids);
                    pid_updates += 1;
                }
            }
            last_pid_update = Instant::now();
        }

        thread::sleep(POLL_INTERVAL.min(duration - elapsed));
    }

    println!(
        "Raw callbacks received: {}",
        counters.events.load(Ordering::Relaxed)
    );
    println!("PID list updates: {}", pid_updates);

    trace
        .stop()
        .map_err(|e| TraceError(format!("ETW stop failed: {:?}", e)))?;

    let result = worker
        .join()
        .map_err(|_| TraceError("ETW worker panic".into()))?;

    if !stopped {
        result?;
        return Err(TraceError("ETW worker terminated early".into()));
    }

    result?;

    println!("=== DNS Monitor Statistics ===");
    println!(
        "Total events received: {}",
        counters.events.load(Ordering::Relaxed)
    );
    println!(
        "Target events: {}",
        counters.target_events.load(Ordering::Relaxed)
    );
    println!(
        "Events without ClientPID: {}",
        counters.no_client_pid_events.load(Ordering::Relaxed)
    );
    println!("Parse errors: {}", counters.errors.load(Ordering::Relaxed));
    println!(
        "Events printed: {}",
        counters.printed.load(Ordering::Relaxed)
    );
    if limit_reached.load(Ordering::Relaxed) {
        println!("Event limit reached: {}", MAX_EVENTS);
    }
    println!("DNS session stopped");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_ipv4_single() {
        let result = extract_ipv4_from_results("8.8.8.8");
        assert_eq!(result, vec![Ipv4Addr::new(8, 8, 8, 8)]);
    }

    #[test]
    fn test_extract_ipv4_multiple() {
        let result = extract_ipv4_from_results("8.8.8.8, 8.8.4.4");
        assert_eq!(
            result,
            vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)]
        );
    }

    #[test]
    fn test_extract_ipv4_with_spaces() {
        let result = extract_ipv4_from_results("  1.1.1.1 ,  1.0.0.1  ");
        assert_eq!(
            result,
            vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)]
        );
    }

    #[test]
    fn test_extract_ipv4_no_addresses() {
        let result = extract_ipv4_from_results("example.com");
        assert_eq!(result, Vec::<Ipv4Addr>::new());
    }

    #[test]
    fn test_extract_ipv4_mixed() {
        let result = extract_ipv4_from_results("8.8.8.8, example.com, 8.8.4.4");
        assert_eq!(
            result,
            vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)]
        );
    }

    #[test]
    fn test_extract_ipv4_semicolon_separated() {
        let result = extract_ipv4_from_results("172.22.208.1;34.104.35.123;");
        assert_eq!(
            result,
            vec![
                Ipv4Addr::new(172, 22, 208, 1),
                Ipv4Addr::new(34, 104, 35, 123)
            ]
        );
    }

    #[test]
    fn test_duration_validation() {
        assert!(monitor_dns("test.exe", 0).is_err());
        assert!(monitor_dns("test.exe", 61).is_err());
    }
}
