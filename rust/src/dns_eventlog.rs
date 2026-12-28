use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::processes::get_processes;
use crate::target_pids::TargetPidTracker;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, FALSE, TRUE,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_VARIANT, EVT_VARIANT_TYPE_MASK, EvtClose, EvtCreateRenderContext, EvtNext,
    EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender,
    EvtRenderContextValues, EvtRenderEventValues, EvtVarTypeByte, EvtVarTypeFileTime,
    EvtVarTypeHexInt32, EvtVarTypeInt16, EvtVarTypeInt32, EvtVarTypeInt64, EvtVarTypeNull,
    EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt32, EvtVarTypeUInt64,
};

const DNS_LOG_CHANNEL: &str = "Microsoft-Windows-DNS-Client/Operational";
const DNS_QUERY: &str = "*[System[(EventID=3008 or EventID=3018 or EventID=3020)]]";
const EVT_NEXT_BATCH: u32 = 16;
const POLL_TIMEOUT_MS: u32 = 500;
const FILETIME_1601_TO_UNIX_NANOS: i128 = 11_644_473_600_000_000_000;

/// XPath-выражения для извлечения полей события (порядок соответствует индексам).
const XPATHS: &[&str] = &[
    "Event/System/EventID",
    "Event/System/Version",
    "Event/System/TimeCreated/@SystemTime",
    "Event/EventData/Data[@Name='ClientPID']",
    "Event/EventData/Data[@Name='QueryName']",
    "Event/EventData/Data[@Name='QueryType']",
    "Event/EventData/Data[@Name='Status']",
    "Event/EventData/Data[@Name='QueryStatus']",
    "Event/EventData/Data[@Name='QueryResults']",
    "Event/System/Execution/@ProcessID",
];
const XPATH_COUNT: u32 = XPATHS.len() as u32;

/// Счётчики относятся только к выбранным событиям DNS Client Operational.
#[derive(Clone, Copy, Debug, Default)]
pub struct DnsCounts {
    pub received: u64,
    pub parsed: u64,
    pub parse_errors: u64,
    pub storage_count: u64,
    pub tracker_disabled: bool,
    pub npcap_requests: u64,
    pub npcap_responses: u64,
    pub requests_with_pid: u64,
    pub target_requests: u64,
    pub target_responses: u64,
    pub successful_mappings: u64,
}

#[derive(Default)]
pub struct DnsCollectorStats {
    received: AtomicU64,
    parsed: AtomicU64,
    parse_errors: AtomicU64,
    storage_count: AtomicU64,
    tracker_disabled: AtomicBool,
}

impl DnsCollectorStats {
    pub fn counts(&self) -> DnsCounts {
        DnsCounts {
            received: self.received.load(Ordering::Relaxed),
            parsed: self.parsed.load(Ordering::Relaxed),
            parse_errors: self.parse_errors.load(Ordering::Relaxed),
            storage_count: self.storage_count.load(Ordering::Relaxed),
            tracker_disabled: self.tracker_disabled.load(Ordering::Relaxed),
            npcap_requests: 0,
            npcap_responses: 0,
            requests_with_pid: 0,
            target_requests: 0,
            target_responses: 0,
            successful_mappings: 0,
        }
    }
}

#[derive(Debug)]
pub struct EventLogError(String);

impl std::fmt::Display for EventLogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Структурированное наблюдение DNS-события.
/// Все поля извлекаются через EvtRender с EvtRenderContextValues,
/// без разбора локализованного текста Message.
#[derive(Debug)]
pub struct DnsObservation {
    pub event_id: u32,
    pub event_version: u32,
    pub timestamp: String,
    pub timestamp_us: u64,
    pub client_pid: Option<u32>,
    pub query_name: String,
    pub query_type: u32,
    pub status: Option<u32>,
    pub ipv4_addresses: Vec<Ipv4Addr>,
}

/// Извлекает IPv4-адреса из строки результатов DNS-ответа.
/// DNS Client перечисляет результаты через ';' (иногда ','),
/// иногда с завершающим разделителем. CNAME-суффиксы не парсятся
/// как адреса; FakeIP-диапазон 198.18.0.0/15 не исключается.
fn extract_ipv4_from_results(results: &str) -> Vec<Ipv4Addr> {
    let mut addresses = Vec::new();

    for part in results.split([',', ';']) {
        let trimmed = part.trim();
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>()
            && !addresses.contains(&ip)
        {
            addresses.push(ip);
        }
    }

    addresses
}

/// Для A используем IPv4, для AAAA — только явно IPv4-mapped IPv6.
/// IPv6, PTR, CNAME и другие типы не превращаем в IPv4.
fn ipv4_for_query_type(query_type: u32, query_results: &str) -> Vec<Ipv4Addr> {
    match query_type {
        1 => extract_ipv4_from_results(query_results),
        28 => {
            let mut addresses = Vec::new();
            for part in query_results.split([',', ';']) {
                if let Ok(ip) = part.trim().parse::<Ipv6Addr>()
                    && let Some(ipv4) = ip.to_ipv4_mapped()
                    && !addresses.contains(&ipv4)
                {
                    addresses.push(ipv4);
                }
            }
            addresses
        }
        _ => Vec::new(),
    }
}

/// 3008 — завершение запроса в контексте вызывающего процесса.
/// Для событий службы 3018/3020 обязателен явный ClientPID:
/// Execution.ProcessID у них относится к службе, не к клиенту.
fn observation_pid(
    event_id: u32,
    client_pid: Option<u32>,
    execution_pid: Option<u32>,
) -> Option<u32> {
    match client_pid {
        Some(pid) => (pid != 0).then_some(pid),
        None if event_id == 3008 => execution_pid.filter(|pid| *pid != 0),
        None => None,
    }
}

/// Конвертирует FILETIME (100-нс intervals since 1601-01-01) в Unix timestamp в микросекундах.
/// Возвращает None если время до эпохи Unix.
fn filetime_to_unix_us(filetime: u64) -> Option<u64> {
    filetime
        .checked_sub(116_444_736_000_000_000)
        .map(|v| v / 10)
}

fn format_filetime(filetime: u64) -> String {
    let nanos = filetime as i128 * 100 - FILETIME_1601_TO_UNIX_NANOS;
    let secs = nanos.div_euclid(1_000_000_000);
    let nanos_part = nanos - secs * 1_000_000_000;

    let days = secs.div_euclid(86_400);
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

#[inline]
fn variant_type(value: &EVT_VARIANT) -> u32 {
    value.Type & EVT_VARIANT_TYPE_MASK
}

/// Проверяет, является ли значение пустым (EvtVarTypeNull).
fn variant_is_null(value: &EVT_VARIANT) -> bool {
    variant_type(value) == EvtVarTypeNull as u32
}

/// Строковое значение из EVT_VARIANT (UTF-16).
fn variant_string(value: &EVT_VARIANT) -> Option<String> {
    if variant_type(value) != EvtVarTypeString as u32 {
        return None;
    }
    unsafe {
        let ptr = value.Anonymous.StringVal;
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr.wrapping_add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        Some(String::from_utf16_lossy(slice))
    }
}

/// Целочисленное значение из EVT_VARIANT в знаковой интерпретации (i64).
fn variant_i64(value: &EVT_VARIANT) -> Option<i64> {
    match variant_type(value) {
        t if t == EvtVarTypeFileTime as u32 => {
            let v = unsafe { value.Anonymous.FileTimeVal };
            i64::try_from(v).ok()
        }
        t if t == EvtVarTypeUInt64 as u32 => Some(unsafe { value.Anonymous.UInt64Val as i64 }),
        t if t == EvtVarTypeInt64 as u32 => Some(unsafe { value.Anonymous.Int64Val }),
        t if t == EvtVarTypeUInt32 as u32 => Some(unsafe { value.Anonymous.UInt32Val as i64 }),
        t if t == EvtVarTypeInt32 as u32 => Some(unsafe { value.Anonymous.Int32Val as i64 }),
        t if t == EvtVarTypeHexInt32 as u32 => Some(unsafe { value.Anonymous.UInt32Val as i64 }),
        t if t == EvtVarTypeUInt16 as u32 => Some(unsafe { value.Anonymous.UInt16Val as i64 }),
        t if t == EvtVarTypeInt16 as u32 => Some(unsafe { value.Anonymous.Int16Val as i64 }),
        t if t == EvtVarTypeByte as u32 => Some(unsafe { value.Anonymous.ByteVal as i64 }),
        _ => None,
    }
}

/// Извлекает u32 из значения (для EventID, Version, QueryType).
fn variant_u32(value: &EVT_VARIANT) -> Option<u32> {
    variant_i64(value).and_then(|v| u32::try_from(v).ok())
}

/// Извлекает u32 из значения для поля статуса.
/// Отрицательные значения не интерпретируются как большие беззнаковые.
fn variant_status_u32(value: &EVT_VARIANT) -> Option<u32> {
    match variant_type(value) {
        t if t == EvtVarTypeUInt32 as u32 => Some(unsafe { value.Anonymous.UInt32Val }),
        t if t == EvtVarTypeInt32 as u32 => {
            let v = unsafe { value.Anonymous.Int32Val };
            u32::try_from(v).ok()
        }
        t if t == EvtVarTypeHexInt32 as u32 => Some(unsafe { value.Anonymous.UInt32Val }),
        t if t == EvtVarTypeUInt64 as u32 => {
            let v = unsafe { value.Anonymous.UInt64Val };
            u32::try_from(v).ok()
        }
        t if t == EvtVarTypeInt64 as u32 => {
            let v = unsafe { value.Anonymous.Int64Val };
            u32::try_from(v).ok()
        }
        _ => None,
    }
}

/// Строит наблюдение из массива EVT_VARIANT, отрендеренного
/// EvtRender с EvtRenderContextValues и явными XPath-выражениями.
/// Индексы соответствуют порядку XPATHS.
fn build_observation(values: &[EVT_VARIANT]) -> Option<DnsObservation> {
    // Индекс 0: Event/System/EventID
    let event_id = values.first().and_then(variant_u32)?;
    // Индекс 1: Event/System/Version
    let event_version = values.get(1).and_then(variant_u32).unwrap_or(0);
    // Индекс 2: Event/System/TimeCreated/@SystemTime (FileTime)
    let filetime_raw = values.get(2).and_then(variant_u64)?;
    let timestamp = format_filetime_opt(filetime_raw)?;
    let timestamp_us = filetime_to_unix_us(filetime_raw)?;
    // Индекс 3: Event/EventData/Data[@Name='ClientPID']
    let client_pid = observation_pid(
        event_id,
        values.get(3).and_then(variant_u32),
        values.get(9).and_then(variant_u32),
    );
    // Индекс 4: Event/EventData/Data[@Name='QueryName']
    let query_name = variant_string(values.get(4)?)?;
    // Индекс 5: Event/EventData/Data[@Name='QueryType']
    let query_type = values.get(5).and_then(variant_u32)?;
    // Индекс 6: Event/EventData/Data[@Name='Status']
    // Индекс 7: Event/EventData/Data[@Name='QueryStatus'] (fallback)
    let status = values
        .get(6)
        .filter(|v| !variant_is_null(v))
        .and_then(variant_status_u32)
        .or_else(|| {
            values
                .get(7)
                .filter(|v| !variant_is_null(v))
                .and_then(variant_status_u32)
        });
    // Индекс 8: Event/EventData/Data[@Name='QueryResults']
    let query_results = values.get(8).and_then(variant_string).unwrap_or_default();

    // Статус обязателен: ни Status, ни QueryStatus не подменяются нулём.
    let status = status?;

    let ipv4_addresses = match status {
        0 => ipv4_for_query_type(query_type, &query_results),
        _ => Vec::new(),
    };

    Some(DnsObservation {
        event_id,
        event_version,
        timestamp,
        timestamp_us,
        client_pid,
        query_name,
        query_type,
        status: Some(status),
        ipv4_addresses,
    })
}

fn variant_u64(value: &EVT_VARIANT) -> Option<u64> {
    match variant_type(value) {
        t if t == EvtVarTypeFileTime as u32 => Some(unsafe { value.Anonymous.FileTimeVal }),
        t if t == EvtVarTypeUInt64 as u32 => Some(unsafe { value.Anonymous.UInt64Val }),
        t if t == EvtVarTypeInt64 as u32 => Some(unsafe { value.Anonymous.Int64Val as u64 }),
        _ => None,
    }
}

/// Форматирует FILETIME, возвращает None при нулевом значении.
fn format_filetime_opt(filetime: u64) -> Option<String> {
    if filetime == 0 {
        return None;
    }
    Some(format_filetime(filetime))
}

fn print_observation(observation: &DnsObservation) {
    println!("=== DNS Event {} ===", observation.event_id);
    println!("Event Version: {}", observation.event_version);
    println!("Timestamp: {}", observation.timestamp);
    match observation.client_pid {
        Some(pid) => println!("Client PID: {}", pid),
        None => println!("Client PID: (missing) — event not confirmed"),
    }
    println!("Query Name: {}", observation.query_name);
    println!("Query Type: {}", observation.query_type);
    match observation.status {
        Some(status) => println!("Status: {}", status),
        None => println!("Status: (missing)"),
    }
    if !observation.ipv4_addresses.is_empty() {
        println!("IPv4 Addresses: {:?}", observation.ipv4_addresses);
    }
    println!();
}

fn run(
    duration_secs: u64,
    target_exe: Option<&str>,
    stop: &AtomicBool,
    mut on_observation: Option<&mut dyn FnMut(DnsObservation)>,
    stats: &DnsCollectorStats,
) -> Result<(), EventLogError> {
    let background_mode = on_observation.is_some();
    if !background_mode && duration_secs == 0 {
        return Err(EventLogError(
            "Duration must be greater than 0 seconds".into(),
        ));
    }

    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }

    let channel_wide: Vec<u16> = DNS_LOG_CHANNEL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let record_id_xpath: Vec<u16> = "Event/System/EventRecordID"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let xpath_wide: Vec<Vec<u16>> = XPATHS
        .iter()
        .map(|s| s.encode_utf16().chain(std::iter::once(0)).collect())
        .collect();
    let xpath_ptrs: Vec<*const u16> = xpath_wide.iter().map(|v| v.as_ptr()).collect();

    let mut collector_error: Option<EventLogError> = None;

    unsafe {
        let record_id_ptrs: [*const u16; 1] = [record_id_xpath.as_ptr()];
        let record_id_context: EVT_HANDLE =
            EvtCreateRenderContext(1, record_id_ptrs.as_ptr(), EvtRenderContextValues);
        if record_id_context == 0 {
            return Err(EventLogError(format!(
                "EvtCreateRenderContext (record id) failed (error {})",
                windows_sys::Win32::Foundation::GetLastError()
            )));
        }

        let mut last_record_id =
            match fetch_latest_record_id(channel_wide.as_ptr(), record_id_context) {
                Ok(id) => id,
                Err(e) => {
                    EvtClose(record_id_context);
                    return Err(e);
                }
            };

        if !background_mode {
            println!("DNS Event Log probe started (EvtQuery)");
            println!("Channel: {}", DNS_LOG_CHANNEL);
            println!("Query: {}", DNS_QUERY);
            println!("Last record ID: {}", last_record_id);
            println!("Duration: {} seconds", duration_secs);
            println!();
        }

        let start = Instant::now();
        let duration = if background_mode {
            // In background mode, ignore duration_secs.
            Duration::MAX
        } else {
            Duration::from_secs(duration_secs)
        };
        let mut parse_errors: u64 = 0;
        let mut printed_details: usize = 0;
        let max_print = if target_exe.is_some() { 30 } else { 10 };
        let mut target_events: u64 = 0;
        let mut no_pid_events: u64 = 0;
        let mut tracker = if background_mode {
            None
        } else {
            target_exe.map(TargetPidTracker::new)
        };
        if let Some(ref mut tracker) = tracker
            && let Ok(processes) = get_processes()
        {
            tracker.update(&processes);
        }
        let mut last_process_update = Instant::now();

        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            if !background_mode && start.elapsed() >= duration {
                break;
            }

            // Обновляем PID tracker каждые 500 мс при наличии target_exe
            if tracker.is_some() && last_process_update.elapsed() >= Duration::from_millis(500) {
                if let Some(ref mut t) = tracker {
                    match get_processes() {
                        Ok(processes) => {
                            t.update(&processes);
                        }
                        Err(_) => {
                            // При ошибке обновления очищаем список PID
                            t.update(&[]);
                        }
                    }
                }
                last_process_update = Instant::now();
            }

            // EvtQuery forward, dynamic query with EventRecordID > last_record_id.
            let query_str = format!(
                "*[System[(EventID=3008 or EventID=3018 or EventID=3020) and EventRecordID > {}]]",
                last_record_id
            );
            let query_wide: Vec<u16> = query_str.encode_utf16().chain(std::iter::once(0)).collect();
            let query_handle: EVT_HANDLE = EvtQuery(
                0,
                channel_wide.as_ptr(),
                query_wide.as_ptr(),
                EvtQueryChannelPath | EvtQueryForwardDirection,
            );
            if query_handle == 0 {
                let err = windows_sys::Win32::Foundation::GetLastError();
                if err == ERROR_NO_MORE_ITEMS {
                    std::thread::sleep(Duration::from_millis(POLL_TIMEOUT_MS as u64));
                    continue;
                }
                collector_error = Some(EventLogError(format!("EvtQuery failed (error {})", err)));
                break;
            }

            let render_context: EVT_HANDLE =
                EvtCreateRenderContext(XPATH_COUNT, xpath_ptrs.as_ptr(), EvtRenderContextValues);
            if render_context == 0 {
                EvtClose(query_handle);
                collector_error = Some(EventLogError(format!(
                    "EvtCreateRenderContext failed (error {})",
                    windows_sys::Win32::Foundation::GetLastError()
                )));
                break;
            }

            let mut events: [isize; EVT_NEXT_BATCH as usize] = [0; EVT_NEXT_BATCH as usize];
            let mut returned: u32 = 0;

            let ok = EvtNext(
                query_handle,
                EVT_NEXT_BATCH,
                events.as_mut_ptr(),
                0,
                0,
                &mut returned,
            );

            if ok == FALSE {
                let err = windows_sys::Win32::Foundation::GetLastError();
                EvtClose(query_handle);
                EvtClose(render_context);
                if err == ERROR_NO_MORE_ITEMS || err == ERROR_TIMEOUT {
                    std::thread::sleep(Duration::from_millis(POLL_TIMEOUT_MS as u64));
                    continue;
                }
                collector_error = Some(EventLogError(format!("EvtNext failed (error {})", err)));
                break;
            }

            for event_handle in events.iter().take(returned as usize) {
                if *event_handle == 0 {
                    continue;
                }

                // Read EventRecordID and skip events <= last_record_id.
                let event_record_id = match read_event_record_id(*event_handle, record_id_context) {
                    Ok(id) => id,
                    Err(e) => {
                        EvtClose(*event_handle);
                        EvtClose(render_context);
                        EvtClose(query_handle);
                        return Err(e);
                    }
                };
                if event_record_id <= last_record_id {
                    EvtClose(*event_handle);
                    continue;
                }
                last_record_id = event_record_id;
                stats.received.fetch_add(1, Ordering::Relaxed);

                // Двухэтапный EvtRender: сначала получаем необходимый размер,
                // затем выделяем буфер с правильным выравниванием и рендерим.
                let mut buffer_size: u32 = 0;
                let mut property_count: u32 = 0;

                // Первый вызов: buffer = NULL, получаем bufferused (необходимый размер).
                // Проверяем ERROR_INSUFFICIENT_BUFFER; не требуем property_count > 0.
                let first_result = EvtRender(
                    render_context,
                    *event_handle,
                    EvtRenderEventValues,
                    0,
                    std::ptr::null_mut(),
                    &mut buffer_size,
                    &mut property_count,
                );

                if first_result != FALSE
                    || windows_sys::Win32::Foundation::GetLastError() != ERROR_INSUFFICIENT_BUFFER
                    || buffer_size == 0
                {
                    parse_errors += 1;
                    stats.parse_errors.fetch_add(1, Ordering::Relaxed);
                    if !background_mode && parse_errors <= 3 {
                        eprintln!(
                            "EvtRender size query failed (error {})",
                            windows_sys::Win32::Foundation::GetLastError()
                        );
                    }
                    EvtClose(*event_handle);
                    continue;
                }

                // Выделяем буфер с учётом выравнивания EVT_VARIANT.
                let alignment = std::mem::align_of::<EVT_VARIANT>();
                let element_size = std::mem::size_of::<EVT_VARIANT>();
                let aligned_size = (buffer_size as usize + alignment - 1) & !(alignment - 1);
                let element_count = aligned_size.div_ceil(element_size);
                let mut buffer: Vec<EVT_VARIANT> = vec![EVT_VARIANT::default(); element_count];

                let render_ok = EvtRender(
                    render_context,
                    *event_handle,
                    EvtRenderEventValues,
                    aligned_size as u32,
                    buffer.as_mut_ptr() as *mut std::ffi::c_void,
                    &mut buffer_size,
                    &mut property_count,
                );

                if render_ok == TRUE
                    && property_count == XPATH_COUNT
                    && property_count as usize <= buffer.len()
                    && buffer_size as usize <= aligned_size
                    && (property_count as usize * std::mem::size_of::<EVT_VARIANT>())
                        <= buffer_size as usize
                {
                    let rendered: &[EVT_VARIANT] = &buffer[..property_count as usize];
                    match build_observation(rendered) {
                        Some(observation) => {
                            stats.parsed.fetch_add(1, Ordering::Relaxed);

                            // Передаём также неуспешные запросы и ответы без IPv4:
                            // они нужны для честного счётчика целевых событий.
                            // Сопоставление доменов отдельно проверяет статус и адреса.
                            if background_mode {
                                if let Some(ref mut cb) = on_observation {
                                    cb(observation);
                                }
                            } else {
                                // Фильтрация по target_exe
                                if let Some(ref t) = tracker {
                                    match observation.client_pid {
                                        Some(pid) if t.pids().contains(&pid) => {
                                            target_events += 1;
                                            if printed_details < max_print {
                                                print_observation(&observation);
                                                printed_details += 1;
                                            }
                                        }
                                        Some(_) => {
                                            // Не целевой PID - пропускаем вывод, но закрываем handle
                                        }
                                        None => {
                                            no_pid_events += 1;
                                            // События без ClientPID не выводим при фильтрации
                                        }
                                    }
                                } else {
                                    // Прежнее поведение probe() - выводим все события
                                    if printed_details < max_print {
                                        print_observation(&observation);
                                        printed_details += 1;
                                    }
                                }
                            }
                        }
                        None => {
                            parse_errors += 1;
                            stats.parse_errors.fetch_add(1, Ordering::Relaxed);
                            if !background_mode && parse_errors <= 3 {
                                eprintln!("DNS event parse error: missing fields");
                            }
                        }
                    }
                } else {
                    parse_errors += 1;
                    stats.parse_errors.fetch_add(1, Ordering::Relaxed);
                    if !background_mode && parse_errors <= 3 {
                        eprintln!(
                            "EvtRender failed (error {})",
                            windows_sys::Win32::Foundation::GetLastError()
                        );
                    }
                }

                // Close the event handle
                EvtClose(*event_handle);
            }

            EvtClose(render_context);
            EvtClose(query_handle);

            // Pause after incomplete batch to avoid busy loop.
            if returned < EVT_NEXT_BATCH {
                std::thread::sleep(Duration::from_millis(POLL_TIMEOUT_MS as u64));
            }
        }

        EvtClose(record_id_context);

        if !background_mode {
            println!("=== DNS Event Log Probe Results ===");
            let counts = stats.counts();
            println!("Total events received: {}", counts.received);
            println!("Successfully parsed events: {}", counts.parsed);
            println!("Parse errors: {}", parse_errors);
            println!("Detailed events printed: {}", printed_details);
            if target_exe.is_some() {
                println!("Target events (matched PID): {}", target_events);
                println!("Events without ClientPID: {}", no_pid_events);
            }
        }
    }

    match collector_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Read EventRecordID from event via EvtRender.
unsafe fn read_event_record_id(
    event: EVT_HANDLE,
    context: EVT_HANDLE,
) -> Result<u64, EventLogError> {
    let mut buffer_size: u32 = 0;
    let mut property_count: u32 = 0;

    unsafe {
        let result = EvtRender(
            context,
            event,
            EvtRenderEventValues,
            0,
            std::ptr::null_mut(),
            &mut buffer_size,
            &mut property_count,
        );

        if result != FALSE
            || windows_sys::Win32::Foundation::GetLastError() != ERROR_INSUFFICIENT_BUFFER
            || buffer_size == 0
        {
            return Err(EventLogError(format!(
                "EvtRender size query for record id failed (error {})",
                windows_sys::Win32::Foundation::GetLastError()
            )));
        }
    }

    let alignment = std::mem::align_of::<EVT_VARIANT>();
    let element_size = std::mem::size_of::<EVT_VARIANT>();
    let aligned_size = (buffer_size as usize + alignment - 1) & !(alignment - 1);
    let element_count = aligned_size.div_ceil(element_size);
    let mut buffer: Vec<EVT_VARIANT> = vec![EVT_VARIANT::default(); element_count];

    unsafe {
        let render_ok = EvtRender(
            context,
            event,
            EvtRenderEventValues,
            aligned_size as u32,
            buffer.as_mut_ptr() as *mut std::ffi::c_void,
            &mut buffer_size,
            &mut property_count,
        );

        if render_ok != TRUE || property_count < 1 || buffer.is_empty() {
            return Err(EventLogError(format!(
                "EvtRender record id failed (error {})",
                windows_sys::Win32::Foundation::GetLastError()
            )));
        }
    }

    variant_u64(&buffer[0]).ok_or_else(|| EventLogError("Invalid record id type".into()))
}

/// Fetch last EventRecordID via EvtQueryReverseDirection.
unsafe fn fetch_latest_record_id(
    channel_wide: *const u16,
    context: EVT_HANDLE,
) -> Result<u64, EventLogError> {
    let query_str: Vec<u16> = DNS_QUERY.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let query: EVT_HANDLE = EvtQuery(
            0,
            channel_wide,
            query_str.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        );

        if query == 0 {
            let err = windows_sys::Win32::Foundation::GetLastError();
            return Err(EventLogError(format!(
                "EvtQuery (reverse) failed (error {})",
                err
            )));
        }

        let mut events: [isize; 1] = [0; 1];
        let mut returned: u32 = 0;
        let ok = EvtNext(query, 1, events.as_mut_ptr(), 0, 0, &mut returned);

        if ok == FALSE {
            let err = windows_sys::Win32::Foundation::GetLastError();
            EvtClose(query);
            if err == ERROR_NO_MORE_ITEMS {
                return Ok(0);
            }
            return Err(EventLogError(format!(
                "EvtNext (reverse) failed (error {})",
                err
            )));
        }

        if returned < 1 || events[0] == 0 {
            EvtClose(query);
            return Ok(0);
        }

        let event = events[0];
        let result = read_event_record_id(event, context);
        EvtClose(event);
        EvtClose(query);
        result
    }
}

/// Obertka for probe mode - outputs all events
pub fn probe(duration_secs: u64) -> Result<(), EventLogError> {
    let stop = AtomicBool::new(false);
    run(
        duration_secs,
        None,
        &stop,
        None,
        &DnsCollectorStats::default(),
    )
}

/// Obertka for monitor mode - filters by target_exe
pub fn monitor(exe: &str, duration_secs: u64) -> Result<(), EventLogError> {
    let stop = AtomicBool::new(false);
    run(
        duration_secs,
        Some(exe),
        &stop,
        None,
        &DnsCollectorStats::default(),
    )
}

/// Фоновый режим работы DNS-коллектора.
/// Работает до сигнала остановки, передаёт наблюдения в callback.
pub fn collect_stoppable(
    stop: &AtomicBool,
    on_observation: &mut dyn FnMut(DnsObservation),
    stats: &DnsCollectorStats,
) -> Result<(), EventLogError> {
    run(0, None, stop, Some(on_observation), stats)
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
    fn test_extract_ipv4_comma_separated() {
        let result = extract_ipv4_from_results("8.8.8.8, 8.8.4.4");
        assert_eq!(
            result,
            vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)]
        );
    }

    #[test]
    fn test_extract_ipv4_cname_ignored() {
        let result = extract_ipv4_from_results("cdn.example.com; 93.158.134.3;");
        assert_eq!(result, vec![Ipv4Addr::new(93, 158, 134, 3)]);
    }

    #[test]
    fn test_extract_ipv4_fakeip_kept() {
        let result = extract_ipv4_from_results("198.18.0.1;198.19.255.254");
        assert_eq!(
            result,
            vec![
                Ipv4Addr::new(198, 18, 0, 1),
                Ipv4Addr::new(198, 19, 255, 254)
            ]
        );
    }

    #[test]
    fn test_extract_ipv4_no_addresses() {
        let result = extract_ipv4_from_results("example.com");
        assert_eq!(result, Vec::<Ipv4Addr>::new());
    }

    #[test]
    fn test_extract_ipv4_duplicates_removed() {
        let result = extract_ipv4_from_results("8.8.8.8;8.8.8.8;");
        assert_eq!(result, vec![Ipv4Addr::new(8, 8, 8, 8)]);
    }

    #[test]
    fn test_ipv4_only_for_success_a_query() {
        // Status == 0 is checked before calling this function, so we only test QueryType.
        assert!(ipv4_for_query_type(1, "8.8.8.8") == vec![Ipv4Addr::new(8, 8, 8, 8)]);
        assert_eq!(ipv4_for_query_type(5, "8.8.8.8"), Vec::<Ipv4Addr>::new());
    }

    #[test]
    fn test_aaaa_ipv4_mapped_fakeip() {
        assert_eq!(
            ipv4_for_query_type(28, "::ffff:198.18.15.95; 2001:db8::1; ::ffff:198.18.15.95;"),
            vec![Ipv4Addr::new(198, 18, 15, 95)]
        );
    }

    #[test]
    fn test_aaaa_does_not_invent_ipv4() {
        assert!(ipv4_for_query_type(28, "2001:db8::1; ::198.18.0.1; 198.18.0.2").is_empty());
    }

    #[test]
    fn test_event_3008_execution_pid_fallback() {
        assert_eq!(observation_pid(3008, None, Some(12372)), Some(12372));
        assert_eq!(observation_pid(3008, Some(4440), Some(2420)), Some(4440));
        assert_eq!(observation_pid(3008, Some(0), Some(2420)), None);
        assert_eq!(observation_pid(3008, None, Some(0)), None);
    }

    #[test]
    fn test_service_event_never_uses_execution_pid() {
        for event_id in [3018, 3020] {
            assert_eq!(observation_pid(event_id, None, Some(2420)), None);
            assert_eq!(
                observation_pid(event_id, Some(12372), Some(2420)),
                Some(12372)
            );
        }
    }

    #[test]
    fn test_format_filetime_epoch() {
        assert_eq!(format_filetime(0), "1601-01-01 00:00:00.000 UTC");
    }

    #[test]
    fn test_filetime_to_unix_us_epoch_start() {
        assert_eq!(filetime_to_unix_us(116444736000000000), Some(0));
    }

    #[test]
    fn test_filetime_to_unix_us_one_second_after_epoch() {
        assert_eq!(filetime_to_unix_us(116444736010000000), Some(1000000));
    }

    #[test]
    fn test_filetime_to_unix_us_before_epoch() {
        assert_eq!(filetime_to_unix_us(116444735999999999), None);
    }

    #[test]
    fn test_duration_validation() {
        assert!(probe(0).is_err());
    }

    #[test]
    fn test_collect_stoppable_immediate_stop() {
        let stop = AtomicBool::new(true);
        let mut callback = |_obs: DnsObservation| {
            panic!("Should not be called");
        };
        // Immediate stop should return Ok() without calling callback
        assert!(collect_stoppable(&stop, &mut callback, &DnsCollectorStats::default()).is_ok());
    }
}
