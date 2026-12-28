use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::processes::get_processes;
use crate::target_pids::TargetPidTracker;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, FALSE, TRUE, WAIT_FAILED,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_VARIANT, EVT_VARIANT_TYPE_MASK, EvtClose, EvtCreateRenderContext, EvtNext,
    EvtRender, EvtRenderContextValues, EvtRenderEventValues, EvtSubscribe,
    EvtSubscribeToFutureEvents, EvtVarTypeByte, EvtVarTypeFileTime, EvtVarTypeHexInt32,
    EvtVarTypeInt16, EvtVarTypeInt32, EvtVarTypeInt64, EvtVarTypeNull, EvtVarTypeString,
    EvtVarTypeUInt16, EvtVarTypeUInt32, EvtVarTypeUInt64,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

const DNS_LOG_CHANNEL: &str = "Microsoft-Windows-DNS-Client/Operational";
const DNS_QUERY: &str = "*[System[(EventID=3018 or EventID=3020)]]";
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
];
const XPATH_COUNT: u32 = 9;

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

/// IPv4-адреса при успешном статусе и прямом запросе.
fn ipv4_for_query_type(query_type: u32, query_results: &str) -> Vec<Ipv4Addr> {
    if query_type == 1 {
        extract_ipv4_from_results(query_results)
    } else {
        Vec::new()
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
    let client_pid = values.get(3).and_then(variant_u32);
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
) -> Result<(), EventLogError> {
    let background_mode = on_observation.is_some();
    if !background_mode && duration_secs == 0 {
        return Err(EventLogError(
            "Duration must be greater than 0 seconds".into(),
        ));
    }

    // Early return before creating any Windows handles.
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }

    let channel_wide: Vec<u16> = DNS_LOG_CHANNEL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let query_wide: Vec<u16> = DNS_QUERY.encode_utf16().chain(std::iter::once(0)).collect();

    // Подготавливаем XPath-строки в UTF-16 для EvtCreateRenderContext.
    let xpath_wide: Vec<Vec<u16>> = XPATHS
        .iter()
        .map(|s| s.encode_utf16().chain(std::iter::once(0)).collect())
        .collect();
    let xpath_ptrs: Vec<*const u16> = xpath_wide.iter().map(|v| v.as_ptr()).collect();

    let mut evtnext_error: Option<EventLogError> = None;

    unsafe {
        // Create a manual-reset event for synchronous subscription mode.
        let signal_event = CreateEventW(
            std::ptr::null(), // lpEventAttributes: default security
            1,                // bManualReset: manual reset (not auto)
            0,                // bInitialState: not signaled initially
            std::ptr::null(), // lpName: unnamed (anonymous)
        );

        if signal_event.is_null() {
            return Err(EventLogError(format!(
                "CreateEventW failed (error {})",
                windows_sys::Win32::Foundation::GetLastError()
            )));
        }

        // Render context с явными XPath-выражениями (EvtRenderContextValues).
        let render_context: EVT_HANDLE =
            EvtCreateRenderContext(XPATH_COUNT, xpath_ptrs.as_ptr(), EvtRenderContextValues);
        if render_context == 0 {
            CloseHandle(signal_event);
            return Err(EventLogError(format!(
                "EvtCreateRenderContext failed (error {})",
                windows_sys::Win32::Foundation::GetLastError()
            )));
        }

        // Subscribe to future events on the DNS Client Operational log.
        // Synchronous mode: callback is NULL, events are pulled via EvtNext.
        let subscription: EVT_HANDLE = EvtSubscribe(
            0,                          // session: NULL
            signal_event,               // signalevent: signal when events available
            channel_wide.as_ptr(),      // channelpath
            query_wide.as_ptr(),        // query: filter EventID 3018/3020
            0,                          // bookmark: NULL
            std::ptr::null(),           // context: NULL
            None,                       // callback: NULL = synchronous
            EvtSubscribeToFutureEvents, // flags: only new events
        );

        if subscription == 0 {
            EvtClose(render_context);
            CloseHandle(signal_event);
            return Err(EventLogError(format!(
                "EvtSubscribe failed (error {})",
                windows_sys::Win32::Foundation::GetLastError()
            )));
        }

        if background_mode {
            // No startup banner in background mode.
        } else {
            println!("DNS Event Log probe started");
            println!("Channel: {}", DNS_LOG_CHANNEL);
            println!("Query: {}", DNS_QUERY);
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
        let mut total_events: u64 = 0;
        let mut parsed_events: u64 = 0;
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

            // Wait for signal_event before calling EvtNext (pull-mode subscription).
            let wait_result = WaitForSingleObject(signal_event, POLL_TIMEOUT_MS);
            if wait_result == WAIT_TIMEOUT {
                // No events within timeout; continue the loop.
                continue;
            }
            if wait_result == WAIT_FAILED {
                evtnext_error = Some(EventLogError(format!(
                    "WaitForSingleObject failed (error {})",
                    windows_sys::Win32::Foundation::GetLastError()
                )));
                break;
            }

            // WAIT_OBJECT_0: signal_event is signaled, events are available.
            // Collect a batch of event handles via EvtNext.
            let mut events: [isize; EVT_NEXT_BATCH as usize] = [0; EVT_NEXT_BATCH as usize];
            let mut returned: u32 = 0;

            let ok = EvtNext(
                subscription,
                EVT_NEXT_BATCH,
                events.as_mut_ptr(),
                0, // timeout: 0 because we already waited for the signal
                0, // flags
                &mut returned,
            );

            if ok == FALSE {
                let err = windows_sys::Win32::Foundation::GetLastError();
                if err == ERROR_NO_MORE_ITEMS {
                    // No more events; reset signal and wait again.
                    ResetEvent(signal_event);
                    continue;
                }
                // Any other error: record it, break, then release handles below.
                evtnext_error = Some(EventLogError(format!("EvtNext failed (error {})", err)));
                break;
            }

            for event_handle in events.iter().take(returned as usize) {
                if *event_handle == 0 {
                    continue;
                }

                total_events += 1;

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
                    && (property_count as usize * std::mem::size_of::<EVT_VARIANT>())
                        <= buffer_size as usize
                {
                    let rendered: &[EVT_VARIANT] = &buffer[..property_count as usize];
                    match build_observation(rendered) {
                        Some(observation) => {
                            parsed_events += 1;

                            // В фоновом режиме передаём observation в callback
                            // при ClientPID, status == 0, query_type == 1, непустом ipv4_addresses
                            if background_mode {
                                let should_call = observation.client_pid.is_some()
                                    && observation.status == Some(0)
                                    && observation.query_type == 1
                                    && !observation.ipv4_addresses.is_empty();
                                if should_call {
                                    if let Some(ref mut cb) = on_observation {
                                        cb(observation);
                                    }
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
                            if !background_mode && parse_errors <= 3 {
                                eprintln!("DNS event parse error: missing fields");
                            }
                        }
                    }
                } else {
                    parse_errors += 1;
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
        }

        // Close the subscription and render context handles
        EvtClose(subscription);
        EvtClose(render_context);
        // Close the signal event handle
        CloseHandle(signal_event);

        if !background_mode {
            println!("=== DNS Event Log Probe Results ===");
            println!("Total events received: {}", total_events);
            println!("Successfully parsed events: {}", parsed_events);
            println!("Parse errors: {}", parse_errors);
            println!("Detailed events printed: {}", printed_details);
            if target_exe.is_some() {
                println!("Target events (matched PID): {}", target_events);
                println!("Events without ClientPID: {}", no_pid_events);
            }
        }
    }

    match evtnext_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Obertka for probe mode - outputs all events
pub fn probe(duration_secs: u64) -> Result<(), EventLogError> {
    let stop = AtomicBool::new(false);
    run(duration_secs, None, &stop, None)
}

/// Obertka for monitor mode - filters by target_exe
pub fn monitor(exe: &str, duration_secs: u64) -> Result<(), EventLogError> {
    let stop = AtomicBool::new(false);
    run(duration_secs, Some(exe), &stop, None)
}

/// Фоновый режим работы DNS-коллектора.
/// Работает до сигнала остановки, передаёт наблюдения в callback.
pub fn collect_stoppable(
    stop: &AtomicBool,
    on_observation: &mut dyn FnMut(DnsObservation),
) -> Result<(), EventLogError> {
    run(0, None, stop, Some(on_observation))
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
        assert!(collect_stoppable(&stop, &mut callback).is_ok());
    }
}
