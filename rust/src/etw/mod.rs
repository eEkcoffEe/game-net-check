use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ferrisetw::EventRecord;

use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::provider::kernel_providers::{KernelProvider, TCP_IP_PROVIDER};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{KernelTrace, TraceTrait};

use crate::network::{EtwEvent, EtwEventKind, FlowKey, Protocol};

pub type EtwCallback = Arc<dyn Fn(EtwEvent) + Send + Sync + 'static>;

#[derive(Debug)]
pub struct TraceError(String);

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Default)]
struct Counters {
    events: AtomicU64,
    parsed: AtomicU64,
    errors: AtomicU64,
    opcodes: [AtomicU64; 4],
    matched: [AtomicU64; 4],
}

fn network_provider(
    kernel: &KernelProvider,
    protocol: Protocol,
    local_ip: Option<Ipv4Addr>,
    _counters: Arc<Counters>,
    _callback: Option<EtwCallback>,
) -> Provider {
    let counters = _counters.clone();
    let callback = _callback.clone();

    Provider::kernel(kernel)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            let opcode = record.opcode();

            let (event_kind, _direction) = match protocol {
                Protocol::Tcp => match opcode {
                    10 => (EtwEventKind::Send, "outbound"),
                    11 => (EtwEventKind::Receive, "inbound"),
                    12 => (EtwEventKind::Connect, "outbound"),
                    13 => (EtwEventKind::Disconnect, "none"),
                    _ => return,
                },
                Protocol::Udp => match opcode {
                    10 => (EtwEventKind::Send, "outbound"),
                    11 => (EtwEventKind::Receive, "inbound"),
                    _ => return,
                },
            };

            let index = usize::from(opcode - 10);

            counters.events.fetch_add(1, Ordering::Relaxed);
            counters.opcodes[index].fetch_add(1, Ordering::Relaxed);

            let schema = match locator.event_schema(record) {
                Ok(schema) => schema,
                Err(error) => {
                    if counters.errors.fetch_add(1, Ordering::Relaxed) < 3 {
                        eprintln!("{protocol} schema error: {error:?}");
                    }
                    return;
                }
            };

            let parser = Parser::create(record, &schema);

            let fields = (
                parser.try_parse::<u32>("PID"),
                parser.try_parse::<IpAddr>("saddr"),
                parser.try_parse::<IpAddr>("daddr"),
                parser.try_parse::<u16>("sport"),
                parser.try_parse::<u16>("dport"),
                parser.try_parse::<u32>("size"),
            );

            match fields {
                (Ok(pid), Ok(src), Ok(dst), Ok(sport), Ok(dport), Ok(size)) => {
                    let Some(capture_time_us) = windows_time_to_unix_us(record.raw_timestamp())
                    else {
                        if counters.errors.fetch_add(1, Ordering::Relaxed) < 3 {
                            eprintln!("ETW invalid timestamp: {}", record.raw_timestamp());
                        }
                        return;
                    };

                    counters.parsed.fetch_add(1, Ordering::Relaxed);

                    let sport = u16::from_be(sport);
                    let dport = u16::from_be(dport);

                    let etw_event = EtwEvent {
                        flow_key: match local_ip {
                            Some(local) => {
                                let (IpAddr::V4(src), IpAddr::V4(dst)) = (src, dst) else {
                                    return;
                                };

                                let (local_port, remote_ip, remote_port) =
                                    match (src == local, dst == local) {
                                        (true, false) => (sport, dst, dport),
                                        (false, true) => (dport, src, sport),
                                        _ => return,
                                    };

                                FlowKey {
                                    protocol,
                                    local_ip: local,
                                    local_port,
                                    remote_ip,
                                    remote_port,
                                }
                            }
                            None => {
                                let count = counters.matched[index].fetch_add(1, Ordering::Relaxed);
                                if count < 3 {
                                    println!(
                                        "ETW event={:?} PID={} sport={} dport={} size={}",
                                        event_kind, pid, sport, dport, size
                                    );
                                }
                                return;
                            }
                        },
                        pid,
                        kind: event_kind,
                        size,
                        capture_time_us,
                    };

                    let count = counters.matched[index].fetch_add(1, Ordering::Relaxed);

                    if let Some(cb) = callback.as_ref() {
                        cb(etw_event.clone());
                    } else if count < 3 {
                        println!(
                            "ETW event={:?} flow_key={} PID={} size={} capture_time_us={}",
                            etw_event.kind,
                            etw_event.flow_key,
                            etw_event.pid,
                            etw_event.size,
                            etw_event.capture_time_us
                        );
                    }
                }
                other => {
                    if counters.errors.fetch_add(1, Ordering::Relaxed) < 3 {
                        eprintln!("ETW parse error: {other:?}");
                    }
                }
            }
        })
        .build()
}

fn print_stats(protocol: &str, counters: &Counters, opcodes: &[u8]) {
    println!(
        "{protocol} events: {}",
        counters.events.load(Ordering::Relaxed)
    );
    println!(
        "{protocol} parsed: {}",
        counters.parsed.load(Ordering::Relaxed)
    );
    println!(
        "{protocol} errors: {}",
        counters.errors.load(Ordering::Relaxed)
    );

    for &opcode in opcodes {
        let index = usize::from(opcode - 10);

        println!(
            "{protocol} opcode={opcode} total={} matched={}",
            counters.opcodes[index].load(Ordering::Relaxed),
            counters.matched[index].load(Ordering::Relaxed),
        );
    }
}

fn windows_time_to_unix_us(raw_timestamp: i64) -> Option<u64> {
    let ticks = raw_timestamp.checked_sub(116_444_736_000_000_000)?;
    Some(u64::try_from(ticks).ok()? / 10)
}

fn protocol_to_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "TCP",
        Protocol::Udp => "UDP",
    }
}

pub fn probe_with_callback(
    local_ip: Option<Ipv4Addr>,
    duration: Duration,
    callback: Option<EtwCallback>,
) -> Result<(), TraceError> {
    probe_stoppable(
        local_ip,
        Some(duration),
        Arc::new(AtomicBool::new(false)),
        callback,
    )
}

/// Непрерывный мониторинг с внешней остановкой по сигналу `stop`
/// и опциональной длительностью (`None` — без ограничения времени).
pub fn probe_stoppable(
    local_ip: Option<Ipv4Addr>,
    duration: Option<Duration>,
    stop: Arc<AtomicBool>,
    callback: Option<EtwCallback>,
) -> Result<(), TraceError> {
    let tcp = Arc::new(Counters::default());
    let udp = Arc::new(Counters::default());

    let udp_kernel = KernelProvider::new("bf3a50c5-a9c9-4988-a005-2df0b7c80f80".into(), 0x00010000);

    let tcp_provider = network_provider(
        &TCP_IP_PROVIDER,
        Protocol::Tcp,
        local_ip,
        Arc::clone(&tcp),
        callback.clone(),
    );

    let udp_provider = network_provider(
        &udp_kernel,
        Protocol::Udp,
        local_ip,
        Arc::clone(&udp),
        callback.clone(),
    );

    let session_name = format!("GameNetCheck-Rust-{}", std::process::id());

    println!("ETW session: {session_name}");

    let (trace, handle) = KernelTrace::new()
        .named(session_name)
        .enable(tcp_provider)
        .enable(udp_provider)
        .start()
        .map_err(|e| TraceError(format!("ETW start failed: {e:?}")))?;

    let worker = thread::spawn(move || {
        KernelTrace::process_from_handle(handle)
            .map_err(|e| TraceError(format!("ETW processing failed: {e:?}")))
    });

    // Ожидание с периодической проверкой сигнала остановки,
    // без длительного блокирующего сна.
    const POLL_INTERVAL: Duration = Duration::from_millis(50);

    let start = Instant::now();

    // Штатная остановка: по сигналу или по истечении длительности.
    let mut stopped = false;

    loop {
        if stop.load(Ordering::Relaxed) {
            stopped = true;
            break;
        }

        // Преждевременное завершение рабочего потока: выйти из ожидания
        // и не допускать бесконечного ожидания.
        if worker.is_finished() {
            break;
        }

        let wait = match duration {
            Some(limit) => {
                let elapsed = start.elapsed();

                if elapsed >= limit {
                    stopped = true;
                    break;
                }

                POLL_INTERVAL.min(limit - elapsed)
            }
            None => POLL_INTERVAL,
        };

        thread::sleep(wait);
    }

    trace
        .stop()
        .map_err(|e| TraceError(format!("ETW stop failed: {e:?}")))?;

    let result = worker
        .join()
        .map_err(|_| TraceError("ETW worker panic".into()))?;

    if !stopped {
        // Рабочий поток завершился до штатной остановки: это ошибка,
        // даже если он вернул Ok; ошибки обработки не скрываем.
        result?;

        return Err(TraceError("ETW worker terminated early".into()));
    }

    result?;

    print_stats(protocol_to_name(Protocol::Tcp), &tcp, &[10, 11, 12, 13]);
    print_stats(protocol_to_name(Protocol::Udp), &udp, &[10, 11]);

    println!("ETW session stopped");

    Ok(())
}

pub fn probe(local_ip: Option<Ipv4Addr>, duration: Duration) -> Result<(), TraceError> {
    probe_with_callback(local_ip, duration, None)
}

pub fn probe_with_callback_ipv4(ip_addr: &str) -> Result<u64, TraceError> {
    let ip = ip_addr
        .parse::<Ipv4Addr>()
        .map_err(|e| TraceError(format!("Invalid IPv4 address: {}", e)))?;

    // Счётчик для callback-событий
    let callback_counter = Arc::new(AtomicU64::new(0));

    // Создаём callback, который увеличивает счётчик при каждом событии
    let local_ip_for_callback = Some(ip);
    let callback_counter_clone = Arc::clone(&callback_counter);
    let etw_callback: EtwCallback = Arc::new(move |_event: EtwEvent| {
        callback_counter_clone.fetch_add(1, Ordering::Relaxed);
    });

    probe_with_callback(
        local_ip_for_callback,
        Duration::from_secs(10),
        Some(etw_callback),
    )?;

    Ok(callback_counter.load(Ordering::Relaxed))
}
