use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

#[derive(Debug)]
pub struct TraceError(String);

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

use ferrisetw::EventRecord;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::provider::kernel_providers::{KernelProvider, TCP_IP_PROVIDER};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{KernelTrace, TraceTrait};

#[derive(Default)]
struct Counters {
    events: AtomicU64,
    parsed: AtomicU64,
    errors: AtomicU64,
}

fn network_provider(
    kernel: &KernelProvider,
    protocol: &'static str,
    counters: Arc<Counters>,
) -> Provider {
    Provider::kernel(kernel)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            let opcode = record.opcode();

            let supported = match protocol {
                "TCP" => matches!(opcode, 10..=13),
                "UDP" => matches!(opcode, 10 | 11),
                _ => false,
            };

            if !supported {
                return;
            }

            counters.events.fetch_add(1, Ordering::Relaxed);

            let schema = match locator.event_schema(record) {
                Ok(schema) => schema,
                Err(error) => {
                    let count = counters.errors.fetch_add(1, Ordering::Relaxed);

                    if count < 3 {
                        eprintln!("{protocol} schema error: {:?}", error);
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
                    let count = counters.parsed.fetch_add(1, Ordering::Relaxed);

                    if count < 10 {
                        println!(
                            "{protocol} opcode={opcode} version={} PID={pid} \
                                 {src}:{} -> {dst}:{} size={size} \
                                 raw_ports={sport},{dport}",
                            record.version(),
                            u16::from_be(sport),
                            u16::from_be(dport),
                        );
                    }
                }

                other => {
                    let count = counters.errors.fetch_add(1, Ordering::Relaxed);

                    if count < 3 {
                        eprintln!("{protocol} parse error: {:?}", other);
                    }
                }
            }
        })
        .build()
}

pub fn probe(duration: Duration) -> Result<(), TraceError> {
    let tcp = Arc::new(Counters::default());
    let udp = Arc::new(Counters::default());

    let udp_kernel = KernelProvider::new("bf3a50c5-a9c9-4988-a005-2df0b7c80f80".into(), 0x00010000);

    let tcp_provider = network_provider(&TCP_IP_PROVIDER, "TCP", Arc::clone(&tcp));
    let udp_provider = network_provider(&udp_kernel, "UDP", Arc::clone(&udp));

    let session_name = format!("GameNetCheck-Rust-{}", std::process::id());

    println!("ETW session: {}", session_name);

    let (trace, handle) = KernelTrace::new()
        .named(session_name)
        .enable(tcp_provider)
        .enable(udp_provider)
        .start()
        .map_err(|e| TraceError(format!("KernelTrace::start failed: {:?}", e)))?;

    let worker = thread::spawn(move || {
        KernelTrace::process_from_handle(handle)
            .map_err(|e| TraceError(format!("KernelTrace::process_from_handle failed: {:?}", e)))
    });

    thread::sleep(duration);

    trace
        .stop()
        .map_err(|e| TraceError(format!("KernelTrace::stop failed: {:?}", e)))?;

    let worker_result = worker.join();

    match worker_result {
        Ok(result) => match result {
            Ok(()) => {}
            Err(error) => return Err(TraceError(format!("ETW worker failed: {:?}", error))),
        },
        Err(e) => {
            return Err(TraceError(format!(
                "ETW worker thread panic or join failed: {:?}",
                e
            )));
        }
    };

    println!("TCP events: {}", tcp.events.load(Ordering::Relaxed));
    println!("TCP parsed: {}", tcp.parsed.load(Ordering::Relaxed));
    println!("TCP errors: {}", tcp.errors.load(Ordering::Relaxed));

    println!("UDP events: {}", udp.events.load(Ordering::Relaxed));
    println!("UDP parsed: {}", udp.parsed.load(Ordering::Relaxed));
    println!("UDP errors: {}", udp.errors.load(Ordering::Relaxed));

    println!("ETW session stopped");

    Ok(())
}
