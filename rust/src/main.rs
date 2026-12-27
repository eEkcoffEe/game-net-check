mod correlation;
mod flow_stats;
mod git_repository;
mod gui;
mod ownership;
mod tcp_diagnostics;
mod udp_diagnostics;

mod reorder;

mod target_pids;

mod monitor_core;

mod monitor_pipeline;

mod capture;
mod etw;
mod interfaces;
mod live_capture;
mod live_monitor;
mod network;
mod podkop_rules;
mod processes;
mod recording;
mod settings;

use std::io::Write;
use std::process::ExitCode;

/// Отсоединяет консоль от процесса, чтобы GUI не имел постоянно открытой консоли.
#[cfg(windows)]
fn free_console() {
    use windows_sys::Win32::System::Console::FreeConsole;
    unsafe {
        FreeConsole();
    }
}

#[cfg(not(windows))]
fn free_console() {
    // На не-Windows платформах консоль не отсоединяется
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    match args.as_slice() {
        [] => {
            // GUI режим — отсоединяем консоль перед запуском
            free_console();
            match gui::run() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("GUI error: {error}");
                    ExitCode::FAILURE
                }
            }
        }

        [arg] if arg == "--interfaces" => match interfaces::get_interfaces() {
            Ok(devices) => {
                println!("Found {} network interfaces:", devices.len());

                for device in devices {
                    println!("Name: {}", device.name);
                    println!(
                        "Description: {}",
                        device.description.as_deref().unwrap_or("-")
                    );

                    for ip in device.ipv4_addresses {
                        println!("IPv4: {ip}");
                    }

                    println!();
                }

                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Npcap error: {error}");
                ExitCode::FAILURE
            }
        },

        [arg] if arg == "--processes" => match processes::get_processes() {
            Ok(items) => {
                println!("Found {} processes:", items.len());

                for process in items {
                    println!("{} | {}", process.pid, process.name);
                }

                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Process enumeration error: {error}");
                ExitCode::FAILURE
            }
        },

        [arg, ip] if arg == "--capture" => match ip.parse::<std::net::Ipv4Addr>() {
            Ok(local_ip) => {
                println!("Capturing traffic for {local_ip}...");
                println!("Duration: 10 seconds");

                match capture::capture_for(local_ip, std::time::Duration::from_secs(10)) {
                    Ok(stats) => {
                        println!("Interface: {}", stats.interface_name);
                        println!("Packets: {}", stats.packets);
                        println!("Bytes: {}", stats.bytes);
                        println!("Datalink: {}", stats.datalink);
                        println!("TCP outbound: {}", stats.tcp_outbound);
                        println!("TCP inbound: {}", stats.tcp_inbound);
                        println!("UDP outbound: {}", stats.udp_outbound);
                        println!("UDP inbound: {}", stats.udp_inbound);
                        println!("Skipped: {}", stats.skipped);
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("Capture error: {error}");
                        ExitCode::FAILURE
                    }
                }
            }
            Err(error) => {
                eprintln!("Invalid IPv4 address: {error}");
                ExitCode::FAILURE
            }
        },

        [arg] if arg == "--etw" => match etw::probe(None, std::time::Duration::from_secs(10)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("ETW error: {error}");
                ExitCode::FAILURE
            }
        },

        [arg, ip] if arg == "--etw-callback" => match etw::probe_with_callback_ipv4(ip) {
            Ok(count) => {
                println!("ETW callback events: {count}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("ETW error: {error}");
                ExitCode::FAILURE
            }
        },

        [arg, ip] if arg == "--etw" => match ip.parse::<std::net::Ipv4Addr>() {
            Ok(local_ip) => match etw::probe(Some(local_ip), std::time::Duration::from_secs(10)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ETW error: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(error) => {
                eprintln!("Invalid IPv4 address: {error}");
                ExitCode::FAILURE
            }
        },

        [arg, ip] if arg == "--capture-batch" => match ip.parse::<std::net::Ipv4Addr>() {
            Ok(local_ip) => {
                println!("Capturing batch for {local_ip}...");
                println!("Duration: 10 seconds");

                match live_capture::collect_batch(local_ip, std::time::Duration::from_secs(10)) {
                    Ok(batch) => {
                        println!("ETW events collected: {}", batch.etw_events.len());
                        println!("Npcap packets collected: {}", batch.packets.len());
                        println!("ETW events dropped: {}", batch.dropped_etw);
                        println!("Npcap packets dropped: {}", batch.dropped_packets);
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("Capture batch error: {error}");
                        ExitCode::FAILURE
                    }
                }
            }
            Err(error) => {
                eprintln!("Invalid IPv4 address: {error}");
                ExitCode::FAILURE
            }
        },

        [arg, ip, exe] if arg == "--correlate" => match ip.parse::<std::net::Ipv4Addr>() {
            Ok(local_ip) => match run_correlation(local_ip, exe) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("Correlation error: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(error) => {
                eprintln!("Invalid IPv4 address: {error}");
                ExitCode::FAILURE
            }
        },

        [arg, ip, exe, seconds, file] if arg == "--record" => {
            match ip.parse::<std::net::Ipv4Addr>() {
                Ok(local_ip) => match run_record(local_ip, exe, seconds, file) {
                    Ok(complete) => {
                        if complete {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::FAILURE
                        }
                    }
                    Err(error) => {
                        eprintln!("Recording error: {error}");
                        ExitCode::FAILURE
                    }
                },
                Err(error) => {
                    eprintln!("Invalid IPv4 address: {error}");
                    ExitCode::FAILURE
                }
            }
        }

        [arg, ip, exe, seconds] if arg == "--monitor" => match ip.parse::<std::net::Ipv4Addr>() {
            Ok(local_ip) => match run_monitor(local_ip, exe, seconds) {
                Ok(complete) => {
                    if complete {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(error) => {
                    eprintln!("Monitor error: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(error) => {
                eprintln!("Invalid IPv4 address: {error}");
                ExitCode::FAILURE
            }
        },

        [arg, file] if arg == "--replay" => match run_replay(file) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Replay error: {error}");
                ExitCode::FAILURE
            }
        },

        _ => {
            eprintln!(
                "Usage: game-net-check [--interfaces] [--processes] [--capture IPv4] [--etw [IPv4]] [--etw-callback IPv4] [--capture-batch IPv4] [--correlate IPv4 EXE] [--record IPv4 EXE SECONDS FILE] [--monitor IPv4 EXE SECONDS] [--replay FILE]"
            );
            ExitCode::FAILURE
        }
    }
}

/// Коррелирует пакеты Npcap с событиями ETW для процессов, имя которых
/// соответствует EXE без учёта регистра
fn run_correlation(local_ip: std::net::Ipv4Addr, exe: &str) -> Result<(), String> {
    use std::collections::HashSet;

    let processes = processes::get_processes()
        .map_err(|error| format!("Process enumeration error: {error}"))?;

    let mut target_pids: HashSet<u32> = HashSet::new();
    for process in &processes {
        if process.name.eq_ignore_ascii_case(exe) {
            target_pids.insert(process.pid);
        }
    }

    if target_pids.is_empty() {
        return Err(format!("Process matching {exe} not found"));
    }

    println!("Capturing traffic for {local_ip}...");
    println!("Duration: 10 seconds");

    let batch = live_capture::collect_batch(local_ip, std::time::Duration::from_secs(10))
        .map_err(|error| format!("Capture batch error: {error}"))?;

    if batch.dropped_etw > 0 || batch.dropped_packets > 0 {
        println!("ETW events dropped: {}", batch.dropped_etw);
        println!("Npcap packets dropped: {}", batch.dropped_packets);
        return Err("Incomplete capture: some events were dropped".to_string());
    }

    analyze_batch(batch, exe, &target_pids);

    Ok(())
}

/// Максимальный размер файла диагностического захвата (128 МиБ)
const MAX_RECORDING_BYTES: u64 = 128 * 1024 * 1024;

/// Анализирует ранее сохранённый диагностический захват из файла.
/// Не запускает ETW, Npcap и поиск текущих процессов; использует
/// сохранённые target_process и target_pids
fn run_replay(file: &str) -> Result<(), String> {
    use std::collections::HashSet;

    let metadata =
        std::fs::metadata(file).map_err(|error| format!("Recording file error: {error}"))?;
    if metadata.len() > MAX_RECORDING_BYTES {
        return Err(format!(
            "Recording file too large: {} bytes, maximum {} bytes",
            metadata.len(),
            MAX_RECORDING_BYTES
        ));
    }

    let input =
        std::fs::File::open(file).map_err(|error| format!("Recording file error: {error}"))?;
    let mut reader = std::io::BufReader::new(input);
    let recording = recording::read_recording(&mut reader)?;

    if recording.batch.dropped_etw > 0 || recording.batch.dropped_packets > 0 {
        return Err(format!(
            "Incomplete recording: ETW events dropped: {}, Npcap packets dropped: {}",
            recording.batch.dropped_etw, recording.batch.dropped_packets
        ));
    }

    let target_pids: HashSet<u32> = recording.target_pids.iter().copied().collect();
    analyze_batch(recording.batch, &recording.target_process, &target_pids);

    Ok(())
}

/// Анализирует собранный батч: коррелирует пакеты с событиями ETW,
/// собирает статистику потоков, TCP- и UDP-кандидаты для целевых PID
/// и выводит результаты
fn analyze_batch(
    batch: live_capture::CapturedBatch,
    target_process: &str,
    target_pids: &std::collections::HashSet<u32>,
) {
    let etw_collected = batch.etw_events.len();
    let packets_collected = batch.packets.len();

    let mut events: Vec<correlation::CorrelationEvent> =
        Vec::with_capacity(etw_collected + packets_collected);
    for event in batch.etw_events {
        events.push(correlation::CorrelationEvent::Etw(event));
    }
    for packet in batch.packets {
        events.push(correlation::CorrelationEvent::Packet(packet));
    }

    let correlated = correlation::correlate_batch(events);

    let mut known = 0usize;
    let mut unknown = 0usize;
    let mut target_packets = 0usize;
    let mut target_outbound = 0usize;
    let mut target_inbound = 0usize;

    for (packet, pid) in &correlated {
        match pid {
            Some(pid) => {
                known += 1;
                if target_pids.contains(pid) {
                    target_packets += 1;
                    match packet.direction {
                        network::Direction::Outbound => target_outbound += 1,
                        network::Direction::Inbound => target_inbound += 1,
                    }
                }
            }
            None => unknown += 1,
        }
    }

    let mut flows = flow_stats::aggregate_flows(&correlated, target_pids);

    // Максимальный capture_time_us всех захваченных коррелированных пакетов,
    // включая нецелевые; если пакетов нет — 0
    let now_us = correlated
        .iter()
        .map(|(packet, _)| packet.capture_time_us)
        .max()
        .unwrap_or(0);
    let tcp_candidates = tcp_diagnostics::detect_tcp_candidates(&correlated, target_pids, now_us);
    let udp_candidates = udp_diagnostics::detect_udp_candidates(&correlated, target_pids);

    println!("Target process: {target_process}");
    let mut target_pids_sorted: Vec<u32> = target_pids.iter().copied().collect();
    target_pids_sorted.sort_unstable();
    let pid_list: Vec<String> = target_pids_sorted
        .iter()
        .map(|pid| pid.to_string())
        .collect();
    println!("Target PIDs: {}", pid_list.join(", "));
    println!("ETW events collected: {etw_collected}");
    println!("Npcap packets collected: {packets_collected}");
    println!("Packets with known PID: {known}");
    println!("Packets with unknown PID: {unknown}");
    println!("Target process packets: {target_packets}");
    println!("Target outbound packets: {target_outbound}");
    println!("Target inbound packets: {target_inbound}");

    println!("Target flows: {}", flows.len());

    // Сортировка по суммарному числу пакетов по убыванию
    flows.sort_by_key(|flow| std::cmp::Reverse(flow.outbound_packets + flow.inbound_packets));

    println!();
    println!(
        "PID | Protocol | Local port | Remote IP | Remote port | Out packets | In packets | Out bytes | In bytes"
    );
    for flow in flows.iter().take(20) {
        println!(
            "{} | {} | {} | {} | {} | {} | {} | {} | {}",
            flow.pid,
            flow.flow_key.protocol,
            flow.flow_key.local_port,
            flow.flow_key.remote_ip,
            flow.flow_key.remote_port,
            flow.outbound_packets,
            flow.inbound_packets,
            flow.outbound_bytes,
            flow.inbound_bytes
        );
    }

    println!();
    println!("TCP no-response candidates: {}", tcp_candidates.len());
    println!();
    println!("PID | Local port | Remote IP | Remote port | SYN count | Wait seconds");
    for candidate in tcp_candidates.iter().take(20) {
        println!(
            "{} | {} | {} | {} | {} | {:.3}",
            candidate.pid,
            candidate.flow_key.local_port,
            candidate.flow_key.remote_ip,
            candidate.flow_key.remote_port,
            candidate.syn_count,
            candidate.wait_us as f64 / 1_000_000.0
        );
    }

    println!();
    println!("UDP reply-stopped candidates: {}", udp_candidates.len());
    println!();
    println!(
        "PID | Local port | Remote IP | Remote port | Out packets | Tail packets | Tail seconds | Severity"
    );
    for candidate in udp_candidates.iter().take(20) {
        let severity = match candidate.severity {
            udp_diagnostics::UdpSeverity::Warning => "Warning",
            udp_diagnostics::UdpSeverity::Strong => "Strong",
        };
        println!(
            "{} | {} | {} | {} | {} | {} | {:.3} | {}",
            candidate.pid,
            candidate.flow_key.local_port,
            candidate.flow_key.remote_ip,
            candidate.flow_key.remote_port,
            candidate.out_packets,
            candidate.tail_packets,
            candidate.tail_us as f64 / 1_000_000.0,
            severity
        );
    }
}

/// Записывает диагностический захват в файл; возвращает true, если захват полный
fn run_record(
    local_ip: std::net::Ipv4Addr,
    exe: &str,
    seconds: &str,
    file: &str,
) -> Result<bool, String> {
    let duration_secs: u64 = seconds
        .parse()
        .map_err(|_| format!("Invalid duration: {seconds}"))?;
    if !(1..=60).contains(&duration_secs) {
        return Err(format!(
            "Duration must be between 1 and 60 seconds: {seconds}"
        ));
    }

    let processes = processes::get_processes()
        .map_err(|error| format!("Process enumeration error: {error}"))?;

    let mut target_pids: Vec<u32> = Vec::new();
    for process in &processes {
        if process.name.eq_ignore_ascii_case(exe) {
            target_pids.push(process.pid);
        }
    }
    target_pids.sort_unstable();

    if target_pids.is_empty() {
        return Err(format!("Process matching {exe} not found"));
    }

    let path = std::path::Path::new(file);
    if path.exists() {
        return Err(format!("Output file already exists: {file}"));
    }

    println!("Capturing traffic for {local_ip}...");
    println!("Duration: {duration_secs} seconds");

    let batch =
        live_capture::collect_batch(local_ip, std::time::Duration::from_secs(duration_secs))
            .map_err(|error| format!("Capture batch error: {error}"))?;

    let etw_collected = batch.etw_events.len();
    let packets_collected = batch.packets.len();
    let dropped_etw = batch.dropped_etw;
    let dropped_packets = batch.dropped_packets;

    let recording = recording::Recording {
        format_version: recording::FORMAT_VERSION,
        local_ip,
        target_process: exe.to_string(),
        target_pids,
        duration_secs,
        batch,
    };

    let output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("Output file error: {error}"))?;

    let mut writer = std::io::BufWriter::new(output);
    recording::write_recording(&recording, &mut writer)?;
    writer
        .flush()
        .map_err(|error| format!("Recording flush error: {error}"))?;

    println!("Recording file: {file}");
    println!("Target PIDs: {}", target_pid_list(&recording.target_pids));
    println!("ETW events collected: {etw_collected}");
    println!("Npcap packets collected: {packets_collected}");
    println!("ETW events dropped: {dropped_etw}");
    println!("Npcap packets dropped: {dropped_packets}");

    let incomplete = dropped_etw > 0 || dropped_packets > 0;
    if incomplete {
        eprintln!("Incomplete capture: some events were dropped");
    }

    Ok(!incomplete)
}

/// Запускает непрерывный мониторинг трафика для local_ip и целевого EXE;
/// возвращает true, если результат полный
fn run_monitor(local_ip: std::net::Ipv4Addr, exe: &str, seconds: &str) -> Result<bool, String> {
    let duration_secs: u64 = seconds
        .parse()
        .map_err(|_| format!("Invalid duration: {seconds}"))?;
    if !(1..=60).contains(&duration_secs) {
        return Err(format!(
            "Duration must be between 1 and 60 seconds: {seconds}"
        ));
    }

    println!("Monitoring traffic for {local_ip}...");
    println!("Duration: {duration_secs} seconds");

    // Дифф целевых PID для вывода: снимки приходят каждую секунду
    let last_pids = std::cell::RefCell::new(Vec::new());
    let last_complete = std::cell::Cell::new(true);
    let result = live_monitor::run_live_monitor(
        local_ip,
        exe,
        Some(std::time::Duration::from_secs(duration_secs)),
        None,
        Some(&|snapshot: &live_monitor::LiveMonitorSnapshot| {
            let added: Vec<u32> = snapshot
                .target_pids
                .iter()
                .copied()
                .filter(|pid| !last_pids.borrow().contains(pid))
                .collect();
            let removed: Vec<u32> = last_pids
                .borrow()
                .iter()
                .copied()
                .filter(|pid| !snapshot.target_pids.contains(pid))
                .collect();
            if !added.is_empty() || !removed.is_empty() {
                println!("target pids: added={added:?} removed={removed:?}");
            }
            *last_pids.borrow_mut() = snapshot.target_pids.clone();
            last_complete.set(snapshot.complete);
            println!(
                "monitor: flows={} tcp_candidates={} udp_candidates={} packets={} etw={} target_in={} target_out={} dropped_etw={} dropped_packets={} pids={:?}",
                snapshot.flows.len(),
                snapshot.tcp_candidates.len(),
                snapshot.udp_candidates.len(),
                snapshot.total_packets,
                snapshot.etw_events,
                snapshot.target_inbound_packets,
                snapshot.target_outbound_packets,
                snapshot.dropped_etw,
                snapshot.dropped_packets,
                snapshot.target_pids,
            );
        }),
    )?;

    println!(
        "final: complete={} flows={} tcp_candidates={} udp_candidates={} packets={} etw={} known_pid={} unknown_pid={} dropped_etw={} dropped_packets={} late_events={} late_etw={} late_packets={} late_pid_updates={} buffer_full_events={} flow_limit_rejections={} tcp_limit_rejections={} udp_limit_rejections={} watermark_us={:?} max_etw_delay_us={} max_packet_delay_us={} etw_error={} capture_error={}",
        result.snapshot.monitor.complete,
        result.snapshot.monitor.flows.len(),
        result.snapshot.monitor.tcp_candidates.len(),
        result.snapshot.monitor.udp_candidates.len(),
        result.snapshot.monitor.total_packets,
        result.snapshot.monitor.etw_events,
        result.snapshot.monitor.known_pid_packets,
        result.snapshot.monitor.unknown_pid_packets,
        result.dropped_etw,
        result.dropped_packets,
        result.snapshot.late_events,
        result.late_etw,
        result.late_packets,
        result.late_pid_updates,
        result.snapshot.buffer_full_events,
        result.snapshot.monitor.flow_limit_rejections,
        result.snapshot.monitor.tcp_limit_rejections,
        result.snapshot.monitor.udp_limit_rejections,
        result.snapshot.watermark_us,
        result.max_etw_delay_us,
        result.max_packet_delay_us,
        result.etw_error.as_deref().unwrap_or("-"),
        result.capture_error.as_deref().unwrap_or("-"),
    );
    println!("system-level losses: unknown (ETW/Npcap internal buffers are not measured)");

    if let Some(stats) = &result.capture_stats {
        println!("Interface: {}", stats.interface_name);
        println!("Packets: {}", stats.packets);
        println!("Bytes: {}", stats.bytes);
        println!("Datalink: {}", stats.datalink);
        println!("TCP outbound: {}", stats.tcp_outbound);
        println!("TCP inbound: {}", stats.tcp_inbound);
        println!("UDP outbound: {}", stats.udp_outbound);
        println!("UDP inbound: {}", stats.udp_inbound);
        println!("Skipped: {}", stats.skipped);
    }

    let complete = result.snapshot.monitor.complete
        && last_complete.get()
        && result.dropped_etw == 0
        && result.dropped_packets == 0
        && result.etw_error.is_none()
        && result.capture_error.is_none();
    if !complete {
        eprintln!("Incomplete monitoring: see counters above");
    }

    Ok(complete)
}

/// Формирует список PID через запятую
fn target_pid_list(pids: &[u32]) -> String {
    pids.iter()
        .map(|pid| pid.to_string())
        .collect::<Vec<String>>()
        .join(", ")
}
