mod correlation;
mod flow_stats;
mod ownership;
mod tcp_diagnostics;
mod udp_diagnostics;

#[cfg(test)]
mod recording;

mod capture;
mod etw;
mod interfaces;
mod live_capture;
mod network;
mod processes;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    match args.as_slice() {
        [] => {
            println!("GameNetCheck v{}", env!("CARGO_PKG_VERSION"));
            println!("Architecture: {}", std::env::consts::ARCH);
            ExitCode::SUCCESS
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

        _ => {
            eprintln!(
                "Usage: game-net-check [--interfaces] [--processes] [--capture IPv4] [--etw [IPv4]] [--etw-callback IPv4] [--capture-batch IPv4] [--correlate IPv4 EXE]"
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

    let etw_collected = batch.etw_events.len();
    let packets_collected = batch.packets.len();

    if batch.dropped_etw > 0 || batch.dropped_packets > 0 {
        println!("ETW events dropped: {}", batch.dropped_etw);
        println!("Npcap packets dropped: {}", batch.dropped_packets);
        return Err("Incomplete capture: some events were dropped".to_string());
    }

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

    let mut flows = flow_stats::aggregate_flows(&correlated, &target_pids);

    // Максимальный capture_time_us всех захваченных коррелированных пакетов,
    // включая нецелевые; если пакетов нет — 0
    let now_us = correlated
        .iter()
        .map(|(packet, _)| packet.capture_time_us)
        .max()
        .unwrap_or(0);
    let tcp_candidates = tcp_diagnostics::detect_tcp_candidates(&correlated, &target_pids, now_us);
    let udp_candidates = udp_diagnostics::detect_udp_candidates(&correlated, &target_pids);

    println!("Target process: {exe}");
    let mut target_pids_sorted: Vec<u32> = target_pids.into_iter().collect();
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

    Ok(())
}
