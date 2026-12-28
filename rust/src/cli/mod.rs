use std::process::ExitCode;

use crate::{capture, dns_eventlog, dns_trace, etw, gui, interfaces, live_capture, processes};

mod analysis;
mod monitor;
mod recording_commands;

use monitor::{run_correlation, run_monitor};
use recording_commands::{run_record, run_replay};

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

pub(super) fn run() -> ExitCode {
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

        [arg, exe, seconds] if arg == "--dns-monitor" => match seconds.parse::<u64>() {
            Ok(duration) => match dns_trace::monitor_dns(exe, duration) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("DNS monitor error: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(_) => {
                eprintln!("Invalid duration: {seconds}");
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

        [arg, seconds] if arg == "--dns-log-probe" => match seconds.parse::<u64>() {
            Ok(duration) => match dns_eventlog::probe(duration) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("DNS Event Log probe error: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(_) => {
                eprintln!("Invalid duration: {seconds}");
                ExitCode::FAILURE
            }
        },

        [arg, exe, seconds] if arg == "--dns-log-monitor" => match seconds.parse::<u64>() {
            Ok(duration) => match dns_eventlog::monitor(exe, duration) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("DNS Event Log monitor error: {error}");
                    ExitCode::FAILURE
                }
            },
            Err(_) => {
                eprintln!("Invalid duration: {seconds}");
                ExitCode::FAILURE
            }
        },

        _ => {
            eprintln!(
                "Usage: game-net-check [--interfaces] [--processes] [--capture IPv4] [--etw [IPv4]] [--etw-callback IPv4] [--capture-batch IPv4] [--correlate IPv4 EXE] [--record IPv4 EXE SECONDS FILE] [--monitor IPv4 EXE SECONDS] [--dns-monitor EXE SECONDS] [--replay FILE] [--dns-log-probe SECONDS] [--dns-log-monitor EXE SECONDS]"
            );
            ExitCode::FAILURE
        }
    }
}
