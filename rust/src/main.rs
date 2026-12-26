#[cfg(test)]
mod ownership;

#[cfg(test)]
mod correlation;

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

        _ => {
            eprintln!(
                "Usage: game-net-check [--interfaces] [--processes] [--capture IPv4] [--etw [IPv4]] [--etw-callback IPv4] [--capture-batch IPv4]"
            );
            ExitCode::FAILURE
        }
    }
}
