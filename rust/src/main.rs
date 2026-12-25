mod interfaces;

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
                        device.description.as_deref().map_or("-", |s| s)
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
        _ => {
            eprintln!("Usage: game-net-check [--interfaces]");
            ExitCode::FAILURE
        }
    }
}
