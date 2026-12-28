use std::io::Write;

use crate::{live_capture, processes, recording};

use super::analysis::analyze_batch;

/// Максимальный размер файла диагностического захвата (128 МиБ)
const MAX_RECORDING_BYTES: u64 = 128 * 1024 * 1024;

/// Анализирует ранее сохранённый диагностический захват из файла.
/// Не запускает ETW, Npcap и поиск текущих процессов; использует
/// сохранённые target_process и target_pids
pub(super) fn run_replay(file: &str) -> Result<(), String> {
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

/// Записывает диагностический захват в файл; возвращает true, если захват полный
pub(super) fn run_record(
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

/// Формирует список PID через запятую
fn target_pid_list(pids: &[u32]) -> String {
    pids.iter()
        .map(|pid| pid.to_string())
        .collect::<Vec<String>>()
        .join(", ")
}
