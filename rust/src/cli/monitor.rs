use crate::{live_capture, live_monitor, processes};

use super::analysis::analyze_batch;

/// Коррелирует пакеты Npcap с событиями ETW для процессов, имя которых
/// соответствует EXE без учёта регистра
pub(super) fn run_correlation(local_ip: std::net::Ipv4Addr, exe: &str) -> Result<(), String> {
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

/// Запускает непрерывный мониторинг трафика для local_ip и целевого EXE;
/// возвращает true, если результат полный
pub(super) fn run_monitor(
    local_ip: std::net::Ipv4Addr,
    exe: &str,
    seconds: &str,
) -> Result<bool, String> {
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
        "final: complete={} flows={} tcp_candidates={} udp_candidates={} packets={} etw={} known_pid={} unknown_pid={} dropped_etw={} dropped_packets={} late_events={} late_etw={} late_packets={} late_pid_updates={} buffer_full_events={} flow_limit_rejections={} tcp_limit_rejections={} udp_limit_rejections={} watermark_us={:?} max_etw_delay_us={} max_packet_delay_us={} etw_error={} capture_error={} dns_target_events={} dns_records={} dropped_dns={} dns_error={}",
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
        result.dns_target_events,
        result.dns_records,
        result.dropped_dns,
        result.dns_error.as_deref().unwrap_or("-"),
    );
    println!(
        "DNS Event Log: received={} parsed={} parse_errors={}",
        result.dns_counts.received, result.dns_counts.parsed, result.dns_counts.parse_errors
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
