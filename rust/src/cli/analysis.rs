use crate::{correlation, flow_stats, live_capture, network, tcp_diagnostics, udp_diagnostics};

/// Анализирует собранный батч: коррелирует пакеты с событиями ETW,
/// собирает статистику потоков, TCP- и UDP-кандидаты для целевых PID
/// и выводит результаты
pub(super) fn analyze_batch(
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
            udp_diagnostics::UdpSeverity::NoReply => "Нет ответа",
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
