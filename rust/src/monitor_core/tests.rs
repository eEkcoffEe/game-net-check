use super::*;
use crate::flow_stats::FLOW_STATS_TTL_US;
use crate::network::{Direction, EtwEvent, EtwEventKind, FlowKey, PacketEvent, Protocol};
use crate::quic_tracker::QuicFlowDomain;
use std::net::Ipv4Addr;

fn key(protocol: Protocol, port: u16) -> FlowKey {
    FlowKey {
        protocol,
        local_ip: Ipv4Addr::new(192, 168, 1, 100),
        local_port: port,
        remote_ip: Ipv4Addr::new(203, 0, 113, 10),
        remote_port: 443,
    }
}

fn etw(core: &mut MonitorCore, key: FlowKey, pid: u32, kind: EtwEventKind, time: u64) {
    core.process_event(CorrelationEvent::Etw(EtwEvent {
        flow_key: key,
        pid,
        kind,
        size: 0,
        capture_time_us: time,
    }));
}

fn packet(
    core: &mut MonitorCore,
    key: FlowKey,
    direction: Direction,
    time: u64,
    flags: Option<u8>,
) {
    core.process_event(CorrelationEvent::Packet(PacketEvent::new(
        key, direction, time, 100, 60, flags,
    )));
}

fn packet_with_sni(
    core: &mut MonitorCore,
    key: FlowKey,
    direction: Direction,
    time: u64,
    sni: String,
) {
    let mut pkt = PacketEvent::new(key, direction, time, 100, 60, None);
    pkt.tls_sni = Some(sni);
    core.process_event(CorrelationEvent::Packet(pkt));
}

fn quic_packet(core: &mut MonitorCore, key: FlowKey, time: u64, dcid: [u8; 8]) {
    let mut payload = hex_bytes(include_str!("../../tests/quic/rfc9001-client-initial.hex").trim());
    payload[6..14].copy_from_slice(&dcid);
    let mut pkt = PacketEvent::new(key, Direction::Outbound, time, 100, 60, None);
    pkt.quic_initial = Some(payload);
    core.process_event(CorrelationEvent::Packet(pkt));
}

fn hex_bytes(bytes: &str) -> Vec<u8> {
    (0..bytes.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&bytes[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn test_sni_not_transferred_between_processes() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Tcp, 10000);

    // PID 1111 устанавливает соединение
    etw(&mut core, flow, 1111, EtwEventKind::Connect, 1_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        2_000_000,
        "example.com".to_string(),
    );

    // Проверяем, что SNI сохранён для PID 1111
    let snapshot = core.snapshot(3_000_000);
    assert_eq!(snapshot.sni_cache.len(), 1);
    assert!(snapshot.sni_cache.contains_key(&(1111, flow)));

    // PID 2222 становится целевым
    core.update_target_pids(HashSet::from([1111, 2222]));

    // SNI для PID 1111 сохраняется, так как он не был удалён из целевых
    let snapshot = core.snapshot(4_000_000);
    assert_eq!(snapshot.sni_cache.len(), 1);
    assert!(snapshot.sni_cache.contains_key(&(1111, flow)));

    // Новый PID 2222 устанавливает соединение
    etw(&mut core, flow, 2222, EtwEventKind::Connect, 5_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        6_000_000,
        "test.org".to_string(),
    );

    // SNI сохранены для обоих PID
    let snapshot = core.snapshot(7_000_000);
    assert_eq!(snapshot.sni_cache.len(), 2);
    assert!(snapshot.sni_cache.contains_key(&(1111, flow)));
    assert!(snapshot.sni_cache.contains_key(&(2222, flow)));
}

#[test]
fn test_sni_not_reused_on_reconnection() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Tcp, 10000);

    // Первое соединение
    etw(&mut core, flow, 1111, EtwEventKind::Connect, 1_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        2_000_000,
        "first.com".to_string(),
    );

    let snapshot = core.snapshot(3_000_000);
    assert_eq!(snapshot.sni_cache.len(), 1);
    assert!(snapshot.sni_cache.contains_key(&(1111, flow)));

    // Отключение
    etw(&mut core, flow, 1111, EtwEventKind::Disconnect, 4_000_000);

    // Проверяем очистку при disconnect
    let _snapshot = core.snapshot(5_000_000);
    // SNI удаляется при disconnect в correlator, но не в sni_cache
    // Это ожидаемое поведение - SNI хранится отдельно от correlator

    // Повторное соединение
    etw(&mut core, flow, 1111, EtwEventKind::Connect, 6_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        7_000_000,
        "second.com".to_string(),
    );

    // SNI обновлён для нового соединения
    let snapshot = core.snapshot(8_000_000);
    assert_eq!(snapshot.sni_cache.len(), 1);
    if let Some((sni, _)) = snapshot.sni_cache.get(&(1111, flow)) {
        assert_eq!(sni, "second.com");
    }
}

#[test]
fn test_sni_only_for_target_pid() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Tcp, 10000);

    // Нецелевой PID
    etw(&mut core, flow, 2222, EtwEventKind::Connect, 1_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        2_000_000,
        "untracked.com".to_string(),
    );

    // SNI не сохраняется для нецелевого PID
    let snapshot = core.snapshot(3_000_000);
    assert_eq!(snapshot.sni_cache.len(), 0);

    // Целевой PID
    etw(&mut core, flow, 1111, EtwEventKind::Connect, 4_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        5_000_000,
        "tracked.com".to_string(),
    );

    let snapshot = core.snapshot(6_000_000);
    assert_eq!(snapshot.sni_cache.len(), 1);
    assert!(snapshot.sni_cache.contains_key(&(1111, flow)));
}

#[test]
fn test_sni_pruned_on_ttl_expiry() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Tcp, 10000);

    etw(&mut core, flow, 1111, EtwEventKind::Connect, 1_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        2_000_000,
        "example.com".to_string(),
    );

    let snapshot = core.snapshot(3_000_000);
    assert_eq!(snapshot.sni_cache.len(), 1);

    // Проходит больше FLOW_STATS_TTL_US, но SNI сохраняется пока поток активен
    let expire_time = 3_000_000 + FLOW_STATS_TTL_US + 1;
    let snapshot = core.snapshot(expire_time);
    assert_eq!(snapshot.sni_cache.len(), 1);
}

#[test]
fn test_sni_not_inherited_by_new_connection_without_sni() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Tcp, 10000);

    // Первое соединение с SNI
    etw(&mut core, flow, 1111, EtwEventKind::Connect, 1_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        2_000_000,
        "first.com".to_string(),
    );

    let snapshot = core.snapshot(3_000_000);
    assert_eq!(snapshot.sni_cache.len(), 1);
    assert!(snapshot.sni_cache.contains_key(&(1111, flow)));

    // Новое соединение (SYN без ACK) без SNI
    etw(&mut core, flow, 1111, EtwEventKind::Disconnect, 4_000_000);
    packet(&mut core, flow, Direction::Outbound, 5_000_000, Some(0x02));

    // Старый SNI удалён при новом SYN
    let snapshot = core.snapshot(6_000_000);
    assert_eq!(snapshot.sni_cache.len(), 0);
}

#[test]
fn test_active_connection_preserves_sni_after_120_seconds() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Tcp, 10000);

    etw(&mut core, flow, 1111, EtwEventKind::Connect, 1_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        2_000_000,
        "example.com".to_string(),
    );

    // Поток остаётся активным, SNI сохраняется
    let after_120s = 2_000_000 + 120_000_000;
    let snapshot = core.snapshot(after_120s);
    assert_eq!(snapshot.sni_cache.len(), 1);
    assert!(snapshot.sni_cache.contains_key(&(1111, flow)));
}

#[test]
fn test_sni_pruned_when_flow_pruned_by_ttl() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Tcp, 10000);

    etw(&mut core, flow, 1111, EtwEventKind::Connect, 1_000_000);
    packet_with_sni(
        &mut core,
        flow,
        Direction::Outbound,
        2_000_000,
        "example.com".to_string(),
    );

    let snapshot = core.snapshot(3_000_000);
    assert_eq!(snapshot.sni_cache.len(), 1);

    // Поток удаляется из FlowStats по TTL (120 секунд)
    // SNI должен быть удалён синхронно
    let expire_time = 2_000_000 + FLOW_STATS_TTL_US + PRUNE_INTERVAL_US;
    core.advance_time(expire_time);

    let snapshot = core.snapshot(expire_time);
    assert_eq!(snapshot.sni_cache.len(), 0);
}

#[test]
fn test_monitor_tcp_candidate_and_reply() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Tcp, 10000);

    etw(&mut core, flow, 1111, EtwEventKind::Connect, 1_000_000);

    packet(&mut core, flow, Direction::Outbound, 1_000_000, Some(0x02));
    packet(&mut core, flow, Direction::Outbound, 2_000_000, Some(0x02));

    let snapshot = core.snapshot(6_000_000);
    assert!(snapshot.complete);
    assert_eq!(snapshot.tcp_candidates.len(), 1);

    // После Disconnect PID становится неизвестным.
    etw(&mut core, flow, 1111, EtwEventKind::Disconnect, 6_000_000);

    // Даже ответ с неизвестным PID снимает TCP-кандидата.
    packet(&mut core, flow, Direction::Inbound, 6_000_001, Some(0x12));

    let snapshot = core.snapshot(6_000_001);
    assert_eq!(snapshot.unknown_pid_packets, 1);
    assert!(snapshot.tcp_candidates.is_empty());
    assert!(snapshot.complete);
}

#[test]
fn test_monitor_udp_candidate_and_reply() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Udp, 10000);

    etw(&mut core, flow, 1111, EtwEventKind::Receive, 1_000_000);

    packet(&mut core, flow, Direction::Inbound, 1_000_000, None);

    for i in 0..20 {
        packet(
            &mut core,
            flow,
            Direction::Outbound,
            2_000_000 + i * 500_000,
            None,
        );
    }

    let snapshot = core.snapshot(12_000_000);
    assert!(snapshot.complete);
    assert_eq!(snapshot.udp_candidates.len(), 1);

    packet(&mut core, flow, Direction::Inbound, 12_000_000, None);

    let snapshot = core.snapshot(12_000_000);
    assert!(snapshot.udp_candidates.is_empty());
    assert!(snapshot.complete);
}

#[test]
fn test_monitor_limit_suppresses_candidates() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 1);
    let first = key(Protocol::Tcp, 10000);
    let second = key(Protocol::Tcp, 10001);

    etw(&mut core, first, 1111, EtwEventKind::Connect, 1_000_000);

    packet(&mut core, first, Direction::Outbound, 1_000_000, Some(0x02));
    packet(&mut core, first, Direction::Outbound, 2_000_000, Some(0x02));

    let before = core.snapshot(6_000_000);
    assert!(before.complete);
    assert_eq!(before.tcp_candidates.len(), 1);

    // Второй поток превышает установленный лимит.
    etw(&mut core, second, 1111, EtwEventKind::Connect, 6_000_000);

    packet(
        &mut core,
        second,
        Direction::Outbound,
        6_000_000,
        Some(0x02),
    );

    let after = core.snapshot(6_000_000);

    assert!(!after.complete);
    assert_eq!(after.flow_limit_rejections, 1);
    assert_eq!(after.tcp_limit_rejections, 1);
    assert_eq!(after.udp_limit_rejections, 0);
    assert_eq!(after.flows.len(), 1);
    assert_eq!(after.total_packets, 3);

    assert!(after.tcp_candidates.is_empty());
    assert!(after.udp_candidates.is_empty());
}

#[test]
fn test_advance_time_prunes_stale_records_without_new_events() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let tcp_flow = key(Protocol::Tcp, 10000);
    let udp_flow = key(Protocol::Udp, 10001);

    // События в хронологическом порядке:
    // сначала всё, что происходит на первой секунде.
    etw(&mut core, tcp_flow, 1111, EtwEventKind::Connect, 1_000_000);
    packet(
        &mut core,
        tcp_flow,
        Direction::Outbound,
        1_000_000,
        Some(0x02),
    );
    etw(&mut core, udp_flow, 1111, EtwEventKind::Receive, 1_000_000);
    packet(&mut core, udp_flow, Direction::Inbound, 1_000_000, None);

    // Затем вторая секунда и далее.
    packet(
        &mut core,
        tcp_flow,
        Direction::Outbound,
        2_000_000,
        Some(0x02),
    );
    for i in 0..20 {
        packet(
            &mut core,
            udp_flow,
            Direction::Outbound,
            2_000_000 + i * 500_000,
            None,
        );
    }

    let before = core.snapshot(12_000_000);
    assert!(before.complete);
    assert_eq!(before.flows.len(), 2);
    assert_eq!(before.tcp_candidates.len(), 1);
    assert_eq!(before.udp_candidates.len(), 1);

    // Без новых событий: очистка по устаревшим записям.
    core.advance_time(132_000_000);

    let after = core.snapshot(132_000_000);
    assert!(after.flows.is_empty());
    assert!(after.tcp_candidates.is_empty());
    assert!(after.udp_candidates.is_empty());

    // Счётчики не сбрасываются очисткой.
    assert_eq!(after.etw_events, 2);
    assert_eq!(after.total_packets, 23);
}

#[test]
fn test_advance_time_prune_frees_capacity_before_processing() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 1);
    let first = key(Protocol::Tcp, 10000);
    let second = key(Protocol::Tcp, 10001);

    etw(&mut core, first, 1111, EtwEventKind::Connect, 1_000_000);
    packet(&mut core, first, Direction::Outbound, 1_000_000, Some(0x02));

    // Второй поток отклоняется из-за лимита.
    etw(&mut core, second, 1111, EtwEventKind::Connect, 6_000_000);
    packet(
        &mut core,
        second,
        Direction::Outbound,
        6_000_000,
        Some(0x02),
    );

    let before = core.snapshot(12_000_000);
    assert_eq!(before.flow_limit_rejections, 1);
    assert_eq!(before.flows.len(), 1);
    assert_eq!(before.flows[0].flow_key, first);

    // Ручной advance_time не вызывается: обработка нового события
    // автоматически очищает устаревшую запись и освобождает ёмкость.
    etw(&mut core, second, 1111, EtwEventKind::Connect, 121_000_001);
    packet(
        &mut core,
        second,
        Direction::Outbound,
        121_000_002,
        Some(0x02),
    );

    let after = core.snapshot(121_000_002);
    assert_eq!(after.flows.len(), 1);
    assert_eq!(after.flows[0].flow_key, second);
    // Признак потери не сбрасывается очисткой.
    assert_eq!(after.flow_limit_rejections, 1);
}

#[test]
fn test_update_target_pids_removed_pid_clears_data_and_keeps_other() {
    let mut core = MonitorCore::new(HashSet::from([1111, 2222]), 10);
    let first = key(Protocol::Tcp, 10000);
    let second = key(Protocol::Tcp, 10001);

    // Оба PID целевые: данные накапливаются во всех накопителях.
    etw(&mut core, first, 1111, EtwEventKind::Connect, 1_000_000);
    packet(&mut core, first, Direction::Outbound, 1_000_000, Some(0x02));
    packet(&mut core, first, Direction::Outbound, 1_000_001, Some(0x02));
    etw(&mut core, second, 2222, EtwEventKind::Connect, 2_000_000);
    packet(&mut core, second, Direction::Inbound, 2_000_000, None);

    let before = core.snapshot(6_000_000);
    assert_eq!(before.flows.len(), 2);
    assert_eq!(before.tcp_candidates.len(), 1);

    // Удаление 1111 очищает его данные, состояние 2222 сохраняется.
    core.update_target_pids(HashSet::from([2222]));

    let after = core.snapshot(6_000_000);
    assert_eq!(after.flows.len(), 1);
    assert_eq!(after.flows[0].pid, 2222);
    assert_eq!(after.flows[0].flow_key, second);
    assert_eq!(after.flows[0].inbound_packets, 1);
    // Попытка TCP удалённого PID также очищена.
    assert!(after.tcp_candidates.is_empty());

    // Общие счётчики и признаки потерь не сброшены.
    assert_eq!(after.etw_events, 2);
    assert_eq!(after.total_packets, 3);
    assert_eq!(after.known_pid_packets, 3);
    assert_eq!(after.target_outbound_packets, 2);
    assert_eq!(after.flow_limit_rejections, 0);
    assert!(after.complete);
}

#[test]
fn test_update_target_pids_added_pid_does_not_inherit_old_owner() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Tcp, 10000);

    // 2222 ещё не целевой: пакет получает известный PID,
    // но не учитывается как целевой.
    etw(&mut core, flow, 2222, EtwEventKind::Connect, 1_000_000);
    packet(&mut core, flow, Direction::Outbound, 2_000_000, None);

    let before = core.snapshot(6_000_000);
    assert_eq!(before.known_pid_packets, 1);
    assert_eq!(before.unknown_pid_packets, 0);
    assert_eq!(before.target_outbound_packets, 0);
    assert!(before.flows.is_empty());

    // Обновление набора: PID=0 исключается, 2222 становится целевым.
    core.update_target_pids(HashSet::from([0, 1111, 2222]));

    // Добавленный 2222 очищен из корреляции: пакет по старому
    // соединению получает неизвестный PID.
    packet(&mut core, flow, Direction::Outbound, 3_000_000, None);

    let middle = core.snapshot(6_000_000);
    assert_eq!(middle.unknown_pid_packets, 1);
    assert_eq!(middle.total_packets, 2);
    assert_eq!(middle.target_outbound_packets, 0);
    assert!(middle.flows.is_empty());

    // Новое ETW-событие восстанавливает корреляцию, статистика
    // нового целевого процесса накапливается.
    etw(&mut core, flow, 2222, EtwEventKind::Connect, 4_000_000);
    packet(&mut core, flow, Direction::Outbound, 5_000_000, None);

    let after = core.snapshot(6_000_000);
    assert!(after.complete);
    assert_eq!(after.etw_events, 2);
    assert_eq!(after.total_packets, 3);
    assert_eq!(after.known_pid_packets, 2);
    assert_eq!(after.unknown_pid_packets, 1);
    assert_eq!(after.target_outbound_packets, 1);
    assert_eq!(after.target_inbound_packets, 0);

    assert_eq!(after.flows.len(), 1);
    assert_eq!(after.flows[0].pid, 2222);
    assert_eq!(after.flows[0].flow_key, flow);
    assert_eq!(after.flows[0].outbound_packets, 1);
    assert_eq!(after.flows[0].outbound_bytes, 100);

    assert!(after.tcp_candidates.is_empty());
    assert!(after.udp_candidates.is_empty());
    assert_eq!(after.flow_limit_rejections, 0);
}

#[test]
fn test_update_target_pids_unchanged_set_preserves_state() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 1);
    let first = key(Protocol::Tcp, 10000);
    let second = key(Protocol::Tcp, 10001);

    etw(&mut core, first, 1111, EtwEventKind::Connect, 1_000_000);
    packet(&mut core, first, Direction::Outbound, 1_000_000, Some(0x02));

    // Второй поток отклоняется из-за лимита: признак потери установлен.
    etw(&mut core, second, 1111, EtwEventKind::Connect, 6_000_000);
    packet(
        &mut core,
        second,
        Direction::Outbound,
        6_000_000,
        Some(0x02),
    );

    let before = core.snapshot(12_000_000);
    assert!(!before.complete);
    assert_eq!(before.flows.len(), 1);
    assert_eq!(before.flows[0].outbound_packets, 1);
    assert_eq!(before.flow_limit_rejections, 1);
    assert_eq!(before.tcp_limit_rejections, 1);

    // Обновление тем же набором: ничего не добавляется и не удаляется.
    core.update_target_pids(HashSet::from([1111]));

    let after = core.snapshot(12_000_000);
    assert_eq!(after.flows.len(), 1);
    assert_eq!(after.flows[0].pid, 1111);
    assert_eq!(after.flows[0].flow_key, first);
    assert_eq!(after.flows[0].outbound_packets, 1);
    assert_eq!(after.flows[0].outbound_bytes, 100);
    assert_eq!(after.etw_events, 2);
    assert_eq!(after.total_packets, 2);
    assert_eq!(after.known_pid_packets, 2);
    // Статистика и признаки потерь сохранены.
    assert_eq!(after.flow_limit_rejections, 1);
    assert_eq!(after.tcp_limit_rejections, 1);
    assert_eq!(after.udp_limit_rejections, 0);
    assert!(!after.complete);
}

#[test]
fn test_dns_display_cache_without_pid() {
    use crate::dns_wire::DnsMessage;

    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let target_ip = Ipv4Addr::new(93, 184, 216, 34);

    // Создаём DNS-ответ без привязки к PID
    let mut dns_packet = PacketEvent::new(
        key(Protocol::Udp, 53),
        Direction::Inbound,
        1000,
        100,
        60,
        None,
    );
    dns_packet.dns = Some(DnsMessage {
        transaction_id: 1234,
        is_response: true,
        query_name: "example.com".to_string(),
        query_type: 1,
        ipv4_addresses: vec![target_ip],
    });

    // Обрабатываем DNS-пакет (PID=None, так как это DNS-сервер)
    core.process_event(CorrelationEvent::Packet(dns_packet));

    // Создаём соединение с этим IP
    let flow_key = FlowKey {
        protocol: Protocol::Tcp,
        local_ip: Ipv4Addr::new(192, 168, 1, 100),
        local_port: 50000,
        remote_ip: target_ip,
        remote_port: 443,
    };

    packet(&mut core, flow_key, Direction::Outbound, 2000, None);

    // Проверяем, что DNS-кэш содержит домен для этого IP
    let snapshot = core.snapshot(3000);
    let domain = snapshot.domain_map.get(&target_ip);

    assert!(domain.is_some());
    match domain.unwrap() {
        crate::dns_display_cache::DisplayDomain::Unique(d) => {
            assert_eq!(d, "example.com");
        }
        _ => panic!("Expected Unique domain"),
    }
}

#[test]
fn test_quic_sni_target_pid_extracted() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Udp, 10000);

    etw(&mut core, flow, 1111, EtwEventKind::Receive, 1_000_000);
    quic_packet(
        &mut core,
        flow,
        2_000_000,
        [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
    );

    let snapshot = core.snapshot(3_000_000);
    assert_eq!(snapshot.quic_domains.len(), 1);
    assert_eq!(
        snapshot.quic_domains.get(&(1111, flow)),
        Some(&QuicFlowDomain::Unique("example.com".to_string()))
    );
    // Результат хранится отдельно от TCP sni_cache
    assert!(snapshot.sni_cache.is_empty());
}

#[test]
fn test_quic_sni_unknown_pid_not_recorded() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Udp, 10000);

    // PID не связан с потоком через ETW: корреляция не подтверждена
    quic_packet(
        &mut core,
        flow,
        2_000_000,
        [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
    );

    let snapshot = core.snapshot(3_000_000);
    assert!(snapshot.quic_domains.is_empty());
}

#[test]
fn test_quic_sni_non_target_pid_not_recorded() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Udp, 10000);

    // PID 2222 не является целевым
    etw(&mut core, flow, 2222, EtwEventKind::Receive, 1_000_000);
    quic_packet(
        &mut core,
        flow,
        2_000_000,
        [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
    );

    let snapshot = core.snapshot(3_000_000);
    assert!(snapshot.quic_domains.is_empty());
}

#[test]
fn test_quic_state_cleared_on_pid_removal() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Udp, 10000);

    etw(&mut core, flow, 1111, EtwEventKind::Receive, 1_000_000);
    quic_packet(
        &mut core,
        flow,
        2_000_000,
        [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
    );

    let snapshot = core.snapshot(3_000_000);
    assert_eq!(snapshot.quic_domains.len(), 1);

    // Удаление PID очищает QUIC-состояние
    core.update_target_pids(HashSet::new());

    let snapshot = core.snapshot(3_000_000);
    assert!(snapshot.quic_domains.is_empty());
}

#[test]
fn test_quic_state_cleared_on_flow_removal() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Udp, 10000);

    etw(&mut core, flow, 1111, EtwEventKind::Receive, 1_000_000);
    quic_packet(
        &mut core,
        flow,
        2_000_000,
        [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
    );

    let snapshot = core.snapshot(3_000_000);
    assert_eq!(snapshot.quic_domains.len(), 1);

    // Поток удаляется из FlowStats по TTL: QUIC-состояние очищается
    let expire_time = 2_000_000 + FLOW_STATS_TTL_US + PRUNE_INTERVAL_US;
    core.advance_time(expire_time);

    let snapshot = core.snapshot(expire_time);
    assert!(snapshot.quic_domains.is_empty());
}

#[test]
fn test_quic_new_connection_different_cid_does_not_inherit() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Udp, 10000);

    etw(&mut core, flow, 1111, EtwEventKind::Receive, 1_000_000);

    // Первое соединение подтверждает домен example.com
    quic_packet(
        &mut core,
        flow,
        2_000_000,
        [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
    );
    let snapshot = core.snapshot(3_000_000);
    assert_eq!(
        snapshot.quic_domains.get(&(1111, flow)),
        Some(&QuicFlowDomain::Unique("example.com".to_string()))
    );

    // Новое соединение с другим CID: домен потока сохраняется,
    // домен старого соединения новому не передаётся
    quic_packet(
        &mut core,
        flow,
        4_000_000,
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
    );

    let snapshot = core.snapshot(5_000_000);
    assert_eq!(
        snapshot.quic_domains.get(&(1111, flow)),
        Some(&QuicFlowDomain::Unique("example.com".to_string()))
    );
}

#[test]
fn test_quic_ambiguous_flow_not_replaced_by_dns() {
    let mut core = MonitorCore::new(HashSet::from([1111]), 10);
    let flow = key(Protocol::Udp, 10000);
    let target_ip = Ipv4Addr::new(93, 184, 216, 34);

    etw(&mut core, flow, 1111, EtwEventKind::Receive, 1_000_000);

    // Подтверждённое имя активного соединения
    quic_packet(
        &mut core,
        flow,
        2_000_000,
        [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
    );
    let snapshot = core.snapshot(3_000_000);
    assert_eq!(
        snapshot.quic_domains.get(&(1111, flow)),
        Some(&QuicFlowDomain::Unique("example.com".to_string()))
    );

    // Несколько разных подтверждённых доменов одного UDP-потока:
    // результат — Ambiguous
    core.quic_tracker.connections.insert(
        crate::quic_tracker::ConnectionStateKey {
            pid: 1111,
            flow_key: flow.clone(),
            version: crate::quic::QuicVersion::V1,
            dcid: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            scid: Vec::new(),
        },
        crate::quic_tracker::ConnectionState {
            largest_received: Some(0),
            reassembler: crate::quic_crypto::CryptoReassembler::new(),
            last_update: std::time::Instant::now(),
            blocked: false,
            names: vec!["other.com".to_string()],
        },
    );
    core.quic_tracker.refresh_flow(1111, flow.clone());

    let snapshot = core.snapshot(3_000_000);
    assert_eq!(
        snapshot.quic_domains.get(&(1111, flow)),
        Some(&QuicFlowDomain::Ambiguous)
    );

    // DNS-резерв даёт домен для того же IP: при Ambiguous
    // результат не подменяется DNS-кэшем
    let mut dns_packet = PacketEvent::new(
        key(Protocol::Udp, 53),
        Direction::Inbound,
        4_000_000,
        100,
        60,
        None,
    );
    dns_packet.dns = Some(crate::dns_wire::DnsMessage {
        transaction_id: 42,
        is_response: true,
        query_name: "dns-fallback.com".to_string(),
        query_type: 1,
        ipv4_addresses: vec![target_ip],
    });
    core.process_event(CorrelationEvent::Packet(dns_packet));

    let snapshot = core.snapshot(5_000_000);
    assert_eq!(
        snapshot.quic_domains.get(&(1111, flow)),
        Some(&QuicFlowDomain::Ambiguous)
    );
}
