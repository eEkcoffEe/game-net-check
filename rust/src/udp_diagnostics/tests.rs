use super::*;

const TARGET_PID: u32 = 4242;

fn key() -> FlowKey {
    FlowKey {
        protocol: Protocol::Udp,
        local_ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
        local_port: 5353,
        remote_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
        remote_port: 443,
    }
}

fn pkt(direction: Direction, t_us: u64) -> PacketEvent {
    PacketEvent::new(key(), direction, t_us, 100, 60, None)
}

fn targets() -> HashSet<u32> {
    HashSet::from([TARGET_PID])
}

fn detect(items: &[(PacketEvent, Option<u32>)]) -> Vec<UdpCandidate> {
    detect_udp_candidates(items, &targets())
}

#[test]
fn scenario_a_warning_at_exact_thresholds() {
    // 10 исходящих в момент 0, ответ целевого PID в 1_000_000,
    // затем 10 исходящих с 2_000_000 до 5_000_000 мкс.
    // Хвост ровно на границах: 10 пакетов и 3_000_000 мкс.
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for _ in 0..10 {
        events.push((pkt(Direction::Outbound, 0), Some(TARGET_PID)));
    }
    events.push((pkt(Direction::Inbound, 1_000_000), Some(TARGET_PID)));
    for i in 0..10 {
        let t = 2_000_000 + (i as u64 * 3_000_000) / 9; // 2_000_000..5_000_000
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }

    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    let c = &candidates[0];
    assert_eq!(c.out_packets, 20);
    assert_eq!(c.tail_packets, 10);
    assert_eq!(c.tail_us, 3_000_000);
    assert_eq!(c.severity, UdpSeverity::Warning);
    assert_eq!(c.reason, UdpAnomalyReason::RepliesStopped);
}

#[test]
fn scenario_b_no_reply_warning_at_thresholds() {
    // 20 пакетов за 5 секунд (0..5_000_000)
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for i in 0..20 {
        let t = (i as u64 * 5_000_000) / 19; // 0..5_000_000
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }

    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    let c = &candidates[0];
    assert_eq!(c.out_packets, 20);
    assert_eq!(c.severity, UdpSeverity::Warning);
    assert_eq!(c.reason, UdpAnomalyReason::NoRepliesObserved);
}

#[test]
fn scenario_b_no_reply_strong_at_thresholds() {
    // 50 исходящих без ответа за 10 секунд (0..10_000_000)
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for i in 0..50 {
        let t = (i as u64 * 10_000_000) / 49; // 0..10_000_000
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }

    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    let c = &candidates[0];
    assert_eq!(c.out_packets, 50);
    assert_eq!(c.severity, UdpSeverity::Strong);
    assert_eq!(c.reason, UdpAnomalyReason::NoRepliesObserved);
}

#[test]
fn strong_candidate_after_inbound_and_long_tail() {
    // Первый пакет входящий с целевым PID в 0, затем 50 исходящих
    // за ровно 10 секунд: хвост 50 пакетов и 10_000_000 мкс.
    let mut events: Vec<(PacketEvent, Option<u32>)> =
        vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
    for i in 0..50 {
        let t = (i as u64 * 10_000_000) / 49; // ровно до 10_000_000
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }

    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    let c = &candidates[0];
    assert_eq!(c.severity, UdpSeverity::Strong);
    assert_eq!(c.tail_packets, 50);
    assert_eq!(c.tail_us, 10_000_000);
    assert_eq!(c.reason, UdpAnomalyReason::RepliesStopped);
}

#[test]
fn no_candidate_below_all_thresholds() {
    // 1 исходящий пакет без ответа — статус "Нет ответа"
    let events = vec![(pkt(Direction::Outbound, 0), Some(TARGET_PID))];
    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].severity, UdpSeverity::NoReply);

    // 4 пакета без ответа — статус "Нет ответа"
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for i in 0..4 {
        let t = i * 300_000;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].severity, UdpSeverity::NoReply);

    // 19 пакетов за 5 секунд — статус "Нет ответа" (не Warning)
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for i in 0..19 {
        let t = (i as u64 * 5_000_000) / 18;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].severity, UdpSeverity::NoReply);
}

#[test]
fn no_reply_status_for_low_threshold_activity() {
    // 19 пакетов за 5 секунд — статус "Нет ответа"
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for i in 0..19 {
        let t = (i as u64 * 5_000_000) / 18;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].severity, UdpSeverity::NoReply);
    assert_eq!(candidates[0].reason, UdpAnomalyReason::NoRepliesObserved);
}

#[test]
fn scenario_b_no_reply_warning_exact_threshold() {
    // 20 пакетов за 5 секунд — Warning
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for i in 0..20 {
        let t = (i as u64 * 5_000_000) / 19; // 0..5_000_000
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }

    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    let c = &candidates[0];
    assert_eq!(c.out_packets, 20);
    assert_eq!(c.severity, UdpSeverity::Warning);
    assert_eq!(c.reason, UdpAnomalyReason::NoRepliesObserved);
}

#[test]
fn scenario_b_no_reply_50_packets_10s_is_strong() {
    // 50 пакетов за 10 секунд — Strong
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for i in 0..50 {
        let t = (i as u64 * 10_000_000) / 49; // 0..10_000_000
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }

    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    let c = &candidates[0];
    assert_eq!(c.out_packets, 50);
    assert_eq!(c.severity, UdpSeverity::Strong);
    assert_eq!(c.reason, UdpAnomalyReason::NoRepliesObserved);
}

#[test]
fn short_burst_with_same_timestamp_has_no_candidate() {
    // Входящий пакет целевого PID, затем 50 исходящих
    // с одинаковой временной меткой: хвост нулевой длительности.
    let mut events: Vec<(PacketEvent, Option<u32>)> =
        vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
    for _ in 0..50 {
        events.push((pkt(Direction::Outbound, 0), Some(TARGET_PID)));
    }
    assert!(detect(&events).is_empty());
}

#[test]
fn scenario_b_short_burst_then_idle_not_strong() {
    // 50 пакетов за 1 секунду и последующий простой — не Strong
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for i in 0..50 {
        let t = i * 20_000; // 0..1_000_000
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    // Простой после короткой серии не должен засчитываться
    let candidates = detect(&events);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].severity, UdpSeverity::NoReply); // NoReply, не Strong (duration 1s < 5s)
}

#[test]
fn replies_resume_clears_candidate() {
    // Подтверждённый кандидат: ответ целевого PID, затем 20 исходящих.
    let base: Vec<(PacketEvent, Option<u32>)> = {
        let mut events = vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
        for i in 0..20 {
            let t = 500_000 + i * 300_000;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        events
    };
    assert_eq!(detect(&base).len(), 1);

    // Входящий пакет целевого PID подтверждает ответы и сбрасывает
    // хвост: кандидат исчезает.
    let mut resumed = base.clone();
    resumed.push((pkt(Direction::Inbound, 7_000_000), Some(TARGET_PID)));
    assert!(detect(&resumed).is_empty());

    // Входящий пакет неизвестного PID сбрасывает хвост: кандидат
    // также исчезает.
    let mut unknown_inbound = base.clone();
    unknown_inbound.push((pkt(Direction::Inbound, 7_000_000), None));
    assert!(detect(&unknown_inbound).is_empty());
}

#[test]
fn unknown_pid_inbound_excludes_false_no_reply() {
    // 20 пакетов без ответа за 5 секунд — Warning, затем входящий пакет неизвестного PID
    // исключает ложное утверждение об отсутствии ответов
    let mut events: Vec<(PacketEvent, Option<u32>)> = Vec::new();
    for i in 0..20 {
        let t = (i as u64 * 5_000_000) / 19;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    // Входящий пакет неизвестного PID сбрасывает хвост
    events.push((pkt(Direction::Inbound, 6_000_000), None));
    let candidates = detect(&events);
    assert!(candidates.is_empty());
}

#[test]
fn below_thresholds_have_no_candidate() {
    // 19 исходящих: меньше UDP_MIN_TOTAL_OUTBOUND.
    let mut events: Vec<(PacketEvent, Option<u32>)> =
        vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
    for i in 0..19 {
        let t = 500_000 + i * 300_000;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    assert!(detect(&events).is_empty());

    // Активность короче UDP_MIN_ACTIVITY_US.
    let mut events = vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
    for i in 0..20 {
        let t = i * 200_000;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    assert!(detect(&events).is_empty());

    // Хвост короче UDP_WARN_MIN_TAIL_PACKETS: ответ целевого PID
    // разделяет отправку, хвост — 9 пакетов.
    let mut events = Vec::new();
    for i in 0..11 {
        let t = i * 300_000;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    events.push((pkt(Direction::Inbound, 3_500_000), Some(TARGET_PID)));
    for i in 0..9 {
        let t = 4_000_000 + i * 400_000;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    assert!(detect(&events).is_empty());

    // Длительность хвоста короче UDP_WARN_MIN_TAIL_US: после ответа
    // 10 исходящих за 0.9 секунды.
    let mut events = Vec::new();
    for i in 0..10 {
        let t = i * 500_000;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    events.push((pkt(Direction::Inbound, 5_000_000), Some(TARGET_PID)));
    for i in 0..10 {
        let t = 5_500_000 + i * 100_000;
        events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
    }
    assert!(detect(&events).is_empty());
}

#[test]
fn owner_reset_on_non_target_or_unknown_pid() {
    const OTHER_PID: u32 = 7777;
    let base: Vec<(PacketEvent, Option<u32>)> = {
        let mut events = vec![(pkt(Direction::Inbound, 0), Some(TARGET_PID))];
        for i in 0..20 {
            let t = 500_000 + i * 300_000;
            events.push((pkt(Direction::Outbound, t), Some(TARGET_PID)));
        }
        events
    };
    assert_eq!(detect(&base).len(), 1);

    // Неизвестный исходящий PID удаляет состояние.
    let mut unknown_outbound = base.clone();
    unknown_outbound.push((pkt(Direction::Outbound, 7_000_000), None));
    assert!(detect(&unknown_outbound).is_empty());

    // Известный нецелевой исходящий PID удаляет состояние.
    let mut foreign_outbound = base.clone();
    foreign_outbound.push((pkt(Direction::Outbound, 7_000_000), Some(OTHER_PID)));
    assert!(detect(&foreign_outbound).is_empty());

    // Нецелевой входящий PID удаляет состояние.
    let mut foreign_inbound = base.clone();
    foreign_inbound.push((pkt(Direction::Inbound, 7_000_000), Some(OTHER_PID)));
    assert!(detect(&foreign_inbound).is_empty());
}

#[test]
fn target_pid_switch_resets_state_and_tcp_is_ignored() {
    const PID_A: u32 = 4242;
    const PID_B: u32 = 9999;
    let pids: HashSet<u32> = HashSet::from([PID_A, PID_B]);

    fn switch_events(
        old_pid: u32,
        new_pid: u32,
        protocol: Protocol,
    ) -> Vec<(PacketEvent, Option<u32>)> {
        let flow = FlowKey { protocol, ..key() };
        let mut events = Vec::new();
        for i in 0..20 {
            let t = i * 300_000;
            events.push((
                PacketEvent::new(flow, Direction::Outbound, t, 100, 60, None),
                Some(old_pid),
            ));
        }
        events.push((
            PacketEvent::new(flow, Direction::Inbound, 6_500_000, 100, 60, None),
            Some(new_pid),
        ));
        for i in 0..20 {
            let t = 7_000_000 + i * 300_000;
            events.push((
                PacketEvent::new(flow, Direction::Outbound, t, 100, 60, None),
                Some(new_pid),
            ));
        }
        events
    }

    // Смена PID A -> B: старый кандидат сбрасывается, новый
    // подтверждённый ответ и достаточный хвост дают кандидата
    // только для нового PID.
    let events = switch_events(PID_A, PID_B, Protocol::Udp);
    // Первые 20 пакетов от PID_A без ответа за 5.7с: статус "Предупреждение" (20 пакетов >= 20, 5.7с >= 5с)
    let candidates = detect_udp_candidates(&events[..20], &pids);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].severity, UdpSeverity::Warning);
    // После смены PID и ответа: кандидат только для нового PID
    let candidates = detect_udp_candidates(&events, &pids);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].pid, PID_B);

    // Смена PID B -> A: аналогично, кандидат только для нового PID.
    let candidates = detect_udp_candidates(&switch_events(PID_B, PID_A, Protocol::Udp), &pids);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].pid, PID_A);

    // Та же последовательность с Protocol::Tcp игнорируется.
    assert!(detect_udp_candidates(&switch_events(PID_A, PID_B, Protocol::Tcp), &pids).is_empty());
}

#[test]
fn test_incremental_udp_candidate() {
    let mut diagnostics = UdpDiagnostics::new(16);
    // Кандидат формируется отдельными вызовами observe()
    assert!(diagnostics.observe(&pkt(Direction::Inbound, 0), Some(TARGET_PID), &targets()));
    for i in 0..20 {
        let t = 500_000 + i * 300_000;
        assert!(diagnostics.observe(&pkt(Direction::Outbound, t), Some(TARGET_PID), &targets()));
    }
    assert_eq!(diagnostics.snapshot().len(), 1);
    // Повторный snapshot не сбрасывает состояние
    assert_eq!(diagnostics.snapshot().len(), 1);
    assert_eq!(diagnostics.snapshot().len(), 1);
    // Хвост продолжает расти без сброса
    for i in 0..10 {
        let t = 7_000_000 + i * 300_000;
        assert!(diagnostics.observe(&pkt(Direction::Outbound, t), Some(TARGET_PID), &targets()));
    }
    let candidates = diagnostics.snapshot();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].tail_packets, 30);
    assert_eq!(candidates[0].out_packets, 30);
}

#[test]
fn test_incremental_udp_reply_resumes() {
    let mut diagnostics = UdpDiagnostics::new(16);
    assert!(diagnostics.observe(&pkt(Direction::Inbound, 0), Some(TARGET_PID), &targets()));
    for i in 0..20 {
        let t = 500_000 + i * 300_000;
        assert!(diagnostics.observe(&pkt(Direction::Outbound, t), Some(TARGET_PID), &targets()));
    }
    assert_eq!(diagnostics.snapshot().len(), 1);
    // Входящий пакет с неизвестным PID сбрасывает хвост и убирает
    // ранее сформированный кандидат
    assert!(diagnostics.observe(&pkt(Direction::Inbound, 7_000_000), None, &targets()));
    assert!(diagnostics.snapshot().is_empty());
}

#[test]
fn test_udp_capacity_limit() {
    const PID_B: u32 = 9999;
    let pids: HashSet<u32> = HashSet::from([TARGET_PID, PID_B]);
    let other_flow = FlowKey {
        remote_port: 444,
        ..key()
    };
    let mut diagnostics = UdpDiagnostics::new(1);

    // Первый ключ принят и накапливает состояние
    assert!(diagnostics.observe(&pkt(Direction::Outbound, 0), Some(TARGET_PID), &targets()));
    assert!(diagnostics.observe(
        &pkt(Direction::Outbound, 100_000),
        Some(TARGET_PID),
        &targets()
    ));

    // Новый ключ отклоняется при достигнутом лимите
    let other_pkt = PacketEvent::new(other_flow, Direction::Outbound, 0, 100, 60, None);
    assert!(!diagnostics.observe(&other_pkt, Some(TARGET_PID), &targets()));
    // Отказ не влияет на существующее состояние
    assert!(diagnostics.observe(
        &pkt(Direction::Outbound, 200_000),
        Some(TARGET_PID),
        &targets()
    ));
    assert_eq!(diagnostics.states.len(), 1);

    // Смена PID существующего ключа работает при лимите
    assert!(diagnostics.observe(&pkt(Direction::Outbound, 300_000), Some(PID_B), &pids));
    assert_eq!(diagnostics.states.len(), 1);
    assert_eq!(diagnostics.states.values().next().unwrap().pid, PID_B);

    // Удаление работает при лимите: неизвестный исходящий PID
    // удаляет состояние
    assert!(diagnostics.observe(&pkt(Direction::Outbound, 400_000), None, &targets()));
    assert!(diagnostics.states.is_empty());
    // После удаления новый ключ принимается
    let other_pkt = PacketEvent::new(other_flow, Direction::Outbound, 500_000, 100, 60, None);
    assert!(diagnostics.observe(&other_pkt, Some(TARGET_PID), &targets()));
    assert_eq!(diagnostics.states.len(), 1);
}

#[test]
fn test_udp_prune_expired() {
    let mut diagnostics = UdpDiagnostics::new(4);
    // Активность в момент 0
    assert!(diagnostics.observe(&pkt(Direction::Inbound, 0), Some(TARGET_PID), &targets()));
    // До границы TTL запись сохраняется
    assert_eq!(diagnostics.prune_expired(UDP_STATE_TTL_US - 1), 0);
    // Новая входящая активность продлевает жизнь записи
    let t = UDP_STATE_TTL_US - 1;
    assert!(diagnostics.observe(&pkt(Direction::Inbound, t), Some(TARGET_PID), &targets()));
    // За одну микросекунду до истечения обновлённого TTL запись сохраняется
    assert_eq!(diagnostics.prune_expired(2 * UDP_STATE_TTL_US - 2), 0);
    // На границе TTL от новой активности запись удаляется
    assert_eq!(diagnostics.prune_expired(2 * UDP_STATE_TTL_US - 1), 1);
    assert!(diagnostics.states.is_empty());
}

#[test]
fn test_remove_pid_deletes_only_target_pid_and_frees_capacity() {
    const PID_B: u32 = 9999;
    let pids: HashSet<u32> = HashSet::from([TARGET_PID, PID_B]);
    let other_flow = FlowKey {
        remote_port: 444,
        ..key()
    };
    let third_flow = FlowKey {
        remote_port: 445,
        ..key()
    };
    let mut diagnostics = UdpDiagnostics::new(2);

    // Ёмкость заполняется двумя состояниями
    assert!(diagnostics.observe(&pkt(Direction::Inbound, 0), Some(TARGET_PID), &pids));
    for i in 0..20 {
        let t = 500_000 + i * 300_000;
        assert!(diagnostics.observe(&pkt(Direction::Outbound, t), Some(TARGET_PID), &pids));
    }
    assert!(diagnostics.observe(
        &PacketEvent::new(other_flow, Direction::Inbound, 0, 100, 60, None),
        Some(PID_B),
        &pids
    ));
    for i in 0..20 {
        let t = 500_000 + i * 300_000;
        assert!(diagnostics.observe(
            &PacketEvent::new(other_flow, Direction::Outbound, t, 100, 60, None),
            Some(PID_B),
            &pids
        ));
    }
    assert_eq!(diagnostics.snapshot().len(), 2);

    // Ёмкость занята: новый ключ отклоняется
    assert!(!diagnostics.observe(
        &PacketEvent::new(third_flow, Direction::Outbound, 0, 100, 60, None),
        Some(TARGET_PID),
        &pids
    ));

    // PID=0 не удаляет состояния
    assert_eq!(diagnostics.remove_pid(0), 0);
    assert_eq!(diagnostics.states.len(), 2);

    // Удаление убирает только состояния указанного PID
    assert_eq!(diagnostics.remove_pid(TARGET_PID), 1);
    let candidates = diagnostics.snapshot();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].pid, PID_B);
    assert_eq!(candidates[0].out_packets, 20);
    assert_eq!(candidates[0].tail_packets, 20);

    // Ёмкость освобождена: состояние TARGET_PID принимается заново
    assert!(diagnostics.observe(&pkt(Direction::Inbound, 9_000_000), Some(TARGET_PID), &pids));
    for i in 0..19 {
        let t = 9_500_000 + i * 300_000;
        assert!(diagnostics.observe(&pkt(Direction::Outbound, t), Some(TARGET_PID), &pids));
    }
    let state = diagnostics.states.get(&key()).unwrap();
    assert_eq!(state.pid, TARGET_PID);
    assert_eq!(state.total_outbound, 19);
    assert_eq!(state.first_activity_us, 9_000_000);

    // 19 исходящих меньше UDP_MIN_TOTAL_OUTBOUND: кандидата нет
    assert_eq!(diagnostics.snapshot().len(), 1);
}
