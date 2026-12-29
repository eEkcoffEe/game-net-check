use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::capture::capture_with_callback;
use crate::etw::{EtwCallback, probe_with_callback};
use crate::network::{EtwEvent, PacketEvent};

/// Собранный пакет данных от обоих коллекторов
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedBatch {
    pub etw_events: Vec<EtwEvent>,
    pub packets: Vec<PacketEvent>,
    pub dropped_etw: u64,
    pub dropped_packets: u64,
}

/// Максимальное количество сохраняемых событий
const MAX_EVENTS: usize = 250_000;

/// Добавляет ETW событие в буфер, если есть место
fn add_etw_event(
    etw_events: &Arc<Mutex<Vec<EtwEvent>>>,
    packets: &Arc<Mutex<Vec<PacketEvent>>>,
    dropped_etw: &Arc<Mutex<u64>>,
    limit: usize,
    event: EtwEvent,
) -> bool {
    let mut events_lock = etw_events.lock().unwrap();
    let packets_lock = packets.lock().unwrap();
    if events_lock.len() + packets_lock.len() < limit {
        events_lock.push(event);
        true
    } else {
        let mut dropped_lock = dropped_etw.lock().unwrap();
        *dropped_lock += 1;
        false
    }
}

/// Добавляет пакет Npcap в буфер, если есть место
fn add_packet_event(
    etw_events: &Arc<Mutex<Vec<EtwEvent>>>,
    packets: &Arc<Mutex<Vec<PacketEvent>>>,
    dropped_packets: &Arc<Mutex<u64>>,
    limit: usize,
    event: PacketEvent,
) -> bool {
    let events_lock = etw_events.lock().unwrap();
    let mut packets_lock = packets.lock().unwrap();
    if events_lock.len() + packets_lock.len() < limit {
        packets_lock.push(event);
        true
    } else {
        let mut dropped_lock = dropped_packets.lock().unwrap();
        *dropped_lock += 1;
        false
    }
}

/// Callback для добавления ETW события
fn etw_callback(
    etw_events: Arc<Mutex<Vec<EtwEvent>>>,
    packets: Arc<Mutex<Vec<PacketEvent>>>,
    dropped_etw: Arc<Mutex<u64>>,
    limit: usize,
) -> EtwCallback {
    Arc::new(move |event: EtwEvent| {
        add_etw_event(&etw_events, &packets, &dropped_etw, limit, event);
    })
}

/// Callback для добавления пакета Npcap
fn packet_callback(
    etw_events: Arc<Mutex<Vec<EtwEvent>>>,
    packets: Arc<Mutex<Vec<PacketEvent>>>,
    dropped_packets: Arc<Mutex<u64>>,
    limit: usize,
) -> Arc<dyn Fn(PacketEvent) + Send + Sync> {
    Arc::new(move |event: PacketEvent| {
        add_packet_event(&etw_events, &packets, &dropped_packets, limit, event);
    })
}

/// Собирает события ETW и Npcap одновременно
pub fn collect_batch(local_ip: Ipv4Addr, duration: Duration) -> Result<CapturedBatch, String> {
    // Общий буфер с лимитом - используем Arc<Mutex<...>> для совместного доступа
    let etw_events: Arc<Mutex<Vec<EtwEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let packets: Arc<Mutex<Vec<PacketEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let dropped_etw: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));
    let dropped_packets: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));

    // Callback для ETW
    let etw_callback = etw_callback(
        etw_events.clone(),
        packets.clone(),
        dropped_etw.clone(),
        MAX_EVENTS,
    );

    // Callback для Npcap
    let packet_callback = packet_callback(
        etw_events.clone(),
        packets.clone(),
        dropped_packets.clone(),
        MAX_EVENTS,
    );

    // Запускаем ETW коллектор
    let etw_task = thread::spawn(move || -> Result<(), String> {
        match probe_with_callback(Some(local_ip), duration, Some(etw_callback.clone())) {
            Ok(()) => Ok(()),
            Err(error) => Err(format!("ETW error: {}", error)),
        }
    });

    // Запускаем Npcap коллектор
    let pcap_task = thread::spawn(move || -> Result<(), String> {
        let callback = |event: PacketEvent| {
            packet_callback(event);
        };

        match capture_with_callback(local_ip, duration, callback) {
            Ok(_) => Ok(()),
            Err(error) => Err(format!("Npcap error: {}", error)),
        }
    });

    // Ждём завершения обоих потоков
    let (etw_result, pcap_result) = (etw_task.join(), pcap_task.join());

    // Проверяем оба уровня Result
    etw_result.map_err(|_| "ETW worker panicked".to_string())??;
    pcap_result.map_err(|_| "Npcap worker panicked".to_string())??;

    // Получаем собранные данные через std::mem::take
    let etw_events = std::mem::take(&mut *etw_events.lock().unwrap());
    let packets = std::mem::take(&mut *packets.lock().unwrap());
    let dropped_etw = std::mem::take(&mut *dropped_etw.lock().unwrap());
    let dropped_packets = std::mem::take(&mut *dropped_packets.lock().unwrap());

    let batch = CapturedBatch {
        etw_events,
        packets,
        dropped_etw,
        dropped_packets,
    };

    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Малый лимит для тестов
    const TEST_MAX_EVENTS: usize = 10;

    #[test]
    fn test_batch_buffer_limit() {
        // Создаём буфер с тестовым лимитом
        let etw_events: Arc<Mutex<Vec<EtwEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let dropped_etw: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));
        let packets: Arc<Mutex<Vec<PacketEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let dropped_packets: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));

        // Callback для ETW
        let etw_callback = etw_callback(
            etw_events.clone(),
            packets.clone(),
            dropped_etw.clone(),
            TEST_MAX_EVENTS,
        );

        // Callback для Npcap
        let packet_callback = packet_callback(
            etw_events.clone(),
            packets.clone(),
            dropped_packets.clone(),
            TEST_MAX_EVENTS,
        );

        // Создаём тестовые события
        let mut etw_event = EtwEvent {
            flow_key: crate::network::FlowKey {
                protocol: crate::network::Protocol::Tcp,
                local_ip: Ipv4Addr::new(127, 0, 0, 1),
                local_port: 12345,
                remote_ip: Ipv4Addr::new(10, 0, 0, 1),
                remote_port: 80,
            },
            pid: 1234,
            kind: crate::network::EtwEventKind::Send,
            size: 1024,
            capture_time_us: 100,
        };

        let mut packet = PacketEvent {
            flow_key: crate::network::FlowKey {
                protocol: crate::network::Protocol::Tcp,
                local_ip: Ipv4Addr::new(127, 0, 0, 1),
                local_port: 12345,
                remote_ip: Ipv4Addr::new(10, 0, 0, 1),
                remote_port: 80,
            },
            direction: crate::network::Direction::Outbound,
            capture_time_us: 200,
            original_size: 1024,
            payload_size: 512,
            tcp_flags: Some(0x10),
            dns: None,
            tls_sni: None,
            quic_initial: None,
        };

        // Добавляем 6 событий ETW и 4 пакета Npcap
        for i in 0..6 {
            etw_event.capture_time_us = (i * 10) as u64;
            etw_callback(etw_event.clone());
        }

        for i in 0..4 {
            packet.capture_time_us = (i * 10) as u64;
            packet_callback(packet.clone());
        }

        // Проверяем суммарное количество записей: 10
        let total_count = etw_events.lock().unwrap().len() + packets.lock().unwrap().len();
        assert_eq!(
            total_count, TEST_MAX_EVENTS,
            "Суммарное количество записей должно быть равно 10"
        );

        // Добавляем ещё 2 события ETW и 3 пакета Npcap
        for i in 6..8 {
            etw_event.capture_time_us = (i * 10) as u64;
            etw_callback(etw_event.clone());
        }

        for i in 4..7 {
            packet.capture_time_us = (i * 10) as u64;
            packet_callback(packet.clone());
        }

        // Проверяем, что размер остался равным 10
        let total_count = etw_events.lock().unwrap().len() + packets.lock().unwrap().len();
        assert_eq!(
            total_count, TEST_MAX_EVENTS,
            "Размер буфера должен остаться равным 10"
        );

        // dropped_etw должен быть равен 2
        assert_eq!(
            *dropped_etw.lock().unwrap(),
            2,
            "dropped_etw должен быть равен 2"
        );

        // dropped_packets должен быть равен 3
        assert_eq!(
            *dropped_packets.lock().unwrap(),
            3,
            "dropped_packets должен быть равен 3"
        );
    }
}
