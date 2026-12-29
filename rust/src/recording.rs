use std::io::{Read, Write};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::live_capture::CapturedBatch;

/// Текущая версия формата диагностического захвата
pub const FORMAT_VERSION: u32 = 1;

/// Диагностический захват: метаданные процесса и собранные события
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recording {
    pub format_version: u32,
    pub local_ip: Ipv4Addr,
    pub target_process: String,
    pub target_pids: Vec<u32>,
    pub duration_secs: u64,
    pub batch: CapturedBatch,
}

/// Записывает захват в поток как JSON
pub fn write_recording<W: Write>(recording: &Recording, writer: &mut W) -> Result<(), String> {
    serde_json::to_writer(writer, recording)
        .map_err(|error| format!("Recording write error: {error}"))
}

/// Читает захват из потока как JSON, отклоняет неизвестные версии формата
pub fn read_recording<R: Read>(reader: &mut R) -> Result<Recording, String> {
    let recording: Recording = serde_json::from_reader(reader)
        .map_err(|error| format!("Recording read error: {error}"))?;
    if recording.format_version != FORMAT_VERSION {
        return Err(format!(
            "Unsupported recording format version: {}, expected {}",
            recording.format_version, FORMAT_VERSION
        ));
    }
    Ok(recording)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{Direction, EtwEvent, EtwEventKind, FlowKey, PacketEvent, Protocol};

    fn test_recording() -> Recording {
        let flow_key = FlowKey {
            protocol: Protocol::Udp,
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            local_port: 5000,
            remote_ip: Ipv4Addr::new(10, 0, 0, 1),
            remote_port: 53,
        };
        Recording {
            format_version: FORMAT_VERSION,
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            target_process: "game.exe".to_string(),
            target_pids: vec![111, 222],
            duration_secs: 30,
            batch: CapturedBatch {
                etw_events: vec![EtwEvent {
                    flow_key,
                    pid: 111,
                    kind: EtwEventKind::Send,
                    size: 1024,
                    capture_time_us: 1_000,
                }],
                packets: vec![PacketEvent {
                    flow_key,
                    direction: Direction::Outbound,
                    capture_time_us: 2_000,
                    original_size: 1024,
                    payload_size: 512,
                    tcp_flags: None,
                    dns: None,
                    tls_sni: None,
                    quic_initial: None,
                }],
                dropped_etw: 7,
                dropped_packets: 3,
            },
        }
    }

    #[test]
    fn test_recording_roundtrip() {
        let original = test_recording();
        let mut buffer: Vec<u8> = Vec::new();
        write_recording(&original, &mut buffer).expect("запись должна завершиться успешно");

        let mut cursor = std::io::Cursor::new(buffer);
        let loaded = read_recording(&mut cursor).expect("чтение должно завершиться успешно");

        assert_eq!(loaded.format_version, FORMAT_VERSION);
        assert_eq!(loaded.local_ip, original.local_ip);
        assert_eq!(loaded.target_process, original.target_process);
        assert_eq!(loaded.target_pids, original.target_pids);
        assert_eq!(loaded.duration_secs, original.duration_secs);

        assert_eq!(
            loaded.batch.etw_events.len(),
            original.batch.etw_events.len()
        );
        for (loaded_event, original_event) in loaded
            .batch
            .etw_events
            .iter()
            .zip(&original.batch.etw_events)
        {
            assert_eq!(loaded_event.flow_key, original_event.flow_key);
            assert_eq!(loaded_event.pid, original_event.pid);
            assert_eq!(loaded_event.kind, original_event.kind);
            assert_eq!(loaded_event.size, original_event.size);
            assert_eq!(loaded_event.capture_time_us, original_event.capture_time_us);
        }
        assert_eq!(loaded.batch.packets.len(), original.batch.packets.len());
        for (loaded_packet, original_packet) in
            loaded.batch.packets.iter().zip(&original.batch.packets)
        {
            assert_eq!(loaded_packet.flow_key, original_packet.flow_key);
            assert_eq!(loaded_packet.direction, original_packet.direction);
            assert_eq!(
                loaded_packet.capture_time_us,
                original_packet.capture_time_us
            );
            assert_eq!(loaded_packet.original_size, original_packet.original_size);
            assert_eq!(loaded_packet.payload_size, original_packet.payload_size);
            assert_eq!(loaded_packet.tcp_flags, original_packet.tcp_flags);
        }
        assert_eq!(loaded.batch.dropped_etw, original.batch.dropped_etw);
        assert_eq!(loaded.batch.dropped_packets, original.batch.dropped_packets);
    }

    #[test]
    fn test_recording_rejects_unknown_version() {
        let mut buffer: Vec<u8> = Vec::new();
        write_recording(&test_recording(), &mut buffer).expect("запись должна завершиться успешно");

        let mut json: serde_json::Value =
            serde_json::from_slice(&buffer).expect("JSON должен разбираться");
        json["format_version"] = serde_json::json!(999);
        let bad = serde_json::to_vec(&json).expect("JSON должен сериализоваться");

        let mut cursor = std::io::Cursor::new(bad);
        let result = read_recording(&mut cursor);
        assert!(result.is_err(), "неизвестная версия должна отклоняться");
        let error = result.unwrap_err();
        assert!(
            error.contains("999"),
            "ошибка должна содержать номер версии: {error}"
        );
    }
}
