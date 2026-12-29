use std::fmt;
use std::hash::Hash;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Протокол транспортного уровня
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "TCP"),
            Protocol::Udp => write!(f, "UDP"),
        }
    }
}

/// Направление передачи данных
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    Outbound,
    Inbound,
}

/// Тип события ETW
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EtwEventKind {
    Send,
    Receive,
    Connect,
    Disconnect,
}

impl fmt::Display for EtwEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EtwEventKind::Send => write!(f, "send"),
            EtwEventKind::Receive => write!(f, "receive"),
            EtwEventKind::Connect => write!(f, "connect"),
            EtwEventKind::Disconnect => write!(f, "disconnect"),
        }
    }
}

/// Событие ETW
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EtwEvent {
    pub flow_key: FlowKey,
    pub pid: u32,
    pub kind: EtwEventKind,
    pub size: u32,
    pub capture_time_us: u64,
}

impl fmt::Display for EtwEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} pid={} size={} capture_time_us={}",
            self.flow_key, self.pid, self.size, self.capture_time_us
        )
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Direction::Outbound => write!(f, "outbound"),
            Direction::Inbound => write!(f, "inbound"),
        }
    }
}

/// Ключ потока: уникальный идентификатор соединения
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub protocol: Protocol,
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}:{}->{}:{}",
            self.protocol, self.local_ip, self.local_port, self.remote_ip, self.remote_port
        )
    }
}

/// Событие пакета
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PacketEvent {
    pub flow_key: FlowKey,
    pub direction: Direction,
    pub capture_time_us: u64,
    pub original_size: usize,
    pub payload_size: usize,
    pub tcp_flags: Option<u8>,
    #[serde(skip)]
    pub dns: Option<crate::dns_wire::DnsMessage>,
    #[serde(skip)]
    pub tls_sni: Option<String>,
    /// Полный проверенный UDP payload QUIC Initial пакета (очередь для QuicTracker)
    #[serde(skip)]
    pub quic_initial: Option<Vec<u8>>,
}

impl PacketEvent {
    pub fn new(
        flow_key: FlowKey,
        direction: Direction,
        capture_time_us: u64,
        original_size: usize,
        payload_size: usize,
        tcp_flags: Option<u8>,
    ) -> Self {
        Self {
            flow_key,
            direction,
            capture_time_us,
            original_size,
            payload_size,
            tcp_flags,
            dns: None,
            tls_sni: None,
            quic_initial: None,
        }
    }
}
