use std::collections::HashMap;

use crate::dns_mapping::DnsMapping;
use crate::dns_wire::DnsMessage;
use crate::network::{FlowKey, PacketEvent};

/// Максимальное время ожидания DNS-ответа (10 секунд в микросекундах)
const MAX_WAIT_TIME_US: u64 = 10_000_000;

/// Максимальное количество транзакций в хранилище
const MAX_TRANSACTIONS: usize = 4096;

/// DNS-транзакция: запрос с ожидающим ответом
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct DnsTransaction {
    flow_key: FlowKey,
    transaction_id: u16,
    query_name: String,
    query_type: u16,
    pid: u32,
    timestamp_us: u64,
    blocked: bool,
}

/// Отслеживание DNS-транзакций для сопоставления запросов и ответов
#[derive(Debug)]
pub struct DnsTransactionTracker {
    transactions: HashMap<(FlowKey, u16), DnsTransaction>,
    disabled: bool,
}

impl DnsTransactionTracker {
    /// Создаёт новый трекер
    pub fn new() -> Self {
        Self {
            transactions: HashMap::new(),
            disabled: false,
        }
    }

    /// Обрабатывает DNS-пакет и возвращает сопоставленные DNS-маппинги
    pub fn observe(&mut self, packet: &PacketEvent, pid: Option<u32>) -> Vec<DnsMapping> {
        // Требование: при disabled возвращаем пустой Vec
        if self.disabled {
            return Vec::new();
        }

        let mut mappings = Vec::new();

        // Проверяем наличие DNS-данных в пакете
        let Some(dns_msg) = packet.dns.as_ref() else {
            return mappings;
        };

        match dns_msg.is_response {
            false => self.handle_query(packet, dns_msg, pid),
            true => {
                let results = self.handle_response(packet, dns_msg, pid);
                mappings.extend(results);
            }
        }

        mappings
    }

    /// Обрабатывает DNS-запрос
    fn handle_query(&mut self, packet: &PacketEvent, dns_msg: &DnsMessage, pid: Option<u32>) {
        // Требование 1: Только DNS A-запросы
        if dns_msg.query_type != 1 {
            return;
        }

        let key = (packet.flow_key, dns_msg.transaction_id);

        // Требование 2:.cleanup_expired ДО поиска существующей транзакции
        self.cleanup_expired(packet.capture_time_us);

        // Требование 3: Если транзакция уже заблокирована, не перезаписываем,
        // но продлеваем её блокировку на 10 секунд
        if let Some(existing) = self.transactions.get_mut(&key)
            && existing.blocked
        {
            existing.timestamp_us = packet.capture_time_us;
            return;
        }

        // Требование 4: Проверяем конфликт существующей транзакции при неизвестном PID
        let Some(pid) = pid else {
            if let Some(existing) = self.transactions.get_mut(&key) {
                existing.timestamp_us = packet.capture_time_us;
                existing.blocked = true;
            }
            return;
        };

        if pid == 0 {
            return;
        }

        // Требование: Проверяем конфликт существующей транзакции
        if let Some(existing) = self.transactions.get_mut(&key)
            && (existing.pid != pid
                || existing.query_name.to_lowercase() != dns_msg.query_name.to_lowercase())
        {
            existing.timestamp_us = packet.capture_time_us;
            existing.blocked = true;
            return;
        }

        // Требование 5: При переполнении устанавливаем disabled и clear
        if self.transactions.len() >= MAX_TRANSACTIONS {
            self.disabled = true;
            self.transactions.clear();
            return;
        }

        let transaction = DnsTransaction {
            flow_key: packet.flow_key,
            transaction_id: dns_msg.transaction_id,
            query_name: dns_msg.query_name.clone(),
            query_type: dns_msg.query_type,
            pid,
            timestamp_us: packet.capture_time_us,
            blocked: false,
        };

        self.transactions.insert(key, transaction);
    }

    /// Обрабатывает DNS-ответ
    fn handle_response(
        &mut self,
        packet: &PacketEvent,
        dns_msg: &DnsMessage,
        pid: Option<u32>,
    ) -> Vec<DnsMapping> {
        let mut mappings = Vec::new();
        let key = (packet.flow_key, dns_msg.transaction_id);

        // Ищем транзакцию
        let Some(transaction) = self.transactions.get(&key).cloned() else {
            // Требование 3: Не принимаем ответы без запроса
            return mappings;
        };

        // Требование 6: Не сопоставляем заблокированные транзакции
        if transaction.blocked {
            return mappings;
        }

        // Требование 3: Максимальное ожидание ответа — 10 секунд
        let elapsed_us = packet
            .capture_time_us
            .saturating_sub(transaction.timestamp_us);
        if elapsed_us > MAX_WAIT_TIME_US {
            // Просроченный ответ - удаляем транзакцию
            self.transactions.remove(&key);
            return mappings;
        }

        // Требование 3: Не принимаем ответы раньше запроса
        if packet.capture_time_us < transaction.timestamp_us {
            return mappings;
        }

        // Требование 2: Сопоставляем по query_name без учёта регистра
        if transaction.query_name.to_lowercase() != dns_msg.query_name.to_lowercase() {
            return mappings;
        }

        // Требование 2: Проверяем query_type
        if transaction.query_type != dns_msg.query_type {
            return mappings;
        }

        // Требование 2: Совпадающий подтверждённый PID
        // Требую строго: pid == Some(transaction.pid)
        if pid != Some(transaction.pid) {
            return mappings;
        }

        // Требование 4: После успешного сопоставления удаляем транзакцию
        self.transactions.remove(&key);

        // Требование 4: Для каждого IPv4 возвращаем DnsMapping
        for ipv4 in &dns_msg.ipv4_addresses {
            mappings.push(DnsMapping {
                pid: transaction.pid,
                ipv4: *ipv4,
                domain: transaction.query_name.clone(),
                timestamp_us: packet.capture_time_us,
            });
        }

        mappings
    }

    /// Удаляет самую старую транзакцию при переполнении
    #[allow(dead_code)]
    fn evict_oldest_transaction(&mut self) {
        if self.transactions.is_empty() {
            return;
        }

        // Находим транзакцию с самым ранним timestamp
        let mut oldest_key: Option<(FlowKey, u16)> = None;
        let mut oldest_time = u64::MAX;

        for (key, tx) in &self.transactions {
            if tx.timestamp_us < oldest_time {
                oldest_time = tx.timestamp_us;
                oldest_key = Some(*key);
            }
        }

        if let Some(key) = oldest_key {
            self.transactions.remove(&key);
        }
    }

    /// Удаляет все транзакции для указанного PID
    pub fn remove_pid(&mut self, pid: u32) {
        self.transactions.retain(|_, tx| tx.pid != pid);
    }

    /// Удаляет просроченные транзакции старше 10 секунд от текущего времени
    pub fn cleanup_expired(&mut self, current_time_us: u64) {
        self.transactions.retain(|_, tx| {
            let elapsed = current_time_us.saturating_sub(tx.timestamp_us);
            elapsed <= MAX_WAIT_TIME_US
        });
    }

    /// Возвращает true, если трекер отключён после переполнения
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }

    /// Полная очистка хранилища
    #[allow(dead_code)]
    pub fn clear(&mut self) {
        self.transactions.clear();
        self.disabled = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{Direction, Protocol};
    use std::net::Ipv4Addr;

    fn create_dns_query(name: &str, transaction_id: u16) -> DnsMessage {
        DnsMessage {
            transaction_id,
            is_response: false,
            query_name: name.to_string(),
            query_type: 1, // A record
            ipv4_addresses: Vec::new(),
        }
    }

    fn create_dns_response(name: &str, transaction_id: u16, ips: &[Ipv4Addr]) -> DnsMessage {
        DnsMessage {
            transaction_id,
            is_response: true,
            query_name: name.to_string(),
            query_type: 1,
            ipv4_addresses: ips.to_vec(),
        }
    }

    fn create_packet_event(
        direction: Direction,
        flow_key: FlowKey,
        timestamp_us: u64,
        dns: Option<DnsMessage>,
    ) -> PacketEvent {
        let mut event = PacketEvent::new(flow_key, direction, timestamp_us, 100, 50, None);
        event.dns = dns;
        event
    }

    fn create_flow_key(local_port: u16, remote_port: u16) -> FlowKey {
        FlowKey {
            protocol: Protocol::Udp,
            local_ip: Ipv4Addr::new(192, 168, 1, 100),
            local_port,
            remote_ip: Ipv4Addr::new(8, 8, 8, 8),
            remote_port,
        }
    }

    #[test]
    fn test_successful_match() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);
        let dns_query = create_dns_query("example.com", 0x1234);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query));

        tracker.observe(&query_packet, Some(1234));

        let dns_response =
            create_dns_response("example.com", 0x1234, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));

        let mappings = tracker.observe(&response_packet, Some(1234));

        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].pid, 1234);
        assert_eq!(mappings[0].domain, "example.com");
        assert_eq!(mappings[0].ipv4, Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(mappings[0].timestamp_us, 2000);
    }

    #[test]
    fn test_fakeip() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);
        let dns_query = create_dns_query("fake.domain", 0x1234);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query));

        tracker.observe(&query_packet, Some(1234));

        let fake_ip = Ipv4Addr::new(198, 18, 0, 1);
        let dns_response = create_dns_response("fake.domain", 0x1234, &[fake_ip]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));

        let mappings = tracker.observe(&response_packet, Some(1234));

        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].ipv4, fake_ip);
    }

    #[test]
    fn test_different_pid() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);
        let dns_query = create_dns_query("example.com", 0x1234);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query));

        tracker.observe(&query_packet, Some(1234));

        let dns_response =
            create_dns_response("example.com", 0x1234, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));

        let mappings = tracker.observe(&response_packet, Some(5678));
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_different_transaction_id() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);
        let dns_query = create_dns_query("example.com", 0x1234);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query));

        tracker.observe(&query_packet, Some(1234));

        let dns_response =
            create_dns_response("example.com", 0x5678, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));

        let mappings = tracker.observe(&response_packet, Some(1234));
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_different_name() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);
        let dns_query = create_dns_query("example.com", 0x1234);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query));

        tracker.observe(&query_packet, Some(1234));

        let dns_response =
            create_dns_response("different.com", 0x1234, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));

        let mappings = tracker.observe(&response_packet, Some(1234));
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_response_without_query() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);

        let dns_response =
            create_dns_response("example.com", 0x1234, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));

        let mappings = tracker.observe(&response_packet, Some(1234));
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_expired_response() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);
        let dns_query = create_dns_query("example.com", 0x1234);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query));

        tracker.observe(&query_packet, Some(1234));

        let dns_response =
            create_dns_response("example.com", 0x1234, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 11_001_000, Some(dns_response));

        let mappings = tracker.observe(&response_packet, Some(1234));
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_unknown_pid_response() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);
        let dns_query = create_dns_query("example.com", 0x1234);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query));
        tracker.observe(&query_packet, Some(1234));

        let dns_response =
            create_dns_response("example.com", 0x1234, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));
        let mappings = tracker.observe(&response_packet, None);
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_conflict_maintains_block() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);
        let dns_query1 = create_dns_query("example.com", 0x1234);
        let query_packet1 =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query1));
        tracker.observe(&query_packet1, Some(1234));

        let dns_query2 = create_dns_query("different.com", 0x1234);
        let query_packet2 =
            create_packet_event(Direction::Outbound, flow_key, 1100, Some(dns_query2));
        tracker.observe(&query_packet2, Some(5678));

        let dns_response =
            create_dns_response("example.com", 0x1234, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));
        let mappings = tracker.observe(&response_packet, Some(1234));
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_overflow_clears_all() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);

        for i in 0..4096 {
            let dns_query = create_dns_query(&format!("domain{}.com", i), i as u16);
            let query_packet =
                create_packet_event(Direction::Outbound, flow_key, i as u64, Some(dns_query));
            tracker.observe(&query_packet, Some(1234));
        }

        let dns_query = create_dns_query("new.com", 9999);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 5000, Some(dns_query));
        tracker.observe(&query_packet, Some(1234));

        let old_response = create_dns_response("domain0.com", 0, &[Ipv4Addr::new(1, 1, 1, 1)]);
        let old_packet =
            create_packet_event(Direction::Inbound, flow_key, 6000, Some(old_response));
        let mappings = tracker.observe(&old_packet, Some(1234));
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_conflict_repeat_response_empty() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);

        // Конфликтующие запросы
        let dns_query1 = create_dns_query("example.com", 0x1234);
        let query_packet1 =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query1));
        tracker.observe(&query_packet1, Some(1234));

        let dns_query2 = create_dns_query("different.com", 0x1234);
        let query_packet2 =
            create_packet_event(Direction::Outbound, flow_key, 1100, Some(dns_query2));
        tracker.observe(&query_packet2, Some(5678));

        // Повтор исходного запроса
        tracker.observe(&query_packet1, Some(1234));

        // Ответ — результат пустой
        let dns_response =
            create_dns_response("example.com", 0x1234, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));
        let mappings = tracker.observe(&response_packet, Some(1234));
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_unknown_pid_query_conflict_empty() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);

        // Существующая транзакция
        let dns_query = create_dns_query("example.com", 0x1234);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 1000, Some(dns_query));
        tracker.observe(&query_packet, Some(1234));

        // Запрос с неизвестным PID и существующим ключом
        let dns_query_conflict = create_dns_query("different.com", 0x1234);
        let query_packet_conflict = create_packet_event(
            Direction::Outbound,
            flow_key,
            1100,
            Some(dns_query_conflict),
        );
        tracker.observe(&query_packet_conflict, None);

        // Ответ — результат пустой
        let dns_response =
            create_dns_response("example.com", 0x1234, &[Ipv4Addr::new(93, 184, 216, 34)]);
        let response_packet =
            create_packet_event(Direction::Inbound, flow_key, 2000, Some(dns_response));
        let mappings = tracker.observe(&response_packet, Some(1234));
        assert_eq!(mappings.len(), 0);
    }

    #[test]
    fn test_overflow_disabled_until_clear() {
        let mut tracker = DnsTransactionTracker::new();
        let flow_key = create_flow_key(5353, 53);

        // Заполняем до переполнения
        for i in 0..4096 {
            let dns_query = create_dns_query(&format!("domain{}.com", i), i as u16);
            let query_packet =
                create_packet_event(Direction::Outbound, flow_key, i as u64, Some(dns_query));
            tracker.observe(&query_packet, Some(1234));
        }

        // Новый запрос — вызов переполнения
        let dns_query = create_dns_query("new.com", 9999);
        let query_packet =
            create_packet_event(Direction::Outbound, flow_key, 5000, Some(dns_query));
        tracker.observe(&query_packet, Some(1234));

        // Ответ до clear() — результат пустой (disabled)
        let dns_response = create_dns_response("domain0.com", 0, &[Ipv4Addr::new(1, 1, 1, 1)]);
        let old_packet =
            create_packet_event(Direction::Inbound, flow_key, 6000, Some(dns_response));
        let mappings = tracker.observe(&old_packet, Some(1234));
        assert_eq!(mappings.len(), 0);

        // После clear() снова работает
        tracker.clear();
        let new_query = create_dns_query("test.com", 1111);
        let new_query_packet =
            create_packet_event(Direction::Outbound, flow_key, 7000, Some(new_query));
        tracker.observe(&new_query_packet, Some(9999));

        let new_response = create_dns_response("test.com", 1111, &[Ipv4Addr::new(2, 2, 2, 2)]);
        let new_response_packet =
            create_packet_event(Direction::Inbound, flow_key, 8000, Some(new_response));
        let mappings = tracker.observe(&new_response_packet, Some(9999));
        assert_eq!(mappings.len(), 1);
    }
}
