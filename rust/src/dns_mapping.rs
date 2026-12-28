use std::net::Ipv4Addr;

/// Максимальный возраст DNS-наблюдения в микросекундах (60 секунд)
const MAX_OBSERVATION_AGE_US: u64 = 60_000_000;

/// Максимальное количество записей в хранилище
const MAX_STORAGE_RECORDS: usize = 4096;

/// DNS-наблюдение для сопоставления домена с IP
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMapping {
    pub pid: u32,
    pub ipv4: Ipv4Addr,
    pub domain: String,
    pub timestamp_us: u64,
}

/// Результат поиска домена для сетевого события
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupResult {
    /// Найден один уникальный домен
    Unique(String),
    /// Найдено несколько разных доменов для одного IP
    Ambiguous,
    /// Домен не определён
    Unknown,
}

/// Хранилище DNS-наблюдений
#[derive(Debug, Clone)]
pub struct DnsStorage {
    records: Vec<DnsMapping>,
    /// Время, до которого поиск заблокирован после переполнения
    overflow_until_us: u64,
}

impl DnsStorage {
    /// Создаёт пустое хранилище
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            overflow_until_us: 0,
        }
    }

    /// Добавляет DNS-наблюдение
    pub fn record(&mut self, mapping: DnsMapping) -> bool {
        // Нормализуем домен
        let normalized_domain = normalize_domain(&mapping.domain);

        // Отклоняем некорректные имена и IP-литералы
        if !is_valid_domain_name(&normalized_domain) || is_ip_literal(&normalized_domain) {
            return false;
        }

        // Проверяем лимит записей
        if self.records.len() >= MAX_STORAGE_RECORDS {
            // Удаляем самую старую запись и фиксируем время вытеснения
            let evicted_time = self.evict_oldest();
            self.overflow_until_us = self
                .overflow_until_us
                .max(evicted_time.saturating_add(MAX_OBSERVATION_AGE_US));
        }

        self.records.push(DnsMapping {
            pid: mapping.pid,
            ipv4: mapping.ipv4,
            domain: normalized_domain,
            timestamp_us: mapping.timestamp_us,
        });

        true
    }

    /// Выполняет поиск домена для сетевого события
    pub fn lookup(&self, pid: u32, ipv4: Ipv4Addr, event_time_us: u64) -> LookupResult {
        // Проверяем, не заблокирован ли поиск после переполнения
        // Нулевое значение означает отсутствие блокировки
        if self.overflow_until_us > 0 && event_time_us <= self.overflow_until_us {
            return LookupResult::Unknown;
        }

        let mut domains = Vec::new();

        for record in &self.records {
            // Проверяем совпадение PID и IP
            if record.pid != pid || record.ipv4 != ipv4 {
                continue;
            }

            // Используем только DNS-ответы, полученные не позднее времени события
            if record.timestamp_us > event_time_us {
                continue;
            }

            // Проверяем возраст наблюдения
            if event_time_us.saturating_sub(record.timestamp_us) > MAX_OBSERVATION_AGE_US {
                continue;
            }

            domains.push(record.domain.clone());
        }

        if domains.is_empty() {
            return LookupResult::Unknown;
        }

        // Удаляем дубликаты
        domains.sort();
        domains.dedup();

        match domains.len() {
            0 => LookupResult::Unknown,
            1 => LookupResult::Unique(domains.into_iter().next().unwrap()),
            _ => LookupResult::Ambiguous,
        }
    }

    /// Удаляет записи старше указанного времени
    pub fn cleanup_expired(&mut self, current_time_us: u64) {
        self.records.retain(|record| {
            current_time_us.saturating_sub(record.timestamp_us) <= MAX_OBSERVATION_AGE_US
        });
    }

    /// Удаляет все записи для завершённого PID
    pub fn remove_pid(&mut self, pid: u32) {
        self.records.retain(|record| record.pid != pid);
    }

    /// Полная очистка хранилища
    pub fn clear(&mut self) {
        self.records.clear();
        self.overflow_until_us = 0;
    }

    /// Удаляет самую старую запись при переполнении и возвращает её время
    fn evict_oldest(&mut self) -> u64 {
        if self.records.is_empty() {
            return 0;
        }

        // Находим индекс самой старой записи
        let mut oldest_idx = 0;
        let mut oldest_time = self.records[0].timestamp_us;

        for (idx, record) in self.records.iter().enumerate() {
            if record.timestamp_us < oldest_time {
                oldest_time = record.timestamp_us;
                oldest_idx = idx;
            }
        }

        self.records.remove(oldest_idx);
        oldest_time
    }

    /// Возвращает количество записей
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Проверяет, пусто ли хранилище
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Возвращает все записи хранилища
    pub fn lookup_all(&self) -> Vec<DnsMapping> {
        self.records.clone()
    }
}

/// Нормализует доменное имя
fn normalize_domain(domain: &str) -> String {
    domain
        .trim()
        .to_lowercase()
        .trim_end_matches('.')
        .to_string()
}

/// Проверяет, является ли строка IP-литералом
fn is_ip_literal(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok() || s.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Проверяет корректность доменного имени согласно RFC 1035/2181
fn is_valid_domain_name(domain: &str) -> bool {
    // Общая длина не более 253 символов
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }

    // Разбиваем на сегменты по точкам
    for segment in domain.split('.') {
        // Каждый сегмент от 1 до 63 символов
        if segment.is_empty() || segment.len() > 63 {
            return false;
        }

        // Дефис не в начале и не в конце сегмента
        if segment.starts_with('-') || segment.ends_with('-') {
            return false;
        }

        // Проверяем каждый символ: ASCII-буквы, цифры и дефис
        for ch in segment.chars() {
            if !ch.is_ascii_alphanumeric() && ch != '-' {
                return false;
            }
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pid_and_ip_match() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "example.com".to_string(),
            timestamp_us: 1000,
        });

        let result = storage.lookup(1234, ip, 1500);
        assert_eq!(result, LookupResult::Unique("example.com".to_string()));
    }

    #[test]
    fn test_same_ip_different_processes() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "example.com".to_string(),
            timestamp_us: 1000,
        });

        storage.record(DnsMapping {
            pid: 5678,
            ipv4: ip,
            domain: "test.com".to_string(),
            timestamp_us: 1000,
        });

        let result = storage.lookup(1234, ip, 1500);
        assert_eq!(result, LookupResult::Unique("example.com".to_string()));

        let result = storage.lookup(5678, ip, 1500);
        assert_eq!(result, LookupResult::Unique("test.com".to_string()));
    }

    #[test]
    fn test_multiple_domains_for_same_ip() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "example.com".to_string(),
            timestamp_us: 1000,
        });

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "test.com".to_string(),
            timestamp_us: 1200,
        });

        let result = storage.lookup(1234, ip, 1500);
        assert_eq!(result, LookupResult::Ambiguous);
    }

    #[test]
    fn test_stale_dns_response() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "example.com".to_string(),
            timestamp_us: 1000,
        });

        // Проверяем через 61 секунду (старее макс. возраста)
        let result = storage.lookup(1234, ip, 61_000_001);
        assert_eq!(result, LookupResult::Unknown);
    }

    #[test]
    fn test_dns_response_after_network_event() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "example.com".to_string(),
            timestamp_us: 2000,
        });

        // Сетевое событие в 1000, DNS-ответ в 2000
        let result = storage.lookup(1234, ip, 1000);
        assert_eq!(result, LookupResult::Unknown);
    }

    #[test]
    fn test_normalization_and_duplicates() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "  Example.COM.  ".to_string(),
            timestamp_us: 1000,
        });

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "example.com".to_string(),
            timestamp_us: 1200,
        });

        // Оба должны нормализоваться в "example.com" и не быть Ambiguous
        let result = storage.lookup(1234, ip, 1500);
        assert_eq!(result, LookupResult::Unique("example.com".to_string()));
    }

    #[test]
    fn test_fake_ip() {
        let mut storage = DnsStorage::new();
        let fake_ip = Ipv4Addr::new(198, 18, 0, 1); // FakeIP

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: fake_ip,
            domain: "example.com".to_string(),
            timestamp_us: 1000,
        });

        let result = storage.lookup(1234, fake_ip, 1500);
        assert_eq!(result, LookupResult::Unique("example.com".to_string()));
    }

    #[test]
    fn test_remove_pid() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "example.com".to_string(),
            timestamp_us: 1000,
        });

        storage.record(DnsMapping {
            pid: 5678,
            ipv4: ip,
            domain: "test.com".to_string(),
            timestamp_us: 1000,
        });

        storage.remove_pid(1234);

        let result = storage.lookup(1234, ip, 1500);
        assert_eq!(result, LookupResult::Unknown);

        let result = storage.lookup(5678, ip, 1500);
        assert_eq!(result, LookupResult::Unique("test.com".to_string()));
    }

    #[test]
    fn test_storage_overflow() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        // Добавляем больше 4096 записей
        for i in 0..5000 {
            storage.record(DnsMapping {
                pid: 1234,
                ipv4: ip,
                domain: format!("example{}.com", i),
                timestamp_us: i as u64,
            });
        }

        // Проверка, что лимит не превышен
        assert!(storage.len() <= MAX_STORAGE_RECORDS);
    }

    #[test]
    fn test_empty_domain_rejection() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        let result = storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "   ".to_string(),
            timestamp_us: 1000,
        });

        assert!(!result);
        assert!(storage.is_empty());
    }

    #[test]
    fn test_ip_literal_rejection() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        let result = storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "192.168.1.1".to_string(),
            timestamp_us: 1000,
        });

        assert!(!result);
        assert!(storage.is_empty());
    }

    #[test]
    fn test_overflow_blocks_false_unique() {
        let mut storage = DnsStorage::new();
        let ip1 = Ipv4Addr::new(192, 168, 1, 1);
        let ip2 = Ipv4Addr::new(192, 168, 1, 2);

        // Два разных домена для одного PID и IP
        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip1,
            domain: "first.com".to_string(),
            timestamp_us: 1,
        });
        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip1,
            domain: "second.com".to_string(),
            timestamp_us: 2,
        });

        // Заполняем хранилище записями другого IP, чтобы гарантированно превысить лимит
        for i in 3..=4097 {
            storage.record(DnsMapping {
                pid: 1234,
                ipv4: ip2,
                domain: format!("filler{}.com", i),
                timestamp_us: i as u64,
            });
        }

        // Переполнение произошло, запись с timestamp=1 вытеснена
        // Поиск должен вернуть Unknown из-за блокировки
        let result = storage.lookup(1234, ip1, 4098);
        assert_eq!(result, LookupResult::Unknown);
    }

    #[test]
    fn test_overflow_recovery() {
        let mut storage = DnsStorage::new();
        let ip = Ipv4Addr::new(192, 168, 1, 1);

        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip,
            domain: "example.com".to_string(),
            timestamp_us: 1,
        });

        // Добавляем 4096 записей (итого 4097), чтобы вызвать переполнение
        for i in 2..=4097 {
            storage.record(DnsMapping {
                pid: 1234,
                ipv4: ip,
                domain: format!("filler{i}.com"),
                timestamp_us: i as u64,
            });
        }

        // После переполнения вытеснена запись с timestamp=1
        // overflow_until_us = 1 + 60_000_000 = 60_000_001
        // Поиск заблокирован при event_time_us <= 60_000_001

        // Момент до границы блокировки
        let before_boundary = storage.lookup(1234, ip, 60_000_000);
        assert_eq!(before_boundary, LookupResult::Unknown);

        // Момент границы блокировки (включительно)
        let at_boundary = storage.lookup(1234, ip, 60_000_001);
        assert_eq!(at_boundary, LookupResult::Unknown);

        // Момент после границы - обычный поиск восстановлен
        let after_boundary = storage.lookup(1234, ip, 60_000_002);
        // Должен вернуть либо Unique, либо Ambiguous, но не Unknown если данные есть
        assert_ne!(after_boundary, LookupResult::Unknown);
    }

    #[test]
    fn test_out_of_order_overflow_preserves_max() {
        let mut storage = DnsStorage::new();
        let ip1 = Ipv4Addr::new(192, 168, 1, 1);
        let ip2 = Ipv4Addr::new(192, 168, 1, 2);

        // Шаг 1: Два домена для одного PID и IP с timestamp 100 и 200
        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip1,
            domain: "first.com".to_string(),
            timestamp_us: 100,
        });
        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip1,
            domain: "second.com".to_string(),
            timestamp_us: 200,
        });

        // Шаг 2: 4094 записи другого IP со временем >= 300
        for i in 300..=4393 {
            storage.record(DnsMapping {
                pid: 1234,
                ipv4: ip2,
                domain: format!("filler{}.com", i),
                timestamp_us: i as u64,
            });
        }

        // Шаг 3: Запись другого IP со временем 50
        // Должна вытесниться запись со временем 100 (первая из ip1)
        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip2,
            domain: "old.com".to_string(),
            timestamp_us: 50,
        });

        // Шаг 4: Ещё одна запись другого IP со временем 5000
        // Должна вытесниться запись со временем 50
        storage.record(DnsMapping {
            pid: 1234,
            ipv4: ip2,
            domain: "new.com".to_string(),
            timestamp_us: 5000,
        });

        // Шаг 5: Проверки
        // overflow_until_us = 5000 + 60_000_000 = 60_000_5000
        // Но по логике max(50+60M, 5000+60M) = 60_005_000
        // Проверим, что lookup при времени 60_000_075 возвращает Unknown
        let result1 = storage.lookup(1234, ip1, 60_000_075);
        assert_eq!(result1, LookupResult::Unknown);

        // lookup при времени 60_000_100 возвращает Unknown
        let result2 = storage.lookup(1234, ip1, 60_000_100);
        assert_eq!(result2, LookupResult::Unknown);

        // lookup при времени 60_000_101 возвращает Unique со вторым доменом
        let result3 = storage.lookup(1234, ip1, 60_000_101);
        assert_eq!(result3, LookupResult::Unique("second.com".to_string()));
    }
}
