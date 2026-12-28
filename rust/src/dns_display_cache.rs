use std::collections::HashMap;
use std::net::Ipv4Addr;

/// DNS-кэш для отображения доменных имён (аналог Python dns_cache)
/// Хранит соответствия IP → домен без привязки к PID
/// Учитывает TTL DNS-записей
#[derive(Debug, Clone)]
pub struct DnsDisplayCache {
    /// Соответствие IPv4 → список (домен, время_истечения)
    entries: HashMap<Ipv4Addr, Vec<(String, u64)>>,
}

/// Результат поиска домена для отображения
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum DisplayDomain {
    /// Найден один уникальный домен
    Unique(String),
    /// Найдено несколько разных доменов (неоднозначно)
    Ambiguous,
    /// Домен не определён
    Unknown,
}

impl DnsDisplayCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Добавляет DNS-запись в кэш (аналог Python observe_dns)
    /// domain - доменное имя
    /// ip - IPv4 адрес
    /// ttl_seconds - TTL из DNS-ответа
    /// now_us - текущее время в микросекундах
    pub fn record(&mut self, domain: &str, ip: Ipv4Addr, ttl_seconds: u32, now_us: u64) {
        // Нормализуем домен (приводим к нижнему регистру, удаляем точку в конце)
        let normalized = normalize_domain(domain);

        // Пропускаем пустые домены и IP-литералы
        if normalized.is_empty() || normalized.parse::<Ipv4Addr>().is_ok() {
            return;
        }

        // TTL в микросекундах (0 TTL означает немедленное истечение)
        let ttl_us = (ttl_seconds as u64) * 1_000_000;
        let expires_us = if ttl_us > 0 {
            now_us.saturating_add(ttl_us)
        } else {
            now_us // Мгновенно истекает
        };

        // Получаем или создаём список для этого IP
        let entry = self.entries.entry(ip).or_default();

        // Удаляем истёкшие записи
        entry.retain(|(_, expires)| *expires > now_us);

        // Обновляем существующую запись или добавляем новую
        if let Some(pos) = entry.iter().position(|(d, _)| d == &normalized) {
            entry[pos].1 = expires_us;
        } else {
            entry.push((normalized, expires_us));
        }
    }

    /// Ищет домен для IP-адреса (аналог Python apply_dns_cache)
    /// Возвращает DisplayDomain для отображения
    #[allow(dead_code)]
    pub fn lookup(&self, ip: Ipv4Addr, now_us: u64) -> DisplayDomain {
        let Some(entry) = self.entries.get(&ip) else {
            return DisplayDomain::Unknown;
        };

        // Собираем все неистёкшие домены
        let domains: Vec<&String> = entry
            .iter()
            .filter(|(_, expires)| *expires > now_us)
            .map(|(domain, _)| domain)
            .collect();

        match domains.len() {
            0 => DisplayDomain::Unknown,
            1 => DisplayDomain::Unique(domains[0].clone()),
            _ => DisplayDomain::Ambiguous,
        }
    }

    /// Создаёт снимок всех неистёкших доменов для отображения
    pub fn snapshot(&self, now_us: u64) -> std::collections::HashMap<Ipv4Addr, DisplayDomain> {
        let mut result = std::collections::HashMap::new();

        for (ip, entry) in &self.entries {
            // Собираем все неистёкшие домены для этого IP
            let domains: Vec<&String> = entry
                .iter()
                .filter(|(_, expires)| *expires > now_us)
                .map(|(domain, _)| domain)
                .collect();

            let display = match domains.len() {
                0 => continue, // Пропускаем IP без доменов
                1 => DisplayDomain::Unique(domains[0].clone()),
                _ => DisplayDomain::Ambiguous,
            };

            result.insert(*ip, display);
        }

        result
    }

    /// Удаляет истёкшие записи из кэша
    pub fn cleanup_expired(&mut self, now_us: u64) {
        self.entries.retain(|_, entry| {
            entry.retain(|(_, expires)| *expires > now_us);
            !entry.is_empty()
        });
    }

    /// Полная очистка кэша
    #[allow(dead_code)]
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Возвращает количество IP-адресов в кэше
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Проверяет, пуст ли кэш
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unique_domain() {
        let mut cache = DnsDisplayCache::new();
        let ip = Ipv4Addr::new(93, 184, 216, 34);

        cache.record("example.com", ip, 300, 1_000_000);

        let result = cache.lookup(ip, 1_500_000);
        assert_eq!(result, DisplayDomain::Unique("example.com".to_string()));
    }

    #[test]
    fn test_ambiguous_domains() {
        let mut cache = DnsDisplayCache::new();
        let ip = Ipv4Addr::new(93, 184, 216, 34);

        cache.record("example.com", ip, 300, 1_000_000);
        cache.record("test.com", ip, 300, 1_200_000);

        let result = cache.lookup(ip, 1_500_000);
        assert_eq!(result, DisplayDomain::Ambiguous);
    }

    #[test]
    fn test_ttl_expiration() {
        let mut cache = DnsDisplayCache::new();
        let ip = Ipv4Addr::new(93, 184, 216, 34);

        // TTL 60 секунд = 60_000_000 микросекунд
        cache.record("example.com", ip, 60, 1_000_000);

        // До истечения: now=1_000_000 + TTL=60_000_000 = expires 61_000_000
        let result_before = cache.lookup(ip, 30_000_000);
        assert_eq!(
            result_before,
            DisplayDomain::Unique("example.com".to_string())
        );

        // После истечения: now=61_000_001 > expires 61_000_000
        let result_after = cache.lookup(ip, 61_000_001);
        assert_eq!(result_after, DisplayDomain::Unknown);
    }

    #[test]
    fn test_zero_ttl_instant_expiration() {
        let mut cache = DnsDisplayCache::new();
        let ip = Ipv4Addr::new(93, 184, 216, 34);

        cache.record("example.com", ip, 0, 1_000_000);

        // TTL=0 означает немедленное истечение
        let result = cache.lookup(ip, 1_000_000);
        assert_eq!(result, DisplayDomain::Unknown);
    }

    #[test]
    fn test_domain_normalization() {
        let mut cache = DnsDisplayCache::new();
        let ip = Ipv4Addr::new(93, 184, 216, 34);

        cache.record("  Example.COM.  ", ip, 300, 1_000_000);

        let result = cache.lookup(ip, 1_500_000);
        assert_eq!(result, DisplayDomain::Unique("example.com".to_string()));
    }

    #[test]
    fn test_duplicate_domain_refresh() {
        let mut cache = DnsDisplayCache::new();
        let ip = Ipv4Addr::new(93, 184, 216, 34);

        cache.record("example.com", ip, 30, 1_000_000);
        cache.record("example.com", ip, 60, 2_000_000); // Обновляем TTL

        // expires=2_000_000+60_000_000=62_000_000
        // Проверяем, что TTL обновился
        let result = cache.lookup(ip, 40_000_000);
        assert_eq!(result, DisplayDomain::Unique("example.com".to_string()));
    }

    #[test]
    fn test_ip_literal_rejection() {
        let mut cache = DnsDisplayCache::new();
        let ip = Ipv4Addr::new(93, 184, 216, 34);

        cache.record("192.168.1.1", ip, 300, 1_000_000);

        let result = cache.lookup(ip, 1_500_000);
        assert_eq!(result, DisplayDomain::Unknown);
    }

    #[test]
    fn test_cleanup_expired() {
        let mut cache = DnsDisplayCache::new();
        let ip1 = Ipv4Addr::new(93, 184, 216, 34);
        let ip2 = Ipv4Addr::new(1, 1, 1, 1);

        cache.record("example.com", ip1, 30, 1_000_000); // expires=31_000_000
        cache.record("test.com", ip2, 60, 1_000_000); // expires=61_000_000

        // Удаляем истёкшие при now=40_000_000
        cache.cleanup_expired(40_000_000);

        // Первая запись истекла, вторая нет
        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache.lookup(ip2, 40_000_000),
            DisplayDomain::Unique("test.com".to_string())
        );
    }

    #[test]
    fn test_multiple_ips_independent() {
        let mut cache = DnsDisplayCache::new();
        let ip1 = Ipv4Addr::new(93, 184, 216, 34);
        let ip2 = Ipv4Addr::new(1, 1, 1, 1);

        cache.record("example.com", ip1, 300, 1_000_000);
        cache.record("test.com", ip2, 300, 1_000_000);

        assert_eq!(
            cache.lookup(ip1, 1_500_000),
            DisplayDomain::Unique("example.com".to_string())
        );
        assert_eq!(
            cache.lookup(ip2, 1_500_000),
            DisplayDomain::Unique("test.com".to_string())
        );
    }

    #[test]
    fn test_expired_then_new_domain() {
        let mut cache = DnsDisplayCache::new();
        let ip = Ipv4Addr::new(93, 184, 216, 34);

        cache.record("old.com", ip, 30, 1_000_000);
        cache.record("new.com", ip, 60, 100_000_000); // После истечения old.com

        let result = cache.lookup(ip, 100_500_000);
        assert_eq!(result, DisplayDomain::Unique("new.com".to_string()));
    }
}
