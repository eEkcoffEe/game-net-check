#![allow(dead_code)]

use std::net::Ipv4Addr;

/// Результат обработки списка правил Podkop для одного процесса
pub struct PodkopRulesResult {
    pub process_name: String,
    pub domains_content: String,
    pub subnets_content: String,
    pub added_domains: Vec<String>,
    pub added_subnets: Vec<String>,
    pub skipped_domains: Vec<String>,
    pub skipped_subnets: Vec<String>,
    pub invalid_lines: Vec<String>,
}

/// Парсит и объединяет списки правил Podkop (домены и подсети) для процесса.
///
/// Существующее содержимое файлов domains.lst и subnets.lst не сортируется и
/// не пересобирается: комментарии, пустые строки и существующие записи
/// сохраняются как есть. Новые записи добавляются в секцию `//ИмяПроцесса.exe`
/// (регистр и пробелы после `//` игнорируются) перед следующей секцией; если
/// секции нет, она создаётся в конце файла. Дубликаты проверяются по всему
/// файлу. При отсутствии новых записей возвращается исходное содержимое.
pub fn parse_and_merge(
    process_name: &str,
    domains_content: &str,
    subnets_content: &str,
    new_domains: &[String],
    new_subnets: &[String],
) -> PodkopRulesResult {
    let mut result = PodkopRulesResult {
        process_name: process_name.to_string(),
        domains_content: domains_content.to_string(),
        subnets_content: subnets_content.to_string(),
        added_domains: Vec::new(),
        added_subnets: Vec::new(),
        skipped_domains: Vec::new(),
        skipped_subnets: Vec::new(),
        invalid_lines: Vec::new(),
    };

    // Дубликаты проверяем по всему файлу, а не только внутри секции
    let mut existing_domains = collect_domains(domains_content);
    let mut existing_subnets = collect_subnets(subnets_content);

    // Новые домены: нормализация, пропуск дубликатов
    let mut domain_lines: Vec<String> = Vec::new();
    for domain in new_domains {
        let normalized = domain.trim().to_lowercase();
        if normalized.is_empty() {
            continue;
        }
        if existing_domains.contains(&normalized) {
            result.skipped_domains.push(normalized);
        } else {
            existing_domains.push(normalized.clone());
            domain_lines.push(normalized.clone());
            result.added_domains.push(normalized);
        }
    }

    // Новые подсети: валидация, фильтрация FakeIP, пропуск полностью покрытых
    let mut subnet_lines: Vec<String> = Vec::new();
    for subnet in new_subnets {
        let trimmed = subnet.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_cidr(trimmed) {
            Some((ip, prefix)) => {
                // Пропускаем FakeIP диапазон 198.18.0.0/15
                if is_fake_ip_range(ip) {
                    result.skipped_subnets.push(trimmed.to_string());
                    continue;
                }
                // Пропускаем, только если запись полностью покрыта существующей подсетью
                if existing_subnets
                    .iter()
                    .any(|(existing_ip, existing_prefix)| {
                        is_covered_by_existing(*existing_ip, *existing_prefix, ip, prefix)
                    })
                {
                    result.skipped_subnets.push(format!("{ip}/{prefix}"));
                } else {
                    existing_subnets.push((ip, prefix));
                    subnet_lines.push(format!("{ip}/{prefix}"));
                    result.added_subnets.push(format!("{ip}/{prefix}"));
                }
            }
            None => {
                result.invalid_lines.push(trimmed.to_string());
            }
        }
    }

    // При отсутствии новых записей возвращаем исходное содержимое без изменений
    if !domain_lines.is_empty() {
        result.domains_content = insert_into_section(domains_content, process_name, &domain_lines);
    }
    if !subnet_lines.is_empty() {
        result.subnets_content = insert_into_section(subnets_content, process_name, &subnet_lines);
    }

    result
}
/// Ищет границу секции `//ИмяПроцесса.exe` (регистр и пробелы после `//`
/// игнорируются). Возвращает Some((начало, конец)) — индексы строк первой
/// записи секции и строки после её последней записи (начало следующей секции
/// или конец файла). None, если секция не найдена.
fn find_section(lines: &[String], process_name: &str) -> Option<(usize, usize)> {
    let needle = section_marker(process_name);
    let mut start = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with("//") {
            continue;
        }
        let after = trimmed[2..].trim_start();
        if after.eq_ignore_ascii_case(&needle) {
            start = Some(i + 1);
            break;
        }
    }
    let start = start?;
    let mut end = lines.len();
    for i in start..lines.len() {
        let trimmed = lines[i].trim_start();
        if trimmed.starts_with("//") {
            // Ищем первую пустую строку перед следующей секцией
            end = i;
            for j in (start..i).rev() {
                if lines[j].trim().is_empty() {
                    end = j;
                    break;
                }
            }
            break;
        }
    }
    Some((start, end))
}

/// Нормализованный маркер секции: `имя.exe` без пробелов после `//`
fn section_marker(process_name: &str) -> String {
    process_name.trim().to_lowercase()
}

/// Вставляет новые записи в секцию процесса, сохраняя существующее
/// содержимое. Пустые строки и комментарии внутри секции сохраняются;
/// записи добавляются перед следующей секцией. Если секции нет, она
/// создаётся в конце файла.
fn insert_into_section(content: &str, process_name: &str, new_entries: &[String]) -> String {
    let mut lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
    let ends_with_newline = content.is_empty() || content.ends_with('\n');

    match find_section(&lines, process_name) {
        Some((_start, end)) => {
            // Вставляем перед концом секции (перед следующей секцией или EOF)
            for (idx, entry) in new_entries.iter().enumerate() {
                lines.insert(end + idx, entry.clone());
            }
        }
        None => {
            // Секции нет: создаём её в конце файла
            lines.push(format!("//{}", process_name.trim()));
            lines.extend(new_entries.iter().cloned());
        }
    }

    let mut result = lines.join("\n");
    if !result.is_empty() && (!ends_with_newline || !result.ends_with('\n')) {
        result.push('\n');
    }
    result
}
/// Собирает все домены файла (для проверки дубликатов по всему файлу)
fn collect_domains(content: &str) -> Vec<String> {
    let mut domains = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        domains.push(trimmed.to_lowercase());
    }
    domains
}

/// Собирает все подсети файла (для проверки дубликатов по всему файлу)
fn collect_subnets(content: &str) -> Vec<(Ipv4Addr, u8)> {
    let mut subnets = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if let Some((ip, prefix)) = parse_cidr(trimmed) {
            subnets.push((ip, prefix));
        }
    }
    subnets
}

/// Парсит CIDR нотацию (например, "192.168.1.0/24")
fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() != 2 {
        return None;
    }

    let ip = parts[0].trim().parse::<Ipv4Addr>().ok()?;
    let prefix = parts[1].trim().parse::<u8>().ok()?;

    if prefix > 32 {
        return None;
    }

    Some((ip, prefix))
}

/// Проверяет, находится ли IP в диапазоне FakeIP 198.18.0.0/15
/// (198.18.0.0 - 198.19.255.255)
fn is_fake_ip_range(ip: Ipv4Addr) -> bool {
    let fake_start = u32::from(Ipv4Addr::new(198, 18, 0, 0));
    let fake_end = u32::from(Ipv4Addr::new(198, 19, 255, 255));

    let ip_u32 = u32::from(ip);
    ip_u32 >= fake_start && ip_u32 <= fake_end
}

/// Проверяет, полностью ли покрывается CIDR (ip, ip_prefix) существующей
/// подсетью (network, network_prefix): сеть A покрывает сеть B, если префикс
/// A не длиннее префикса B и адрес B попадает в диапазон A.
fn is_covered_by_existing(
    network: Ipv4Addr,
    network_prefix: u8,
    ip: Ipv4Addr,
    ip_prefix: u8,
) -> bool {
    if network_prefix > ip_prefix {
        return false;
    }

    if network_prefix == 0 {
        return true;
    }

    let mask = !0u32 << (32 - network_prefix);
    (u32::from(network) & mask) == (u32::from(ip) & mask)
}

/// Проверяет, входит ли IP в подсеть (CIDR notation).
pub fn is_ip_in_subnet(ip: &str, subnet: &str) -> bool {
    match parse_cidr(subnet) {
        Some((network, prefix)) => match ip.parse::<Ipv4Addr>() {
            Ok(ip_addr) => {
                if prefix == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - prefix);
                (u32::from(network) & mask) == (u32::from(ip_addr) & mask)
            }
            Err(_) => false,
        },
        None => false,
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn domains(new: &[&str]) -> Vec<String> {
        new.iter().map(|s| s.to_string()).collect()
    }

    fn subnets(new: &[&str]) -> Vec<String> {
        new.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_parse_cidr_valid() {
        assert_eq!(
            parse_cidr("192.168.1.0/24"),
            Some((Ipv4Addr::new(192, 168, 1, 0), 24))
        );
        assert_eq!(
            parse_cidr("10.0.0.1/32"),
            Some((Ipv4Addr::new(10, 0, 0, 1), 32))
        );
        assert_eq!(
            parse_cidr("0.0.0.0/0"),
            Some((Ipv4Addr::new(0, 0, 0, 0), 0))
        );
    }

    #[test]
    fn test_parse_cidr_invalid() {
        assert_eq!(parse_cidr("192.168.1.0"), None);
        assert_eq!(parse_cidr("192.168.1.0/33"), None);
        assert_eq!(parse_cidr("invalid/24"), None);
        assert_eq!(parse_cidr("192.168.1.0/abc"), None);
    }

    #[test]
    fn test_is_fake_ip_range() {
        assert!(is_fake_ip_range(Ipv4Addr::new(198, 18, 0, 0)));
        assert!(is_fake_ip_range(Ipv4Addr::new(198, 19, 255, 255)));
        assert!(is_fake_ip_range(Ipv4Addr::new(198, 18, 100, 50)));
        assert!(!is_fake_ip_range(Ipv4Addr::new(198, 20, 0, 0)));
        assert!(!is_fake_ip_range(Ipv4Addr::new(192, 168, 1, 0)));
    }

    #[test]
    fn test_is_covered_by_existing() {
        let network = Ipv4Addr::new(192, 168, 0, 0);
        assert!(is_covered_by_existing(
            network,
            16,
            Ipv4Addr::new(192, 168, 1, 0),
            24
        ));
        assert!(is_covered_by_existing(
            network,
            16,
            Ipv4Addr::new(192, 168, 1, 1),
            32
        ));
        assert!(is_covered_by_existing(
            Ipv4Addr::new(0, 0, 0, 0),
            0,
            Ipv4Addr::new(10, 0, 0, 0),
            8
        ));
        assert!(!is_covered_by_existing(
            network,
            16,
            Ipv4Addr::new(192, 169, 1, 0),
            24
        ));
        assert!(!is_covered_by_existing(
            Ipv4Addr::new(192, 168, 1, 0),
            24,
            network,
            16
        ));
    }
    #[test]
    fn test_preserves_comments_and_order() {
        let existing = "// Заголовок файла\n\nexample.com\n\n// game.exe\nold.com\n";
        let result = parse_and_merge("game.exe", existing, "", &domains(&["new.com"]), &[]);

        assert_eq!(result.added_domains, vec!["new.com"]);
        assert_eq!(
            result.domains_content,
            "// Заголовок файла\n\nexample.com\n\n// game.exe\nold.com\nnew.com\n"
        );
    }

    #[test]
    fn test_adds_into_existing_section() {
        let existing = "// game.exe\nold.com\n\n// other.exe\nkeep.com\n";
        let result = parse_and_merge("game.exe", existing, "", &domains(&["new.com"]), &[]);

        assert_eq!(result.added_domains, vec!["new.com"]);
        assert_eq!(
            result.domains_content,
            "// game.exe\nold.com\nnew.com\n\n// other.exe\nkeep.com\n"
        );
    }

    #[test]
    fn test_section_match_ignores_case_and_spaces() {
        let existing = "//   GAME.EXE\nold.com\n";
        let result = parse_and_merge("game.exe", existing, "", &domains(&["new.com"]), &[]);

        assert_eq!(result.added_domains, vec!["new.com"]);
        assert_eq!(result.domains_content, "//   GAME.EXE\nold.com\nnew.com\n");
    }

    #[test]
    fn test_creates_new_section_at_end() {
        let existing = "example.com\n";
        let result = parse_and_merge("game.exe", existing, "", &domains(&["new.com"]), &[]);

        assert_eq!(result.added_domains, vec!["new.com"]);
        assert_eq!(result.domains_content, "example.com\n//game.exe\nnew.com\n");
    }

    #[test]
    fn test_duplicates_across_sections() {
        let existing = "// game.exe\nold.com\n\n// other.exe\nshared.com\n";
        let result = parse_and_merge(
            "game.exe",
            existing,
            "",
            &domains(&["shared.com", "new.com"]),
            &[],
        );

        assert_eq!(result.added_domains, vec!["new.com"]);
        assert_eq!(result.skipped_domains, vec!["shared.com"]);
        assert_eq!(
            result.domains_content,
            "// game.exe\nold.com\nnew.com\n\n// other.exe\nshared.com\n"
        );
    }

    #[test]
    fn test_repeated_add_is_idempotent() {
        let existing = "// game.exe\nold.com\n";
        let first = parse_and_merge("game.exe", existing, "", &domains(&["new.com"]), &[]);
        assert_eq!(first.added_domains, vec!["new.com"]);

        let second = parse_and_merge(
            "game.exe",
            &first.domains_content,
            "",
            &domains(&["new.com"]),
            &[],
        );
        assert!(second.added_domains.is_empty());
        assert_eq!(second.skipped_domains, vec!["new.com"]);
        assert_eq!(second.domains_content, first.domains_content);
    }

    #[test]
    fn test_no_new_entries_returns_original() {
        let existing = "// game.exe\nold.com\n";
        let result = parse_and_merge("game.exe", existing, "", &domains(&["old.com"]), &[]);

        assert!(result.added_domains.is_empty());
        assert_eq!(result.domains_content, existing);
    }

    #[test]
    fn test_subnets_section_and_duplicates() {
        let existing = "// game.exe\n10.0.0.0/8\n\n// other.exe\n172.16.0.0/12\n";
        let result = parse_and_merge(
            "game.exe",
            "",
            existing,
            &[],
            &subnets(&["10.1.0.0/16", "192.168.1.0/24", "172.16.5.0/24"]),
        );

        assert_eq!(result.added_subnets, vec!["192.168.1.0/24"]);
        assert_eq!(result.skipped_subnets, vec!["10.1.0.0/16", "172.16.5.0/24"]);
        assert_eq!(
            result.subnets_content,
            "// game.exe\n10.0.0.0/8\n192.168.1.0/24\n\n// other.exe\n172.16.0.0/12\n"
        );
    }

    #[test]
    fn test_subnets_fake_ip_and_invalid() {
        let result = parse_and_merge(
            "game.exe",
            "",
            "",
            &[],
            &subnets(&[
                "198.18.0.0/15",
                "198.19.100.0/24",
                "not-a-cidr",
                "10.0.0.0/8",
            ]),
        );

        assert_eq!(result.added_subnets, vec!["10.0.0.0/8"]);
        assert_eq!(
            result.skipped_subnets,
            vec!["198.18.0.0/15", "198.19.100.0/24"]
        );
        assert_eq!(result.invalid_lines, vec!["not-a-cidr"]);
        assert_eq!(result.subnets_content, "//game.exe\n10.0.0.0/8\n");
    }

    #[test]
    fn test_domains_and_subnets_processed_separately() {
        let result = parse_and_merge(
            "game.exe",
            "example.com\n",
            "10.0.0.0/8\n",
            &domains(&["new.com"]),
            &subnets(&["192.168.1.0/24"]),
        );

        assert_eq!(result.domains_content, "example.com\n//game.exe\nnew.com\n");
        assert_eq!(
            result.subnets_content,
            "10.0.0.0/8\n//game.exe\n192.168.1.0/24\n"
        );
        assert_eq!(result.process_name, "game.exe");
    }
}
