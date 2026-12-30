use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};

use crate::git_command::git_command;
use crate::podkop_rules;

/// Результат публикации IP в Git-репозиторий
#[derive(Debug, Clone)]
pub struct PublishResult {
    pub added_subnets: Vec<String>,
    pub skipped_subnets: Vec<String>,
    #[allow(dead_code)]
    pub commit_hash: String,
}

/// Предварительный просмотр изменений перед публикацией
#[derive(Debug, Clone)]
pub struct PublishPreview {
    pub repo_url: String,
    pub branch: String,
    pub process_name: String,
    pub subnets_file: String,
    pub added_subnets: Vec<String>,
    pub skipped_subnets: Vec<String>,
    pub file_diff: String,
}

/// Нормализует IPv4-кандидата в запись CIDR.
/// Принимает адреса как с суффиксом /32, так и без него.
/// Возвращает None для некорректных адресов.
/// ВАЖНО: Сохраняет все префиксы, не только /32.
fn normalize_cidr_entry(entry: &str) -> Option<String> {
    let mut parts = entry.split('/');
    let ip: Ipv4Addr = parts.next()?.trim().parse().ok()?;
    match (parts.next(), parts.next()) {
        (None, None) => Some(format!("{ip}/32")), // IP без префикса -> /32
        (Some(prefix), None) => {
            // Проверяем что префикс - число от 0 до 32
            if let Ok(_) = prefix.parse::<u8>() {
                Some(format!("{ip}/{prefix}"))
            } else {
                None
            }
        }
        _ => None, // Больше двух частей - некорректно
    }
}

/// Генерирует предварительный просмотр изменений без выполнения commit/push
pub fn preview_publish(
    repo_url: &str,
    branch: &str,
    subnets_file: &str,
    process_name: &str,
    candidate_ips: &[String],
) -> Result<PublishPreview> {
    // 1. Синхронизировать репозиторий
    let sync_state = crate::git_repository::sync_repository(
        repo_url,
        branch,
        subnets_file,
        "domains.lst", // domains_file не используется для публикации
    )?;

    let repo_path = sync_state.repo_path;
    let subnets_path = repo_path.join(subnets_file);

    // 2. Прочитать текущее содержимое subnets.lst
    let current_content = if subnets_path.exists() {
        std::fs::read_to_string(&subnets_path)
            .with_context(|| format!("Failed to read {}", subnets_path.display()))?
    } else {
        String::new()
    };

    // 3. Приводим IP/CIDR к нормализованному формату и используем podkop_rules::parse_and_merge
    let subnet_entries: Vec<String> = candidate_ips
        .iter()
        .filter_map(|ip| normalize_cidr_entry(ip))
        .collect();

    let merge_result = podkop_rules::parse_and_merge(
        process_name,
        "", // domains_content не используется
        &current_content,
        &[], // new_domains
        &subnet_entries,
    );

    // 4. Сгенерировать diff для отображения
    let file_diff = generate_diff(&current_content, &merge_result.subnets_content);

    Ok(PublishPreview {
        repo_url: repo_url.to_string(),
        branch: branch.to_string(),
        process_name: process_name.to_string(),
        subnets_file: subnets_file.to_string(),
        added_subnets: merge_result.added_subnets,
        skipped_subnets: merge_result.skipped_subnets,
        file_diff,
    })
}

/// Публикует IP-кандидаты в Git-репозиторий через обновление subnets.lst
///
/// 1. Синхронизирует репозиторий (pull)
/// 2. Фильтрует FakeIP (198.18.0.0/15)
/// 3. Проверяет дубликаты через podkop_rules::parse_and_merge
/// 4. Добавляет новые подсети в секцию процесса
/// 5. Commit и push изменений
pub fn publish_ips(
    repo_url: &str,
    branch: &str,
    subnets_file: &str,
    process_name: &str,
    candidate_ips: &[String],
) -> Result<PublishResult> {
    // 1. Синхронизировать репозиторий
    let sync_state = crate::git_repository::sync_repository(
        repo_url,
        branch,
        subnets_file,
        "domains.lst", // domains_file не используется для публикации
    )?;

    let repo_path = sync_state.repo_path;
    let subnets_path = repo_path.join(subnets_file);

    // 2. Прочитать текущее содержимое subnets.lst
    let current_content = if subnets_path.exists() {
        std::fs::read_to_string(&subnets_path)
            .with_context(|| format!("Failed to read {}", subnets_path.display()))?
    } else {
        String::new()
    };

    // 3. Приводим IP/CIDR к нормализованному формату и используем podkop_rules::parse_and_merge
    let subnet_entries: Vec<String> = candidate_ips
        .iter()
        .filter_map(|ip| normalize_cidr_entry(ip))
        .collect();

    let merge_result = podkop_rules::parse_and_merge(
        process_name,
        "", // domains_content не используется
        &current_content,
        &[], // new_domains
        &subnet_entries,
    );

    // 4. Если нет новых подсетей, вернуть результат без изменений
    if merge_result.added_subnets.is_empty() {
        return Ok(PublishResult {
            added_subnets: vec![],
            skipped_subnets: merge_result.skipped_subnets,
            commit_hash: String::new(),
        });
    }

    // 5. Записать обновлённый файл
    std::fs::write(&subnets_path, &merge_result.subnets_content)
        .with_context(|| format!("Failed to write {}", subnets_path.display()))?;

    // 6. Git add
    let add_output = run_git(
        &["add", subnets_file],
        Some(&repo_path),
        std::time::Duration::from_secs(10),
    )?;
    if !add_output.code.is_some_and(|code| code == 0) {
        return Err(git_error(&add_output, "git add"));
    }

    // 7. Git commit
    let commit_message = format!(
        "Add {} subnets for {}",
        merge_result.added_subnets.len(),
        process_name
    );
    let commit_output = run_git(
        &["commit", "-m", &commit_message],
        Some(&repo_path),
        std::time::Duration::from_secs(10),
    )?;
    if !commit_output.code.is_some_and(|code| code == 0) {
        return Err(git_error(&commit_output, "git commit"));
    }

    // 8. Получить хеш коммита
    let rev_parse_output = run_git(
        &["rev-parse", "HEAD"],
        Some(&repo_path),
        std::time::Duration::from_secs(5),
    )?;
    if !rev_parse_output.code.is_some_and(|code| code == 0) {
        return Err(git_error(&rev_parse_output, "git rev-parse"));
    }
    let commit_hash = rev_parse_output.stdout;

    // 9. Git push
    let push_output = run_git(
        &["push", "origin", branch],
        Some(&repo_path),
        std::time::Duration::from_secs(60),
    )?;
    if !push_output.code.is_some_and(|code| code == 0) {
        return Err(git_error(&push_output, "git push"));
    }

    Ok(PublishResult {
        added_subnets: merge_result.added_subnets,
        skipped_subnets: merge_result.skipped_subnets,
        commit_hash,
    })
}

/// Генерирует текстовый diff между двумя содержимыми файлов
fn generate_diff(old: &str, new: &str) -> String {
    let mut diff = String::new();
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();

    // Простой diff: показываем добавленные строки
    let mut old_idx = 0;
    let mut new_idx = 0;

    while old_idx < old_lines.len() || new_idx < new_lines.len() {
        if old_idx >= old_lines.len() {
            // Добавлены строки в конце
            for line in &new_lines[new_idx..] {
                diff.push_str(&format!("+ {line}\n"));
            }
            break;
        }
        if new_idx >= new_lines.len() {
            // Удалены строки в конце
            for line in &old_lines[old_idx..] {
                diff.push_str(&format!("- {line}\n"));
            }
            break;
        }

        if old_lines[old_idx] == new_lines[new_idx] {
            old_idx += 1;
            new_idx += 1;
        } else {
            // Найдено изменение - показываем контекст
            diff.push_str(&format!("  {}\n", old_lines[old_idx]));
            old_idx += 1;

            if old_idx < old_lines.len()
                && new_idx < new_lines.len()
                && old_lines[old_idx] != new_lines[new_idx]
            {
                diff.push_str(&format!("+ {}\n", new_lines[new_idx]));
                new_idx += 1;
            }
        }
    }

    diff
}

/// Запускает системный git.exe с аргументами в рабочей директории `cwd`,
/// с таймаутом и без скрытия stderr. Возвращает stdout/stderr и код завершения.
fn run_git(
    args: &[&str],
    cwd: Option<&PathBuf>,
    timeout: std::time::Duration,
) -> Result<GitOutput> {
    let mut command = git_command();
    command.args(args);
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(command.output());
    });
    let output = rx
        .recv_timeout(timeout)
        .map_err(|_| {
            anyhow!(
                "Таймаут git {} ({} секунд)",
                args.first().unwrap_or(&"?"),
                timeout.as_secs()
            )
        })?
        .context("Failed to run git")?;
    Ok(GitOutput {
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        code: output.status.code(),
    })
}

/// Результат запуска git.exe: stdout, stderr и код завершения.
struct GitOutput {
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

/// Формирует текст ошибки из stderr и кода завершения git.
fn git_error(output: &GitOutput, operation: &str) -> anyhow::Error {
    let code = output
        .code
        .map(|code| code.to_string())
        .unwrap_or_else(|| "signal".to_string());
    if output.stderr.is_empty() {
        anyhow!("{operation} exited with code {code}")
    } else {
        anyhow!("{operation} exited with code {code}: {}", output.stderr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_publish_result_structure() {
        let result = PublishResult {
            added_subnets: vec!["10.0.0.0/8".to_string()],
            skipped_subnets: vec!["192.168.1.0/24".to_string()],
            commit_hash: "abc123".to_string(),
        };
        assert_eq!(result.added_subnets.len(), 1);
        assert_eq!(result.skipped_subnets.len(), 1);
        assert_eq!(result.commit_hash, "abc123");
    }

    #[test]
    fn test_normalize_cidr_entry() {
        //IPv4 без префикса и с /32 — оба варианта корректны
        assert_eq!(
            normalize_cidr_entry("10.1.2.3"),
            Some("10.1.2.3/32".to_string())
        );
        assert_eq!(
            normalize_cidr_entry("10.1.2.3/32"),
            Some("10.1.2.3/32".to_string())
        );
        // ДРУГИЕ префиксы теперь ДОПУСКАЮТСЯ
        assert_eq!(
            normalize_cidr_entry("10.1.2.3/24"),
            Some("10.1.2.3/24".to_string())
        );
        assert_eq!(
            normalize_cidr_entry("192.168.0.0/16"),
            Some("192.168.0.0/16".to_string())
        );
        //Двойной суффикс не допускается
        assert_eq!(normalize_cidr_entry("10.1.2.3/32/32"), None);
        //Некорректные адреса
        assert_eq!(normalize_cidr_entry("not-an-ip"), None);
        assert_eq!(normalize_cidr_entry("not-an-ip/32"), None);
        assert_eq!(normalize_cidr_entry(""), None);
        // Неверный префикс
        assert_eq!(normalize_cidr_entry("10.1.2.3/abc"), None);
    }

    #[test]
    fn test_normalized_entries_merge_without_double_suffix() {
        let entries: Vec<String> = ["10.1.2.3", "10.1.2.3/32", "bad"]
            .iter()
            .filter_map(|entry| normalize_cidr_entry(entry))
            .collect();
        let result = podkop_rules::parse_and_merge("game.exe", "", "", &[], &entries);
        //Дубликат "10.1.2.3/32" пропущен, некорректный адрес отброшен
        assert_eq!(result.added_subnets, vec!["10.1.2.3/32"]);
        assert_eq!(result.skipped_subnets, vec!["10.1.2.3/32"]);
        assert!(result.invalid_lines.is_empty());
        assert_eq!(result.subnets_content, "//game.exe\n10.1.2.3/32\n");
    }

    #[test]
    fn test_subnet_selection_switching() {
        // Test that switching between /32 and /24 produces correct CIDR entries
        // Scenario: candidate 202.14.113.161, found CIDR 202.14.113.0/24

        // Case 1: Individual /32 selection
        let individual_32: Vec<String> = vec!["202.14.113.161/32".to_string()];
        let result_32 = podkop_rules::parse_and_merge("test.exe", "", "", &[], &individual_32);
        assert_eq!(result_32.added_subnets, vec!["202.14.113.161/32"]);

        // Case 2: Whole subnet selection (202.14.113.0/24)
        let whole_subnet_24: Vec<String> = vec!["202.14.113.0/24".to_string()];
        let result_24 = podkop_rules::parse_and_merge("test.exe", "", "", &[], &whole_subnet_24);
        assert_eq!(result_24.added_subnets, vec!["202.14.113.0/24"]);

        // Case 3: Switch back to /32
        let result_32_again =
            podkop_rules::parse_and_merge("test.exe", "", "", &[], &individual_32);
        assert_eq!(result_32_again.added_subnets, vec!["202.14.113.161/32"]);

        // Verify that different CIDRs produce different results
        assert_ne!(result_32.added_subnets, result_24.added_subnets);
    }
}
