use std::collections::HashSet;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};

use crate::git_command::git_command;
use crate::podkop_rules;

/// Состояние синхронизации Git-репозитория с правилами Podkop.
#[derive(Debug, Clone)]
pub struct GitSyncState {
    pub repo_path: PathBuf,
    pub repo_url: String,
    pub branch: String,
    pub subnets: HashSet<String>,
    pub domains: HashSet<String>,
    pub last_sync: Option<u64>,
    pub status: SyncStatus,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SyncStatus {
    NotSynced,
    Syncing,
    Success,
    Error(String),
}

impl GitSyncState {
    pub fn new() -> Self {
        Self {
            repo_path: PathBuf::new(),
            repo_url: String::new(),
            branch: String::new(),
            subnets: HashSet::new(),
            domains: HashSet::new(),
            last_sync: None,
            status: SyncStatus::NotSynced,
        }
    }

    pub fn is_ip_in_rules(&self, ip: &str) -> bool {
        // Адрес может приходить как "1.2.3.4", так и "1.2.3.4/32";
        // нормализуем и проверяем покрытие всеми существующими CIDR-подсетями.
        let Some(ip) = normalize_ipv4(ip) else {
            return false;
        };
        self.subnets
            .iter()
            .any(|subnet| podkop_rules::is_ip_in_subnet(&ip, subnet))
    }

    #[allow(dead_code)] // Reserved for future domain checking
    pub fn is_domain_in_rules(&self, domain: &str) -> bool {
        self.domains.contains(domain)
    }
}

/// Приводит адрес к IPv4 без префикса: принимает как "1.2.3.4", так и
/// "1.2.3.4/32". Возвращает None для некорректных значений.
fn normalize_ipv4(ip: &str) -> Option<String> {
    let ip_part = ip.split('/').next().unwrap_or(ip).trim();
    ip_part
        .parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|addr| addr.to_string())
}

/// Получить путь к директории для хранения репозиториев.
fn repo_storage_dir() -> Result<PathBuf> {
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("LOCALAPPDATA not set"))?;
    let dir = local_app_data.join("GameNetCheck").join("repositories");
    std::fs::create_dir_all(&dir).context("Failed to create repository storage directory")?;
    Ok(dir)
}

/// Генерирует уникальное имя директории для репозитория на основе URL.
fn repo_dir_name(repo_url: &str) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    repo_url.hash(&mut hasher);
    let hash = hasher.finish();
    format!("repo_{hash:x}")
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

/// Синхронизировать репозиторий: clone или fast-forward pull через системный git.exe.
pub fn sync_repository(
    repo_url: &str,
    branch: &str,
    subnets_file: &str,
    domains_file: &str,
) -> Result<GitSyncState> {
    let storage_dir = repo_storage_dir()?;
    let repo_name = repo_dir_name(repo_url);
    let repo_path = storage_dir.join(repo_name);

    let mut state = GitSyncState::new();
    state.repo_url = repo_url.to_string();
    state.branch = branch.to_string();
    state.repo_path = repo_path.clone();
    state.status = SyncStatus::Syncing;

    if repo_path.join(".git").exists() {
        // Проверить origin и ветку, затем обновить через pull --ff-only
        let remote_check = run_git(
            &["remote", "get-url", "origin"],
            Some(&repo_path),
            std::time::Duration::from_secs(10),
        )?;
        if !remote_check.code.is_some_and(|code| code == 0) {
            return Err(git_error(&remote_check, "git remote get-url origin"));
        }
        if remote_check.stdout != repo_url {
            return Err(anyhow!(
                "Repository origin mismatch: expected {repo_url}, got {}",
                remote_check.stdout
            ));
        }
        pull_repo(&repo_path, branch)?;
    } else if repo_path.exists() {
        // Папка существует, но не является Git-репозиторием
        return Err(anyhow!(
            "Directory {} exists but is not a Git repository",
            repo_path.display()
        ));
    } else {
        // Создать целевую папку и клонировать в неё
        std::fs::create_dir_all(&repo_path)
            .with_context(|| format!("Failed to create directory {}", repo_path.display()))?;
        let clone_output = run_git(
            &["clone", "--branch", branch, repo_url, "."],
            Some(&repo_path),
            std::time::Duration::from_secs(60),
        )?;
        if !clone_output.code.is_some_and(|code| code == 0) {
            return Err(git_error(&clone_output, "git clone"));
        }
    }

    let subnets_path = repo_path.join(subnets_file);
    let domains_path = repo_path.join(domains_file);

    if subnets_path.exists() {
        let content = std::fs::read_to_string(&subnets_path)
            .with_context(|| format!("Failed to read {}", subnets_path.display()))?;
        state.subnets = content
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
    }

    if domains_path.exists() {
        let content = std::fs::read_to_string(&domains_path)
            .with_context(|| format!("Failed to read {}", domains_path.display()))?;
        state.domains = content
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
    }

    state.last_sync = Some(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    state.status = SyncStatus::Success;

    Ok(state)
}

/// Fast-forward pull через системный git.exe: fetch + merge --ff-only.
fn pull_repo(repo_path: &PathBuf, branch: &str) -> Result<()> {
    let fetch = run_git(
        &["fetch", "origin", branch],
        Some(repo_path),
        std::time::Duration::from_secs(60),
    )?;
    if !fetch.code.is_some_and(|code| code == 0) {
        return Err(git_error(&fetch, "git fetch"));
    }

    let merge = run_git(
        &["merge", "--ff-only", "FETCH_HEAD"],
        Some(repo_path),
        std::time::Duration::from_secs(30),
    )?;
    if !merge.code.is_some_and(|code| code == 0) {
        return Err(git_error(&merge, "git merge --ff-only"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_repo_dir_name_unique() {
        let name1 = repo_dir_name("https://github.com/user/repo1.git");
        let name2 = repo_dir_name("https://github.com/user/repo2.git");
        assert_ne!(name1, name2);
        assert!(name1.starts_with("repo_"));
        assert!(name2.starts_with("repo_"));
    }

    #[test]
    fn test_repo_dir_name_deterministic() {
        let name1 = repo_dir_name("https://github.com/user/repo.git");
        let name2 = repo_dir_name("https://github.com/user/repo.git");
        assert_eq!(name1, name2);
    }

    #[test]
    fn test_is_ip_in_rules_accepts_bare_and_cidr() {
        let mut state = GitSyncState::new();
        state.subnets.insert("10.0.0.0/8".to_string());
        assert!(state.is_ip_in_rules("10.1.2.3"));
        assert!(state.is_ip_in_rules("10.1.2.3/32"));
        assert!(!state.is_ip_in_rules("11.0.0.1"));
        assert!(!state.is_ip_in_rules("11.0.0.1/32"));
    }

    #[test]
    fn test_is_ip_in_rules_coverage_and_exact() {
        let mut state = GitSyncState::new();
        state.subnets.insert("192.168.1.0/24".to_string());
        state.subnets.insert("10.0.0.5/32".to_string());
        // Покрытие подсетью /24
        assert!(state.is_ip_in_rules("192.168.1.77"));
        assert!(state.is_ip_in_rules("192.168.1.77/32"));
        assert!(!state.is_ip_in_rules("192.168.2.77"));
        // Точное совпадение с записью /32
        assert!(state.is_ip_in_rules("10.0.0.5"));
        assert!(state.is_ip_in_rules("10.0.0.5/32"));
        assert!(!state.is_ip_in_rules("10.0.0.6"));
        // Некорректные значения
        assert!(!state.is_ip_in_rules("not-an-ip"));
        assert!(!state.is_ip_in_rules("not-an-ip/32"));
    }
}
