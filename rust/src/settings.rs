use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Настройки подключения к Git-репозиторию; хранятся в %LOCALAPPDATA%\GameNetCheck\settings.json
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GitSettings {
    pub repo_url: String,
    pub branch: String,
    pub subnets_file: String,
    pub domains_file: String,
}

/// Путь к файлу настроек: %LOCALAPPDATA%\GameNetCheck\settings.json
pub fn settings_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA не задан".to_string())?;
    Ok(base.join("GameNetCheck").join("settings.json"))
}

/// Читает настройки; если файл отсутствует, возвращает значения по умолчанию
pub fn load_settings() -> Result<GitSettings, String> {
    let path = settings_path()?;
    if !path.exists() {
        return Ok(GitSettings::default());
    }
    let file =
        std::fs::File::open(&path).map_err(|error| format!("Settings open error: {error}"))?;
    let mut reader = std::io::BufReader::new(file);
    let settings: GitSettings = serde_json::from_reader(&mut reader)
        .map_err(|error| format!("Settings read error: {error}"))?;
    Ok(settings)
}

/// Записывает настройки как JSON, создавая каталог при необходимости
pub fn save_settings(settings: &GitSettings) -> Result<(), String> {
    let path = settings_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|error| format!("Settings directory error: {error}"))?;
    }
    let file =
        std::fs::File::create(&path).map_err(|error| format!("Settings create error: {error}"))?;
    let mut writer = std::io::BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, settings)
        .map_err(|error| format!("Settings write error: {error}"))?;
    writer
        .flush()
        .map_err(|error| format!("Settings flush error: {error}"))?;
    Ok(())
}

/// Проверяет доступность репозитория и ветви через git ls-remote с таймаутом 15 секунд
pub fn check_git_connection(settings: &GitSettings) -> Result<String, String> {
    let url = settings.repo_url.trim();
    if url.is_empty() {
        return Err("URL репозитория не задан".to_string());
    }
    let branch = settings.branch.trim();
    if branch.is_empty() {
        return Err("Ветвь не задана".to_string());
    }

    let (tx, rx) = std::sync::mpsc::channel();
    let url_clone = url.to_string();
    let branch_clone = branch.to_string();

    std::thread::spawn(move || {
        let result = crate::git_command::git_command()
            .args(["ls-remote", "--heads", &url_clone, &branch_clone])
            .output()
            .map_err(|error| format!("git ls-remote error: {error}"));
        let _ = tx.send(result);
    });

    let output = match rx.recv_timeout(std::time::Duration::from_secs(15)) {
        Ok(result) => result?,
        Err(_) => return Err("Таймаут подключения (15 секунд)".to_string()),
    };

    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if message.is_empty() {
            format!("git ls-remote exited with {}", output.status)
        } else {
            message
        });
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim().is_empty() {
        return Err(format!("Ветвь '{branch}' не найдена в репозитории"));
    }
    Ok(stdout.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_settings_default_roundtrip() {
        let settings = GitSettings::default();
        let mut buffer = Vec::new();
        serde_json::to_writer(&mut buffer, &settings)
            .map_err(|error| error.to_string())
            .unwrap();
        let restored: GitSettings = serde_json::from_slice(&buffer)
            .map_err(|error| error.to_string())
            .unwrap();
        assert_eq!(restored.repo_url, settings.repo_url);
        assert_eq!(restored.branch, settings.branch);
        assert_eq!(restored.subnets_file, settings.subnets_file);
        assert_eq!(restored.domains_file, settings.domains_file);
    }

    #[test]
    fn test_check_git_connection_empty_url() {
        let settings = GitSettings {
            repo_url: "  ".to_string(),
            branch: "main".to_string(),
            ..Default::default()
        };
        assert!(check_git_connection(&settings).is_err());
    }

    #[test]
    fn test_check_git_connection_empty_branch() {
        let settings = GitSettings {
            repo_url: "https://example.com/repo.git".to_string(),
            branch: String::new(),
            ..Default::default()
        };
        assert!(check_git_connection(&settings).is_err());
    }
}
