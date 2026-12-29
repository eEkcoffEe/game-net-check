use super::controls::ProcessSearch;
use crate::git_repository::SyncStatus;
use crate::settings::GitSettings;

#[test]
fn test_process_search_first_match() {
    let mut search = ProcessSearch::default();
    let names = vec![
        "chrome.exe".to_string(),
        "firefox.exe".to_string(),
        "code.exe".to_string(),
        "chrome.exe".to_string(),
    ];

    // Первое нажатие 'c' должно найти chrome.exe
    let result = search.find_match('c', &names);
    assert_eq!(result, Some(0));
}

#[test]
fn test_process_search_next_match() {
    let mut search = ProcessSearch::default();
    let names = vec![
        "chrome.exe".to_string(),
        "firefox.exe".to_string(),
        "notepad.exe".to_string(),
        "chrome.exe".to_string(),
    ];

    // Первое нажатие 'c'
    let result1 = search.find_match('c', &names);
    assert_eq!(result1, Some(0));

    // Второе нажатие 'c' должно найти chrome.exe
    let result2 = search.find_match('c', &names);
    assert_eq!(result2, Some(3));
}

#[test]
fn test_process_search_case_insensitive() {
    let mut search = ProcessSearch::default();
    let names = vec!["Chrome.exe".to_string(), "firefox.exe".to_string()];

    // Нажатие 'c' должно найти Chrome.exe (регистр не важен)
    let result = search.find_match('c', &names);
    assert_eq!(result, Some(0));
}

#[test]
fn test_process_search_no_match() {
    let mut search = ProcessSearch::default();
    let names = vec!["chrome.exe".to_string(), "firefox.exe".to_string()];

    // Нажатие 'z' не должно найти совпадений
    let result = search.find_match('z', &names);
    assert_eq!(result, None);
}

#[test]
fn test_process_search_reset() {
    let mut search = ProcessSearch::default();
    let names = vec![
        "chrome.exe".to_string(),
        "firefox.exe".to_string(),
        "code.exe".to_string(),
    ];

    // Первое нажатие 'c'
    search.find_match('c', &names);

    // Сброс
    search.reset();

    // После сброса первое нажатие 'c' снова должно найти chrome.exe
    let result = search.find_match('c', &names);
    assert_eq!(result, Some(0));
}

#[test]
fn test_git_sync_states() {
    use super::App;

    // Тест 1: Начальное состояние - NotSynced
    let mut app = App::new();
    // Сбрасываем состояние синхронизации, так как App::new() может запустить её автоматически при загрузке настроек
    app.git_syncing = false;
    app.git_sync_rx = None;
    assert_eq!(app.git_sync_state.status, SyncStatus::NotSynced);
    assert!(!app.git_syncing);
    assert!(app.git_sync_rx.is_none());

    // Тест 2: Синхронизация не запускается без URL
    app.git_settings = GitSettings {
        repo_url: String::new(),
        branch: "main".to_string(),
        subnets_file: "subnets.lst".to_string(),
        domains_file: "domains.lst".to_string(),
    };
    assert!(!app.start_git_sync());
    assert!(!app.git_syncing);

    // Тест 3: Синхронизация не запускается без ветки
    app.git_settings = GitSettings {
        repo_url: "https://github.com/test/repo.git".to_string(),
        branch: String::new(),
        subnets_file: "subnets.lst".to_string(),
        domains_file: "domains.lst".to_string(),
    };
    assert!(!app.start_git_sync());
    assert!(!app.git_syncing);

    // Тест 4: Синхронизация не запускается без файла подсетей
    app.git_settings = GitSettings {
        repo_url: "https://github.com/test/repo.git".to_string(),
        branch: "main".to_string(),
        subnets_file: String::new(),
        domains_file: "domains.lst".to_string(),
    };
    assert!(!app.start_git_sync());
    assert!(!app.git_syncing);
}

#[test]
fn test_git_sync_no_parallel_syncs() {
    use super::App;

    let mut app = App::new();
    // Сбрасываем состояние синхронизации, так как App::new() может запустить её автоматически при загрузке настроек
    app.git_syncing = false;
    app.git_sync_rx = None;
    app.git_settings = GitSettings {
        repo_url: "https://github.com/test/repo.git".to_string(),
        branch: "main".to_string(),
        subnets_file: "subnets.lst".to_string(),
        domains_file: "domains.lst".to_string(),
    };

    // Первая синхронизация запускается
    assert!(app.start_git_sync());
    assert!(app.git_syncing);
    assert!(app.git_sync_rx.is_some());

    // Вторая синхронизация не запускается, пока идёт первая
    assert!(!app.start_git_sync());
    assert!(app.git_syncing); // Всё ещё идёт первая
}

#[test]
fn test_git_sync_blocked_during_publish() {
    use super::App;
    use crate::git_publish::PublishPreview;

    let mut app = App::new();
    // Сбрасываем состояние синхронизации, так как App::new() может запустить её автоматически при загрузке настроек
    app.git_syncing = false;
    app.git_sync_rx = None;
    app.git_settings = GitSettings {
        repo_url: "https://github.com/test/repo.git".to_string(),
        branch: "main".to_string(),
        subnets_file: "subnets.lst".to_string(),
        domains_file: "domains.lst".to_string(),
    };

    // Во время публикации синхронизация не запускается
    app.publish_in_progress = true;
    assert!(!app.start_git_sync());
    assert!(!app.git_syncing);

    // Во время предпросмотра синхронизация не запускается
    app.publish_in_progress = false;
    app.publish_preview = Some(PublishPreview {
        repo_url: "https://github.com/test/repo.git".to_string(),
        branch: "main".to_string(),
        process_name: "test.exe".to_string(),
        subnets_file: "subnets.lst".to_string(),
        added_subnets: vec![],
        skipped_subnets: vec![],
        file_diff: String::new(),
    });
    assert!(!app.start_git_sync());
    assert!(!app.git_syncing);
}

#[test]
fn test_git_sync_generation_rejects_old_results() {
    use super::App;

    let mut app = App::new();
    // Сбрасываем состояние синхронизации, так как App::new() может запустить её автоматически при загрузке настроек
    app.git_syncing = false;
    app.git_sync_rx = None;
    app.git_settings = GitSettings {
        repo_url: "https://github.com/test/repo.git".to_string(),
        branch: "main".to_string(),
        subnets_file: "subnets.lst".to_string(),
        domains_file: "domains.lst".to_string(),
    };

    // Запускаем первую синхронизацию
    assert!(app.start_git_sync());
    let initial_generation = app.git_sync_generation;

    // Сбрасываем состояние (имитация изменения настроек)
    app.reset_git_sync_on_settings_change();

    // Generation увеличился
    assert_eq!(app.git_sync_generation, initial_generation + 1);
    assert!(!app.git_syncing);
    assert!(app.git_sync_rx.is_none());
    assert_eq!(app.git_sync_state.status, SyncStatus::NotSynced);
}
