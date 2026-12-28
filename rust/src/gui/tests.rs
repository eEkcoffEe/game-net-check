use super::controls::ProcessSearch;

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
