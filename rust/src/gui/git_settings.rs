use eframe::egui;

use crate::git_repository::SyncStatus;
use crate::settings::{check_git_connection, save_settings};

use super::App;
use super::dialogs::{card, scroll_body};
use super::theme::{BLUE, GOLD, GREEN, MUTED, RED_TEXT};

impl App {
    pub(super) fn git_settings_content(&mut self, ui: &mut egui::Ui) -> bool {
        let mut check_result: Option<Result<String, String>> = None;
        let mut save_result: Option<Result<(), String>> = None;
        let mut sync_triggered = false;
        let mut save_succeeded = false;
        let mut fields_changed = false;
        scroll_body(ui, "git_settings_scroll", |ui| {
            ui.heading("Репозиторий");
            card(ui, |ui| {
                fields_changed |=
                    git_settings_field(ui, "URL репозитория", &mut self.git_settings.repo_url);
                ui.add_space(4.0);
                fields_changed |= git_settings_field(ui, "Ветка", &mut self.git_settings.branch);
                ui.add_space(4.0);
                ui.columns(2, |columns| {
                    fields_changed |= git_settings_field(
                        &mut columns[0],
                        "Файл подсетей",
                        &mut self.git_settings.subnets_file,
                    );
                    fields_changed |= git_settings_field(
                        &mut columns[1],
                        "Файл доменов",
                        &mut self.git_settings.domains_file,
                    );
                });
            });
            ui.add_space(6.0);
            ui.heading("Синхронизация");
            card(ui, |ui| {
                match &self.git_sync_state.status {
                    SyncStatus::NotSynced => {
                        ui.colored_label(MUTED, "Репозиторий не синхронизирован");
                    }
                    SyncStatus::Syncing => {
                        ui.colored_label(GOLD, "Синхронизация...");
                    }
                    SyncStatus::Success => {
                        ui.label(
                            egui::RichText::new("✓ Синхронизировано")
                                .color(GREEN)
                                .strong(),
                        );
                        ui.horizontal_wrapped(|ui| {
                            ui.weak("Подсети:");
                            ui.strong(self.git_sync_state.subnets.len().to_string());
                            ui.add_space(12.0);
                            ui.weak("Домены:");
                            ui.strong(self.git_sync_state.domains.len().to_string());
                        });
                        if let Some(timestamp) = self.git_sync_state.last_sync {
                            let datetime = format_timestamp_local(timestamp);
                            ui.label(
                                egui::RichText::new(format!("Последнее обновление: {datetime}"))
                                    .color(MUTED)
                                    .size(12.0),
                            );
                        }
                    }
                    SyncStatus::Error(msg) => {
                        ui.colored_label(RED_TEXT, format!("Ошибка: {msg}"));
                    }
                }
                if let Some((msg, success)) = &self.git_check_message {
                    ui.colored_label(if *success { GREEN } else { RED_TEXT }, msg);
                }
            });
        });
        ui.horizontal(|ui| {
            let check_button = ui.add_enabled(
                !self.git_checking,
                egui::Button::new("Проверить").min_size(egui::vec2(100.0, 30.0)),
            );
            if check_button.clicked() {
                self.git_check_message = Some(("Проверка...".to_string(), false));
                let settings = self.git_settings.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let result = check_git_connection(&settings);
                    let _ = tx.send(result);
                });
                match rx.recv_timeout(std::time::Duration::from_secs(15)) {
                    Ok(result) => {
                        check_result = Some(result);
                    }
                    Err(_) => {
                        check_result = Some(Err("Таймаут подключения (15 секунд)".to_string()));
                    }
                }
            }
            let sync_button = ui.add_enabled(
                !self.git_syncing,
                egui::Button::new("Обновить").min_size(egui::vec2(100.0, 30.0)),
            );
            if sync_button.clicked() {
                self.git_check_message = None;
                sync_triggered = true;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let save_button = ui.add(
                    egui::Button::new(egui::RichText::new("Сохранить").color(egui::Color32::WHITE))
                        .min_size(egui::vec2(112.0, 30.0))
                        .fill(BLUE),
                );
                if save_button.clicked() {
                    save_result = Some(save_settings(&self.git_settings));
                }
            });
        });
        let changed =
            fields_changed || check_result.is_some() || save_result.is_some() || sync_triggered;
        // Apply the original settings actions after rendering.
        if let Some(result) = check_result {
            self.git_check_message = Some(match result {
                Ok(_) => ("Соединение установлено".to_string(), true),
                Err(message) => (message, false),
            });
        }
        if sync_triggered {
            self.git_syncing = true;
        }
        if let Some(result) = save_result {
            match result {
                Ok(()) => {
                    self.git_check_message = Some(("Настройки сохранены".to_string(), true));
                    save_succeeded = true;
                }
                Err(message) => {
                    self.git_check_message = Some((message, false));
                }
            }
        }
        // Preserve the existing synchronization behavior; fixes are a separate task.
        if sync_triggered {
            self.start_git_sync();
        }
        if save_succeeded {
            self.reset_git_sync_on_settings_change();
            self.start_git_sync();
        }
        changed
    }
}

/// Подпись над полем и ширина, равная ширине доступной колонки.
fn git_settings_field(ui: &mut egui::Ui, label: &str, value: &mut String) -> bool {
    ui.label(egui::RichText::new(label).color(MUTED));
    ui.add_sized(
        egui::vec2(ui.available_width(), 30.0),
        egui::TextEdit::singleline(value)
            .desired_width(f32::INFINITY)
            .margin(egui::Margin::symmetric(8, 5)),
    )
    .changed()
}

/// Форматирует Unix timestamp в локальном часовом поясе Windows.
/// Используем уже подключённые типы Win32; дополнительных crates не нужно.
#[cfg(windows)]
fn format_timestamp_local(timestamp: u64) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "FileTimeToSystemTime"]
        fn file_time_to_system_time(file_time: *const FILETIME, utc: *mut SYSTEMTIME) -> i32;

        #[link_name = "SystemTimeToTzSpecificLocalTimeEx"]
        fn utc_to_local_time(
            time_zone: *const std::ffi::c_void,
            utc: *const SYSTEMTIME,
            local: *mut SYSTEMTIME,
        ) -> i32;
    }

    // FILETIME: интервалы по 100 нс с 01.01.1601; Unix: секунды с 01.01.1970.
    let Some(ticks) = timestamp
        .checked_add(11_644_473_600)
        .and_then(|seconds| seconds.checked_mul(10_000_000))
    else {
        return "Недоступно".to_string();
    };
    let file_time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();

    // SAFETY: указатели ссылаются на инициализированные структуры Win32.
    // NULL в первом аргументе означает системный часовой пояс.
    let converted = unsafe {
        file_time_to_system_time(&file_time, &mut utc) != 0
            && utc_to_local_time(std::ptr::null(), &utc, &mut local) != 0
    };
    if !converted {
        return "Недоступно".to_string();
    }

    format!(
        "{:02}.{:02}.{:04} {:02}:{:02}",
        local.wDay, local.wMonth, local.wYear, local.wHour, local.wMinute
    )
}

#[cfg(not(windows))]
fn format_timestamp_local(_timestamp: u64) -> String {
    "Недоступно".to_string()
}
