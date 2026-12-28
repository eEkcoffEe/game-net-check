use eframe::egui;

use crate::git_repository::{GitSyncState, SyncStatus, sync_repository};
use crate::settings::{check_git_connection, save_settings};

use super::App;
use super::theme::{BLUE, GOLD, GREEN, MUTED, PANEL, RED_TEXT};

impl App {
    pub(super) fn git_settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_git_settings {
            return;
        }
        let mut check_result: Option<Result<String, String>> = None;
        let mut save_result: Option<Result<(), String>> = None;
        let mut sync_result: Option<Result<GitSyncState, String>> = None;
        egui::Window::new("Настройки Git")
            .open(&mut self.show_git_settings)
            .collapsible(false)
            .resizable(false)
            .default_width(480.0)
            .min_width(480.0)
            .max_width(480.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(
                egui::Frame::window(&ctx.style())
                    .fill(PANEL)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| {
                // Фиксируем ширину содержимого, а не только начальный размер окна.
                ui.set_width(480.0);
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 5.0);
                ui.spacing_mut().interact_size.y = 30.0;
                ui.spacing_mut().button_padding = egui::vec2(10.0, 4.0);

                git_settings_field(ui, "URL репозитория", &mut self.git_settings.repo_url);
                ui.add_space(3.0);
                git_settings_field(ui, "Ветка", &mut self.git_settings.branch);
                ui.add_space(3.0);
                ui.columns(2, |columns| {
                    git_settings_field(
                        &mut columns[0],
                        "Файл подсетей",
                        &mut self.git_settings.subnets_file,
                    );
                    git_settings_field(
                        &mut columns[1],
                        "Файл доменов",
                        &mut self.git_settings.domains_file,
                    );
                });
                ui.add_space(7.0);
                ui.horizontal(|ui| {
                    let check_button = ui.add_enabled(
                        !self.git_checking,
                        egui::Button::new("🔍 Проверить").min_size(egui::vec2(118.0, 30.0)),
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
                                check_result =
                                    Some(Err("Таймаут подключения (15 секунд)".to_string()));
                            }
                        }
                    }
                    let sync_button = ui.add_enabled(
                        !self.git_syncing,
                        egui::Button::new("🔄 Обновить").min_size(egui::vec2(112.0, 30.0)),
                    );
                    if sync_button.clicked() {
                        // Результат синхронизации отображается только в одном блоке.
                        self.git_check_message = None;
                        self.git_syncing = true;
                        let settings = self.git_settings.clone();
                        let (tx, rx) = std::sync::mpsc::channel();
                        std::thread::spawn(move || {
                            let result = sync_repository(
                                &settings.repo_url,
                                &settings.branch,
                                &settings.subnets_file,
                                &settings.domains_file,
                            )
                            .map_err(|e| e.to_string());
                            let _ = tx.send(result);
                        });
                        match rx.recv_timeout(std::time::Duration::from_secs(60)) {
                            Ok(result) => {
                                sync_result = Some(result);
                            }
                            Err(_) => {
                                sync_result =
                                    Some(Err("Таймаут синхронизации (60 секунд)".to_string()));
                            }
                        }
                    }
                    // Занимаем остаток строки: синяя кнопка всегда справа.
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), 30.0),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            let save_button = ui.add(
                                egui::Button::new(
                                    egui::RichText::new("💾 Сохранить").color(egui::Color32::WHITE),
                                )
                                .min_size(egui::vec2(124.0, 30.0))
                                .fill(BLUE),
                            );
                            if save_button.clicked() {
                                save_result = Some(save_settings(&self.git_settings));
                            }
                        },
                    );
                });
                if let Some(result) = check_result {
                    self.git_check_message = Some(match result {
                        Ok(_) => ("Соединение установлено".to_string(), true),
                        Err(message) => (message, false),
                    });
                }
                if let Some(result) = sync_result {
                    self.git_syncing = false;
                    match result {
                        Ok(state) => {
                            self.git_sync_state = state;
                        }
                        Err(message) => {
                            self.git_sync_state.status = SyncStatus::Error(message.clone());
                        }
                    }
                }
                if let Some(result) = save_result {
                    self.git_check_message = Some(match result {
                        Ok(()) => ("Настройки сохранены".to_string(), true),
                        Err(message) => (message, false),
                    });
                }
                if let Some((msg, success)) = &self.git_check_message {
                    ui.colored_label(if *success { GREEN } else { RED_TEXT }, msg);
                }
                ui.add_space(3.0);
                ui.separator();
                ui.add_space(3.0);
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
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Подсети:").color(MUTED));
                            ui.strong(self.git_sync_state.subnets.len().to_string());
                            ui.add_space(12.0);
                            ui.label(egui::RichText::new("Домены:").color(MUTED));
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
            });
    }
}

/// Подпись над полем и ширина, равная ширине доступной колонки.
fn git_settings_field(ui: &mut egui::Ui, label: &str, value: &mut String) {
    ui.label(egui::RichText::new(label).color(MUTED));
    ui.add_sized(
        egui::vec2(ui.available_width(), 30.0),
        egui::TextEdit::singleline(value)
            .desired_width(f32::INFINITY)
            .margin(egui::Margin::symmetric(8, 5)),
    );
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
