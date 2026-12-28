use std::collections::HashSet;

use eframe::egui;

use crate::{interfaces, processes};

use super::panels::source_badge;
use super::theme::{MUTED, regular};
use super::widgets::{ActionStyle, action_button, box_rect, paint_text, region, short_text};
use super::{App, SnapshotView};

/// Состояние поиска по буквам в выпадающем списке процессов.
#[derive(Default)]
pub(super) struct ProcessSearch {
    last_key: Option<char>,
    match_index: usize,
}

impl ProcessSearch {
    pub(super) fn reset(&mut self) {
        self.last_key = None;
        self.match_index = 0;
    }

    /// Возвращает индекс совпадения или None, если совпадений нет.
    pub(super) fn find_match(&mut self, key: char, names: &[String]) -> Option<usize> {
        let key_lower = key.to_ascii_lowercase();

        // Если нажата та же клавиша, переходим к следующему совпадению
        if self.last_key == Some(key_lower) {
            let start = self.match_index;
            // Ищем совпадения после текущего индекса
            for (i, name) in names.iter().enumerate().skip(start) {
                if name.to_ascii_lowercase().starts_with(key_lower) {
                    self.match_index = i + 1;
                    return Some(i);
                }
            }
            // Если дальше совпадений нет, начинаем с начала
            for (i, name) in names.iter().enumerate().take(start) {
                if name.to_ascii_lowercase().starts_with(key_lower) {
                    self.match_index = i + 1;
                    return Some(i);
                }
            }
        } else {
            // Первое нажатие новой клавиши
            self.last_key = Some(key_lower);
            self.match_index = 0;
            for (i, name) in names.iter().enumerate() {
                if name.to_ascii_lowercase().starts_with(key_lower) {
                    self.match_index = i + 1;
                    return Some(i);
                }
            }
        }
        None
    }
}

/// Преобразует клавишу egui в символ для поиска процессов.
fn key_to_char(key: egui::Key) -> Option<char> {
    match key {
        egui::Key::A => Some('a'),
        egui::Key::B => Some('b'),
        egui::Key::C => Some('c'),
        egui::Key::D => Some('d'),
        egui::Key::E => Some('e'),
        egui::Key::F => Some('f'),
        egui::Key::G => Some('g'),
        egui::Key::H => Some('h'),
        egui::Key::I => Some('i'),
        egui::Key::J => Some('j'),
        egui::Key::K => Some('k'),
        egui::Key::L => Some('l'),
        egui::Key::M => Some('m'),
        egui::Key::N => Some('n'),
        egui::Key::O => Some('o'),
        egui::Key::P => Some('p'),
        egui::Key::Q => Some('q'),
        egui::Key::R => Some('r'),
        egui::Key::S => Some('s'),
        egui::Key::T => Some('t'),
        egui::Key::U => Some('u'),
        egui::Key::V => Some('v'),
        egui::Key::W => Some('w'),
        egui::Key::X => Some('x'),
        egui::Key::Y => Some('y'),
        egui::Key::Z => Some('z'),
        _ => None,
    }
}

/// Одна введённая буква соответствует одному поисковому шагу.
/// Text и Key могут приходить вместе, поэтому Text имеет приоритет.
fn process_search_chars(events: &[egui::Event]) -> Vec<char> {
    let text_chars: Vec<char> = events
        .iter()
        .filter_map(|event| match event {
            egui::Event::Text(text) => text.chars().next().filter(|c| c.is_alphabetic()),
            _ => None,
        })
        .collect();
    if !text_chars.is_empty() {
        return text_chars;
    }

    events
        .iter()
        .filter_map(|event| match event {
            egui::Event::Key {
                key, pressed: true, ..
            } => key_to_char(*key),
            _ => None,
        })
        .collect()
}

impl App {
    /// Выбор EXE, а не отдельного PID: мониторинг отслеживает все PID этого имени.
    pub(super) fn refresh_lists(&mut self) {
        self.load_error = None;
        let chosen_ip = self
            .interface_index
            .and_then(|i| self.interface_options.get(i))
            .map(|(_, ip)| *ip);
        let chosen_exe = self
            .process_index
            .and_then(|i| self.processes.get(i))
            .cloned();
        let mut errors = Vec::new();

        match interfaces::get_interfaces() {
            Ok(interfaces) => {
                let mut options = Vec::new();
                let mut seen = HashSet::new();
                for info in &interfaces {
                    let name = info.description.as_deref().unwrap_or(&info.name);
                    for ip in &info.ipv4_addresses {
                        if !ip.is_unspecified() && seen.insert(*ip) {
                            options.push((format!("{ip} — {name}"), *ip));
                        }
                    }
                }
                self.interface_index =
                    chosen_ip.and_then(|ip| options.iter().position(|(_, value)| *value == ip));
                if self.interface_index.is_none() && options.len() == 1 {
                    self.interface_index = Some(0);
                }
                self.interface_options = options;
            }
            Err(error) => errors.push(format!("Npcap: {error}")),
        }
        match processes::get_processes() {
            Ok(processes) => {
                let mut seen = HashSet::new();
                let mut names: Vec<String> = processes
                    .into_iter()
                    .filter(|process| process.pid != 0 && !process.name.trim().is_empty())
                    .filter_map(|process| {
                        seen.insert(process.name.to_ascii_lowercase())
                            .then_some(process.name)
                    })
                    .collect();
                names.sort_by_key(|name| name.to_ascii_lowercase());
                self.process_index = chosen_exe.as_ref().and_then(|name| {
                    names
                        .iter()
                        .position(|value| value.eq_ignore_ascii_case(name))
                });
                self.processes = names;
            }
            Err(error) => errors.push(format!("Список процессов: {error}")),
        }
        if !errors.is_empty() {
            self.load_error = Some(errors.join("; "));
        }
    }

    pub(super) fn controls(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        window: egui::Rect,
        snapshot: Option<&SnapshotView>,
    ) {
        let idle = !self.running && !self.stopping;
        let x = window.left() + 12.0;
        let y = window.top();
        let width = window.width() - 24.0;
        let col = (width - 8.0) / 2.0;
        let process_rect = box_rect(x, y + 98.0, col, 44.0);
        let interface_rect = box_rect(x + col + 8.0, y + 98.0, col, 44.0);
        paint_text(
            ui,
            egui::pos2(x, y + 81.0),
            egui::Align2::LEFT_CENTER,
            "Процесс",
            regular(14.0),
            MUTED,
        );
        paint_text(
            ui,
            egui::pos2(interface_rect.left(), y + 81.0),
            egui::Align2::LEFT_CENTER,
            "Локальный IP",
            regular(14.0),
            MUTED,
        );

        // Обновление списков сохранено, но не занимает место в ряду основных кнопок.
        let refresh = box_rect(process_rect.right() - 25.0, y + 68.0, 25.0, 25.0);
        if action_button(ui, refresh, "refresh_lists", "↻", idle, ActionStyle::Quiet)
            .on_hover_text("Обновить список процессов и IPv4")
            .clicked()
        {
            self.refresh_lists();
        }

        let mut process_ui = region(ui, process_rect, "process_region");
        process_ui.spacing_mut().interact_size.y = 44.0;
        process_ui.spacing_mut().button_padding = egui::vec2(8.0, 8.0);
        process_ui.add_enabled_ui(idle, |ui| {
            let selected = self
                .process_index
                .and_then(|i| self.processes.get(i))
                .cloned()
                .unwrap_or_else(|| "Выберите процесс".to_string());
            let max_chars = ((process_rect.width() - 36.0) / 7.5).max(10.0) as usize;
            let combo_response = egui::ComboBox::from_id_salt("process_combo")
                .width(process_rect.width())
                .selected_text(
                    egui::RichText::new(short_text(&selected, max_chars)).font(regular(14.0)),
                )
                .show_ui(ui, |ui| {
                    // Обрабатываем клавиши только пока выпадающий список открыт.
                    let events = ui.ctx().input(|i| i.events.clone());
                    let mut scroll_target = None;
                    if events.iter().any(|event| {
                        matches!(
                            event,
                            egui::Event::Key {
                                key: egui::Key::Escape,
                                pressed: true,
                                ..
                            }
                        )
                    }) {
                        self.process_search.reset();
                    } else {
                        for ch in process_search_chars(&events) {
                            if let Some(match_idx) =
                                self.process_search.find_match(ch, &self.processes)
                            {
                                self.process_index = Some(match_idx);
                                scroll_target = Some(match_idx);
                            }
                        }
                    }

                    egui::ScrollArea::vertical()
                        .id_salt("process_combo_scroll")
                        .max_height(280.0)
                        .show(ui, |ui| {
                            for (i, name) in self.processes.iter().enumerate() {
                                let response = ui
                                    .selectable_label(self.process_index == Some(i), name.as_str());
                                if scroll_target == Some(i) {
                                    response.scroll_to_me(Some(egui::Align::Center));
                                }
                                if response.clicked() {
                                    self.process_index = Some(i);
                                    ui.close_menu();
                                }
                            }
                        });
                });

            // Начинаем новый цикл поиска только после закрытия списка.
            if combo_response.inner.is_none() {
                self.process_search.reset();
            }
            combo_response.response.on_hover_text(selected);
        });

        let mut interface_ui = region(ui, interface_rect, "interface_region");
        interface_ui.spacing_mut().interact_size.y = 44.0;
        interface_ui.spacing_mut().button_padding = egui::vec2(8.0, 8.0);
        interface_ui.add_enabled_ui(idle, |ui| {
            let selected = self
                .interface_index
                .and_then(|i| self.interface_options.get(i))
                .map(|(_, ip)| ip.to_string())
                .unwrap_or_else(|| "Выберите IPv4".to_string());
            egui::ComboBox::from_id_salt("interface_combo")
                .width(interface_rect.width())
                .selected_text(egui::RichText::new(selected).font(regular(14.0)))
                .show_ui(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("interface_combo_scroll")
                        .max_height(280.0)
                        .show(ui, |ui| {
                            for (i, (name, _)) in self.interface_options.iter().enumerate() {
                                if ui
                                    .selectable_label(
                                        self.interface_index == Some(i),
                                        name.as_str(),
                                    )
                                    .clicked()
                                {
                                    self.interface_index = Some(i);
                                    ui.close_menu();
                                }
                            }
                        });
                });
        });

        let can_start = idle && self.interface_index.is_some() && self.process_index.is_some();
        if action_button(
            ui,
            box_rect(x, y + 150.0, 94.0, 36.0),
            "start_monitor",
            "Запустить",
            can_start,
            ActionStyle::Primary,
        )
        .clicked()
        {
            self.start_monitor(ctx);
        }
        if action_button(
            ui,
            box_rect(x + 102.0, y + 150.0, 106.0, 36.0),
            "stop_monitor",
            "Остановить",
            self.running && !self.stopping,
            ActionStyle::Danger,
        )
        .clicked()
        {
            self.stop_monitor();
        }

        let running = self.running && !self.stopping;
        let complete = snapshot.is_some_and(|view| view.complete);
        let right = window.right() - 12.0;
        source_badge(
            ui,
            box_rect(right - 141.0, y + 158.0, 38.0, 20.0),
            "ETW",
            running && complete,
            snapshot.map(|view| view.etw_events),
        );
        source_badge(
            ui,
            box_rect(right - 95.0, y + 158.0, 49.0, 20.0),
            "Npcap",
            running && complete,
            snapshot.map(|view| view.total_packets),
        );
        super::panels::dns_badge(
            ui,
            box_rect(right - 38.0, y + 158.0, 38.0, 20.0),
            snapshot,
            running,
        );
    }
}

#[cfg(test)]
mod keyboard_search_tests {
    use super::{ProcessSearch, process_search_chars};
    use eframe::egui;

    fn c_key() -> egui::Event {
        egui::Event::Key {
            key: egui::Key::C,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    #[test]
    fn text_and_key_do_not_duplicate_a_search_step() {
        let text = egui::Event::Text("c".to_owned());
        assert_eq!(process_search_chars(&[c_key(), text.clone()]), vec!['c']);
        assert_eq!(process_search_chars(&[text, c_key()]), vec!['c']);
    }

    #[test]
    fn key_without_text_is_still_supported() {
        assert_eq!(process_search_chars(&[c_key()]), vec!['c']);
    }

    #[test]
    fn repeated_letter_cycles_and_wraps() {
        let names = ["chrome.exe", "code.exe", "explorer.exe"].map(str::to_owned);
        let mut search = ProcessSearch::default();
        for expected in [0, 1, 0, 1] {
            let events = [c_key(), egui::Event::Text("c".to_owned())];
            let keys = process_search_chars(&events);
            assert_eq!(keys.len(), 1);
            assert_eq!(search.find_match(keys[0], &names), Some(expected));
        }
    }

    #[test]
    fn upper_and_lowercase_continue_the_same_cycle() {
        let names = ["chrome.exe", "code.exe"].map(str::to_owned);
        let mut search = ProcessSearch::default();
        assert_eq!(search.find_match('c', &names), Some(0));
        assert_eq!(search.find_match('C', &names), Some(1));
        assert_eq!(search.find_match('c', &names), Some(0));
    }
}
