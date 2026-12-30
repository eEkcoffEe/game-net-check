use std::collections::BTreeSet;
use std::io::Write;
use std::net::Ipv4Addr;

use eframe::egui;

use crate::git_repository::SyncStatus;

use super::theme::{GOLD, GREEN, MUTED, PANEL, RED_TEXT, TEXT, bold, regular};
use super::widgets::{ActionStyle, action_button, box_rect, draw_panel, paint_text, region};
use super::{App, SnapshotView};

const EXPORT_FILE_NAME: &str = "podkop_ips.txt";

impl App {
    pub(super) fn candidate_ips(snapshot: Option<&SnapshotView>) -> Vec<String> {
        let Some(snapshot) = snapshot.filter(|view| view.complete) else {
            return Vec::new();
        };
        let ips: BTreeSet<Ipv4Addr> = snapshot
            .tcp_candidates
            .iter()
            .map(|candidate| candidate.flow_key.remote_ip)
            .chain(
                snapshot
                    .udp_candidates
                    .iter()
                    .filter(|candidate| {
                        // Только UDP Strong попадает в Podkop
                        candidate.severity == crate::udp_diagnostics::UdpSeverity::Strong
                    })
                    .map(|candidate| candidate.flow_key.remote_ip),
            )
            .collect();
        ips.into_iter().map(|ip| format!("{ip}/32")).collect()
    }

    pub(super) fn is_fake_ip(ip: &str) -> bool {
        // Extract IP from CIDR notation
        let ip_str = ip.split('/').next().unwrap_or(ip);
        if let Ok(ipv4) = ip_str.parse::<std::net::Ipv4Addr>() {
            let ip_u32 = u32::from(ipv4);
            let fake_start = u32::from(std::net::Ipv4Addr::new(198, 18, 0, 0));
            let fake_end = u32::from(std::net::Ipv4Addr::new(198, 19, 255, 255));
            return ip_u32 >= fake_start && ip_u32 <= fake_end;
        }
        false
    }

    fn copy_candidate_ips(&mut self, ctx: &egui::Context) {
        let snapshot = self.current_snapshot();
        let ips = Self::candidate_ips(snapshot.as_deref());
        if ips.is_empty() {
            self.copy_message = Some("Нет доступных кандидатов".to_string());
            return;
        }
        ctx.copy_text(ips.join("\n"));
        self.copy_message = Some(format!("Скопировано IP: {}", ips.len()));
    }

    fn save_candidate_ips(&mut self) {
        let snapshot = self.current_snapshot();
        let ips = Self::candidate_ips(snapshot.as_deref());
        if ips.is_empty() {
            self.copy_message = Some("Нет доступных кандидатов".to_string());
            return;
        }
        self.write_export(ips, false);
    }

    /// create_new защищает от перезаписи даже если файл появился после проверки.
    fn write_export(&mut self, ips: Vec<String>, overwrite: bool) {
        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        if overwrite {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        }
        match options.open(EXPORT_FILE_NAME) {
            Ok(mut file) => match file
                .write_all((ips.join("\n") + "\n").as_bytes())
                .and_then(|()| file.flush())
            {
                Ok(()) => {
                    self.copy_message =
                        Some(format!("Сохранено IP: {} ({EXPORT_FILE_NAME})", ips.len()))
                }
                Err(error) => self.copy_message = Some(format!("Ошибка записи: {error}")),
            },
            Err(error) if !overwrite && error.kind() == std::io::ErrorKind::AlreadyExists => {
                self.pending_export = Some(ips);
            }
            Err(error) => self.copy_message = Some(format!("Ошибка сохранения: {error}")),
        }
    }

    pub(super) fn candidates_panel(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        snapshot: Option<&SnapshotView>,
        rect: egui::Rect,
    ) {
        let ips = Self::candidate_ips(snapshot);
        draw_panel(ui, rect, PANEL, 8, false);
        let x = rect.left() + 12.0;
        let y = rect.top();
        paint_text(
            ui,
            egui::pos2(x, y + 26.0),
            egui::Align2::LEFT_CENTER,
            "Кандидаты для Podkop",
            bold(16.0),
            TEXT,
        );
        if action_button(
            ui,
            box_rect(rect.right() - 34.0, y + 12.0, 26.0, 26.0),
            "candidate_details",
            "···",
            true,
            ActionStyle::Quiet,
        )
        .on_hover_text("Подробности TCP/UDP-кандидатов")
        .clicked()
        {
            self.candidate_details = !self.candidate_details;
        }

        // Изолированный список. Две строки видны целиком, остальные прокручиваются.
        let list_rect = box_rect(x, y + 40.0, rect.width() - 24.0, 58.0);
        let mut list_ui = region(ui, list_rect, "podkop_ips_region");
        list_ui.set_clip_rect(list_rect.intersect(ui.clip_rect()));
        list_ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical()
            .id_salt("podkop_ips_scroll")
            .max_height(list_rect.height())
            .auto_shrink([false, false])
            .show_rows(&mut list_ui, 28.0, ips.len().max(1), |ui, range| {
                if ips.is_empty() {
                    let (message, color) = match snapshot {
                        Some(view) if !view.complete => {
                            ("Данные неполны — экспорт кандидатов недоступен", GOLD)
                        }
                        Some(_) => ("Кандидаты не обнаружены", MUTED),
                        None => ("Нет данных", MUTED),
                    };
                    let (line, _) = ui.allocate_exact_size(
                        egui::vec2(list_rect.width() - 12.0, 28.0),
                        egui::Sense::hover(),
                    );
                    paint_text(
                        ui,
                        line.left_center(),
                        egui::Align2::LEFT_CENTER,
                        message,
                        regular(14.0),
                        color,
                    );
                } else {
                    for ip in &ips[range] {
                        let (line, _) = ui.allocate_exact_size(
                            egui::vec2(list_rect.width() - 12.0, 28.0),
                            egui::Sense::hover(),
                        );
                        // Три статуса: "Уже в Git", "Новый", "Не проверен"
                        let in_git = self.git_sync_state.is_ip_in_rules(ip);
                        let synced = self.git_sync_state.status == SyncStatus::Success;
                        let is_fake = Self::is_fake_ip(ip);

                        let (display_ip, color) = if in_git {
                            (format!("{ip} [Уже в Git]"), GREEN)
                        } else if is_fake {
                            (format!("{ip} [FakeIP]"), RED_TEXT)
                        } else if synced {
                            (format!("{ip} [Новый]"), GOLD)
                        } else {
                            (format!("{ip} [Не проверен]"), MUTED)
                        };
                        paint_text(
                            ui,
                            line.left_center(),
                            egui::Align2::LEFT_CENTER,
                            display_ip,
                            regular(14.0),
                            color,
                        );
                    }
                }
            });

        let enabled = !ips.is_empty();
        let by = y + 102.0;
        if action_button(
            ui,
            box_rect(x, by, 96.0, 34.0),
            "copy_ips",
            "Копировать IP",
            enabled,
            ActionStyle::Outline,
        )
        .clicked()
        {
            self.copy_candidate_ips(ctx);
        }
        // В эталоне кнопка есть, но ядро не предоставляет подтверждённые домены.
        // Не выдаём IP за домены и не выполняем вымышленные DNS-запросы.
        action_button(
            ui,
            box_rect(x + 104.0, by, 130.0, 34.0),
            "copy_domains",
            "Копировать домены",
            false,
            ActionStyle::Outline,
        )
        .on_hover_text("Доменные имена не определяются текущим сетевым ядром");
        if action_button(
            ui,
            box_rect(x + 242.0, by, 98.0, 34.0),
            "save_ips",
            "Сохранить TXT",
            enabled,
            ActionStyle::Outline,
        )
        .clicked()
        {
            self.save_candidate_ips();
        }
        // Кнопка публикации в Git: только при наличии новых кандидатов
        // (не FakeIP и не покрытых правилами Git), успешной синхронизации
        // и отсутствии активной публикации или открытого предпросмотра.
        let has_new_candidates = ips
            .iter()
            .any(|ip| !Self::is_fake_ip(ip) && !self.git_sync_state.is_ip_in_rules(ip));
        let git_enabled = has_new_candidates
            && self.git_sync_state.status == SyncStatus::Success
            && !self.publish_in_progress
            && self.publish_preview.is_none();
        if action_button(
            ui,
            box_rect(x + 348.0, by, 120.0, 34.0),
            "publish_git",
            "📤 В Git",
            git_enabled,
            ActionStyle::Outline,
        )
        .on_hover_text(if git_enabled {
            "Опубликовать новые IP в Git-репозиторий"
        } else if self.publish_in_progress || self.publish_preview.is_some() {
            "Публикация уже выполняется"
        } else if self.git_sync_state.status != SyncStatus::Success {
            "Сначала синхронизируйте репозиторий"
        } else {
            "Нет новых кандидатов для публикации"
        })
        .clicked()
        {
            self.publish_to_git();
        }
    }

    pub(super) fn export_dialog(&mut self, ctx: &egui::Context) {
        if self.pending_export.is_none() {
            return;
        }
        egui::Window::new("Перезаписать файл?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!("Файл {EXPORT_FILE_NAME} уже существует."));
                ui.horizontal(|ui| {
                    if ui.button("Перезаписать").clicked()
                        && let Some(ips) = self.pending_export.take()
                    {
                        let current = self.current_snapshot();
                        if Self::candidate_ips(current.as_deref()) == ips {
                            self.write_export(ips, true);
                        } else {
                            self.copy_message = Some(
                                "Список кандидатов изменился. Повторите сохранение.".to_string(),
                            );
                        }
                    }
                    if ui.button("Отмена").clicked() {
                        self.pending_export = None;
                    }
                });
            });
    }
}
