use eframe::egui;

use super::App;
use super::theme::{MUTED, PANEL};

impl App {
    pub(super) fn publish_to_git(&mut self) {
        let snapshot = self.current_snapshot();
        let ips = Self::candidate_ips(snapshot.as_deref());
        if ips.is_empty() {
            self.copy_message = Some("Нет доступных кандидатов".to_string());
            return;
        }

        // Filter to only selected candidates that are not in Git and not FakeIP
        let selected_ips: Vec<String> = ips
            .into_iter()
            .filter(|ip| {
                self.selected_candidates.contains(ip)
                    && !self.git_sync_state.is_ip_in_rules(ip)
                    && !Self::is_fake_ip(ip)
            })
            .collect();

        if selected_ips.is_empty() {
            self.copy_message = Some("Нет выбранных кандидатов для публикации".to_string());
            return;
        }

        // Use process name from monitoring start, not current ComboBox selection
        let process_name = self
            .monitored_process_name
            .as_ref()
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());

        // Generate preview
        let settings = self.git_settings.clone();
        match crate::git_publish::preview_publish(
            &settings.repo_url,
            &settings.branch,
            &settings.subnets_file,
            &process_name,
            &selected_ips,
        ) {
            Ok(preview) => {
                self.publish_preview = Some(preview);
            }
            Err(error) => {
                self.copy_message = Some(format!("Ошибка предпросмотра: {error}"));
            }
        }
    }

    fn confirm_publish(&mut self) {
        if let Some(preview) = self.publish_preview.take() {
            let settings = self.git_settings.clone();
            let (tx, rx) = std::sync::mpsc::channel();

            std::thread::spawn(move || {
                let result = crate::git_publish::publish_ips(
                    &settings.repo_url,
                    &settings.branch,
                    &settings.subnets_file,
                    &preview.process_name,
                    &preview.added_subnets,
                );
                let _ = tx.send(result);
            });

            self.publish_result_rx = Some(rx);
            self.publish_in_progress = true;
        }
    }

    fn cancel_publish(&mut self) {
        self.publish_preview = None;
        self.publish_result_rx = None;
        self.publish_in_progress = false;
    }

    pub(super) fn poll_publish_result(&mut self) {
        if let Some(rx) = &self.publish_result_rx {
            match rx.try_recv() {
                Ok(result) => {
                    match result {
                        Ok(publish_result) => {
                            self.copy_message = Some(format!(
                                "Опубликовано в Git: {} добавлено, {} пропущено",
                                publish_result.added_subnets.len(),
                                publish_result.skipped_subnets.len()
                            ));
                            // Update git_sync_state to reflect the changes
                            for subnet in &publish_result.added_subnets {
                                self.git_sync_state.subnets.insert(subnet.clone());
                            }
                        }
                        Err(error) => {
                            self.copy_message = Some(format!("Ошибка публикации: {error}"));
                        }
                    }
                    self.publish_result_rx = None;
                    self.publish_in_progress = false;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.copy_message = Some("Публикация прервана".to_string());
                    self.publish_result_rx = None;
                    self.publish_in_progress = false;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    // Still waiting
                }
            }
        }
    }

    pub(super) fn publish_preview_window(&mut self, ctx: &egui::Context) {
        if self.publish_preview.is_none() {
            return;
        }

        let mut confirm_clicked = false;
        let mut cancel_clicked = false;
        let mut window_open = true;

        egui::Window::new("Предпросмотр публикации в Git")
            .open(&mut window_open)
            .collapsible(false)
            .resizable(true)
            .default_width(600.0)
            .default_height(500.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(
                egui::Frame::window(&ctx.style())
                    .fill(PANEL)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| {
                if let Some(preview) = &self.publish_preview {
                    ui.label(egui::RichText::new("Репозиторий и ветка:").color(MUTED));
                    ui.label(format!("{} / {}", preview.repo_url, preview.branch));
                    ui.add_space(8.0);

                    ui.label(egui::RichText::new("Процесс:").color(MUTED));
                    ui.label(&preview.process_name);
                    ui.add_space(8.0);

                    ui.label(egui::RichText::new("Целевой файл:").color(MUTED));
                    ui.label(&preview.subnets_file);
                    ui.add_space(8.0);

                    ui.label(egui::RichText::new("Добавляемые CIDR:").color(MUTED));
                    for subnet in &preview.added_subnets {
                        ui.label(format!("  + {subnet}"));
                    }
                    ui.add_space(8.0);

                    if !preview.skipped_subnets.is_empty() {
                        ui.label(egui::RichText::new("Пропущенные дубликаты:").color(MUTED));
                        for subnet in &preview.skipped_subnets {
                            ui.label(format!("  - {subnet}"));
                        }
                        ui.add_space(8.0);
                    }

                    ui.label(egui::RichText::new("Изменения файла:").color(MUTED));
                    egui::ScrollArea::vertical()
                        .id_salt("publish_diff_scroll")
                        .max_height(200.0)
                        .show(ui, |ui| {
                            ui.monospace(&preview.file_diff);
                        });
                    ui.add_space(12.0);

                    ui.horizontal(|ui| {
                        if ui.button("Commit и push").clicked() {
                            confirm_clicked = true;
                        }
                        if ui.button("Отмена").clicked() {
                            cancel_clicked = true;
                        }
                    });
                }
            });

        if confirm_clicked {
            self.confirm_publish();
        }
        if cancel_clicked || !window_open {
            self.cancel_publish();
        }
    }
}
