use eframe::egui;

use super::App;
use super::theme::{MUTED, PANEL};
use crate::ip_network_lookup::{IpNetworkInfo, is_public_ip};
use std::collections::HashMap;

/// Выбор публикации для одной группы: /32, вся подсеть
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PublishChoice {
    Individual32,
    WholeSubnet,
}

/// Информация о группе для отображения в UI
#[derive(Debug, Clone)]
pub struct NetworkGroup {
    pub prefix: String,
    pub asn: Option<String>,
    pub org_name: Option<String>,
    pub ips: Vec<String>,
    pub choice: PublishChoice,
}

impl App {
    pub(super) fn publish_to_git(&mut self) {
        let snapshot = self.current_snapshot();
        let ips = Self::candidate_ips(snapshot.as_deref());
        if ips.is_empty() {
            self.copy_message = Some("Нет доступных кандидатов".to_string());
            return;
        }

        // Собираем ВСЕ новые IP-кандидаты из полного снимка (независимо
        // от прокрутки списка), исключая FakeIP и уже покрытые правилами
        // Git. Ручной выбор кандидатов не используется.
        let new_ips: Vec<String> = ips.into_iter().filter(|ip| !Self::is_fake_ip(ip)).collect();

        if new_ips.is_empty() {
            self.copy_message = Some("Нет новых кандидатов для публикации".to_string());
            return;
        }

        // Use process name from monitoring start, not current ComboBox selection
        let process_name = self
            .monitored_process_name
            .as_ref()
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());

        // Start network lookup in background
        self.start_network_lookup(&new_ips, &process_name);
    }

    fn start_network_lookup(&mut self, ips: &[String], _process_name: &str) {
        if self.network_lookup_in_progress {
            return;
        }

        self.network_lookup_in_progress = true;
        let (tx, rx) = std::sync::mpsc::channel();

        // Clone the IPs to own them in the thread
        let ips_owned = ips.to_vec();

        std::thread::spawn(move || {
            let mut infos = Vec::new();
            let mut errors = Vec::new();

            for ip in &ips_owned {
                // Проверяем только публичные IP
                if !is_public_ip(ip) {
                    continue;
                }

                // Синхронный запрос network-info
                match crate::ip_network_lookup::lookup_ip_network_blocking(ip) {
                    Ok(mut info) => {
                        // Запрашиваем organization name для ASN
                        if let Some(ref asn) = info.asn {
                            match crate::ip_network_lookup::lookup_as_organization_blocking(asn) {
                                Ok(org) => info.org_name = Some(org),
                                Err(e) => errors.push(format!("ASN lookup failed for {asn}: {e}")),
                            }
                        }
                        infos.push(info);
                    }
                    Err(e) => errors.push(format!("IP lookup failed for {ip}: {e}")),
                }
            }

            if infos.is_empty() {
                let _ = tx.send(Err(anyhow::anyhow!(
                    "No successful network lookups: {:?}",
                    errors
                )));
            } else {
                let _ = tx.send(Ok(infos));
            }
        });

        self.network_lookup_rx = Some(rx);
    }

    pub(super) fn poll_network_lookup(&mut self) {
        if let Some(rx) = &self.network_lookup_rx {
            match rx.try_recv() {
                Ok(result) => {
                    match result {
                        Ok(infos) => {
                            // Group by prefix and ASN
                            let groups =
                                crate::ip_network_lookup::group_candidates_by_network(&infos);

                            // Build preview with groups
                            self.build_network_group_preview(&infos, &groups);
                        }
                        Err(error) => {
                            self.copy_message = Some(format!("Ошибка lookup подсетей: {error}"));
                            self.create_fallback_preview();
                            self.network_lookup_in_progress = false;
                        }
                    }
                    self.network_lookup_rx = None;
                    self.network_lookup_in_progress = false;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.copy_message = Some("Lookup прерван".to_string());
                    self.network_lookup_rx = None;
                    self.network_lookup_in_progress = false;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    // Still waiting
                }
            }
        }
    }

    fn build_network_group_preview(
        &mut self,
        infos: &[IpNetworkInfo],
        _groups: &HashMap<(String, Option<String>), Vec<String>>,
    ) {
        // Build network groups for UI selection
        let mut groups = Vec::new();

        // Group by prefix and extract organization info
        let mut grouped: HashMap<(String, Option<String>), (Option<String>, Vec<String>)> =
            HashMap::new();

        for info in infos {
            let key = (info.prefix.clone(), info.asn.clone());
            grouped
                .entry(key)
                .or_insert_with(|| (info.org_name.clone(), Vec::new()))
                .1
                .push(info.ip.clone());
        }

        // Convert to NetworkGroup list with default /32 selection
        for ((prefix, asn), (org_name, ips)) in grouped {
            groups.push(super::git_publish_ui::NetworkGroup {
                prefix,
                asn,
                org_name,
                ips: ips.clone(),
                choice: super::git_publish_ui::PublishChoice::Individual32, // Default to /32
            });
        }

        self.network_groups = groups;

        // Build preview with all individual IPs as /32 for now
        let process_name = self
            .monitored_process_name
            .as_ref()
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());

        let settings = self.git_settings.clone();

        // Extract all IPs from infos
        let all_ips: Vec<String> = infos.iter().map(|info| format!("{}/32", info.ip)).collect();

        match crate::git_publish::preview_publish(
            &settings.repo_url,
            &settings.branch,
            &settings.subnets_file,
            &process_name,
            &all_ips,
        ) {
            Ok(preview) => {
                self.publish_preview = Some(preview);
            }
            Err(error) => {
                self.copy_message = Some(format!("Ошибка предпросмотра: {error}"));
            }
        }
    }

    /// Creates a fallback preview with individual /32 entries when network lookup fails
    fn create_fallback_preview(&mut self) {
        let snapshot = self.current_snapshot();
        let ips = Self::candidate_ips(snapshot.as_deref());
        if ips.is_empty() {
            return;
        }

        let process_name = self
            .monitored_process_name
            .as_ref()
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());

        let settings = self.git_settings.clone();

        // Use all candidates as /32
        let all_ips: Vec<String> = ips.iter().map(|ip| format!("{}/32", ip)).collect();

        match crate::git_publish::preview_publish(
            &settings.repo_url,
            &settings.branch,
            &settings.subnets_file,
            &process_name,
            &all_ips,
        ) {
            Ok(preview) => {
                self.publish_preview = Some(preview);
                self.network_groups = Vec::new(); // No groups available
            }
            Err(error) => {
                self.copy_message = Some(format!("Ошибка создания fallback preview: {error}"));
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
            .default_width(580.0)
            .default_height(600.0)
            .max_width(580.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(
                egui::Frame::window(&ctx.style())
                    .fill(PANEL)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("publish_preview_scroll")
                    .show(ui, |ui| {
                if let Some(preview) = &self.publish_preview {
                    ui.label(egui::RichText::new("Репозиторий и ветка:").color(MUTED));
                    ui.label(format!("{} / {}", preview.repo_url, preview.branch));
                    ui.add_space(8.0);

                    ui.label(egui::RichText::new("Процесс:").color(MUTED));
                    ui.label(&preview.process_name);
                    ui.add_space(8.0);

                    ui.label(egui::RichText::new("Целевой файл:").color(MUTED));
                    ui.label(&preview.subnets_file);
                    ui.add_space(12.0);

                    // Display network groups with selection options
                    if !self.network_groups.is_empty() {
                        ui.heading("Группы кандидатов по подсетям:");
                        ui.add_space(8.0);

                        let mut update_preview_needed = false;

                        egui::ScrollArea::vertical()
                            .id_salt("network_groups_scroll")
                            .max_height(300.0)
                            .show(ui, |ui| {
                                for group in self.network_groups.iter_mut() {
                                    ui.group(|ui| {
                                        ui.label(egui::RichText::new(&group.prefix).strong());
                                        if let Some(ref asn) = group.asn {
                                            ui.label(egui::RichText::new(format!("  {asn}")).color(MUTED));
                                        }
                                        if let Some(ref org) = group.org_name {
                                            ui.label(egui::RichText::new(format!("  {org}")).color(MUTED));
                                        }
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{} адресов в подсети, {} обнаружено",
                                                subnet_size(group.prefix.as_str()),
                                                group.ips.len()
                                            ))
                                            .color(MUTED),
                                        );

                                        ui.add_space(4.0);
                                        ui.label("Обнаруженные IP:");
                                        for ip in &group.ips {
                                            ui.label(egui::RichText::new(format!("  {ip}")).color(MUTED));
                                        }

                                        ui.add_space(4.0);
                                        ui.label("Опубликовать как:");

                                        if ui.radio_value(&mut group.choice, super::git_publish_ui::PublishChoice::Individual32, "Отдельные IP (/32)").clicked() {
                                            update_preview_needed = true;
                                        }
                                        if ui.radio_value(&mut group.choice, super::git_publish_ui::PublishChoice::WholeSubnet, "Вся подсеть").clicked() {
                                            update_preview_needed = true;
                                        }
                                    });
                                    ui.add_space(8.0);
                                }
                            });

                        if update_preview_needed {
                            // Rebuild preview based on current selections
                            let mut selected_ips = Vec::new();
                            for group in &self.network_groups {
                                match group.choice {
                                    super::git_publish_ui::PublishChoice::Individual32 => {
                                        for ip in &group.ips {
                                            selected_ips.push(format!("{}/32", ip));
                                        }
                                    }
                                    super::git_publish_ui::PublishChoice::WholeSubnet => {
                                        selected_ips.push(group.prefix.clone());
                                    }
                                }
                            }

                            let process_name = self
                                .monitored_process_name
                                .as_ref()
                                .cloned()
                                .unwrap_or_else(|| "unknown".to_string());

                            let settings = self.git_settings.clone();

                            if let Ok(new_preview) = crate::git_publish::preview_publish(
                                &settings.repo_url,
                                &settings.branch,
                                &settings.subnets_file,
                                &process_name,
                                &selected_ips,
                            ) {
                                self.pending_preview_update = Some(new_preview);
                            }
                        }
                    }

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

                    if preview.added_subnets.is_empty() && !preview.skipped_subnets.is_empty() {
                        ui.colored_label(egui::Color32::YELLOW, "Уже в Git");
                        ui.add_space(12.0);
                    }
                }
                    });

                // Кнопки вне прокручиваемой области
                if let Some(preview) = &self.publish_preview {
                    ui.horizontal(|ui| {
                        let can_commit = !preview.added_subnets.is_empty();
                        let response = ui.add_enabled(can_commit, egui::Button::new("Commit и push"));
                        if response.clicked() && can_commit {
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

        // Apply deferred preview update after borrow ends
        if self.pending_preview_update.is_some() {
            self.publish_preview = self.pending_preview_update.take();
        }
    }
}

/// Возвращает количество адресов в подсети по CIDR префиксу
fn subnet_size(prefix: &str) -> usize {
    let parts: Vec<&str> = prefix.split('/').collect();
    if parts.len() != 2 {
        return 0;
    }
    match parts[1].parse::<u8>() {
        Ok(bits) if bits <= 32 => 2u32.pow(32 - bits as u32) as usize,
        _ => 0,
    }
}
