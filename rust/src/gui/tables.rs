use std::collections::{HashMap, HashSet};

use eframe::egui;

use super::theme::*;
use super::widgets::*;
use super::{
    App, FlowKey, FlowStats, FlowStatus, ROW_HEIGHT, SnapshotView, SortColumn, SortState,
    TcpCandidate, UdpCandidate, UdpSeverity,
};

pub(super) fn compact_flows_table(
    ui: &mut egui::Ui,
    snapshot: Option<&SnapshotView>,
    rect: egui::Rect,
    running: bool,
    sort_state: &mut SortState,
) {
    let flows = snapshot
        .map(|view| view.flows.as_slice())
        .unwrap_or_default();
    let complete = snapshot.is_some_and(|view| view.complete);
    let tcp_keys: HashSet<(u32, FlowKey)> = snapshot
        .filter(|view| view.complete)
        .into_iter()
        .flat_map(|view| view.tcp_candidates.iter())
        .map(|candidate| (candidate.pid, candidate.flow_key))
        .collect();
    let udp_keys: HashMap<(u32, FlowKey), UdpSeverity> = snapshot
        .filter(|view| view.complete)
        .into_iter()
        .flat_map(|view| view.udp_candidates.iter())
        .map(|candidate| ((candidate.pid, candidate.flow_key), candidate.severity))
        .collect();

    // Определяем статус для каждого потока
    let flow_statuses: Vec<FlowStatus> = flows
        .iter()
        .map(|flow| {
            let key = (flow.pid, flow.flow_key);
            if !complete {
                FlowStatus::Incomplete
            } else if tcp_keys.contains(&key) {
                FlowStatus::Problem
            } else if let Some(severity) = udp_keys.get(&key) {
                match severity {
                    UdpSeverity::Strong => FlowStatus::Problem,
                    UdpSeverity::Warning => FlowStatus::Warning,
                    UdpSeverity::NoReply => FlowStatus::Warning,
                }
            } else {
                FlowStatus::Ok
            }
        })
        .collect();

    // Определяем домен для каждого потока
    let flow_domains: Vec<String> = flows
        .iter()
        .map(|flow| {
            let key = (flow.pid, flow.flow_key);
            snapshot
                .and_then(|view| view.domain_map.get(&key))
                .map(|result| match result {
                    crate::dns_mapping::LookupResult::Unique(domain) => domain.clone(),
                    crate::dns_mapping::LookupResult::Ambiguous => "Неоднозначно".to_string(),
                    crate::dns_mapping::LookupResult::Unknown => "—".to_string(),
                })
                .unwrap_or_else(|| "—".to_string())
        })
        .collect();

    // Создаём индексированный вектор для сортировки
    let mut indexed_flows: Vec<(usize, &FlowStats, FlowStatus, String)> = flows
        .iter()
        .enumerate()
        .zip(flow_statuses.iter().copied())
        .zip(flow_domains.iter().cloned())
        .map(|(((idx, flow), status), domain)| (idx, flow, status, domain))
        .collect();

    // Сортировка
    indexed_flows.sort_by(|a, b| {
        let cmp = match sort_state.column {
            SortColumn::Protocol => {
                let proto_a = a.1.flow_key.protocol.to_string();
                let proto_b = b.1.flow_key.protocol.to_string();
                proto_a.cmp(&proto_b)
            }
            SortColumn::RemoteIp => {
                // Числовая сортировка IP
                let ip_a = a.1.flow_key.remote_ip;
                let ip_b = b.1.flow_key.remote_ip;
                ip_a.octets().cmp(&ip_b.octets())
            }
            SortColumn::Domain => a.3.cmp(&b.3),
            SortColumn::Port => a.1.flow_key.remote_port.cmp(&b.1.flow_key.remote_port),
            SortColumn::Status => {
                // Аномалии первыми: Problem < Warning < Ok < Incomplete
                let status_order = |s: FlowStatus| match s {
                    FlowStatus::Problem => 0,
                    FlowStatus::Warning => 1,
                    FlowStatus::Ok => 2,
                    FlowStatus::Incomplete => 3,
                };
                status_order(a.2).cmp(&status_order(b.2))
            }
        };
        if sort_state.ascending {
            cmp
        } else {
            cmp.reverse()
        }
    });

    let width = (rect.width() - 16.0).max(100.0);
    let header = box_rect(rect.left() + 2.0, rect.top(), width, 42.0);

    // Кликабельные заголовки с индикатором сортировки
    let headers = ["Протокол", "Удалённый IP", "Домен", "Порт", "Статус"];
    let columns = [
        SortColumn::Protocol,
        SortColumn::RemoteIp,
        SortColumn::Domain,
        SortColumn::Port,
        SortColumn::Status,
    ];

    for (col_idx, (column, label)) in columns.iter().zip(headers.iter()).enumerate() {
        let cell = table_cell(header, col_idx);
        let response = ui.allocate_rect(cell, egui::Sense::click());

        // Отображаем заголовок с индикатором сортировки
        let mut display_text = label.to_string();
        if sort_state.column == *column {
            display_text.push_str(if sort_state.ascending { " ↑" } else { " ↓" });
        }

        ui.painter().with_clip_rect(cell).text(
            egui::pos2(cell.left() + 6.0, cell.center().y),
            egui::Align2::LEFT_CENTER,
            &display_text,
            regular(12.0),
            if sort_state.column == *column {
                TEXT
            } else {
                MUTED
            },
        );

        // Обработка клика
        if response.clicked() {
            if sort_state.column == *column {
                // Меняем направление
                sort_state.ascending = !sort_state.ascending;
            } else {
                // Меняем колонку, сбрасываем направление на ascending
                sort_state.column = *column;
                sort_state.ascending = true;
            }
        }
    }

    row_divider(ui, header);
    let body = box_rect(
        header.left(),
        header.bottom(),
        rect.width() - 4.0,
        (rect.bottom() - header.bottom() - 2.0).max(0.0),
    );
    let mut body_ui = region(ui, body, "compact_flows_region");
    body_ui.set_clip_rect(body.intersect(ui.clip_rect()));
    body_ui.spacing_mut().item_spacing.y = 0.0;
    egui::ScrollArea::vertical().id_salt("compact_flows_scroll").max_height(body.height()).auto_shrink([false, false])
        .show_rows(&mut body_ui, ROW_HEIGHT, indexed_flows.len().max(1), |ui, range| {
            if indexed_flows.is_empty() {
                let (row, _) = ui.allocate_exact_size(egui::vec2(width, ROW_HEIGHT), egui::Sense::hover());
                paint_text(ui, row.center(), egui::Align2::CENTER_CENTER, if running { "Ожидание сетевых данных…" } else { "Нет данных" }, regular(13.0), MUTED);
                return;
            }
            for (_, flow, status, domain) in &indexed_flows[range] {
                let (row, response) = ui.allocate_exact_size(egui::vec2(width, ROW_HEIGHT), egui::Sense::hover());
                if response.hovered() { ui.painter().rect_filled(row, egui::CornerRadius::same(0), PANEL); }
                let (status_text, status_color, badge_bg) = match status {
                    FlowStatus::Incomplete => ("Неполные данные", GOLD, GOLD_BG),
                    FlowStatus::Problem => ("Проблема", RED_TEXT, RED_BG),
                    FlowStatus::Warning => ("Предупреждение", GOLD, GOLD_BG),
                    FlowStatus::Ok => ("Без аномалий", GREEN, GREEN_BG),
                };
                table_text(ui, row, 0, &flow.flow_key.protocol.to_string(), TEXT, 13.0);
                table_text(ui, row, 1, &flow.flow_key.remote_ip.to_string(), if status_color == RED_TEXT { RED_TEXT } else { TEXT }, 13.0);
                let domain_color = match domain.as_str() {
                    "—" => MUTED,
                    "Неоднозначно" => GOLD,
                    _ => egui::Color32::from_rgb(0x85, 0xc9, 0xf5),
                };
                table_text(ui, row, 2, domain, domain_color, 13.0);
                table_text(ui, row, 3, &flow.flow_key.remote_port.to_string(), TEXT, 13.0);
                let cell = table_cell(row, 4);
                let badge_width = (status_text.chars().count() as f32 * 7.4 + 15.0).min((cell.width() - 8.0).max(1.0));
                let badge = egui::Rect::from_min_size(egui::pos2(cell.left() + 5.0, cell.center().y - 10.0), egui::vec2(badge_width, 20.0));
                ui.painter().rect_filled(badge, egui::CornerRadius::same(9), badge_bg);
                ui.painter().with_clip_rect(badge).text(badge.center(), egui::Align2::CENTER_CENTER, status_text, bold(12.0), status_color);
                row_divider(ui, row);
                response.on_hover_text(format!("PID: {}\nДомен: {}\nЛокальный порт: {}\nИсходящие: {} пакетов, {} байт\nВходящие: {} пакетов, {} байт\nОтсутствие аномалии не гарантирует исправность соединения.", flow.pid, domain, flow.flow_key.local_port, flow.outbound_packets, flow.outbound_bytes, flow.inbound_packets, flow.inbound_bytes));
            }
        });
}

// Сортировка
/// Таблица соединений: сортировка по суммарному числу пакетов по убыванию,
/// диагностический статус потока подсвечивается по кандидатам
pub(super) fn flows_table(
    ui: &mut egui::Ui,
    flows: &[FlowStats],
    tcp_candidates: &[TcpCandidate],
    udp_candidates: &[UdpCandidate],
) {
    let tcp_keys: HashSet<(u32, FlowKey)> = tcp_candidates
        .iter()
        .map(|candidate| (candidate.pid, candidate.flow_key))
        .collect();
    let udp_keys: HashMap<(u32, FlowKey), UdpSeverity> = udp_candidates
        .iter()
        .map(|candidate| ((candidate.pid, candidate.flow_key), candidate.severity))
        .collect();

    egui::Grid::new("flows_grid").striped(true).show(ui, |ui| {
        ui.strong("PID");
        ui.strong("Протокол");
        ui.strong("Локальный порт");
        ui.strong("Удалённый IP");
        ui.strong("Удалённый порт");
        ui.strong("Исх. пакеты");
        ui.strong("Вх. пакеты");
        ui.strong("Исх. байты");
        ui.strong("Вх. байты");
        ui.strong("Диагностический статус");
        ui.end_row();

        for flow in flows {
            ui.monospace(flow.pid.to_string());
            ui.label(flow.flow_key.protocol.to_string());
            ui.monospace(flow.flow_key.local_port.to_string());
            ui.monospace(flow.flow_key.remote_ip.to_string());
            ui.monospace(flow.flow_key.remote_port.to_string());
            ui.monospace(flow.outbound_packets.to_string());
            ui.monospace(flow.inbound_packets.to_string());
            ui.monospace(flow.outbound_bytes.to_string());
            ui.monospace(flow.inbound_bytes.to_string());
            let key = (flow.pid, flow.flow_key);
            if tcp_keys.contains(&key) {
                ui.colored_label(RED, "TCP: нет ответа");
            } else if let Some(severity) = udp_keys.get(&key) {
                match severity {
                    UdpSeverity::Warning => {
                        ui.colored_label(GOLD, "UDP: Warning");
                    }
                    UdpSeverity::Strong => {
                        ui.colored_label(RED, "UDP: Strong");
                    }
                    UdpSeverity::NoReply => {
                        ui.colored_label(GOLD, "UDP: Нет ответа");
                    }
                }
            } else {
                ui.colored_label(MUTED, "—");
            }
            ui.end_row();
        }
    });
}

/// Таблица TCP-кандидатов: попытки соединения без ответа
pub(super) fn tcp_candidates_table(ui: &mut egui::Ui, candidates: &[TcpCandidate]) {
    egui::Grid::new("tcp_candidates_grid")
        .striped(true)
        .show(ui, |ui| {
            ui.strong("PID");
            ui.strong("Локальный порт");
            ui.strong("Удалённый IP");
            ui.strong("Удалённый порт");
            ui.strong("SYN");
            ui.strong("Ожидание, сек");
            ui.strong("Причина");
            ui.strong("Серьёзность");
            ui.end_row();

            for candidate in candidates {
                ui.monospace(candidate.pid.to_string());
                ui.monospace(candidate.flow_key.local_port.to_string());
                ui.monospace(candidate.flow_key.remote_ip.to_string());
                ui.monospace(candidate.flow_key.remote_port.to_string());
                ui.monospace(candidate.syn_count.to_string());
                ui.monospace(format!("{:.3}", candidate.wait_us as f64 / 1_000_000.0));
                ui.colored_label(RED, format!("{} SYN без ответа", candidate.syn_count));
                ui.colored_label(MUTED, "—");
                ui.end_row();
            }
        });
}

/// Таблица UDP-кандидатов: прекращение ответов, серьёзность цветная
pub(super) fn udp_candidates_table(ui: &mut egui::Ui, candidates: &[UdpCandidate]) {
    egui::Grid::new("udp_candidates_grid")
        .striped(true)
        .show(ui, |ui| {
            ui.strong("PID");
            ui.strong("Локальный порт");
            ui.strong("Удалённый IP");
            ui.strong("Удалённый порт");
            ui.strong("Исх. пакеты");
            ui.strong("Хвост");
            ui.strong("Хвост, сек");
            ui.strong("Причина");
            ui.strong("Серьёзность");
            ui.end_row();

            for candidate in candidates {
                ui.monospace(candidate.pid.to_string());
                ui.monospace(candidate.flow_key.local_port.to_string());
                ui.monospace(candidate.flow_key.remote_ip.to_string());
                ui.monospace(candidate.flow_key.remote_port.to_string());
                ui.monospace(candidate.out_packets.to_string());
                ui.monospace(candidate.tail_packets.to_string());
                ui.monospace(format!("{:.3}", candidate.tail_us as f64 / 1_000_000.0));
                ui.colored_label(
                    GOLD,
                    format!("Ответы прекратились; хвост {} пак.", candidate.tail_packets),
                );
                match candidate.severity {
                    UdpSeverity::Warning => {
                        ui.colored_label(GOLD, "Warning");
                    }
                    UdpSeverity::Strong => {
                        ui.colored_label(RED, "Strong");
                    }
                    UdpSeverity::NoReply => {
                        ui.colored_label(GOLD, "Нет ответа");
                    }
                }
                ui.end_row();
            }
        });
}

impl App {
    pub(super) fn connections_panel(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: Option<&SnapshotView>,
        rect: egui::Rect,
    ) {
        draw_panel(ui, rect, BG, 8, true);
        let detail = box_rect(rect.right() - 34.0, rect.top() + 8.0, 26.0, 26.0);
        compact_flows_table(
            ui,
            snapshot,
            rect,
            self.running && !self.stopping,
            &mut self.sort_state,
        );
        if action_button(ui, detail, "flow_details", "···", true, ActionStyle::Quiet)
            .on_hover_text("Подробная статистика соединений")
            .clicked()
        {
            self.flow_details = !self.flow_details;
        }
    }
}
