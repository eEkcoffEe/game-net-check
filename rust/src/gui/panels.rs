use eframe::egui;

use crate::network::Protocol;

use super::theme::*;
use super::widgets::*;
use super::{App, SnapshotView};

pub(super) fn title_bar(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    window: egui::Rect,
    icon_texture: Option<&egui::TextureHandle>,
    show_git_settings: &mut bool,
) {
    let y = window.top();
    let x = window.left();
    let r = window.right();
    let maximized = ctx.input(|input| input.viewport().maximized.unwrap_or(false));
    let drag_rect = box_rect(x + 10.0, y + 6.0, window.width() - 140.0, 47.0);
    let drag = ui.interact(
        drag_rect,
        ui.id().with("window_drag"),
        egui::Sense::click_and_drag(),
    );
    if drag.double_clicked() {
        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
    } else if drag.drag_started() {
        ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
    }
    // Рисуем иконку из текстуры
    if let Some(texture) = icon_texture {
        let icon_rect = box_rect(x + 16.0, y + 19.0, 14.0, 14.0);
        ui.put(
            icon_rect,
            egui::Image::new(texture).fit_to_exact_size(icon_rect.size()),
        );
    }
    paint_text(
        ui,
        egui::pos2(x + 40.0, y + 26.0),
        egui::Align2::LEFT_CENTER,
        "GameNetCheck 3.0",
        bold(16.0),
        TEXT,
    );

    // Кнопка Git в заголовке окна
    let git_rect = box_rect(r - 120.0, y + 13.0, 50.0, 25.0);
    let git_resp = ui
        .interact(git_rect, ui.id().with("git_settings"), egui::Sense::click())
        .on_hover_text("Настройки Git");
    if git_resp.hovered() {
        draw_panel(ui, git_rect, PANEL, 4, false);
    }
    paint_text(
        ui,
        egui::pos2(git_rect.center().x, git_rect.center().y),
        egui::Align2::CENTER_CENTER,
        "⚙ Git",
        bold(12.0),
        TEXT,
    );
    if git_resp.clicked() {
        *show_git_settings = !*show_git_settings;
    }

    ui.painter().line_segment(
        [
            egui::pos2(x + 12.0, y + 55.0),
            egui::pos2(r - 12.0, y + 55.0),
        ],
        egui::Stroke::new(1.0_f32, BORDER),
    );

    for (index, id, label) in [
        (0, "window_min", "Свернуть"),
        (1, "window_max", "Развернуть / восстановить"),
        (2, "window_close", "Закрыть"),
    ] {
        let rect = box_rect(r - 66.0 + index as f32 * 19.0, y + 13.0, 19.0, 25.0);
        let resp = ui
            .interact(rect, ui.id().with(id), egui::Sense::click())
            .on_hover_text(label);
        if resp.hovered() {
            draw_panel(ui, rect, if index == 2 { RED } else { PANEL }, 4, false);
        }
        let c = rect.center();
        let stroke = egui::Stroke::new(1.2_f32, TEXT);
        match index {
            0 => {
                ui.painter()
                    .line_segment([c - egui::vec2(4.0, 0.0), c + egui::vec2(4.0, 0.0)], stroke);
            }
            1 => {
                ui.painter().rect_stroke(
                    egui::Rect::from_center_size(c, egui::vec2(10.0, 10.0)),
                    egui::CornerRadius::same(2),
                    stroke,
                    egui::StrokeKind::Inside,
                );
            }
            _ => {
                ui.painter()
                    .line_segment([c - egui::vec2(4.0, 4.0), c + egui::vec2(4.0, 4.0)], stroke);
                ui.painter().line_segment(
                    [c + egui::vec2(-4.0, 4.0), c + egui::vec2(4.0, -4.0)],
                    stroke,
                );
            }
        }
        if resp.clicked() {
            let command = match index {
                0 => egui::ViewportCommand::Minimized(true),
                1 => egui::ViewportCommand::Maximized(!maximized),
                _ => egui::ViewportCommand::Close,
            };
            ctx.send_viewport_cmd(command);
        }
    }
}

pub(super) fn resize_handles(ui: &mut egui::Ui, ctx: &egui::Context, window: egui::Rect) {
    if ctx.input(|input| input.viewport().maximized.unwrap_or(false)) {
        return;
    }
    let (x, y, w, h) = (window.left(), window.top(), window.width(), window.height());
    // Тонкие зоны по периметру; не перекрывают виджеты внутри окна.
    for (id, rect, cursor, direction) in [
        (
            "west",
            box_rect(x, y + 10.0, 5.0, h - 20.0),
            egui::CursorIcon::ResizeHorizontal,
            egui::ResizeDirection::West,
        ),
        (
            "east",
            box_rect(x + w - 5.0, y + 10.0, 5.0, h - 20.0),
            egui::CursorIcon::ResizeHorizontal,
            egui::ResizeDirection::East,
        ),
        (
            "north",
            box_rect(x + 10.0, y, w - 20.0, 5.0),
            egui::CursorIcon::ResizeVertical,
            egui::ResizeDirection::North,
        ),
        (
            "south",
            box_rect(x + 10.0, y + h - 5.0, w - 20.0, 5.0),
            egui::CursorIcon::ResizeVertical,
            egui::ResizeDirection::South,
        ),
        (
            "nw",
            box_rect(x, y, 10.0, 10.0),
            egui::CursorIcon::ResizeNwSe,
            egui::ResizeDirection::NorthWest,
        ),
        (
            "ne",
            box_rect(x + w - 10.0, y, 10.0, 10.0),
            egui::CursorIcon::ResizeNeSw,
            egui::ResizeDirection::NorthEast,
        ),
        (
            "sw",
            box_rect(x, y + h - 10.0, 10.0, 10.0),
            egui::CursorIcon::ResizeNeSw,
            egui::ResizeDirection::SouthWest,
        ),
        (
            "se",
            box_rect(x + w - 10.0, y + h - 10.0, 10.0, 10.0),
            egui::CursorIcon::ResizeNwSe,
            egui::ResizeDirection::SouthEast,
        ),
    ] {
        let response = ui
            .interact(rect, ui.id().with(("resize", id)), egui::Sense::drag())
            .on_hover_cursor(cursor);
        if response.drag_started() {
            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(direction));
        }
    }
}

pub(super) fn source_badge(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    label: &'static str,
    running: bool,
    count: Option<u64>,
) {
    let received = running && count.is_some_and(|value| value > 0);
    draw_panel(ui, rect, if received { GREEN_BG } else { PANEL }, 9, false);
    paint_text(
        ui,
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        bold(12.0),
        if received { GREEN } else { MUTED },
    );
    ui.interact(rect, ui.id().with(("source", label)), egui::Sense::hover()).on_hover_text(match count {
        Some(value) => format!("Получено: {value}. Зелёный цвет означает поступление данных, а не проверку живости сборщика."),
        None => "Данные ещё не получены".to_string(),
    });
}

pub(super) fn stats_cards(ui: &egui::Ui, window: egui::Rect, snapshot: Option<&SnapshotView>) {
    let count = snapshot.map_or(0, |view| view.flows.len());
    let tcp = snapshot.map_or(0, |view| {
        view.flows
            .iter()
            .filter(|flow| flow.flow_key.protocol == Protocol::Tcp)
            .count()
    });
    let udp = count.saturating_sub(tcp);
    let candidates = snapshot.map_or(0, SnapshotView::candidate_count);
    let width = (window.width() - 24.0 - 12.0) / 4.0;
    for (i, (title, value, color)) in [
        ("Соединения", count, TEXT),
        ("TCP", tcp, TEXT),
        ("UDP", udp, TEXT),
        (
            "Кандидаты",
            candidates,
            if candidates > 0 { RED_TEXT } else { TEXT },
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let rect = box_rect(
            window.left() + 12.0 + i as f32 * (width + 4.0),
            window.top() + 194.0,
            width,
            70.0,
        );
        draw_panel(ui, rect, PANEL, 7, false);
        paint_text(
            ui,
            egui::pos2(rect.left() + 10.0, rect.top() + 17.0),
            egui::Align2::LEFT_CENTER,
            title,
            regular(12.0),
            MUTED,
        );
        paint_text(
            ui,
            egui::pos2(rect.left() + 10.0, rect.top() + 47.0),
            egui::Align2::LEFT_CENTER,
            value.to_string(),
            bold(21.0),
            color,
        );
    }
}

// DNS differs from ETW/Npcap: its failure must not imply a network failure.
// A received target observation is evidence of data, not a liveness check.
fn dns_state(
    snapshot: Option<&SnapshotView>,
    running: bool,
) -> (&'static str, egui::Color32, egui::Color32) {
    if snapshot.is_some_and(|view| view.dns_error.is_some() || view.dropped_dns > 0) {
        ("DNS недоступен", RED_TEXT, RED_BG)
    } else if !running {
        ("DNS остановлен", MUTED, PANEL)
    } else if snapshot.is_some_and(|view| !view.dns_running) {
        ("DNS недоступен", RED_TEXT, RED_BG)
    } else if snapshot.is_some_and(|view| view.dns_counts.parse_errors > 0) {
        ("DNS: ошибки", GOLD, GOLD_BG)
    } else if snapshot.is_some_and(|view| view.dns_counts.parsed > 0) {
        ("DNS: есть данные", GREEN, GREEN_BG)
    } else {
        ("DNS ожидание", GOLD, GOLD_BG)
    }
}

pub(super) fn dns_badge(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    snapshot: Option<&SnapshotView>,
    running: bool,
) {
    let (state, color, background) = dns_state(snapshot, running);
    draw_panel(ui, rect, background, 9, false);
    paint_text(
        ui,
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "DNS",
        bold(12.0),
        color,
    );
    ui.interact(rect, ui.id().with("dns_source"), egui::Sense::hover())
        .on_hover_text(state);
}

pub(super) fn dns_status_bar(
    ui: &mut egui::Ui,
    window: egui::Rect,
    snapshot: Option<&SnapshotView>,
    running: bool,
) {
    let rect = box_rect(
        window.left() + 12.0,
        window.top() + 272.0,
        window.width() - 24.0,
        34.0,
    );
    let (state, color, _) = dns_state(snapshot, running);
    let background = egui::Color32::from_rgb(0x1a, 0x29, 0x34);
    let border = egui::Color32::from_rgb(0x2c, 0x42, 0x3f);
    draw_panel(ui, rect, background, 6, false);
    ui.painter().rect_stroke(
        rect,
        egui::CornerRadius::same(6),
        egui::Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );
    let center_y = rect.center().y;
    ui.painter()
        .circle_filled(egui::pos2(rect.left() + 12.0, center_y), 3.5, color);
    paint_text(
        ui,
        egui::pos2(rect.left() + 23.0, center_y),
        egui::Align2::LEFT_CENTER,
        state,
        bold(12.0),
        color,
    );
    let received = snapshot.map_or_else(
        || "—".to_owned(),
        |view| view.dns_counts.received.to_string(),
    );
    let dropped = snapshot.map_or_else(|| "—".to_owned(), |view| view.dropped_dns.to_string());
    let target = snapshot.map_or_else(|| "—".to_owned(), |view| view.dns_events.to_string());
    let domains = snapshot.map_or_else(|| "—".to_owned(), |view| view.dns_mapped.to_string());
    let fields = [
        (0.25, 0.44, "Получено", received),
        (0.44, 0.65, "Целевые", target),
        (0.65, 0.83, "Домены", domains),
        (0.83, 1.00, "Потери", dropped),
    ];
    for (start, end, label, value) in fields {
        let cell = box_rect(
            rect.left() + rect.width() * start,
            rect.top(),
            rect.width() * (end - start) - 5.0,
            rect.height(),
        );
        ui.painter().with_clip_rect(cell).text(
            egui::pos2(cell.left(), center_y),
            egui::Align2::LEFT_CENTER,
            format!("{label}: {value}"),
            regular(12.0),
            if value == "—" { MUTED } else { TEXT },
        );
    }
    let tooltip = if let Some(view) = snapshot {
        format!(
            "DNS Client Operational (3008 / 3018 / 3020)\nПолучено: {}\nРазобрано: {}\nОшибки разбора: {}\nЦелевые события: {}\nПринято привязок IPv4: {}\nУникальные домены: {}\nПотери очереди DNS: {}\nОшибка коллектора: {}",
            view.dns_counts.received,
            view.dns_counts.parsed,
            view.dns_counts.parse_errors,
            view.dns_events,
            view.dns_records,
            view.dns_mapped,
            view.dropped_dns,
            view.dns_error.as_deref().unwrap_or("—"),
        )
    } else {
        "Ожидание статистики DNS".to_owned()
    };
    ui.interact(rect, ui.id().with("dns_summary"), egui::Sense::hover())
        .on_hover_text(tooltip);
}

impl App {
    pub(super) fn status_bar(
        &mut self,
        ui: &mut egui::Ui,
        window: egui::Rect,
        snapshot: Option<&SnapshotView>,
    ) {
        let (state, color) = if self.stopping {
            ("Мониторинг завершается", GOLD)
        } else if self.running && snapshot.is_some_and(|view| !view.complete) {
            ("Данные неполны", GOLD)
        } else if self.running {
            ("Мониторинг запущен", GREEN)
        } else {
            ("Мониторинг остановлен", MUTED)
        };
        let y = window.bottom() - 29.0;
        let icon = egui::pos2(window.left() + 19.0, y);
        ui.painter()
            .circle_stroke(icon, 5.0, egui::Stroke::new(1.3_f32, color));
        if self.running && !self.stopping && color == GREEN {
            ui.painter().line_segment(
                [icon + egui::vec2(-2.5, 0.0), icon + egui::vec2(-0.5, 2.0)],
                egui::Stroke::new(1.2_f32, color),
            );
            ui.painter().line_segment(
                [icon + egui::vec2(-0.5, 2.0), icon + egui::vec2(3.0, -2.0)],
                egui::Stroke::new(1.2_f32, color),
            );
        }
        paint_text(
            ui,
            egui::pos2(window.left() + 34.0, y),
            egui::Align2::LEFT_CENTER,
            state,
            regular(14.0),
            TEXT,
        );
        paint_text(
            ui,
            egui::pos2(window.right() - 14.0, y),
            egui::Align2::RIGHT_CENTER,
            format!("v{}", env!("CARGO_PKG_VERSION").trim_end_matches("-dev")),
            regular(13.0),
            TEXT,
        );
        let telemetry = snapshot.map_or_else(|| "ETW: —\nNpcap: —\nDNS: —\nПотери: —".to_string(), |view| {
            format!("ETW: {}\nNpcap: {}\nDNS: {} событий, {} доменов\nПотери очередей ETW / Npcap: {} / {}\n{}\nВнутренние потери драйверов не измеряются",
                view.etw_events, view.total_packets, view.dns_events, view.dns_mapped, view.dropped_etw, view.dropped_packets,
                if view.complete { "Нет выявленных потерь" } else { "Данные неполны" })
        });
        let status_rect = box_rect(window.left() + 10.0, y - 16.0, 240.0, 32.0);
        if ui
            .interact(
                status_rect,
                ui.id().with("status_details"),
                egui::Sense::click(),
            )
            .on_hover_text(telemetry)
            .clicked()
        {
            self.flow_details = !self.flow_details;
        }
        if let Some(message) = self
            .error
            .as_deref()
            .or(self.load_error.as_deref())
            .or(self.copy_message.as_deref())
        {
            let message_rect = box_rect(
                window.left() + 252.0,
                y - 14.0,
                (window.width() - 390.0).max(50.0),
                28.0,
            );
            let clipped = ui.painter().with_clip_rect(message_rect);
            clipped.text(
                message_rect.left_center(),
                egui::Align2::LEFT_CENTER,
                short_text(message, 50),
                regular(12.0),
                if self.error.is_some() || self.load_error.is_some() {
                    RED_TEXT
                } else {
                    MUTED
                },
            );
            ui.interact(
                message_rect,
                ui.id().with("status_message"),
                egui::Sense::hover(),
            )
            .on_hover_text(message);
        }
    }
}
