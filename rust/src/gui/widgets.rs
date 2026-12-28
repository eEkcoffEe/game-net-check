use eframe::egui;

use super::theme::*;

pub(super) fn box_rect(x: f32, y: f32, width: f32, height: f32) -> egui::Rect {
    egui::Rect::from_min_size(
        egui::pos2(x, y),
        egui::vec2(width.max(0.0), height.max(0.0)),
    )
}

pub(super) fn paint_text(
    ui: &egui::Ui,
    pos: egui::Pos2,
    align: egui::Align2,
    value: impl ToString,
    font: egui::FontId,
    color: egui::Color32,
) {
    ui.painter().text(pos, align, value, font, color);
}

pub(super) fn region(ui: &mut egui::Ui, rect: egui::Rect, id: &'static str) -> egui::Ui {
    ui.new_child(
        egui::UiBuilder::new()
            .id_salt(id)
            .max_rect(rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    )
}

pub(super) fn draw_panel(
    ui: &egui::Ui,
    rect: egui::Rect,
    fill: egui::Color32,
    radius: u8,
    border: bool,
) {
    ui.painter()
        .rect_filled(rect, egui::CornerRadius::same(radius), fill);
    if border {
        ui.painter().rect_stroke(
            rect,
            egui::CornerRadius::same(radius),
            egui::Stroke::new(1.0_f32, BORDER),
            egui::StrokeKind::Inside,
        );
    }
}
#[derive(Clone, Copy)]
pub(super) enum ActionStyle {
    Primary,
    Danger,
    Outline,
    Quiet,
}

pub(super) fn action_button(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    id: &'static str,
    label: &str,
    enabled: bool,
    style: ActionStyle,
) -> egui::Response {
    let resp = ui.interact(
        rect,
        ui.id().with(id),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let hovered = enabled && resp.hovered();
    let (fill, stroke, fg) = match style {
        ActionStyle::Primary => (
            if enabled {
                if hovered {
                    egui::Color32::from_rgb(59, 130, 246)
                } else {
                    BLUE
                }
            } else {
                egui::Color32::from_rgb(34, 65, 122)
            },
            false,
            if enabled { egui::Color32::WHITE } else { MUTED },
        ),
        ActionStyle::Danger => (
            if enabled {
                if hovered {
                    egui::Color32::from_rgb(239, 68, 68)
                } else {
                    RED
                }
            } else {
                egui::Color32::from_rgb(101, 42, 48)
            },
            false,
            if enabled { egui::Color32::WHITE } else { MUTED },
        ),
        ActionStyle::Outline => (
            if hovered {
                egui::Color32::from_rgb(43, 58, 76)
            } else {
                PANEL
            },
            true,
            if enabled { TEXT } else { MUTED },
        ),
        ActionStyle::Quiet => (
            if hovered {
                PANEL
            } else {
                egui::Color32::TRANSPARENT
            },
            false,
            if enabled { MUTED } else { BORDER },
        ),
    };
    draw_panel(ui, rect, fill, 6, stroke);
    let primary = matches!(style, ActionStyle::Primary | ActionStyle::Danger);
    if primary {
        let font = bold(13.0);
        let galley = ui
            .painter()
            .layout_no_wrap(label.to_string(), font.clone(), fg);
        let left = rect.center().x - (galley.size().x + 14.0) / 2.0;
        let center = egui::pos2(left + 5.0, rect.center().y);
        let pen = egui::Stroke::new(1.0_f32, fg);
        match style {
            ActionStyle::Primary => {
                ui.painter().circle_stroke(center, 4.5, pen);
                ui.painter().line_segment(
                    [
                        center + egui::vec2(-1.0, -2.0),
                        center + egui::vec2(2.0, 0.0),
                    ],
                    pen,
                );
                ui.painter().line_segment(
                    [
                        center + egui::vec2(2.0, 0.0),
                        center + egui::vec2(-1.0, 2.0),
                    ],
                    pen,
                );
            }
            ActionStyle::Danger => {
                ui.painter().rect_stroke(
                    egui::Rect::from_center_size(center, egui::vec2(8.0, 8.0)),
                    egui::CornerRadius::same(2),
                    pen,
                    egui::StrokeKind::Inside,
                );
            }
            _ => {}
        }
        paint_text(
            ui,
            egui::pos2(left + 14.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            font,
            fg,
        );
    } else {
        paint_text(
            ui,
            rect.center(),
            egui::Align2::CENTER_CENTER,
            label,
            if matches!(style, ActionStyle::Quiet) {
                regular(16.0)
            } else {
                bold(12.0)
            },
            fg,
        );
    }
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

pub(super) fn short_text(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_string()
    } else {
        value
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect::<String>()
            + "…"
    }
}

pub(super) fn table_cell(row: egui::Rect, column: usize) -> egui::Rect {
    let edges = [0.0, 0.15, 0.35, 0.55, 0.75, 1.0];
    egui::Rect::from_min_max(
        egui::pos2(row.left() + row.width() * edges[column], row.top()),
        egui::pos2(row.left() + row.width() * edges[column + 1], row.bottom()),
    )
}

pub(super) fn table_text(
    ui: &egui::Ui,
    row: egui::Rect,
    column: usize,
    value: &str,
    color: egui::Color32,
    size: f32,
) {
    let cell = table_cell(row, column);
    ui.painter().with_clip_rect(cell).text(
        egui::pos2(cell.left() + 6.0, cell.center().y),
        egui::Align2::LEFT_CENTER,
        value,
        regular(size),
        color,
    );
}

pub(super) fn table_text_with_tooltip(
    ui: &mut egui::Ui,
    row: egui::Rect,
    column: usize,
    value: &str,
    tooltip: &str,
    color: egui::Color32,
    size: f32,
) {
    let cell = table_cell(row, column);
    ui.painter().with_clip_rect(cell).text(
        egui::pos2(cell.left() + 6.0, cell.center().y),
        egui::Align2::LEFT_CENTER,
        value,
        regular(size),
        color,
    );

    ui.interact(cell, ui.id().with(column), egui::Sense::hover())
        .on_hover_text(tooltip);
}

pub(super) fn row_divider(ui: &egui::Ui, row: egui::Rect) {
    ui.painter().line_segment(
        [row.left_bottom(), row.right_bottom()],
        egui::Stroke::new(0.7_f32, DIVIDER),
    );
}
