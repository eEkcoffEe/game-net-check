use eframe::egui;

pub(super) const BG: egui::Color32 = egui::Color32::from_rgb(0x11, 0x18, 0x27);
pub(super) const PANEL: egui::Color32 = egui::Color32::from_rgb(0x1e, 0x29, 0x3b);
pub(super) const BORDER: egui::Color32 = egui::Color32::from_rgb(0x33, 0x41, 0x55);
pub(super) const DIVIDER: egui::Color32 = egui::Color32::from_rgb(0x24, 0x30, 0x42);
pub(super) const TEXT: egui::Color32 = egui::Color32::from_rgb(0xe2, 0xe8, 0xf0);
pub(super) const MUTED: egui::Color32 = egui::Color32::from_rgb(0x94, 0xa3, 0xb8);
pub(super) const BLUE: egui::Color32 = egui::Color32::from_rgb(0x25, 0x63, 0xeb);
pub(super) const RED: egui::Color32 = egui::Color32::from_rgb(0xdc, 0x26, 0x26);
pub(super) const RED_TEXT: egui::Color32 = egui::Color32::from_rgb(0xfb, 0x8b, 0x8b);
pub(super) const GREEN: egui::Color32 = egui::Color32::from_rgb(0x4a, 0xde, 0x80);
pub(super) const GOLD: egui::Color32 = egui::Color32::from_rgb(0xfb, 0xbf, 0x24);
pub(super) const GREEN_BG: egui::Color32 = egui::Color32::from_rgb(0x13, 0x35, 0x2d);
pub(super) const RED_BG: egui::Color32 = egui::Color32::from_rgb(0x42, 0x24, 0x30);
pub(super) const GOLD_BG: egui::Color32 = egui::Color32::from_rgb(0x40, 0x35, 0x20);

pub(super) fn regular(size: f32) -> egui::FontId {
    egui::FontId::proportional(size)
}

pub(super) fn bold(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Name("gnc-bold".into()))
}

pub(super) fn install_fonts(ctx: &egui::Context) {
    // Используем системные шрифты Windows, без включения сторонних файлов в проект.
    let fonts_dir = std::env::var_os("WINDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("Fonts");
    let mut fonts = egui::FontDefinitions::default();
    if let Ok(bytes) = std::fs::read(fonts_dir.join("segoeui.ttf")) {
        fonts.font_data.insert(
            "gnc-regular".to_string(),
            egui::FontData::from_owned(bytes).into(),
        );
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .insert(0, "gnc-regular".to_string());
    }
    let mut bold_fonts = fonts
        .families
        .get(&egui::FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    if let Ok(bytes) = std::fs::read(fonts_dir.join("segoeuib.ttf")) {
        fonts.font_data.insert(
            "gnc-bold-face".to_string(),
            egui::FontData::from_owned(bytes).into(),
        );
        bold_fonts.insert(0, "gnc-bold-face".to_string());
    }
    fonts
        .families
        .insert(egui::FontFamily::Name("gnc-bold".into()), bold_fonts);
    ctx.set_fonts(fonts);
}

/// Все API оформления соответствуют egui/epaint 0.31.
pub(super) fn install_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style
        .text_styles
        .insert(egui::TextStyle::Small, egui::FontId::proportional(12.0));
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(14.0));
    style
        .text_styles
        .insert(egui::TextStyle::Heading, egui::FontId::proportional(17.0));
    style
        .text_styles
        .insert(egui::TextStyle::Monospace, egui::FontId::monospace(13.0));
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);
    style.spacing.interact_size.y = 34.0;

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = PANEL;
    visuals.extreme_bg_color = BG;
    visuals.faint_bg_color = egui::Color32::from_rgb(0x18, 0x22, 0x32);
    visuals.hyperlink_color = BLUE;

    let normal = egui::Stroke::new(1.0_f32, BORDER);
    let fg = egui::Stroke::new(1.0_f32, TEXT);
    visuals.widgets.noninteractive.bg_fill = PANEL;
    visuals.widgets.noninteractive.weak_bg_fill = PANEL;
    visuals.widgets.noninteractive.bg_stroke = normal;
    visuals.widgets.noninteractive.fg_stroke = fg;
    visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(6);
    visuals.widgets.inactive.bg_fill = BG;
    visuals.widgets.inactive.weak_bg_fill = BG;
    visuals.widgets.inactive.bg_stroke = normal;
    visuals.widgets.inactive.fg_stroke = fg;
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(6);
    visuals.widgets.hovered.bg_fill = PANEL;
    visuals.widgets.hovered.weak_bg_fill = PANEL;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, MUTED);
    visuals.widgets.hovered.fg_stroke = fg;
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(6);
    visuals.widgets.active.bg_fill = PANEL;
    visuals.widgets.active.weak_bg_fill = PANEL;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, BLUE);
    visuals.widgets.active.fg_stroke = fg;
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(6);
    visuals.selection.bg_fill = egui::Color32::from_rgb(0x1d, 0x4e, 0xd8);
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, egui::Color32::WHITE);
    visuals.window_corner_radius = egui::CornerRadius::same(8);
    visuals.menu_corner_radius = egui::CornerRadius::same(6);
    style.visuals = visuals;
    ctx.set_style(style);
}
