//! Native auxiliary viewports. No network or publication logic belongs here.
use eframe::egui;

use super::theme::{BG, BORDER, PANEL};

pub(super) const MAIN_TITLE: &str = "GameNetCheck 3.1";

use std::sync::{Arc, Mutex};

use super::App;

#[derive(Clone, Copy)]
enum DialogKind {
    Connections,
    Diagnostics,
    GitSettings,
    GitPreview,
}

impl DialogKind {
    fn title(self) -> &'static str {
        match self {
            Self::Connections => "Подробная статистика соединений",
            Self::Diagnostics => "Подробности диагностики",
            Self::GitSettings => "Настройки Git",
            Self::GitPreview => "Предпросмотр публикации в Git",
        }
    }

    fn sizes(self) -> ([f32; 2], [f32; 2]) {
        match self {
            Self::Connections => ([1120.0, 620.0], [640.0, 360.0]),
            Self::Diagnostics => ([1060.0, 520.0], [580.0, 300.0]),
            Self::GitSettings => ([570.0, 470.0], [480.0, 340.0]),
            Self::GitPreview => ([620.0, 620.0], [460.0, 380.0]),
        }
    }

    fn is_open(self, app: &App) -> bool {
        match self {
            Self::Connections => app.flow_details,
            Self::Diagnostics => app.candidate_details,
            Self::GitSettings => app.show_git_settings,
            Self::GitPreview => app.publish_preview.is_some(),
        }
    }

    fn visible(self, app: &App) -> bool {
        matches!(self, Self::GitPreview)
            || !(app.publish_preview.is_some() || app.network_lookup_in_progress)
    }

    fn close(self, app: &mut App) {
        match self {
            Self::Connections => app.flow_details = false,
            Self::Diagnostics => app.candidate_details = false,
            Self::GitSettings => app.show_git_settings = false,
            Self::GitPreview => app.cancel_publish(),
        }
    }

    /// True only when an action requires updating the parent window.
    fn render(self, app: &mut App, ui: &mut egui::Ui) -> bool {
        match self {
            Self::Connections => {
                app.flow_details_content(ui);
                false
            }
            Self::Diagnostics => {
                app.candidate_details_content(ui);
                false
            }
            Self::GitSettings => app.git_settings_content(ui),
            Self::GitPreview => app.publish_preview_content(ui),
        }
    }
}

/// Register native viewports without rendering them inside the main window's frame.
/// Weak references prevent viewport callbacks from keeping the application alive.
pub(super) fn show_auxiliary_windows(ctx: &egui::Context, state: &Arc<Mutex<App>>) {
    for kind in [
        DialogKind::Connections,
        DialogKind::Diagnostics,
        DialogKind::GitSettings,
        DialogKind::GitPreview,
    ] {
        let title = kind.title();
        let id = egui::ViewportId::from_hash_of(("gnc-dialog", title));
        let owner_key = egui::Id::new(("gnc-dialog-owner", title));
        let (open, visible) = {
            let app = state.lock().expect("GUI state poisoned");
            (kind.is_open(&app), kind.visible(&app))
        };
        if !open {
            ctx.data_mut(|d| d.remove::<bool>(owner_key));
            continue;
        }
        let (parent, monitor, existing, minimized) = ctx.input(|i| {
            (
                i.viewport().outer_rect,
                i.viewport().monitor_size,
                i.raw.viewports.contains_key(&id),
                i.viewport().minimized.unwrap_or(false),
            )
        });
        let visible = visible && !minimized;
        let (size, min_size) = kind.sizes();
        let mut size = egui::vec2(size[0], size[1]);
        if let Some(monitor) = monitor {
            size = size.min((monitor - egui::vec2(48.0, 100.0)).max(egui::vec2(240.0, 200.0)));
        }
        let minimum = egui::vec2(min_size[0], min_size[1]).min(size);
        let mut builder = egui::ViewportBuilder::default()
            .with_title(title)
            .with_decorations(true)
            .with_transparent(false)
            .with_resizable(true)
            .with_minimize_button(false)
            .with_taskbar(false)
            .with_visible(visible);
        if !existing {
            // Geometry and ownership are set only once per native window creation.
            ctx.data_mut(|d| d.remove::<bool>(owner_key));
            builder = builder.with_inner_size(size).with_min_inner_size(minimum);
            if let Some(parent) = parent {
                builder = builder.with_position(parent.center() - size * 0.5);
            }
        }
        // Refresh live details/settings after a root update, without synchronously
        // drawing them or making child-only drag events repaint the root.
        if visible && !matches!(kind, DialogKind::GitPreview) {
            ctx.request_repaint_of(id);
        }
        let weak = Arc::downgrade(state);
        ctx.show_viewport_deferred(id, builder, move |child, class| {
            let Some(state) = weak.upgrade() else {
                return;
            };
            if class != egui::ViewportClass::Embedded {
                if child.input(|i| i.viewport().close_requested()) {
                    let mut app = state.lock().expect("GUI state poisoned");
                    if kind.is_open(&app) {
                        kind.close(&mut app);
                    }
                    child.data_mut(|d| d.remove::<bool>(owner_key));
                    child.request_repaint_of(egui::ViewportId::ROOT);
                    return;
                }
                #[cfg(windows)]
                if !child.data(|d| d.get_temp::<bool>(owner_key).unwrap_or(false)) {
                    if win32::attach_owner(title) {
                        child.data_mut(|d| d.insert_temp(owner_key, true));
                    } else {
                        child.request_repaint_after(std::time::Duration::from_millis(150));
                    }
                }
            }
            if !visible {
                return;
            }
            let mut app = state.lock().expect("GUI state poisoned");
            if !kind.is_open(&app) || !kind.visible(&app) {
                return;
            }
            let mut root_changed = false;
            if class == egui::ViewportClass::Embedded {
                // The root update released the lock before registering this callback.
                let mut open = true;
                let available = (child.screen_rect().size() - egui::vec2(40.0, 70.0))
                    .max(egui::vec2(160.0, 120.0));
                egui::Window::new(title)
                    .open(&mut open)
                    .collapsible(false)
                    .default_size(size.min(available))
                    .max_size(available)
                    .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                    .show(child, |ui| root_changed = kind.render(&mut app, ui));
                if !open && kind.is_open(&app) {
                    kind.close(&mut app);
                    root_changed = true;
                }
            } else {
                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::new()
                            .fill(BG)
                            .inner_margin(egui::Margin::same(16)),
                    )
                    .show(child, |ui| root_changed = kind.render(&mut app, ui));
            }
            drop(app);
            // Do not request a main-window repaint merely because a child moved.
            if root_changed {
                child.request_repaint_of(egui::ViewportId::ROOT);
                child.request_repaint();
            }
        });
    }
}

/// Full-width card with consistent padding and border.
pub(super) fn card<R>(ui: &mut egui::Ui, content: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .corner_radius(8)
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            content(ui)
        })
        .inner
}

/// A single scrollable body with space reserved for a fixed footer.
pub(super) fn scroll_body(
    ui: &mut egui::Ui,
    id: &'static str,
    content: impl FnOnce(&mut egui::Ui),
) {
    let height = (ui.available_height() - 54.0).max(0.0);
    egui::ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false])
        .max_height(height)
        .show(ui, content);
    ui.add_space(4.0);
    ui.separator();
}

#[cfg(windows)]
mod win32 {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT};
    use windows_sys::Win32::Graphics::Dwm::{
        DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
        DwmSetWindowAttribute,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GW_OWNER, GWLP_HWNDPARENT, GetWindow, GetWindowRect, GetWindowTextW,
        GetWindowThreadProcessId, SWP_NOACTIVATE, SWP_NOZORDER, SetWindowLongPtrW, SetWindowPos,
    };

    struct Search<'a> {
        title: &'a [u16],
        owner_title: &'a [u16],
        pid: u32,
        window: HWND,
        owner: HWND,
    }

    unsafe extern "system" fn find_window(hwnd: HWND, param: LPARAM) -> i32 {
        // SAFETY: EnumWindows runs synchronously; param points to the live Search.
        let search = unsafe { &mut *(param as *mut Search<'_>) };
        let mut pid = 0;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if pid != search.pid {
            return 1;
        }
        let mut text = [0u16; 256];
        let len = unsafe { GetWindowTextW(hwnd, text.as_mut_ptr(), text.len() as i32) };
        if len <= 0 {
            return 1;
        }
        let text = &text[..len as usize];
        if text == search.title {
            search.window = hwnd;
        } else if text == search.owner_title {
            search.owner = hwnd;
        }
        1
    }

    /// Keep the initial window inside the owner's monitor work area (including DPI
    /// scaling and negative coordinates on secondary monitors). Never run on resize.
    fn center_on_owner(window: HWND, owner: HWND) {
        let mut parent = RECT::default();
        let mut child = RECT::default();
        let mut monitor = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        // SAFETY: handles were obtained by synchronous top-level window enumeration;
        // all output pointers reference live, correctly sized structures.
        unsafe {
            let display = MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST);
            if display.is_null()
                || GetMonitorInfoW(display, &mut monitor) == 0
                || GetWindowRect(owner, &mut parent) == 0
                || GetWindowRect(window, &mut child) == 0
            {
                return;
            }
            let work = monitor.rcWork;
            let w = (child.right - child.left).min(work.right - work.left);
            let h = (child.bottom - child.top).min(work.bottom - work.top);
            if w <= 0 || h <= 0 {
                return;
            }
            let x = (parent.left + (parent.right - parent.left - w) / 2)
                .clamp(work.left, work.right - w);
            let y = (parent.top + (parent.bottom - parent.top - h) / 2)
                .clamp(work.top, work.bottom - h);
            SetWindowPos(
                window,
                std::ptr::null_mut(),
                x,
                y,
                w,
                h,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }

    /// Keep the native Windows title bar and resize/drag behavior, but use the
    /// same palette as the root window. Called once when the owner is attached.
    fn apply_native_theme(window: HWND) {
        use super::super::theme::{BG, BORDER, TEXT};

        let dark: i32 = 1;
        // SAFETY: window is a native top-level HWND from this process, and the
        // attribute buffers contain the appropriate 32-bit Windows values.
        unsafe {
            let _ = DwmSetWindowAttribute(
                window,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                (&dark as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );
            // Explicit caption colors are supported on Windows 11. Older
            // Windows can reject them; leave the standard native frame intact.
            for (attribute, color) in [
                (DWMWA_CAPTION_COLOR, BG),
                (DWMWA_BORDER_COLOR, BORDER),
                (DWMWA_TEXT_COLOR, TEXT),
            ] {
                let rgb: u32 = u32::from(color.r())
                    | (u32::from(color.g()) << 8)
                    | (u32::from(color.b()) << 16);
                let _ = DwmSetWindowAttribute(
                    window,
                    attribute as u32,
                    (&rgb as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                );
            }
        }
    }

    pub(super) fn attach_owner(title: &str) -> bool {
        let title: Vec<u16> = title.encode_utf16().collect();
        let owner_title: Vec<u16> = super::MAIN_TITLE.encode_utf16().collect();
        let mut search = Search {
            title: &title,
            owner_title: &owner_title,
            pid: std::process::id(),
            window: std::ptr::null_mut(),
            owner: std::ptr::null_mut(),
        };
        // SAFETY: only top-level windows with matching titles in this process are used.
        // GWLP_HWNDPARENT sets the OWNER of a top-level window, not a child relationship.
        unsafe {
            EnumWindows(Some(find_window), &mut search as *mut Search<'_> as LPARAM);
            if search.window.is_null() || search.owner.is_null() || search.window == search.owner {
                return false;
            }
            if GetWindow(search.window, GW_OWNER) != search.owner {
                SetWindowLongPtrW(search.window, GWLP_HWNDPARENT, search.owner as isize);
                if GetWindow(search.window, GW_OWNER) == search.owner {
                    center_on_owner(search.window, search.owner);
                }
            }
            let attached = GetWindow(search.window, GW_OWNER) == search.owner;
            if attached {
                apply_native_theme(search.window);
            }
            attached
        }
    }
}
