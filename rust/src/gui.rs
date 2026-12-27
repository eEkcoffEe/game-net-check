use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use eframe::egui;

use crate::flow_stats::FlowStats;
use crate::git_repository::{GitSyncState, SyncStatus, sync_repository};
use crate::interfaces;
use crate::live_monitor::{LiveMonitorSnapshot, run_live_monitor};
use crate::network::{FlowKey, Protocol};
use crate::processes;
use crate::settings::{GitSettings, check_git_connection, load_settings, save_settings};
use crate::tcp_diagnostics::TcpCandidate;
use crate::udp_diagnostics::{UdpCandidate, UdpSeverity};

const REPAINT_INTERVAL: Duration = Duration::from_secs(1);
const EXPORT_FILE_NAME: &str = "podkop_ips.txt";
const BG: egui::Color32 = egui::Color32::from_rgb(0x11, 0x18, 0x27);
const PANEL: egui::Color32 = egui::Color32::from_rgb(0x1e, 0x29, 0x3b);
const BORDER: egui::Color32 = egui::Color32::from_rgb(0x33, 0x41, 0x55);
const DIVIDER: egui::Color32 = egui::Color32::from_rgb(0x24, 0x30, 0x42);
const TEXT: egui::Color32 = egui::Color32::from_rgb(0xe2, 0xe8, 0xf0);
const MUTED: egui::Color32 = egui::Color32::from_rgb(0x94, 0xa3, 0xb8);
const BLUE: egui::Color32 = egui::Color32::from_rgb(0x25, 0x63, 0xeb);
const RED: egui::Color32 = egui::Color32::from_rgb(0xdc, 0x26, 0x26);
const RED_TEXT: egui::Color32 = egui::Color32::from_rgb(0xfb, 0x8b, 0x8b);
const GREEN: egui::Color32 = egui::Color32::from_rgb(0x4a, 0xde, 0x80);
const GOLD: egui::Color32 = egui::Color32::from_rgb(0xfb, 0xbf, 0x24);
const GREEN_BG: egui::Color32 = egui::Color32::from_rgb(0x13, 0x35, 0x2d);
const RED_BG: egui::Color32 = egui::Color32::from_rgb(0x42, 0x24, 0x30);
const GOLD_BG: egui::Color32 = egui::Color32::from_rgb(0x40, 0x35, 0x20);
const ROW_HEIGHT: f32 = 38.0;
const SEARCH_RESET_MS: u128 = 1000;

/// Состояние поиска по буквам в выпадающем списке процессов.
struct ProcessSearch {
    last_key: Option<char>,
    match_index: usize,
    last_press: std::time::Instant,
}

/// Состояние сортировки таблицы соединений.
#[derive(Clone, Copy, PartialEq)]
enum SortColumn {
    Protocol,
    RemoteIp,
    Port,
    Status,
}

#[derive(Clone, Copy)]
struct SortState {
    column: SortColumn,
    ascending: bool,
}

impl Default for SortState {
    fn default() -> Self {
        Self {
            column: SortColumn::Protocol,
            ascending: true,
        }
    }
}

/// Статус потока для сортировки.
#[derive(Clone, Copy, PartialEq)]
enum FlowStatus {
    Incomplete,
    Problem,
    Warning,
    Ok,
}

impl Default for ProcessSearch {
    fn default() -> Self {
        Self {
            last_key: None,
            match_index: 0,
            last_press: std::time::Instant::now(),
        }
    }
}

impl ProcessSearch {
    fn reset(&mut self) {
        self.last_key = None;
        self.match_index = 0;
    }

    /// Возвращает индекс совпадения или None, если совпадений нет.
    fn find_match(&mut self, key: char, names: &[String]) -> Option<usize> {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_press);

        // Если прошло больше секунды, сбрасываем поиск
        if elapsed.as_millis() > SEARCH_RESET_MS {
            self.reset();
        }
        self.last_press = now;

        let key_lower = key.to_ascii_lowercase();

        // Если нажата та же клавиша, переходим к следующему совпадению
        if self.last_key == Some(key) {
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
            self.last_key = Some(key);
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

/// Нативное окно; сетевое ядро и CLI от этого модуля не зависят.
pub fn run() -> Result<(), String> {
    // Загружаем иконку из встроенных ресурсов
    let icon_bytes = include_bytes!("../assets/icon.ico");
    let icon_img = image::load_from_memory(icon_bytes)
        .map_err(|e| format!("Failed to load icon: {e}"))?
        .to_rgba8();
    let icon_size = [icon_img.width() as usize, icon_img.height() as usize];
    let icon_pixels = egui::ColorImage::from_rgba_unmultiplied(icon_size, icon_img.as_raw());

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([768.0, 680.0])
            .with_min_inner_size([710.0, 620.0])
            .with_decorations(false)
            .with_transparent(true)
            .with_title("GameNetCheck 3.0")
            .with_icon(egui::IconData {
                rgba: icon_img.as_raw().clone(),
                width: icon_img.width(),
                height: icon_img.height(),
            }),
        ..Default::default()
    };
    eframe::run_native(
        "GameNetCheck 3.0",
        options,
        Box::new(move |cc| {
            install_fonts(&cc.egui_ctx);
            install_theme(&cc.egui_ctx);
            let mut app = App::new();
            // Загружаем текстуру иконки один раз
            app.icon_texture = Some(cc.egui_ctx.load_texture(
                "app_icon",
                icon_pixels.clone(),
                egui::TextureOptions::default(),
            ));
            Ok(Box::new(app))
        }),
    )
    .map_err(|error| error.to_string())
}

/// Все API оформления соответствуют egui/epaint 0.31.
fn install_theme(ctx: &egui::Context) {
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

/// GUI хранит один актуальный снимок, а не историю кадров.
#[derive(Clone)]
struct SnapshotView {
    flows: Vec<FlowStats>,
    target_pids: Vec<u32>,
    tcp_candidates: Vec<TcpCandidate>,
    udp_candidates: Vec<UdpCandidate>,
    total_packets: u64,
    etw_events: u64,
    target_inbound_packets: u64,
    target_outbound_packets: u64,
    dropped_etw: u64,
    dropped_packets: u64,
    complete: bool,
}

impl SnapshotView {
    fn from_snapshot(snapshot: &LiveMonitorSnapshot) -> Self {
        let mut view = Self {
            flows: snapshot.flows.clone(),
            target_pids: snapshot.target_pids.clone(),
            tcp_candidates: snapshot.tcp_candidates.clone(),
            udp_candidates: snapshot.udp_candidates.clone(),
            total_packets: snapshot.total_packets,
            etw_events: snapshot.etw_events,
            target_inbound_packets: snapshot.target_inbound_packets,
            target_outbound_packets: snapshot.target_outbound_packets,
            dropped_etw: snapshot.dropped_etw,
            dropped_packets: snapshot.dropped_packets,
            complete: snapshot.complete,
        };
        view.prepare();
        view
    }

    fn prepare(&mut self) {
        self.flows.sort_by_key(|flow| {
            std::cmp::Reverse(flow.outbound_packets.saturating_add(flow.inbound_packets))
        });
        if !self.complete {
            self.tcp_candidates.clear();
            self.udp_candidates.clear();
        }
    }

    fn candidate_count(&self) -> usize {
        if self.complete {
            self.tcp_candidates.len() + self.udp_candidates.len()
        } else {
            0
        }
    }
}

type SnapshotSlot = Arc<Mutex<Option<Arc<SnapshotView>>>>;

fn invalidate_snapshot(slot: &SnapshotSlot) {
    if let Ok(mut guard) = slot.lock()
        && let Some(snapshot) = guard.as_mut()
    {
        let snapshot = Arc::make_mut(snapshot);
        snapshot.complete = false;
        snapshot.tcp_candidates.clear();
        snapshot.udp_candidates.clear();
    }
}

struct App {
    processes: Vec<String>,
    interface_options: Vec<(String, Ipv4Addr)>,
    process_index: Option<usize>,
    interface_index: Option<usize>,
    process_search: ProcessSearch,
    sort_state: SortState,
    running: bool,
    stopping: bool,
    stop: Option<Arc<AtomicBool>>,
    worker: Option<JoinHandle<()>>,
    snapshot: SnapshotSlot,
    worker_error: Arc<Mutex<Option<String>>>,
    error: Option<String>,
    load_error: Option<String>,
    copy_message: Option<String>,
    pending_export: Option<Vec<String>>,
    flow_details: bool,
    candidate_details: bool,
    show_udp_details: bool,
    show_git_settings: bool,
    git_settings: GitSettings,
    git_settings_loaded: bool,
    git_check_message: Option<(String, bool)>, // (message, is_success)
    git_checking: bool,
    git_sync_state: GitSyncState,
    git_syncing: bool,
    icon_texture: Option<egui::TextureHandle>,
}

impl App {
    fn new() -> Self {
        let mut app = Self {
            processes: Vec::new(),
            interface_options: Vec::new(),
            process_index: None,
            interface_index: None,
            process_search: ProcessSearch::default(),
            sort_state: SortState::default(),
            running: false,
            stopping: false,
            stop: None,
            worker: None,
            snapshot: Arc::new(Mutex::new(None)),
            worker_error: Arc::new(Mutex::new(None)),
            error: None,
            load_error: None,
            copy_message: None,
            pending_export: None,
            flow_details: false,
            candidate_details: false,
            show_udp_details: false,
            show_git_settings: false,
            git_settings: GitSettings::default(),
            git_settings_loaded: false,
            git_check_message: None,
            git_checking: false,
            git_sync_state: GitSyncState::new(),
            git_syncing: false,
            icon_texture: None,
        };
        app.refresh_lists();
        // Загружаем настройки при запуске
        match load_settings() {
            Ok(settings) => {
                app.git_settings = settings;
                app.git_settings_loaded = true;
            }
            Err(error) => {
                app.git_check_message = Some((error, false));
            }
        }
        app
    }

    fn current_snapshot(&self) -> Option<Arc<SnapshotView>> {
        self.snapshot.lock().ok().and_then(|slot| slot.clone())
    }

    /// Выбор EXE, а не отдельного PID: мониторинг отслеживает все PID этого имени.
    fn refresh_lists(&mut self) {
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

    fn start_monitor(&mut self, ctx: &egui::Context) {
        if self.running || self.stopping || self.worker.is_some() {
            return;
        }
        let Some(local_ip) = self
            .interface_index
            .and_then(|i| self.interface_options.get(i))
            .map(|(_, ip)| *ip)
        else {
            self.error = Some("Выберите локальный IPv4".to_string());
            return;
        };
        let Some(exe) = self
            .process_index
            .and_then(|i| self.processes.get(i))
            .cloned()
        else {
            self.error = Some("Выберите процесс".to_string());
            return;
        };
        self.error = None;
        self.copy_message = None;
        self.pending_export = None;
        if let Ok(mut slot) = self.snapshot.lock() {
            *slot = None;
        }
        if let Ok(mut slot) = self.worker_error.lock() {
            *slot = None;
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_for_thread = Arc::clone(&stop);
        let snapshot_slot = Arc::clone(&self.snapshot);
        let final_slot = Arc::clone(&self.snapshot);
        let worker_error = Arc::clone(&self.worker_error);
        let repaint = ctx.clone();
        let repaint_callback = repaint.clone();

        let on_stats = move |snapshot: &LiveMonitorSnapshot| {
            let view = Arc::new(SnapshotView::from_snapshot(snapshot));
            if let Ok(mut slot) = snapshot_slot.lock() {
                *slot = Some(view);
            }
            repaint_callback.request_repaint();
        };

        let spawn = std::thread::Builder::new()
            .name("gnc-monitor".to_string())
            .spawn(move || {
                let result =
                    run_live_monitor(local_ip, &exe, None, Some(stop_for_thread), Some(&on_stats));
                let mut messages = Vec::new();
                match result {
                    Ok(result) => {
                        let complete = result.snapshot.monitor.complete
                            && result.dropped_etw == 0
                            && result.dropped_packets == 0
                            && result.etw_error.is_none()
                            && result.capture_error.is_none();
                        if let Some(error) = result.etw_error {
                            messages.push(error);
                        }
                        if let Some(error) = result.capture_error {
                            messages.push(error);
                        }
                        if result.dropped_etw > 0 || result.dropped_packets > 0 {
                            messages.push(format!(
                                "Потери очереди: ETW {}, Npcap {}",
                                result.dropped_etw, result.dropped_packets
                            ));
                        }
                        // Итоговые данные включают обработанный при остановке остаток очереди.
                        // PID доступны в последнем ежесекундном снимке, не выдумываем их.
                        if let Ok(mut slot) = final_slot.lock() {
                            let target_pids = slot
                                .as_ref()
                                .map(|view| view.target_pids.clone())
                                .unwrap_or_default();
                            let monitor = result.snapshot.monitor;
                            let mut view = SnapshotView {
                                flows: monitor.flows,
                                target_pids,
                                tcp_candidates: monitor.tcp_candidates,
                                udp_candidates: monitor.udp_candidates,
                                total_packets: monitor.total_packets,
                                etw_events: monitor.etw_events,
                                target_inbound_packets: monitor.target_inbound_packets,
                                target_outbound_packets: monitor.target_outbound_packets,
                                dropped_etw: result.dropped_etw,
                                dropped_packets: result.dropped_packets,
                                complete,
                            };
                            view.prepare();
                            *slot = Some(Arc::new(view));
                        }
                    }
                    Err(error) => {
                        invalidate_snapshot(&final_slot);
                        messages.push(error);
                    }
                }
                if !messages.is_empty()
                    && let Ok(mut slot) = worker_error.lock()
                {
                    *slot = Some(messages.join("; "));
                }
                repaint.request_repaint();
            });

        match spawn {
            Ok(worker) => {
                self.stop = Some(stop);
                self.worker = Some(worker);
                self.running = true;
                self.stopping = false;
            }
            Err(error) => self.error = Some(format!("Не удалось запустить мониторинг: {error}")),
        }
    }

    fn stop_monitor(&mut self) {
        if let Some(stop) = &self.stop {
            stop.store(true, Ordering::Relaxed);
            self.stopping = true;
        }
    }

    fn poll_worker(&mut self, ctx: &egui::Context) {
        if self
            .worker
            .as_ref()
            .is_some_and(|handle| handle.is_finished())
        {
            let panicked = self
                .worker
                .take()
                .is_some_and(|handle| handle.join().is_err());
            if panicked && let Some(stop) = &self.stop {
                stop.store(true, Ordering::Relaxed);
            }
            self.running = false;
            self.stopping = false;
            self.stop = None;
            if let Ok(mut slot) = self.worker_error.lock()
                && let Some(error) = slot.take()
            {
                self.error = Some(error);
            }
            if panicked {
                invalidate_snapshot(&self.snapshot);
                self.error = Some("Рабочий поток мониторинга аварийно завершился".to_string());
            }
        }
        if self.running || self.stopping {
            ctx.request_repaint_after(REPAINT_INTERVAL);
        }
    }

    fn candidate_ips(snapshot: Option<&SnapshotView>) -> Vec<String> {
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
                    .map(|candidate| candidate.flow_key.remote_ip),
            )
            .collect();
        ips.into_iter().map(|ip| format!("{ip}/32")).collect()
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

    fn controls(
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
                    // Обработка клавиатуры внутри show_ui - выполняется только когда список открыт
                    let events: Vec<egui::Event> = ui.ctx().input(|i| i.events.clone());
                    let mut text_handled = false;
                    for event in events {
                        match event {
                            egui::Event::Text(text) => {
                                let ch = text.chars().next().filter(|c| c.is_alphabetic());
                                if let Some(match_idx) = ch.and_then(|ch| {
                                    self.process_search.find_match(ch, &self.processes)
                                }) {
                                    self.process_index = Some(match_idx);
                                    text_handled = true;
                                }
                            }
                            egui::Event::Key {
                                key, pressed: true, ..
                            } => {
                                // Обрабатываем буквы A-Z через Key, если Text не обработал
                                if let Some(match_idx) =
                                    key_to_char(key).filter(|_| !text_handled).and_then(|ch| {
                                        self.process_search.find_match(ch, &self.processes)
                                    })
                                {
                                    self.process_index = Some(match_idx);
                                }
                                match key {
                                    egui::Key::Enter => {
                                        // Enter подтверждает текущий выбор - список закроется автоматически
                                    }
                                    egui::Key::Escape => {
                                        // Escape закрывает список - egui обработает автоматически
                                        self.process_search.reset();
                                    }
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                    }

                    egui::ScrollArea::vertical()
                        .id_salt("process_combo_scroll")
                        .max_height(280.0)
                        .show(ui, |ui| {
                            for (i, name) in self.processes.iter().enumerate() {
                                let response = ui
                                    .selectable_label(self.process_index == Some(i), name.as_str());
                                if self.process_index == Some(i) {
                                    response.scroll_to_me(Some(egui::Align::Center));
                                }
                                if response.clicked() {
                                    self.process_index = Some(i);
                                    ui.close_menu();
                                }
                            }
                        });
                });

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
            box_rect(right - 49.0, y + 158.0, 49.0, 20.0),
            "Npcap",
            running && complete,
            snapshot.map(|view| view.total_packets),
        );
        source_badge(
            ui,
            box_rect(right - 95.0, y + 158.0, 38.0, 20.0),
            "ETW",
            running && complete,
            snapshot.map(|view| view.etw_events),
        );
    }

    fn connections_panel(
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

    fn candidates_panel(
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
                        let (display_ip, color) = if in_git {
                            (format!("{ip} [Уже в Git]"), GREEN)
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
    }

    fn status_bar(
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
        let telemetry = snapshot.map_or_else(|| "ETW: —\nNpcap: —\nПотери: —".to_string(), |view| {
            format!("ETW: {}\nNpcap: {}\nПотери очередей ETW / Npcap: {} / {}\n{}\nВнутренние потери драйверов не измеряются",
                view.etw_events, view.total_packets, view.dropped_etw, view.dropped_packets,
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

    fn detail_windows(&mut self, ctx: &egui::Context, snapshot: Option<&SnapshotView>) {
        if self.flow_details {
            egui::Window::new("Подробная статистика соединений")
                .open(&mut self.flow_details)
                .default_width(686.0)
                .default_height(420.0)
                .show(ctx, |ui| {
                    if let Some(view) = snapshot {
                        let pids: Vec<String> =
                            view.target_pids.iter().map(|pid| pid.to_string()).collect();
                        ui.label(format!(
                            "Целевые PID (последний снимок): {}",
                            if pids.is_empty() {
                                "—".to_string()
                            } else {
                                pids.join(", ")
                            }
                        ));
                        ui.label(format!(
                            "Пакеты целевого процесса: исходящих {}, входящих {}",
                            view.target_outbound_packets, view.target_inbound_packets
                        ));
                        ui.label(format!(
                            "ETW: {} · Npcap: {} · Потери очередей: {} / {}",
                            view.etw_events,
                            view.total_packets,
                            view.dropped_etw,
                            view.dropped_packets
                        ));
                        ui.weak("Потери во внутренних буферах драйверов не измеряются");
                    }
                    if snapshot.is_some_and(|view| !view.complete) {
                        ui.colored_label(GOLD, "Диагностические статусы скрыты: неполные данные");
                    }
                    let flows = snapshot
                        .map(|view| view.flows.as_slice())
                        .unwrap_or_default();
                    let tcp = snapshot
                        .filter(|view| view.complete)
                        .map(|view| view.tcp_candidates.as_slice())
                        .unwrap_or_default();
                    let udp = snapshot
                        .filter(|view| view.complete)
                        .map(|view| view.udp_candidates.as_slice())
                        .unwrap_or_default();
                    egui::ScrollArea::both()
                        .id_salt("flow_details_scroll")
                        .max_height(380.0)
                        .show(ui, |ui| {
                            flows_table(ui, flows, tcp, udp);
                            if flows.is_empty() {
                                ui.weak("Нет данных");
                            }
                        });
                });
        }
        if self.candidate_details {
            let tcp = snapshot
                .filter(|view| view.complete)
                .map(|view| view.tcp_candidates.as_slice())
                .unwrap_or_default();
            let udp = snapshot
                .filter(|view| view.complete)
                .map(|view| view.udp_candidates.as_slice())
                .unwrap_or_default();
            let show_udp = &mut self.show_udp_details;
            egui::Window::new("Подробности диагностики")
                .open(&mut self.candidate_details)
                .default_width(686.0)
                .default_height(320.0)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.selectable_value(show_udp, false, format!("TCP ({})", tcp.len()));
                        ui.selectable_value(show_udp, true, format!("UDP ({})", udp.len()));
                    });
                    if snapshot.is_some_and(|view| !view.complete) {
                        ui.colored_label(GOLD, "Кандидаты скрыты: неполные данные");
                    }
                    if *show_udp {
                        egui::ScrollArea::both()
                            .id_salt("udp_details_scroll")
                            .max_height(260.0)
                            .show(ui, |ui| {
                                udp_candidates_table(ui, udp);
                                if udp.is_empty() {
                                    ui.weak("Нет кандидатов UDP");
                                }
                            });
                    } else {
                        egui::ScrollArea::both()
                            .id_salt("tcp_details_scroll")
                            .max_height(260.0)
                            .show(ui, |ui| {
                                tcp_candidates_table(ui, tcp);
                                if tcp.is_empty() {
                                    ui.weak("Нет кандидатов TCP");
                                }
                            });
                    }
                });
        }
    }

    fn export_dialog(&mut self, ctx: &egui::Context) {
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

    fn git_settings_window(&mut self, ctx: &egui::Context) {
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

impl eframe::App for App {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker(ctx);
        let snapshot = self.current_snapshot();
        let view = snapshot.as_deref();
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(egui::Color32::TRANSPARENT)
                    .inner_margin(egui::Margin::same(0)),
            )
            .show(ctx, |ui| {
                let window = ui.max_rect();
                let maximized = ctx.input(|input| input.viewport().maximized.unwrap_or(false));
                draw_panel(ui, window, BG, if maximized { 0 } else { 12 }, true);
                title_bar(
                    ui,
                    ctx,
                    window,
                    self.icon_texture.as_ref(),
                    &mut self.show_git_settings,
                );
                self.controls(ui, ctx, window, view);
                stats_cards(ui, window, view);
                // Эталон 768 × 680. При увеличении окна растёт только таблица.
                let table_top = window.top() + 272.0;
                let candidate_top = window.bottom() - 196.0;
                let width = window.width() - 24.0;
                let table = box_rect(
                    window.left() + 12.0,
                    table_top,
                    width,
                    candidate_top - table_top - 8.0,
                );
                let candidates = box_rect(window.left() + 12.0, candidate_top, width, 148.0);
                self.connections_panel(ui, view, table);
                self.candidates_panel(ui, ctx, view, candidates);
                self.status_bar(ui, window, view);
                resize_handles(ui, ctx, window);
            });
        self.detail_windows(ctx, view);
        self.export_dialog(ctx);
        self.git_settings_window(ctx);
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // save() может вызываться при автосохранении; завершение только при уничтожении окна.
        if let Some(stop) = &self.stop {
            stop.store(true, Ordering::Relaxed);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn short_text(value: &str, max_chars: usize) -> String {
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

fn regular(size: f32) -> egui::FontId {
    egui::FontId::proportional(size)
}

fn bold(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Name("gnc-bold".into()))
}

fn install_fonts(ctx: &egui::Context) {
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

fn box_rect(x: f32, y: f32, width: f32, height: f32) -> egui::Rect {
    egui::Rect::from_min_size(
        egui::pos2(x, y),
        egui::vec2(width.max(0.0), height.max(0.0)),
    )
}

fn paint_text(
    ui: &egui::Ui,
    pos: egui::Pos2,
    align: egui::Align2,
    value: impl ToString,
    font: egui::FontId,
    color: egui::Color32,
) {
    ui.painter().text(pos, align, value, font, color);
}

fn region(ui: &mut egui::Ui, rect: egui::Rect, id: &'static str) -> egui::Ui {
    ui.new_child(
        egui::UiBuilder::new()
            .id_salt(id)
            .max_rect(rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    )
}

fn draw_panel(ui: &egui::Ui, rect: egui::Rect, fill: egui::Color32, radius: u8, border: bool) {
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
enum ActionStyle {
    Primary,
    Danger,
    Outline,
    Quiet,
}

fn action_button(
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

fn title_bar(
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

fn resize_handles(ui: &mut egui::Ui, ctx: &egui::Context, window: egui::Rect) {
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

fn source_badge(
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

fn stats_cards(ui: &egui::Ui, window: egui::Rect, snapshot: Option<&SnapshotView>) {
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
            egui::pos2(rect.left() + 8.0, rect.top() + 17.0),
            egui::Align2::LEFT_CENTER,
            title,
            regular(14.0),
            MUTED,
        );
        paint_text(
            ui,
            egui::pos2(rect.left() + 8.0, rect.top() + 49.0),
            egui::Align2::LEFT_CENTER,
            value.to_string(),
            bold(20.0),
            color,
        );
    }
}

// Компактные строки имеют общие границы колонок, фиксированные заголовки
// и виртуализированную прокрутку. Полные счётчики доступны в окне «Подробно».
fn compact_flows_table(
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
                }
            } else {
                FlowStatus::Ok
            }
        })
        .collect();

    // Создаём индексированный вектор для сортировки
    let mut indexed_flows: Vec<(usize, &FlowStats, FlowStatus)> = flows
        .iter()
        .enumerate()
        .zip(flow_statuses.iter().copied())
        .map(|((idx, flow), status)| (idx, flow, status))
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
    let headers = ["Протокол", "Удалённый IP", "Порт", "Статус"];
    let columns = [
        SortColumn::Protocol,
        SortColumn::RemoteIp,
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
            for (_, flow, status) in &indexed_flows[range] {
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
                table_text(ui, row, 2, &flow.flow_key.remote_port.to_string(), TEXT, 13.0);
                let cell = table_cell(row, 3);
                let badge_width = (status_text.chars().count() as f32 * 7.4 + 15.0).min((cell.width() - 8.0).max(1.0));
                let badge = egui::Rect::from_min_size(egui::pos2(cell.left() + 5.0, cell.center().y - 10.0), egui::vec2(badge_width, 20.0));
                ui.painter().rect_filled(badge, egui::CornerRadius::same(9), badge_bg);
                ui.painter().with_clip_rect(badge).text(badge.center(), egui::Align2::CENTER_CENTER, status_text, bold(12.0), status_color);
                row_divider(ui, row);
                response.on_hover_text(format!("PID: {}\nЛокальный порт: {}\nИсходящие: {} пакетов, {} байт\nВходящие: {} пакетов, {} байт\nОтсутствие аномалии не гарантирует исправность соединения.", flow.pid, flow.flow_key.local_port, flow.outbound_packets, flow.outbound_bytes, flow.inbound_packets, flow.inbound_bytes));
            }
        });
}

fn table_cell(row: egui::Rect, column: usize) -> egui::Rect {
    let edges = [0.0, 0.227, 0.542, 0.728, 1.0];
    egui::Rect::from_min_max(
        egui::pos2(row.left() + row.width() * edges[column], row.top()),
        egui::pos2(row.left() + row.width() * edges[column + 1], row.bottom()),
    )
}

fn table_text(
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

fn row_divider(ui: &egui::Ui, row: egui::Rect) {
    ui.painter().line_segment(
        [row.left_bottom(), row.right_bottom()],
        egui::Stroke::new(0.7_f32, DIVIDER),
    );
}

/// Таблица соединений: сортировка по суммарному числу пакетов по убыванию,
/// диагностический статус потока подсвечивается по кандидатам
fn flows_table(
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
                }
            } else {
                ui.colored_label(MUTED, "—");
            }
            ui.end_row();
        }
    });
}

/// Таблица TCP-кандидатов: попытки соединения без ответа
fn tcp_candidates_table(ui: &mut egui::Ui, candidates: &[TcpCandidate]) {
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
fn udp_candidates_table(ui: &mut egui::Ui, candidates: &[UdpCandidate]) {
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
                }
                ui.end_row();
            }
        });
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_search_first_match() {
        let mut search = ProcessSearch::default();
        let names = vec![
            "chrome.exe".to_string(),
            "firefox.exe".to_string(),
            "code.exe".to_string(),
            "chrome.exe".to_string(),
        ];

        // Первое нажатие 'c' должно найти chrome.exe
        let result = search.find_match('c', &names);
        assert_eq!(result, Some(0));
    }

    #[test]
    fn test_process_search_next_match() {
        let mut search = ProcessSearch::default();
        let names = vec![
            "chrome.exe".to_string(),
            "firefox.exe".to_string(),
            "notepad.exe".to_string(),
            "chrome.exe".to_string(),
        ];

        // Первое нажатие 'c'
        let result1 = search.find_match('c', &names);
        assert_eq!(result1, Some(0));

        // Второе нажатие 'c' должно найти chrome.exe
        let result2 = search.find_match('c', &names);
        assert_eq!(result2, Some(3));
    }

    #[test]
    fn test_process_search_case_insensitive() {
        let mut search = ProcessSearch::default();
        let names = vec!["Chrome.exe".to_string(), "firefox.exe".to_string()];

        // Нажатие 'c' должно найти Chrome.exe (регистр не важен)
        let result = search.find_match('c', &names);
        assert_eq!(result, Some(0));
    }

    #[test]
    fn test_process_search_no_match() {
        let mut search = ProcessSearch::default();
        let names = vec!["chrome.exe".to_string(), "firefox.exe".to_string()];

        // Нажатие 'z' не должно найти совпадений
        let result = search.find_match('z', &names);
        assert_eq!(result, None);
    }

    #[test]
    fn test_process_search_reset() {
        let mut search = ProcessSearch::default();
        let names = vec![
            "chrome.exe".to_string(),
            "firefox.exe".to_string(),
            "code.exe".to_string(),
        ];

        // Первое нажатие 'c'
        search.find_match('c', &names);

        // Сброс
        search.reset();

        // После сброса первое нажатие 'c' снова должно найти chrome.exe
        let result = search.find_match('c', &names);
        assert_eq!(result, Some(0));
    }
}
