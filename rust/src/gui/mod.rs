use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use eframe::egui;

use crate::dns_mapping::LookupResult;
use crate::flow_stats::FlowStats;
use crate::git_repository::GitSyncState;
use crate::live_monitor::LiveMonitorSnapshot;
use crate::network::FlowKey;
use crate::settings::{GitSettings, load_settings};
use crate::tcp_diagnostics::TcpCandidate;
use crate::udp_diagnostics::{UdpCandidate, UdpSeverity};

mod candidates;
mod controls;
mod details;
mod git_publish_ui;
mod git_settings;
mod monitor;
mod panels;
mod tables;
#[cfg(test)]
mod tests;
mod theme;
mod widgets;

use controls::ProcessSearch;
use panels::{dns_status_bar, resize_handles, stats_cards, title_bar};
use theme::{BG, install_fonts, install_theme};
use widgets::{box_rect, draw_panel};

const ROW_HEIGHT: f32 = 38.0;

/// Состояние сортировки таблицы соединений.
#[derive(Clone, Copy, PartialEq)]
enum SortColumn {
    Protocol,
    RemoteIp,
    Domain,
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

/// Нативное окно; сетевое ядро и CLI от этого модуля не зависят.
pub fn run() -> Result<(), String> {
    // Загружаем иконку из встроенных ресурсов
    let icon_bytes = include_bytes!("../../assets/icon.ico");
    let icon_img = image::load_from_memory(icon_bytes)
        .map_err(|e| format!("Failed to load icon: {e}"))?
        .to_rgba8();
    let icon_size = [icon_img.width() as usize, icon_img.height() as usize];
    let icon_pixels = egui::ColorImage::from_rgba_unmultiplied(icon_size, icon_img.as_raw());

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([768.0, 722.0])
            .with_min_inner_size([710.0, 662.0])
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
/// GUI хранит один актуальный снимок, а не историю кадров.
#[derive(Clone)]
struct SnapshotView {
    flows: Vec<FlowStats>,
    domain_map: std::collections::HashMap<(u32, FlowKey), LookupResult>,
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
    dns_events: u64,
    dns_mapped: u64,
    dns_records: u64,
    dns_running: bool,
    dns_counts: crate::dns_eventlog::DnsCounts,
    dropped_dns: u64,
    dns_error: Option<String>,
}

impl SnapshotView {
    fn from_snapshot(snapshot: &LiveMonitorSnapshot) -> Self {
        let mut view = Self {
            flows: snapshot.flows.clone(),
            domain_map: snapshot.domain_map.clone(),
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
            dns_events: snapshot.dns_events,
            dns_mapped: snapshot.dns_mapped,
            dns_records: snapshot.dns_records,
            dns_running: snapshot.dns_running,
            dns_counts: snapshot.dns_counts,
            dropped_dns: snapshot.dropped_dns,
            dns_error: snapshot.dns_error.clone(),
        };
        view.prepare();
        view
    }

    fn prepare(&mut self) {
        self.flows.sort_by_key(|flow| {
            std::cmp::Reverse(flow.outbound_packets.saturating_add(flow.inbound_packets))
        });
        // Count distinct, actually matched domain names among displayed flows.
        // Storage size (DNS records) is not the number of matched domains.
        self.dns_mapped = self
            .flows
            .iter()
            .filter_map(
                |flow| match self.domain_map.get(&(flow.pid, flow.flow_key)) {
                    Some(LookupResult::Unique(domain)) => Some(domain.as_str()),
                    _ => None,
                },
            )
            .collect::<std::collections::HashSet<_>>()
            .len() as u64;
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
    // Состояние публикации в Git
    publish_preview: Option<crate::git_publish::PublishPreview>,
    publish_result_rx:
        Option<std::sync::mpsc::Receiver<Result<crate::git_publish::PublishResult, anyhow::Error>>>,
    publish_in_progress: bool,
    monitored_process_name: Option<String>,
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
            publish_preview: None,
            publish_result_rx: None,
            publish_in_progress: false,
            monitored_process_name: None,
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
}

impl eframe::App for App {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker(ctx);
        self.poll_publish_result();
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
                dns_status_bar(ui, window, view, self.running && !self.stopping);
                // Дополнительная строка DNS не уменьшает высоту таблицы.
                let table_top = window.top() + 314.0;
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
        self.publish_preview_window(ctx);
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
