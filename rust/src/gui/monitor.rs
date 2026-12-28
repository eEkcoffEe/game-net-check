use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use eframe::egui;

use crate::live_monitor::{LiveMonitorSnapshot, run_live_monitor};

use super::{App, SnapshotView, invalidate_snapshot};

const REPAINT_INTERVAL: Duration = Duration::from_secs(1);

impl App {
    pub(super) fn current_snapshot(&self) -> Option<Arc<SnapshotView>> {
        self.snapshot.lock().ok().and_then(|slot| slot.clone())
    }

    pub(super) fn start_monitor(&mut self, ctx: &egui::Context) {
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
        self.monitored_process_name = Some(exe.clone());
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
                            let domain_map = result.domain_map;
                            let monitor = result.snapshot.monitor;
                            let mut view = SnapshotView {
                                flows: monitor.flows,
                                domain_map,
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
                                dns_events: result.dns_target_events,
                                dns_mapped: 0,
                                dns_records: result.dns_records,
                                dns_running: false,
                                dns_counts: result.dns_counts,
                                dropped_dns: result.dropped_dns,
                                dns_error: result.dns_error,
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

    pub(super) fn stop_monitor(&mut self) {
        if let Some(stop) = &self.stop {
            stop.store(true, Ordering::Relaxed);
            self.stopping = true;
        }
    }

    pub(super) fn poll_worker(&mut self, ctx: &egui::Context) {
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
}
