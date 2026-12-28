use eframe::egui;

use super::tables::{flows_table, tcp_candidates_table, udp_candidates_table};
use super::theme::GOLD;
use super::{App, SnapshotView};

impl App {
    pub(super) fn detail_windows(&mut self, ctx: &egui::Context, snapshot: Option<&SnapshotView>) {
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
                            "ETW: {} · Npcap: {} · DNS: {} событий / {} доменов · Потери очередей: {} / {}",
                            view.etw_events,
                            view.total_packets,
                            view.dns_events,
                            view.dns_mapped,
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
}
