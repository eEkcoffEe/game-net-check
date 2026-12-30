use eframe::egui;

use super::App;
use super::dialogs::card;
use super::tables::{flows_table, tcp_candidates_table, udp_candidates_table};
use super::theme::{GOLD, MUTED};

impl App {
    pub(super) fn flow_details_content(&self, ui: &mut egui::Ui) {
        let snapshot = self.current_snapshot();
        let snapshot = snapshot.as_deref();
        if let Some(view) = snapshot {
            card(ui, |ui| {
                let pids: Vec<String> =
                    view.target_pids.iter().map(|pid| pid.to_string()).collect();
                ui.horizontal_wrapped(|ui| {
                    ui.weak("Целевые PID:");
                    ui.monospace(if pids.is_empty() {
                        "—".to_string()
                    } else {
                        pids.join(", ")
                    });
                });
                ui.horizontal_wrapped(|ui| {
                    ui.weak("Пакеты процесса:");
                    ui.label(format!("Исходящие {}", view.target_outbound_packets));
                    ui.label(format!("Входящие {}", view.target_inbound_packets));
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("ETW: {}", view.etw_events));
                    ui.label(format!("Npcap: {}", view.total_packets));
                    ui.label(format!(
                        "DNS: {} событий / {} доменов",
                        view.dns_events, view.dns_mapped
                    ));
                    ui.label(format!(
                        "Потери очередей: {} / {}",
                        view.dropped_etw, view.dropped_packets
                    ));
                });
                ui.label(
                    egui::RichText::new("Потери во внутренних буферах драйверов не измеряются")
                        .color(MUTED)
                        .size(12.0),
                );
            });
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
        ui.add_space(6.0);
        ui.heading(format!("Соединения ({})", flows.len()));
        ui.separator();
        egui::ScrollArea::both()
            .id_salt("flow_details_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                flows_table(ui, flows, tcp, udp);
                if flows.is_empty() {
                    ui.weak("Нет данных");
                }
            });
    }

    pub(super) fn candidate_details_content(&mut self, ui: &mut egui::Ui) {
        let snapshot = self.current_snapshot();
        let snapshot = snapshot.as_deref();
        let tcp = snapshot
            .filter(|view| view.complete)
            .map(|view| view.tcp_candidates.as_slice())
            .unwrap_or_default();
        let udp = snapshot
            .filter(|view| view.complete)
            .map(|view| view.udp_candidates.as_slice())
            .unwrap_or_default();
        let show_udp = &mut self.show_udp_details;
        ui.horizontal(|ui| {
            ui.selectable_value(show_udp, false, format!("TCP ({})", tcp.len()));
            ui.selectable_value(show_udp, true, format!("UDP ({})", udp.len()));
        });
        if snapshot.is_some_and(|view| !view.complete) {
            ui.colored_label(GOLD, "Кандидаты скрыты: неполные данные");
        }
        ui.separator();
        if *show_udp {
            egui::ScrollArea::both()
                .id_salt("udp_details_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    udp_candidates_table(ui, udp);
                    if udp.is_empty() {
                        ui.weak("Нет кандидатов UDP");
                    }
                });
        } else {
            egui::ScrollArea::both()
                .id_salt("tcp_details_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    tcp_candidates_table(ui, tcp);
                    if tcp.is_empty() {
                        ui.weak("Нет кандидатов TCP");
                    }
                });
        }
    }
}
