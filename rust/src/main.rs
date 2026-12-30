mod correlation;
mod dns_display_cache;
mod dns_eventlog;
mod dns_mapping;
mod dns_trace;
mod dns_transactions;
mod dns_wire;
mod flow_stats;
mod git_command;
mod git_publish;
mod git_repository;
mod gui;
mod ip_network_lookup;
mod ownership;
mod tcp_diagnostics;
mod udp_diagnostics;

mod reorder;

mod quic_crypto;
mod quic_tracker;
mod target_pids;

mod monitor_core;

mod monitor_pipeline;

mod capture;
mod etw;
mod interfaces;
mod live_capture;
mod live_monitor;
mod network;
mod podkop_rules;
mod processes;
mod quic;
mod recording;
mod settings;
mod tls_sni;

mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}
