mod config;
mod ebpf_loader;
mod prober;
mod route_sync;
mod stats_export;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use config::{load_config_file, mode_name};
use ebpf_loader::MwanEbpfEngine;
use prober::{HealthUpdate, ProberManager};
use route_sync::RouteManager;
use stats_export::{StatsExporter, WanRuntimeState};

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
extern "C" fn handle_reload(_sig: libc::c_int) {
    RELOAD_FLAG.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, handle_stop as *const () as usize);
        libc::signal(libc::SIGTERM, handle_stop as *const () as usize);
        #[cfg(unix)]
        libc::signal(libc::SIGHUP, handle_reload as *const () as usize);
    }
}

struct CliArgs {
    ebpf_path: PathBuf,
    iface: String,
    config_path: PathBuf,
    stats_file: PathBuf,
    stats_interval_ms: u64,
    no_route_sync: bool,
}

fn parse_args() -> CliArgs {
    let mut args = CliArgs {
        ebpf_path: PathBuf::from("/usr/lib/campus-mwan/mwan-ebpf"),
        iface: "br-lan".to_string(),
        config_path: PathBuf::from("/tmp/campus-mwan/policy.conf"),
        stats_file: PathBuf::from("/tmp/campus-mwan/mwan_stats.json"),
        stats_interval_ms: 1000,
        no_route_sync: false,
    };

    let argv: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "--ebpf" if i + 1 < argv.len() => {
                args.ebpf_path = PathBuf::from(&argv[i + 1]);
                i += 2;
            }
            "--iface" if i + 1 < argv.len() => {
                args.iface = argv[i + 1].clone();
                i += 2;
            }
            "--config" | "--policy" if i + 1 < argv.len() => {
                args.config_path = PathBuf::from(&argv[i + 1]);
                i += 2;
            }
            "--stats-file" if i + 1 < argv.len() => {
                args.stats_file = PathBuf::from(&argv[i + 1]);
                i += 2;
            }
            "--stats-interval-ms" if i + 1 < argv.len() => {
                args.stats_interval_ms = argv[i + 1]
                    .parse::<u64>()
                    .unwrap_or(1000)
                    .clamp(200, 60_000);
                i += 2;
            }
            "--no-route-sync" => {
                args.no_route_sync = true;
                i += 1;
            }
            "-h" | "--help" => {
                eprintln!(
                    "Usage: mwan-core [--ebpf PATH] [--iface br-lan] [--config PATH] [--stats-file PATH] [--stats-interval-ms MS] [--no-route-sync]"
                );
                process::exit(0);
            }
            _ => {
                i += 1;
            }
        }
    }
    args
}

fn main() {
    let cli = parse_args();
    install_signal_handlers();

    let mut cfg = match load_config_file(&cli.config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("campus-mwan: {e}");
            process::exit(1);
        }
    };
    if cli.no_route_sync {
        cfg.manage_routes = false;
    }

    let mut route_mgr = RouteManager::new();
    route_mgr.sync_routes(&cfg.wans, cfg.manage_routes);

    let mut runtime: Vec<WanRuntimeState> = cfg
        .wans
        .iter()
        .map(|_| WanRuntimeState::new(true))
        .collect();
    let initial_snap: Vec<(bool, u32)> = runtime.iter().map(|r| (r.up, r.rtt_us)).collect();

    let mut engine = match MwanEbpfEngine::load_and_attach(
        &cli.ebpf_path,
        &cli.iface,
        &cfg,
        &initial_snap,
    ) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("campus-mwan: {e}");
            route_mgr.cleanup();
            process::exit(1);
        }
    };

    eprintln!(
        "campus-mwan: attached mwan_lan_ingress to {} (clsact ingress, {} WANs, mode={})",
        engine.iface(),
        cfg.wans.len(),
        mode_name(cfg.global.default_mode)
    );

    let (mut tx, mut rx) = mpsc::channel::<HealthUpdate>();
    let initial_up: Vec<bool> = runtime.iter().map(|r| r.up).collect();
    route_mgr.sync_local_out_rule(&cfg.wans, &initial_up, cfg.manage_routes);
    let mut prober = Some(ProberManager::start(&cfg.wans, &initial_up, tx.clone()));
    let mut exporter = StatsExporter::new(cfg.wans.len());

    let stats_interval = Duration::from_millis(cli.stats_interval_ms);
    let route_fast_interval = Duration::from_secs(2);
    let route_refresh_interval = Duration::from_secs(15);
    let mut last_stats_write = Instant::now() - stats_interval;
    let mut last_route_sync = Instant::now();

    while !STOP_FLAG.load(Ordering::Relaxed) {
        if RELOAD_FLAG.swap(false, Ordering::Relaxed) {
            match load_config_file(&cli.config_path) {
                Ok(mut new_cfg) => {
                    if cli.no_route_sync {
                        new_cfg.manage_routes = false;
                    }
                    // Carry forward existing health state by WAN name where unchanged
                    let prev_by_name: HashMap<String, WanRuntimeState> = cfg
                        .wans
                        .iter()
                        .enumerate()
                        .filter_map(|(i, w)| runtime.get(i).cloned().map(|r| (w.name.clone(), r)))
                        .collect();

                    if let Some(old_prober) = prober.take() {
                        old_prober.stop();
                    }

                    route_mgr.sync_routes(&new_cfg.wans, new_cfg.manage_routes);

                    let new_runtime: Vec<WanRuntimeState> = new_cfg
                        .wans
                        .iter()
                        .map(|w| {
                            prev_by_name
                                .get(&w.name)
                                .cloned()
                                .unwrap_or_else(|| WanRuntimeState::new(true))
                        })
                        .collect();
                    let snap: Vec<(bool, u32)> =
                        new_runtime.iter().map(|r| (r.up, r.rtt_us)).collect();

                    if let Err(e) = engine.apply_config(&new_cfg, &snap) {
                        eprintln!("campus-mwan: reload apply_config failed: {e}");
                    } else {
                        cfg = new_cfg;
                        runtime = new_runtime;
                        let (ntx, nrx) = mpsc::channel::<HealthUpdate>();
                        tx = ntx;
                        rx = nrx;
                        let up_vec: Vec<bool> = runtime.iter().map(|r| r.up).collect();
                        route_mgr.sync_local_out_rule(&cfg.wans, &up_vec, cfg.manage_routes);
                        prober = Some(ProberManager::start(&cfg.wans, &up_vec, tx.clone()));
                        eprintln!(
                            "campus-mwan: hot-reloaded policy ({} WANs, mode={}, lpm={}, clients={})",
                            cfg.wans.len(),
                            mode_name(cfg.global.default_mode),
                            cfg.lpm_rules.len(),
                            cfg.client_rules.len()
                        );
                        last_stats_write = Instant::now() - stats_interval;
                    }
                }
                Err(e) => eprintln!("campus-mwan: reload config parse failed: {e}"),
            }
        }

        let wait_ms = stats_interval
            .saturating_sub(last_stats_write.elapsed())
            .min(Duration::from_millis(100));

        let mut force_stats = false;
        match rx.recv_timeout(wait_ms) {
            Ok(upd) => {
                apply_health_update(
                    &mut engine,
                    &mut route_mgr,
                    &cfg,
                    &mut runtime,
                    upd,
                    &mut force_stats,
                );
                while let Ok(more) = rx.try_recv() {
                    apply_health_update(
                        &mut engine,
                        &mut route_mgr,
                        &cfg,
                        &mut runtime,
                        more,
                        &mut force_stats,
                    );
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {}
        }

        let cur_route_interval = if route_mgr.has_unresolved_gateway(&cfg.wans) {
            route_fast_interval
        } else {
            route_refresh_interval
        };
        if cfg.manage_routes && last_route_sync.elapsed() >= cur_route_interval {
            route_mgr.sync_routes(&cfg.wans, cfg.manage_routes);
            let up_vec: Vec<bool> = runtime.iter().map(|r| r.up).collect();
            route_mgr.sync_local_out_rule(&cfg.wans, &up_vec, cfg.manage_routes);
            last_route_sync = Instant::now();
        }

        if force_stats || last_stats_write.elapsed() >= stats_interval {
            let (g_stats, w_stats) = engine.read_stats(cfg.wans.len());
            let gateways: Vec<_> = cfg
                .wans
                .iter()
                .map(|w| route_mgr.resolved_gateway(w.slot).or(w.gateway))
                .collect();
            if let Err(e) = exporter.write_atomic(
                &cli.stats_file,
                engine.iface(),
                &cfg,
                &runtime,
                &gateways,
                &g_stats,
                &w_stats,
            ) {
                eprintln!("campus-mwan: {e}");
            }
            last_stats_write = Instant::now();
        }
    }

    eprintln!("campus-mwan: shutting down cleanly...");
    if let Some(p) = prober.take() {
        p.stop();
    }
    route_mgr.cleanup();
    drop(engine);
}

fn apply_health_update(
    engine: &mut MwanEbpfEngine,
    route_mgr: &mut RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &mut [WanRuntimeState],
    upd: HealthUpdate,
    force_stats: &mut bool,
) {
    let idx = upd.slot as usize;
    let mut need_local_sync = false;
    if let Some(rt) = runtime.get_mut(idx) {
        let was_up = rt.up;
        rt.up = upd.up;
        rt.rtt_us = upd.rtt_us;
        rt.loss_pct = upd.loss_pct;
        if upd.state_changed {
            rt.last_change = Instant::now();
            *force_stats = true;
            need_local_sync = true;
            if let Some(w) = cfg.wans.get(idx) {
                eprintln!(
                    "campus-mwan: WAN {} ({}) -> {} (rtt={:.1}ms, loss={:.0}%)",
                    w.name,
                    w.dev,
                    if upd.up { "UP" } else { "DOWN" },
                    upd.rtt_us as f64 / 1000.0,
                    upd.loss_pct
                );
                if was_up && !upd.up && cfg.flush_ct_on_fail {
                    route_mgr.flush_conntrack_for_wan(&w.dev);
                }
            }
        }
    }
    if need_local_sync {
        let up_vec: Vec<bool> = runtime.iter().map(|r| r.up).collect();
        route_mgr.sync_local_out_rule(&cfg.wans, &up_vec, cfg.manage_routes);
    }
    if let Err(e) = engine.update_wan_health(upd.slot, upd.up, upd.rtt_us) {
        eprintln!("campus-mwan: update_wan_health slot {} failed: {e}", upd.slot);
    }
}
