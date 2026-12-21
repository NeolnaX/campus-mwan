use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mwan_common::{GlobalCounters, WanCounters, MWAN_EBPF_ABI_VERSION};

use crate::config::{mode_name, sticky_name, LoadedConfig};

#[derive(Clone, Debug)]
pub struct WanRuntimeState {
    pub up: bool,
    pub rtt_us: u32,
    pub loss_pct: f64,
    pub last_change: Instant,
}

impl WanRuntimeState {
    pub fn new(up: bool) -> Self {
        Self {
            up,
            rtt_us: 0,
            loss_pct: 0.0,
            last_change: Instant::now(),
        }
    }
}

pub struct StatsExporter {
    start: Instant,
    last_tick: Instant,
    prev_global_bytes: u64,
    prev_global_pkts: u64,
    prev_wan_bytes: Vec<u64>,
    prev_wan_pkts: Vec<u64>,
}

impl StatsExporter {
    pub fn new(wan_count: usize) -> Self {
        let now = Instant::now();
        Self {
            start: now,
            last_tick: now,
            prev_global_bytes: 0,
            prev_global_pkts: 0,
            prev_wan_bytes: vec![0; wan_count],
            prev_wan_pkts: vec![0; wan_count],
        }
    }

    pub fn write_atomic(
        &mut self,
        path: &Path,
        iface: &str,
        cfg: &LoadedConfig,
        runtime: &[WanRuntimeState],
        gateways: &[Option<Ipv4Addr>],
        g: &GlobalCounters,
        wans: &[WanCounters],
    ) -> Result<(), String> {
        let now = Instant::now();
        let dt_s = now.duration_since(self.last_tick).as_secs_f64();
        let valid_dt = dt_s >= 0.05;
        let total_bps = if valid_dt {
            (g.total_bytes.saturating_sub(self.prev_global_bytes) as f64 / dt_s) as u64
        } else {
            0
        };
        let total_pps = if valid_dt {
            (g.total_pkts.saturating_sub(self.prev_global_pkts) as f64 / dt_s) as u64
        } else {
            0
        };

        if self.prev_wan_bytes.len() != cfg.wans.len() {
            self.prev_wan_bytes.resize(cfg.wans.len(), 0);
            self.prev_wan_pkts.resize(cfg.wans.len(), 0);
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let uptime_s = now.duration_since(self.start).as_secs();
        let healthy_wans = cfg
            .wans
            .iter()
            .enumerate()
            .filter(|(i, w)| w.enabled && runtime.get(*i).map_or(false, |r| r.up))
            .count();

        let mut json = String::with_capacity(2048);
        json.push('{');
        json.push_str(&format!("\"ts\":{ts},"));
        json.push_str(&format!("\"uptime_s\":{uptime_s},"));
        json.push_str(&format!("\"abi_version\":{MWAN_EBPF_ABI_VERSION},"));
        json.push_str(&format!("\"iface\":\"{}\",", escape_json(iface)));
        json.push_str(&format!("\"enabled\":{},", cfg.global.enabled != 0));
        json.push_str(&format!("\"mode\":\"{}\",", mode_name(cfg.global.default_mode)));
        json.push_str(&format!(
            "\"sticky_mode\":\"{}\",",
            sticky_name(cfg.global.sticky_mode)
        ));
        json.push_str(&format!(
            "\"sticky_timeout_s\":{},",
            cfg.global.sticky_timeout_s
        ));
        json.push_str(&format!("\"manage_routes\":{},", cfg.manage_routes));
        json.push_str(&format!("\"flush_ct_on_fail\":{},", cfg.flush_ct_on_fail));

        json.push_str("\"global\":{");
        json.push_str(&format!("\"total_pkts\":{},", g.total_pkts));
        json.push_str(&format!("\"total_bytes\":{},", g.total_bytes));
        json.push_str(&format!("\"total_bps\":{total_bps},"));
        json.push_str(&format!("\"total_pps\":{total_pps},"));
        json.push_str(&format!("\"bypassed_local\":{},", g.bypassed_local));
        json.push_str(&format!("\"client_hits\":{},", g.client_hits));
        json.push_str(&format!("\"lpm_hits\":{},", g.lpm_hits));
        json.push_str(&format!("\"sticky_hits\":{},", g.sticky_hits));
        json.push_str(&format!("\"sticky_misses\":{},", g.sticky_misses));
        json.push_str(&format!("\"failover_reroutes\":{},", g.failover_reroutes));
        json.push_str(&format!("\"no_wan_up\":{},", g.no_wan_up));
        json.push_str(&format!("\"healthy_wans\":{healthy_wans},"));
        json.push_str(&format!("\"configured_wans\":{}", cfg.wans.len()));
        json.push_str("},");

        json.push_str(&format!(
            "\"rules\":{{\"client_count\":{},\"lpm_count\":{}}},",
            cfg.client_rules.len(),
            cfg.lpm_rules.len()
        ));

        json.push_str("\"wans\":[");
        for (i, wc) in cfg.wans.iter().enumerate() {
            if i > 0 {
                json.push(',');
            }
            let rt = runtime.get(i);
            let cnt = wans.get(i).copied().unwrap_or_default();
            let bps = if valid_dt {
                (cnt.bytes.saturating_sub(self.prev_wan_bytes[i]) as f64 / dt_s) as u64
            } else {
                0
            };
            let pps = if valid_dt {
                (cnt.pkts.saturating_sub(self.prev_wan_pkts[i]) as f64 / dt_s) as u64
            } else {
                0
            };
            let gw_str = gateways
                .get(i)
                .and_then(|g| *g)
                .or(wc.gateway)
                .map(|ip| ip.to_string())
                .unwrap_or_default();
            let up = rt.map_or(false, |r| r.up);
            let rtt_ms = rt.map(|r| r.rtt_us as f64 / 1000.0).unwrap_or(0.0);
            let loss_pct = rt.map(|r| r.loss_pct).unwrap_or(0.0);
            let ago_s = rt.map(|r| now.duration_since(r.last_change).as_secs()).unwrap_or(0);

            json.push('{');
            json.push_str(&format!("\"slot\":{},", wc.slot));
            json.push_str(&format!("\"name\":\"{}\",", escape_json(&wc.name)));
            json.push_str(&format!("\"dev\":\"{}\",", escape_json(&wc.dev)));
            json.push_str(&format!("\"enabled\":{},", wc.enabled));
            json.push_str(&format!("\"up\":{up},"));
            json.push_str(&format!("\"weight\":{},", wc.weight));
            json.push_str(&format!("\"metric\":{},", wc.metric));
            json.push_str(&format!("\"table_id\":{},", wc.table_id));
            json.push_str(&format!("\"fwmark\":\"{:#x}\",", wc.fwmark));
            json.push_str(&format!("\"gateway\":\"{}\",", escape_json(&gw_str)));
            json.push_str(&format!("\"probe_mode\":\"{}\",", wc.probe_mode.as_str()));
            json.push_str(&format!("\"rtt_ms\":{rtt_ms:.2},"));
            json.push_str(&format!("\"loss_pct\":{loss_pct:.1},"));
            json.push_str(&format!("\"pkts\":{},", cnt.pkts));
            json.push_str(&format!("\"bytes\":{},", cnt.bytes));
            json.push_str(&format!("\"bps\":{bps},"));
            json.push_str(&format!("\"pps\":{pps},"));
            json.push_str(&format!("\"sticky_hits\":{},", cnt.sticky_hits));
            json.push_str(&format!("\"failover_reroutes\":{},", cnt.failover_reroutes));
            json.push_str(&format!("\"last_change_ago_s\":{ago_s}"));
            json.push('}');

            if valid_dt {
                self.prev_wan_bytes[i] = cnt.bytes;
                self.prev_wan_pkts[i] = cnt.pkts;
            }
        }
        json.push_str("]}\n");

        if valid_dt {
            self.last_tick = now;
            self.prev_global_bytes = g.total_bytes;
            self.prev_global_pkts = g.total_pkts;
        }

        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json.as_bytes())
            .map_err(|e| format!("write stats tmp {} failed: {e}", tmp.display()))?;
        fs::rename(&tmp, path)
            .map_err(|e| format!("rename stats {} failed: {e}", path.display()))?;
        Ok(())
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}
