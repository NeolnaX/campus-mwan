use std::collections::HashSet;
use std::fs;
use std::path::Path;

use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap as BpfHashMap, PerCpuArray};
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::{Ebpf, EbpfLoader};
use mwan_common::{
    compute_wan_schedule, ipv4_to_lpm_key, GlobalConfig, GlobalCounters, PolicyRule, StickyEntry,
    WanCounters, WanSchedule, WanState, CFG_FLAG_HAS_CLIENT_RULES, CFG_FLAG_HAS_LPM_RULES,
    MAX_WANS,
};

use crate::config::LoadedConfig;

pub struct MwanEbpfEngine {
    bpf: Ebpf,
    iface: String,
    active_client_keys: HashSet<u32>,
    active_lpm_keys: HashSet<(u32, u32)>,
    last_mode: Option<u32>,
    last_sticky_mode: Option<u32>,
    wan_cache: [WanState; MAX_WANS],
    wan_count: u32,
}

impl MwanEbpfEngine {
    /// Loads `mwan-ebpf` and attaches `mwan_lan_ingress` to `iface` (`br-lan`)
    /// via Aya `SchedClassifier::attach` (TCX link on Linux >= 6.6 with automatic
    /// fallback to `clsact` netlink filter on older kernels). Returning `-1`
    /// (`TCX_NEXT` / `TC_ACT_UNSPEC`) chains cleanly with `ua2f-rs` and `campus-qos`.
    pub fn load_and_attach(
        obj_path: &Path,
        iface: &str,
        cfg: &LoadedConfig,
        health_snapshot: &[(bool, u32)],
    ) -> Result<Self, String> {
        let bytes = fs::read(obj_path)
            .map_err(|e| format!("failed to read eBPF object {}: {e}", obj_path.display()))?;
        let mut loader = EbpfLoader::new();
        loader.btf(None);
        let mut bpf = loader
            .load(&bytes)
            .map_err(|e| format!("failed to load mwan-ebpf ELF: {e}"))?;
        drop(loader);
        drop(bytes);

        let _ = tc::qdisc_add_clsact(iface);

        {
            let prog: &mut SchedClassifier = bpf
                .program_mut("mwan_lan_ingress")
                .ok_or_else(|| "program mwan_lan_ingress not found".to_string())?
                .try_into()
                .map_err(|e| format!("cast mwan_lan_ingress failed: {e}"))?;
            prog.load()
                .map_err(|e| format!("verifier rejected mwan_lan_ingress: {e}"))?;
            prog.attach(iface, TcAttachType::Ingress)
                .map_err(|e| format!("attach clsact ingress on {iface} failed: {e}"))?;
        }

        let mut engine = Self {
            bpf,
            iface: iface.to_string(),
            active_client_keys: HashSet::new(),
            active_lpm_keys: HashSet::new(),
            last_mode: None,
            last_sticky_mode: None,
            wan_cache: [WanState::default(); MAX_WANS],
            wan_count: 0,
        };
        engine.apply_config(cfg, health_snapshot)?;
        Ok(engine)
    }

    /// Hot-updates GLOBAL_CFG, WAN_TABLE, CLIENT_POLICY, and POLICY_LPM with zero packet drops.
    pub fn apply_config(
        &mut self,
        cfg: &LoadedConfig,
        health_snapshot: &[(bool, u32)],
    ) -> Result<(), String> {
        let mode_changed = self.last_mode.map_or(false, |m| m != cfg.global.default_mode)
            || self
                .last_sticky_mode
                .map_or(false, |m| m != cfg.global.sticky_mode);

        // 1. Update WAN_TABLE first so GLOBAL_CFG.wan_count always points to initialized slots
        {
            let mut wmap: Array<_, WanState> = self
                .bpf
                .map_mut("WAN_TABLE")
                .ok_or_else(|| "WAN_TABLE map missing".to_string())?
                .try_into()
                .map_err(|e| format!("WAN_TABLE cast failed: {e}"))?;

            for slot in 0..MAX_WANS {
                let state = if let Some(w) = cfg.wans.get(slot) {
                    let (up, rtt_us) = health_snapshot.get(slot).copied().unwrap_or((true, 0));
                    WanState {
                        enabled: u32::from(w.enabled),
                        up: u32::from(up),
                        weight: w.weight,
                        metric: w.metric,
                        rtt_us,
                        fwmark: w.fwmark,
                        table_id: w.table_id,
                        pad: 0,
                    }
                } else {
                    WanState::default()
                };
                self.wan_cache[slot] = state;
                wmap.set(slot as u32, state, 0)
                    .map_err(|e| format!("WAN_TABLE[{slot}] set failed: {e}"))?;
            }
            self.wan_count = cfg.global.wan_count;
        }
        self.push_schedule()?;

        // 2. Sync CLIENT_POLICY
        {
            let mut cmap: BpfHashMap<_, u32, PolicyRule> = self
                .bpf
                .map_mut("CLIENT_POLICY")
                .ok_or_else(|| "CLIENT_POLICY map missing".to_string())?
                .try_into()
                .map_err(|e| format!("CLIENT_POLICY cast failed: {e}"))?;

            let new_keys: HashSet<u32> = cfg.client_rules.iter().map(|r| r.ip_host).collect();
            for stale in self.active_client_keys.difference(&new_keys) {
                let _ = cmap.remove(stale);
            }
            for entry in &cfg.client_rules {
                cmap.insert(entry.ip_host, entry.rule, 0)
                    .map_err(|e| format!("CLIENT_POLICY insert failed: {e}"))?;
            }
            self.active_client_keys = new_keys;
        }

        // 3. Sync POLICY_LPM
        {
            let mut lmap: LpmTrie<_, u32, PolicyRule> = self
                .bpf
                .map_mut("POLICY_LPM")
                .ok_or_else(|| "POLICY_LPM map missing".to_string())?
                .try_into()
                .map_err(|e| format!("POLICY_LPM cast failed: {e}"))?;

            let mut new_keys: HashSet<(u32, u32)> = HashSet::new();
            for entry in &cfg.lpm_rules {
                new_keys.insert((entry.prefix_len, ipv4_to_lpm_key(entry.net_host)));
            }
            for &(plen, net_be) in self.active_lpm_keys.difference(&new_keys) {
                let key = LpmKey::new(plen, net_be);
                let _ = lmap.remove(&key);
            }
            for entry in &cfg.lpm_rules {
                let key = LpmKey::new(entry.prefix_len, ipv4_to_lpm_key(entry.net_host));
                lmap.insert(&key, entry.rule, 0)
                    .map_err(|e| format!("POLICY_LPM insert {} failed: {e}", entry.cidr_str))?;
            }
            self.active_lpm_keys = new_keys;
        }

        // 4. Update GLOBAL_CFG (stamp rule-presence bits so eBPF skips empty maps on hot path)
        {
            let mut gmap: Array<_, GlobalConfig> = self
                .bpf
                .map_mut("GLOBAL_CFG")
                .ok_or_else(|| "GLOBAL_CFG map missing".to_string())?
                .try_into()
                .map_err(|e| format!("GLOBAL_CFG cast failed: {e}"))?;
            let mut gcfg = cfg.global;
            gcfg.flags &= !(CFG_FLAG_HAS_CLIENT_RULES | CFG_FLAG_HAS_LPM_RULES);
            if !cfg.client_rules.is_empty() {
                gcfg.flags |= CFG_FLAG_HAS_CLIENT_RULES;
            }
            if !cfg.lpm_rules.is_empty() {
                gcfg.flags |= CFG_FLAG_HAS_LPM_RULES;
            }
            gmap.set(0, gcfg, 0)
                .map_err(|e| format!("GLOBAL_CFG set failed: {e}"))?;
        }

        if mode_changed {
            self.flush_sticky();
        }
        self.last_mode = Some(cfg.global.default_mode);
        self.last_sticky_mode = Some(cfg.global.sticky_mode);
        Ok(())
    }

    /// Recomputes and writes O(1) `WAN_SCHED` lookup table into kernel BPF map.
    fn push_schedule(&mut self) -> Result<(), String> {
        let sched = compute_wan_schedule(&self.wan_cache, self.wan_count);
        let mut smap: Array<_, WanSchedule> = self
            .bpf
            .map_mut("WAN_SCHED")
            .ok_or_else(|| "WAN_SCHED map missing".to_string())?
            .try_into()
            .map_err(|e| format!("WAN_SCHED cast failed: {e}"))?;
        smap.set(0, sched, 0)
            .map_err(|e| format!("WAN_SCHED set failed: {e}"))?;
        Ok(())
    }

    /// Sub-millisecond single-slot health and RTT update into kernel `WAN_TABLE` and `WAN_SCHED`.
    pub fn update_wan_health(&mut self, slot: u32, up: bool, rtt_us: u32) -> Result<(), String> {
        if slot >= MAX_WANS as u32 {
            return Err(format!("invalid WAN slot {slot}"));
        }
        {
            let mut wmap: Array<_, WanState> = self
                .bpf
                .map_mut("WAN_TABLE")
                .ok_or_else(|| "WAN_TABLE map missing".to_string())?
                .try_into()
                .map_err(|e| format!("WAN_TABLE cast failed: {e}"))?;
            let mut cur = self.wan_cache[slot as usize];
            cur.up = u32::from(up);
            cur.rtt_us = rtt_us;
            self.wan_cache[slot as usize] = cur;
            wmap.set(slot, cur, 0)
                .map_err(|e| format!("WAN_TABLE[{slot}] set failed: {e}"))?;
        }
        self.push_schedule()
    }

    /// Clears `STICKY_FLOW` entries when routing mode changes so new selection takes effect immediately.
    pub fn flush_sticky(&mut self) {
        if let Some(raw) = self.bpf.map_mut("STICKY_FLOW") {
            if let Ok(mut hm) = BpfHashMap::<_, u32, StickyEntry>::try_from(raw) {
                let keys: Vec<u32> = hm.keys().flatten().collect();
                for k in keys {
                    let _ = hm.remove(&k);
                }
            }
        }
    }

    pub fn read_stats(&self, wan_count: usize) -> (GlobalCounters, Vec<WanCounters>) {
        let mut g_agg = GlobalCounters::default();
        if let Some(map) = self.bpf.map("GLOBAL_STATS") {
            if let Ok(arr) = PerCpuArray::<_, GlobalCounters>::try_from(map) {
                if let Ok(per_cpu) = arr.get(&0, 0) {
                    for s in per_cpu.iter() {
                        g_agg.total_pkts = g_agg.total_pkts.saturating_add(s.total_pkts);
                        g_agg.total_bytes = g_agg.total_bytes.saturating_add(s.total_bytes);
                        g_agg.bypassed_local =
                            g_agg.bypassed_local.saturating_add(s.bypassed_local);
                        g_agg.client_hits = g_agg.client_hits.saturating_add(s.client_hits);
                        g_agg.lpm_hits = g_agg.lpm_hits.saturating_add(s.lpm_hits);
                        g_agg.sticky_hits = g_agg.sticky_hits.saturating_add(s.sticky_hits);
                        g_agg.sticky_misses = g_agg.sticky_misses.saturating_add(s.sticky_misses);
                        g_agg.failover_reroutes =
                            g_agg.failover_reroutes.saturating_add(s.failover_reroutes);
                        g_agg.no_wan_up = g_agg.no_wan_up.saturating_add(s.no_wan_up);
                    }
                }
            }
        }

        let count = wan_count.min(MAX_WANS);
        let mut w_agg = vec![WanCounters::default(); count];
        if let Some(map) = self.bpf.map("WAN_STATS") {
            if let Ok(arr) = PerCpuArray::<_, WanCounters>::try_from(map) {
                for (idx, dst) in w_agg.iter_mut().enumerate() {
                    if let Ok(per_cpu) = arr.get(&(idx as u32), 0) {
                        for s in per_cpu.iter() {
                            dst.pkts = dst.pkts.saturating_add(s.pkts);
                            dst.bytes = dst.bytes.saturating_add(s.bytes);
                            dst.sticky_hits = dst.sticky_hits.saturating_add(s.sticky_hits);
                            dst.failover_reroutes =
                                dst.failover_reroutes.saturating_add(s.failover_reroutes);
                        }
                    }
                }
            }
        }

        (g_agg, w_agg)
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }
}
