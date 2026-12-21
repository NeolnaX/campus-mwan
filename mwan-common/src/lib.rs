#![no_std]

pub const MAX_WANS: usize = 8;
pub const MWAN_EBPF_ABI_VERSION: u32 = 1;

/// High 4 bits of skb->mark reserved for policy routing (0x1000_0000 .. 0x8000_0000).
/// Strictly orthogonal to ua2f-rs (0x000f_ffff) and campus-qos media mark (0x0100_0000).
pub const MWAN_MARK_MASK: u32 = 0xF000_0000;
pub const MWAN_MARK_SHIFT: u32 = 28;

/// Routing selection modes.
pub const MODE_FAILOVER: u32 = 0;
pub const MODE_WEIGHTED: u32 = 1;
pub const MODE_LOWEST_RTT: u32 = 2;

/// Session stickiness granularity.
pub const STICKY_NONE: u32 = 0;
pub const STICKY_FLOW: u32 = 1; // 5-tuple (proto, src_ip, dst_ip, sport, dport)
pub const STICKY_DST: u32 = 2;  // (src_ip, dst_ip)
pub const STICKY_SRC: u32 = 3;  // (src_ip)

/// Policy rule actions for `CLIENT_POLICY` and `POLICY_LPM`.
pub const RULE_ACTION_DEFAULT: u32 = 0;
pub const RULE_ACTION_PIN: u32 = 1;
pub const RULE_ACTION_MODE: u32 = 2;

/// GlobalConfig flag bits.
pub const CFG_FLAG_PRESERVE_MARK: u32 = 1 << 0;

/// Returns the canonical fwmark value for WAN slot `0..MAX_WANS`.
#[inline(always)]
pub const fn wan_slot_mark(slot: u32) -> u32 {
    (slot + 1) << MWAN_MARK_SHIFT
}

/// Converts a host-order IPv4 `u32` (e.g. `0xC0A8_6401` for `192.168.100.1`)
/// into the network-order `u32` layout expected by BPF `LpmTrie<u32, _>` keys.
#[inline(always)]
pub const fn ipv4_to_lpm_key(ip_host: u32) -> u32 {
    ip_host.to_be()
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct GlobalConfig {
    pub enabled: u32,
    pub default_mode: u32,
    pub sticky_mode: u32,
    pub sticky_timeout_s: u32,
    /// Router LAN IPv4 in host byte order (e.g. 192.168.100.1 -> 0xC0A86401).
    pub lan_ip_host: u32,
    /// Router LAN IPv4 netmask in host byte order (e.g. 255.255.255.0 -> 0xFFFFFF00).
    pub lan_mask_host: u32,
    /// Number of configured WAN slots (0..=MAX_WANS).
    pub wan_count: u32,
    pub flags: u32,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            enabled: 1,
            default_mode: MODE_FAILOVER,
            sticky_mode: STICKY_DST,
            sticky_timeout_s: 600,
            lan_ip_host: 0,
            lan_mask_host: 0,
            wan_count: 0,
            flags: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WanState {
    pub enabled: u32,
    /// 1 = health probe UP, 0 = DOWN (updated atomically by userspace prober in <1ms).
    pub up: u32,
    /// Relative load-balance weight (>= 1 when enabled).
    pub weight: u32,
    /// Failover priority (lower value = higher priority, e.g. 10 before 20).
    pub metric: u32,
    /// Smoothed EWMA RTT in microseconds (0 = unmeasured).
    pub rtt_us: u32,
    /// Policy routing fwmark value (e.g. 0x1000_0000 for slot 0).
    pub fwmark: u32,
    /// Linux routing table ID (e.g. 1000 for slot 0).
    pub table_id: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PolicyRule {
    /// RULE_ACTION_DEFAULT / RULE_ACTION_PIN / RULE_ACTION_MODE.
    pub action: u32,
    /// Target WAN slot (0..MAX_WANS) when `action == RULE_ACTION_PIN`.
    pub wan_idx: u32,
    /// Selection mode override when `action == RULE_ACTION_MODE`.
    pub mode: u32,
    /// 1 = fall back to global selection if pinned WAN is down; 0 = strict pin (keep mark).
    pub fallback: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StickyEntry {
    pub last_seen_ns: u64,
    pub wan_idx: u32,
    pub fwmark: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WanCounters {
    pub pkts: u64,
    pub bytes: u64,
    pub sticky_hits: u64,
    pub failover_reroutes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GlobalCounters {
    pub total_pkts: u64,
    pub total_bytes: u64,
    pub bypassed_local: u64,
    pub client_hits: u64,
    pub lpm_hits: u64,
    pub sticky_hits: u64,
    pub sticky_misses: u64,
    pub failover_reroutes: u64,
    pub no_wan_up: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for GlobalConfig {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for WanState {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for PolicyRule {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for StickyEntry {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for WanCounters {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for GlobalCounters {}

/// Pure-Rust WAN selection algorithm shared between eBPF and host unit tests.
#[inline(always)]
pub fn select_wan_slot(wans: &[WanState; MAX_WANS], wan_count: u32, mode: u32, hash: u32) -> i32 {
    let limit = if (wan_count as usize) > MAX_WANS {
        MAX_WANS
    } else {
        wan_count as usize
    };
    if limit == 0 {
        return -1;
    }

    if mode == MODE_WEIGHTED {
        let mut total_w: u32 = 0;
        let mut i = 0usize;
        while i < MAX_WANS {
            if i < limit && wans[i].enabled != 0 && wans[i].up != 0 {
                let w = if wans[i].weight > 0 { wans[i].weight } else { 1 };
                total_w = total_w.saturating_add(w);
            }
            i += 1;
        }
        if total_w == 0 {
            return -1;
        }
        let target = hash % total_w;
        let mut acc: u32 = 0;
        let mut j = 0usize;
        while j < MAX_WANS {
            if j < limit && wans[j].enabled != 0 && wans[j].up != 0 {
                let w = if wans[j].weight > 0 { wans[j].weight } else { 1 };
                acc = acc.saturating_add(w);
                if target < acc {
                    return j as i32;
                }
            }
            j += 1;
        }
        return -1;
    }

    if mode == MODE_LOWEST_RTT {
        let mut best_idx: i32 = -1;
        let mut best_rtt: u32 = u32::MAX;
        let mut best_metric: u32 = u32::MAX;
        let mut i = 0usize;
        while i < MAX_WANS {
            if i < limit && wans[i].enabled != 0 && wans[i].up != 0 {
                let rtt = if wans[i].rtt_us > 0 {
                    wans[i].rtt_us
                } else {
                    u32::MAX - 1
                };
                if best_idx < 0
                    || rtt < best_rtt
                    || (rtt == best_rtt && wans[i].metric < best_metric)
                {
                    best_idx = i as i32;
                    best_rtt = rtt;
                    best_metric = wans[i].metric;
                }
            }
            i += 1;
        }
        return best_idx;
    }

    // Default: MODE_FAILOVER (lowest metric among enabled & UP WANs)
    let mut best_idx: i32 = -1;
    let mut best_metric: u32 = u32::MAX;
    let mut i = 0usize;
    while i < MAX_WANS {
        if i < limit && wans[i].enabled != 0 && wans[i].up != 0 {
            if best_idx < 0 || wans[i].metric < best_metric {
                best_idx = i as i32;
                best_metric = wans[i].metric;
            }
        }
        i += 1;
    }
    best_idx
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_wan(up: u32, weight: u32, metric: u32, rtt_us: u32, slot: u32) -> WanState {
        WanState {
            enabled: 1,
            up,
            weight,
            metric,
            rtt_us,
            fwmark: wan_slot_mark(slot),
            table_id: 1000 + slot,
            pad: 0,
        }
    }

    #[test]
    fn wan_marks_fit_within_high_nibble_without_overlap() {
        for slot in 0..(MAX_WANS as u32) {
            let m = wan_slot_mark(slot);
            assert_ne!(m, 0);
            assert_eq!(m & !MWAN_MARK_MASK, 0);
            assert_eq!(m & 0x0100_0000, 0, "must not collide with campus-qos media mark");
            assert_eq!(m & 0x000f_ffff, 0, "must not collide with ua2f-rs mark space");
        }
    }

    #[test]
    fn failover_selects_lowest_metric_healthy_wan() {
        let mut wans = [WanState::default(); MAX_WANS];
        wans[0] = mk_wan(1, 1, 20, 15_000, 0);
        wans[1] = mk_wan(1, 1, 10, 30_000, 1);
        assert_eq!(select_wan_slot(&wans, 2, MODE_FAILOVER, 42), 1);

        // Primary (slot 1) goes down -> automatically shifts to slot 0
        wans[1].up = 0;
        assert_eq!(select_wan_slot(&wans, 2, MODE_FAILOVER, 42), 0);

        // All down -> -1
        wans[0].up = 0;
        assert_eq!(select_wan_slot(&wans, 2, MODE_FAILOVER, 42), -1);
    }

    #[test]
    fn weighted_selection_respects_ratios_and_skips_down_wans() {
        let mut wans = [WanState::default(); MAX_WANS];
        wans[0] = mk_wan(1, 3, 10, 10_000, 0);
        wans[1] = mk_wan(1, 1, 20, 10_000, 1);
        let mut c0 = 0;
        let mut c1 = 0;
        for h in 0..400u32 {
            match select_wan_slot(&wans, 2, MODE_WEIGHTED, h) {
                0 => c0 += 1,
                1 => c1 += 1,
                other => panic!("unexpected slot {other}"),
            }
        }
        assert_eq!(c0, 300);
        assert_eq!(c1, 100);

        wans[0].up = 0;
        for h in 0..20u32 {
            assert_eq!(select_wan_slot(&wans, 2, MODE_WEIGHTED, h), 1);
        }
    }

    #[test]
    fn lowest_rtt_prefers_faster_healthy_wan() {
        let mut wans = [WanState::default(); MAX_WANS];
        wans[0] = mk_wan(1, 1, 10, 45_000, 0);
        wans[1] = mk_wan(1, 1, 20, 12_000, 1);
        assert_eq!(select_wan_slot(&wans, 2, MODE_LOWEST_RTT, 0), 1);

        wans[1].rtt_us = 80_000;
        assert_eq!(select_wan_slot(&wans, 2, MODE_LOWEST_RTT, 0), 0);
    }

    #[test]
    fn lpm_key_preserves_network_byte_order_bytes() {
        let ip_host = u32::from_be_bytes([10, 88, 1, 0]);
        let key_u32 = ipv4_to_lpm_key(ip_host);
        assert_eq!(key_u32.to_ne_bytes(), [10, 88, 1, 0]);
    }
}
