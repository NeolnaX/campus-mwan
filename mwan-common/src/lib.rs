#![no_std]

pub const MAX_WANS: usize = 24;
pub const WEIGHT_TABLE_LEN: usize = 128;
pub const MWAN_EBPF_ABI_VERSION: u32 = 2;

/// High 6 bits of skb->mark reserved for policy routing (slots 0..23 -> 0x0400_0000 .. 0x6000_0000).
/// Strictly orthogonal to ua2f-rs (0x000f_ffff) and campus-qos media mark (0x0100_0000).
pub const MWAN_MARK_MASK: u32 = 0xFC00_0000;
pub const MWAN_MARK_SHIFT: u32 = 26;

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
pub const CFG_FLAG_HAS_CLIENT_RULES: u32 = 1 << 1;
pub const CFG_FLAG_HAS_LPM_RULES: u32 = 1 << 2;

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
#[derive(Clone, Copy, Debug)]
pub struct WanSchedule {
    /// Precomputed best healthy WAN slot for MODE_FAILOVER (-1 if no WAN healthy).
    pub best_failover: i32,
    /// Precomputed best healthy WAN slot for MODE_LOWEST_RTT (-1 if no WAN healthy).
    pub best_lowest_rtt: i32,
    /// 1 if at least one healthy WAN populates `weighted_ring`, 0 otherwise.
    pub weighted_valid: u32,
    pub pad: u32,
    /// Power-of-2 (128-slot) pre-expanded weighted distribution table for O(1) eBPF lookup (`hash & 127`).
    pub weighted_ring: [u8; WEIGHT_TABLE_LEN],
}

impl Default for WanSchedule {
    fn default() -> Self {
        Self {
            best_failover: -1,
            best_lowest_rtt: -1,
            weighted_valid: 0,
            pad: 0,
            weighted_ring: [0u8; WEIGHT_TABLE_LEN],
        }
    }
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
unsafe impl aya::Pod for WanSchedule {}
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

/// Builds an O(1) `WanSchedule` snapshot from the current `WAN_TABLE` for zero-loop eBPF lookup.
pub fn compute_wan_schedule(wans: &[WanState; MAX_WANS], wan_count: u32) -> WanSchedule {
    let mut sched = WanSchedule::default();
    let limit = if (wan_count as usize) > MAX_WANS {
        MAX_WANS
    } else {
        wan_count as usize
    };
    if limit == 0 {
        return sched;
    }

    sched.best_failover = select_wan_slot(wans, wan_count, MODE_FAILOVER, 0);
    sched.best_lowest_rtt = select_wan_slot(wans, wan_count, MODE_LOWEST_RTT, 0);

    let mut total_w: u64 = 0;
    let mut first_healthy: i32 = -1;
    let mut i = 0usize;
    while i < limit {
        if wans[i].enabled != 0 && wans[i].up != 0 {
            if first_healthy < 0 {
                first_healthy = i as i32;
            }
            let w = if wans[i].weight > 0 { wans[i].weight } else { 1 };
            total_w += w as u64;
        }
        i += 1;
    }
    if total_w == 0 || first_healthy < 0 {
        return sched;
    }

    // Proportional fill across all 128 slots so eBPF needs only `(hash & 127)` with zero modulo/loops.
    let mut counts = [0usize; MAX_WANS];
    let mut assigned: usize = 0;
    i = 0;
    while i < limit {
        if wans[i].enabled != 0 && wans[i].up != 0 {
            let w = if wans[i].weight > 0 { wans[i].weight } else { 1 } as u64;
            let mut c = ((w * (WEIGHT_TABLE_LEN as u64)) / total_w) as usize;
            if c == 0 {
                c = 1;
            }
            counts[i] = c;
            assigned += c;
        }
        i += 1;
    }

    // Trim if min-1 guarantee pushed sum above WEIGHT_TABLE_LEN
    while assigned > WEIGHT_TABLE_LEN {
        let mut max_idx = 0usize;
        let mut max_c = 0usize;
        i = 0;
        while i < limit {
            if counts[i] > max_c {
                max_c = counts[i];
                max_idx = i;
            }
            i += 1;
        }
        if max_c <= 1 {
            break;
        }
        counts[max_idx] -= 1;
        assigned -= 1;
    }

    // Distribute remaining slots to healthy WANs with largest fractional remainder
    while assigned < WEIGHT_TABLE_LEN {
        let mut best_i = first_healthy as usize;
        let mut best_rem: i64 = i64::MIN;
        i = 0;
        while i < limit {
            if wans[i].enabled != 0 && wans[i].up != 0 {
                let w = if wans[i].weight > 0 { wans[i].weight } else { 1 } as i64;
                let rem = w * (WEIGHT_TABLE_LEN as i64) - (counts[i] as i64) * (total_w as i64);
                if rem > best_rem {
                    best_rem = rem;
                    best_i = i;
                }
            }
            i += 1;
        }
        counts[best_i] += 1;
        assigned += 1;
    }

    // Smooth Weighted Round-Robin (Nginx SWRR) over the target slot counts so every
    // contiguous window of `weighted_ring` matches the configured weight ratio.
    let mut cur_w = [0i64; MAX_WANS];
    let mut rem_counts = counts;
    let total_slots = WEIGHT_TABLE_LEN as i64;
    let mut pos = 0usize;
    while pos < WEIGHT_TABLE_LEN {
        let mut best_i: Option<usize> = None;
        let mut best_w: i64 = i64::MIN;
        i = 0;
        while i < limit {
            if rem_counts[i] > 0 {
                cur_w[i] += counts[i] as i64;
                if cur_w[i] > best_w {
                    best_w = cur_w[i];
                    best_i = Some(i);
                }
            }
            i += 1;
        }
        if let Some(chosen) = best_i {
            sched.weighted_ring[pos] = chosen as u8;
            rem_counts[chosen] -= 1;
            cur_w[chosen] -= total_slots;
        } else {
            sched.weighted_ring[pos] = first_healthy as u8;
        }
        pos += 1;
    }

    sched.weighted_valid = 1;
    sched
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

    #[test]
    fn schedule_precomputes_o1_ring_for_3_to_1_and_20_wans() {
        let mut wans = [WanState::default(); MAX_WANS];
        wans[0] = mk_wan(1, 3, 10, 40_000, 0);
        wans[1] = mk_wan(1, 1, 20, 12_000, 1);
        let s = compute_wan_schedule(&wans, 2);
        assert_eq!(s.best_failover, 0);
        assert_eq!(s.best_lowest_rtt, 1);
        assert_eq!(s.weighted_valid, 1);
        let c0 = s.weighted_ring.iter().filter(|&&x| x == 0).count();
        let c1 = s.weighted_ring.iter().filter(|&&x| x == 1).count();
        assert_eq!(c0, 96);
        assert_eq!(c1, 32);
        // SWRR must spread 3:1 smoothly in every 4-slot window (no tail clumping)
        for win in s.weighted_ring.chunks_exact(4) {
            assert_eq!(win.iter().filter(|&&x| x == 0).count(), 3);
            assert_eq!(win.iter().filter(|&&x| x == 1).count(), 1);
        }

        // 4 equal WANs must cycle 0,1,2,3 across every 4 consecutive slots
        let mut w4 = [WanState::default(); MAX_WANS];
        for i in 0..4usize {
            w4[i] = mk_wan(1, 1, (10 + i * 10) as u32, 10_000, i as u32);
        }
        let s4 = compute_wan_schedule(&w4, 4);
        for win in s4.weighted_ring.chunks_exact(4) {
            assert_eq!(win, &[0, 1, 2, 3]);
        }

        // 20 equal lines (10 accounts x 2 channels)
        let mut w20 = [WanState::default(); MAX_WANS];
        for i in 0..20usize {
            w20[i] = mk_wan(1, 1, (10 + i * 10) as u32, 10_000, i as u32);
        }
        let s20 = compute_wan_schedule(&w20, 20);
        assert_eq!(s20.weighted_valid, 1);
        for i in 0..20u8 {
            let cnt = s20.weighted_ring.iter().filter(|&&x| x == i).count();
            assert!((6..=7).contains(&cnt), "slot {i} got {cnt} slots");
        }
    }
}
