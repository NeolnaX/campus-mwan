#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_ktime_get_ns, bpf_skb_load_bytes},
    macros::{classifier, map},
    maps::{lpm_trie::Key, Array, HashMap, LpmTrie, LruHashMap, PerCpuArray},
    programs::TcContext,
};
use mwan_common::{
    ipv4_to_lpm_key, GlobalConfig, GlobalCounters, PolicyRule, StickyEntry, WanCounters, WanState,
    CFG_FLAG_PRESERVE_MARK, MAX_WANS, MODE_LOWEST_RTT, MODE_WEIGHTED, MWAN_MARK_MASK,
    RULE_ACTION_MODE, RULE_ACTION_PIN, STICKY_DST, STICKY_FLOW as STICKY_MODE_FLOW, STICKY_NONE,
    STICKY_SRC,
};

// Return TC_ACT_UNSPEC (-1) so downstream clsact classifiers on br-lan
// (e.g. uarf-ebpf and campus-qos) continue executing regardless of attach order.
const TC_ACT_OK: i32 = -1;

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct MwanScratch {
    pub key_buf: [u8; 16],
}

#[map]
static GLOBAL_CFG: Array<GlobalConfig> = Array::with_max_entries(1, 0);

#[map]
static WAN_TABLE: Array<WanState> = Array::with_max_entries(MAX_WANS as u32, 0);

#[map]
static CLIENT_POLICY: HashMap<u32, PolicyRule> = HashMap::with_max_entries(256, 0);

const BPF_F_NO_PREALLOC: u32 = 1;

#[map]
static POLICY_LPM: LpmTrie<u32, PolicyRule> = LpmTrie::with_max_entries(1024, BPF_F_NO_PREALLOC);

#[map]
static STICKY_FLOW: LruHashMap<u32, StickyEntry> = LruHashMap::with_max_entries(16384, 0);

#[map]
static GLOBAL_STATS: PerCpuArray<GlobalCounters> = PerCpuArray::with_max_entries(1, 0);

#[map]
static WAN_STATS: PerCpuArray<WanCounters> = PerCpuArray::with_max_entries(MAX_WANS as u32, 0);

#[map]
static SCRATCH: PerCpuArray<MwanScratch> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn read_be16(buf: &[u8], off: usize) -> u16 {
    ((buf[off] as u16) << 8) | (buf[off + 1] as u16)
}

#[inline(always)]
fn read_be32(buf: &[u8], off: usize) -> u32 {
    ((buf[off] as u32) << 24)
        | ((buf[off + 1] as u32) << 16)
        | ((buf[off + 2] as u32) << 8)
        | (buf[off + 3] as u32)
}

#[inline(always)]
fn is_local_or_multicast(ip_host: u32) -> bool {
    let b0 = (ip_host >> 24) as u8;
    b0 == 0 || b0 == 127 || b0 >= 224 || ip_host == 0xFFFF_FFFF
}

#[inline(never)]
fn hash_scratch_bytes(len: u32) -> u32 {
    let Some(sc_ptr) = SCRATCH.get_ptr(0) else {
        return 1;
    };
    let max_len = if len > 13 { 13usize } else { len as usize };
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0usize;
    while i < 13 {
        if i >= max_len {
            break;
        }
        let b = unsafe { core::ptr::read_volatile(&(*sc_ptr).key_buf[i]) };
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    if h == 0 {
        1
    } else {
        h
    }
}

#[inline(never)]
fn compute_sticky_hash(
    sticky_mode: u32,
    proto: u8,
    src_ip: u32,
    dst_ip: u32,
    sport_dport: u32,
) -> u32 {
    let Some(sc_ptr) = SCRATCH.get_ptr_mut(0) else {
        return 1;
    };
    unsafe {
        let buf = &mut (*sc_ptr).key_buf;
        buf[0] = (src_ip >> 24) as u8;
        buf[1] = (src_ip >> 16) as u8;
        buf[2] = (src_ip >> 8) as u8;
        buf[3] = src_ip as u8;
        buf[4] = (dst_ip >> 24) as u8;
        buf[5] = (dst_ip >> 16) as u8;
        buf[6] = (dst_ip >> 8) as u8;
        buf[7] = dst_ip as u8;
        buf[8] = proto;
        buf[9] = (sport_dport >> 24) as u8;
        buf[10] = (sport_dport >> 16) as u8;
        buf[11] = (sport_dport >> 8) as u8;
        buf[12] = sport_dport as u8;
    }
    let len = if sticky_mode == STICKY_SRC {
        4
    } else if sticky_mode == STICKY_DST {
        8
    } else {
        13
    };
    hash_scratch_bytes(len)
}

#[inline(never)]
fn is_wan_healthy(wan_idx: u32) -> bool {
    if wan_idx >= MAX_WANS as u32 {
        return false;
    }
    match WAN_TABLE.get_ptr(wan_idx) {
        Some(w) => unsafe { (*w).enabled != 0 && (*w).up != 0 },
        None => false,
    }
}

#[inline(never)]
fn select_wan_from_map(mode: u32, hash: u32, wan_count: u32) -> i32 {
    let limit = if wan_count > MAX_WANS as u32 {
        MAX_WANS as u32
    } else {
        wan_count
    };
    if limit == 0 {
        return -1;
    }

    if mode == MODE_WEIGHTED {
        let mut total_w: u32 = 0;
        let mut i: u32 = 0;
        while i < MAX_WANS as u32 {
            if i < limit {
                if let Some(w) = WAN_TABLE.get_ptr(i) {
                    unsafe {
                        if (*w).enabled != 0 && (*w).up != 0 {
                            let wt = if (*w).weight > 0 { (*w).weight } else { 1 };
                            total_w = total_w.saturating_add(wt);
                        }
                    }
                }
            }
            i += 1;
        }
        if total_w == 0 {
            return -1;
        }
        let target = hash % total_w;
        let mut acc: u32 = 0;
        let mut j: u32 = 0;
        while j < MAX_WANS as u32 {
            if j < limit {
                if let Some(w) = WAN_TABLE.get_ptr(j) {
                    unsafe {
                        if (*w).enabled != 0 && (*w).up != 0 {
                            let wt = if (*w).weight > 0 { (*w).weight } else { 1 };
                            acc = acc.saturating_add(wt);
                            if target < acc {
                                return j as i32;
                            }
                        }
                    }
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
        let mut i: u32 = 0;
        while i < MAX_WANS as u32 {
            if i < limit {
                if let Some(w) = WAN_TABLE.get_ptr(i) {
                    unsafe {
                        if (*w).enabled != 0 && (*w).up != 0 {
                            let rtt = if (*w).rtt_us > 0 {
                                (*w).rtt_us
                            } else {
                                u32::MAX - 1
                            };
                            let metric = (*w).metric;
                            if best_idx < 0
                                || rtt < best_rtt
                                || (rtt == best_rtt && metric < best_metric)
                            {
                                best_idx = i as i32;
                                best_rtt = rtt;
                                best_metric = metric;
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        return best_idx;
    }

    // Default: MODE_FAILOVER (lowest metric among enabled & UP WANs)
    let mut best_idx: i32 = -1;
    let mut best_metric: u32 = u32::MAX;
    let mut i: u32 = 0;
    while i < MAX_WANS as u32 {
        if i < limit {
            if let Some(w) = WAN_TABLE.get_ptr(i) {
                unsafe {
                    if (*w).enabled != 0 && (*w).up != 0 {
                        let metric = (*w).metric;
                        if best_idx < 0 || metric < best_metric {
                            best_idx = i as i32;
                            best_metric = metric;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    best_idx
}

#[inline(never)]
fn lookup_lpm_rule(dst_ip_host: u32) -> PolicyRule {
    let key = Key::new(32, ipv4_to_lpm_key(dst_ip_host));
    match POLICY_LPM.get(&key) {
        Some(r) => *r,
        None => PolicyRule::default(),
    }
}

#[inline(never)]
fn sticky_lookup_or_update(
    sticky_key: u32,
    now: u64,
    timeout_ns: u64,
    mode_and_count: u64,
) -> u64 {
    // Packed return: low 32 bits = chosen_wan (i32 as u32), high 32 bits = flags (1=hit, 2=failover).
    let eff_mode = (mode_and_count >> 32) as u32;
    let wan_count = mode_and_count as u32;

    if let Some(entry_ptr) = STICKY_FLOW.get_ptr_mut(&sticky_key) {
        let (last_ns, prev_wan) = unsafe { ((*entry_ptr).last_seen_ns, (*entry_ptr).wan_idx) };
        if timeout_ns == 0 || now.saturating_sub(last_ns) <= timeout_ns {
            if is_wan_healthy(prev_wan) {
                unsafe {
                    (*entry_ptr).last_seen_ns = now;
                }
                return (1u64 << 32) | (prev_wan as u64);
            }
            // Previous sticky WAN went DOWN: immediately re-elect a healthy WAN.
            let next_wan = select_wan_from_map(eff_mode, sticky_key, wan_count);
            if next_wan >= 0 {
                let fwmark = match WAN_TABLE.get_ptr(next_wan as u32) {
                    Some(w) => unsafe { (*w).fwmark },
                    None => 0,
                };
                unsafe {
                    (*entry_ptr).last_seen_ns = now;
                    (*entry_ptr).wan_idx = next_wan as u32;
                    (*entry_ptr).fwmark = fwmark;
                }
            }
            return (2u64 << 32) | ((next_wan as u32) as u64);
        }
    }

    let chosen = select_wan_from_map(eff_mode, sticky_key, wan_count);
    if chosen >= 0 {
        let fwmark = match WAN_TABLE.get_ptr(chosen as u32) {
            Some(w) => unsafe { (*w).fwmark },
            None => 0,
        };
        let entry = StickyEntry {
            last_seen_ns: now,
            wan_idx: chosen as u32,
            fwmark,
        };
        let _ = STICKY_FLOW.insert(&sticky_key, &entry, 0);
    }
    (chosen as u32) as u64
}

#[inline(never)]
fn handle_ipv4(ctx: &TcContext) -> i32 {
    let Some(cfg_ptr) = GLOBAL_CFG.get_ptr(0) else {
        return TC_ACT_OK;
    };
    let (enabled, default_mode, sticky_mode, sticky_timeout_s, lan_ip, lan_mask, wan_count, flags) = unsafe {
        (
            (*cfg_ptr).enabled,
            (*cfg_ptr).default_mode,
            (*cfg_ptr).sticky_mode,
            (*cfg_ptr).sticky_timeout_s,
            (*cfg_ptr).lan_ip_host,
            (*cfg_ptr).lan_mask_host,
            (*cfg_ptr).wan_count,
            (*cfg_ptr).flags,
        )
    };
    if enabled == 0 || wan_count == 0 {
        return TC_ACT_OK;
    }

    if (flags & CFG_FLAG_PRESERVE_MARK) != 0
        && (unsafe { (*ctx.skb.skb).mark } & MWAN_MARK_MASK) != 0
    {
        return TC_ACT_OK;
    }

    let mut hdr = [0u8; 34];
    if unsafe {
        bpf_skb_load_bytes(
            ctx.skb.skb as *const _,
            0,
            hdr.as_mut_ptr() as *mut _,
            34,
        )
    } < 0
    {
        return TC_ACT_OK;
    }
    if read_be16(&hdr, 12) != ETH_P_IP {
        return TC_ACT_OK;
    }
    let ver_ihl = hdr[ETH_HDR_LEN];
    if (ver_ihl >> 4) != 4 {
        return TC_ACT_OK;
    }
    let ihl = ((ver_ihl & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > 60 {
        return TC_ACT_OK;
    }

    let frag_flags = read_be16(&hdr, ETH_HDR_LEN + 6);
    let is_non_initial_frag = (frag_flags & 0x1fff) != 0;
    let proto = hdr[ETH_HDR_LEN + 9];
    let src_ip = read_be32(&hdr, ETH_HDR_LEN + 12);
    let dst_ip = read_be32(&hdr, ETH_HDR_LEN + 16);

    let Some(gs_ptr) = GLOBAL_STATS.get_ptr_mut(0) else {
        return TC_ACT_OK;
    };

    if is_local_or_multicast(src_ip) || is_local_or_multicast(dst_ip) {
        unsafe { (*gs_ptr).bypassed_local += 1 };
        return TC_ACT_OK;
    }
    if lan_ip != 0 && (src_ip == lan_ip || dst_ip == lan_ip) {
        unsafe { (*gs_ptr).bypassed_local += 1 };
        return TC_ACT_OK;
    }
    if lan_mask != 0 && (src_ip & lan_mask) == (dst_ip & lan_mask) {
        unsafe { (*gs_ptr).bypassed_local += 1 };
        return TC_ACT_OK;
    }
    if lan_mask != 0 && lan_ip != 0 && (src_ip & lan_mask) != (lan_ip & lan_mask) {
        unsafe { (*gs_ptr).bypassed_local += 1 };
        return TC_ACT_OK;
    }

    let mut ports = [0u8; 4];
    let sport_dport: u32 = if !is_non_initial_frag && (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        let l4_off = (ETH_HDR_LEN + ihl) as u32;
        if unsafe {
            bpf_skb_load_bytes(
                ctx.skb.skb as *const _,
                l4_off,
                ports.as_mut_ptr() as *mut _,
                4,
            )
        } == 0
        {
            read_be32(&ports, 0)
        } else {
            0
        }
    } else {
        0
    };

    let pkt_len = ctx.len() as u64;
    let mut chosen_wan: i32 = -1;
    let mut eff_mode = default_mode;
    let mut sticky_flags: u32 = 0;

    // 1. Per-client LAN IP policy override (highest priority)
    let mut rule = PolicyRule::default();
    if let Some(cp) = CLIENT_POLICY.get_ptr(&src_ip) {
        rule = unsafe { *cp };
        if rule.action != 0 {
            unsafe { (*gs_ptr).client_hits += 1 };
        }
    }

    // 2. Destination CIDR LPM policy (if no client rule matched)
    if rule.action == 0 {
        rule = lookup_lpm_rule(dst_ip);
        if rule.action != 0 {
            unsafe { (*gs_ptr).lpm_hits += 1 };
        }
    }

    if rule.action == RULE_ACTION_PIN {
        if is_wan_healthy(rule.wan_idx) {
            chosen_wan = rule.wan_idx as i32;
        } else if rule.fallback == 0 && rule.wan_idx < MAX_WANS as u32 {
            // Strict pin without fallback: preserve pinned WAN mark so traffic never leaks onto another WAN.
            chosen_wan = rule.wan_idx as i32;
        } else {
            unsafe { (*gs_ptr).failover_reroutes += 1 };
        }
    } else if rule.action == RULE_ACTION_MODE {
        eff_mode = rule.mode;
    }

    // 3. Sticky lookup / WAN election
    if chosen_wan < 0 {
        let key_mode = if sticky_mode == STICKY_NONE {
            STICKY_MODE_FLOW
        } else {
            sticky_mode
        };
        let sticky_key = compute_sticky_hash(key_mode, proto, src_ip, dst_ip, sport_dport);
        if sticky_mode == STICKY_NONE {
            chosen_wan = select_wan_from_map(eff_mode, sticky_key, wan_count);
            unsafe { (*gs_ptr).sticky_misses += 1 };
        } else {
            let now = unsafe { bpf_ktime_get_ns() };
            let timeout_ns = (sticky_timeout_s as u64).saturating_mul(1_000_000_000);
            let mode_and_count = ((eff_mode as u64) << 32) | (wan_count as u64);
            let packed = sticky_lookup_or_update(sticky_key, now, timeout_ns, mode_and_count);
            let w = (packed as u32) as i32;
            let sf = (packed >> 32) as u32;
            chosen_wan = w;
            sticky_flags = sf;
            unsafe {
                if (sf & 1) != 0 {
                    (*gs_ptr).sticky_hits += 1;
                } else {
                    (*gs_ptr).sticky_misses += 1;
                }
                if (sf & 2) != 0 {
                    (*gs_ptr).failover_reroutes += 1;
                }
            }
        }
    }

    if chosen_wan < 0 || (chosen_wan as u32) >= MAX_WANS as u32 {
        unsafe { (*gs_ptr).no_wan_up += 1 };
        return TC_ACT_OK;
    }

    let widx = chosen_wan as u32;
    let fwmark = match WAN_TABLE.get_ptr(widx) {
        Some(w) => unsafe { (*w).fwmark },
        None => return TC_ACT_OK,
    };

    unsafe {
        let cur_mark = (*ctx.skb.skb).mark;
        (*ctx.skb.skb).mark = (cur_mark & !MWAN_MARK_MASK) | (fwmark & MWAN_MARK_MASK);
        (*gs_ptr).total_pkts += 1;
        (*gs_ptr).total_bytes += pkt_len;
        if let Some(ws) = WAN_STATS.get_ptr_mut(widx) {
            (*ws).pkts += 1;
            (*ws).bytes += pkt_len;
            if (sticky_flags & 1) != 0 {
                (*ws).sticky_hits += 1;
            }
            if (sticky_flags & 2) != 0 {
                (*ws).failover_reroutes += 1;
            }
        }
    }

    TC_ACT_OK
}

/// Attached to `br-lan` INGRESS via `clsact` (`SchedClassifier`): classifies pre-NAT LAN flows
/// and stamps policy-routing bits (`0xF000_0000`) onto `skb->mark`.
#[classifier]
pub fn mwan_lan_ingress(ctx: TcContext) -> i32 {
    handle_ipv4(&ctx)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
