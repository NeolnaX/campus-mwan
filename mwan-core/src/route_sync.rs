use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

use mwan_common::MWAN_MARK_MASK;

use crate::config::WanConfig;

const SUPPRESS_RULE_PREF: u32 = 900;
const WAN_RULE_PREF_BASE: u32 = 1000;
const WAN_SRC_RULE_PREF_BASE: u32 = 1100;
const LOCAL_OUT_RULE_PREF: u32 = 1150;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ManagedSlot {
    table_id: u32,
    fwmark: u32,
    gateway: Option<Ipv4Addr>,
    wan_ip: Option<Ipv4Addr>,
}

pub struct RouteManager {
    installed_suppress: bool,
    global_arp_configured: bool,
    /// slot -> synced routing state
    managed_slots: BTreeMap<u32, ManagedSlot>,
    /// Currently installed router-local output table (`pref 1150 iif lo lookup <tbl>`)
    local_out_table: Option<u32>,
}

impl Default for RouteManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteManager {
    pub fn new() -> Self {
        Self {
            installed_suppress: false,
            global_arp_configured: false,
            managed_slots: BTreeMap::new(),
            local_out_table: None,
        }
    }

    pub fn resolved_gateway(&self, slot: u32) -> Option<Ipv4Addr> {
        self.managed_slots.get(&slot).and_then(|s| s.gateway)
    }

    /// Returns `true` if any enabled non-P2P WAN is still waiting for a DHCP/kernel gateway.
    /// Allows the main loop to poll routes at 2s until all multi-dial macvlans finish DHCP.
    pub fn has_unresolved_gateway(&self, wans: &[WanConfig]) -> bool {
        for wan in wans {
            if !wan.enabled || is_p2p_dev(&wan.dev) {
                continue;
            }
            if wan.gateway.is_some() {
                continue;
            }
            let resolved = self.managed_slots.get(&wan.slot).and_then(|s| s.gateway);
            if resolved.is_none() {
                return true;
            }
        }
        false
    }

    /// Synchronizes Linux per-WAN routing tables (`table 1000+slot`), zero-gap `ip rule fwmark`
    /// + `from <wan_ip>` source rules, connected subnet routes, loose `rp_filter=2`, and
    /// same-subnet `macvlan` ARP isolation (`arp_ignore=1`, `arp_announce=2`, `arp_filter=1`).
    pub fn sync_routes(&mut self, wans: &[WanConfig], manage_routes: bool) {
        if !manage_routes {
            return;
        }

        if !self.global_arp_configured {
            set_global_multiwan_arp_sysctls();
            self.global_arp_configured = true;
        }

        let existing_rules = read_ip_rules();

        // Ensure connected/static routes in `main` win over fwmark policy rules, while
        // default route (prefix length 0) falls through to per-WAN fwmark tables.
        if !has_suppress_rule(&existing_rules, SUPPRESS_RULE_PREF) {
            let pref_s = SUPPRESS_RULE_PREF.to_string();
            let _ = run_ip(&["rule", "del", "pref", &pref_s]);
            if run_ip(&[
                "rule",
                "add",
                "pref",
                &pref_s,
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]) {
                self.installed_suppress = true;
            }
        } else {
            self.installed_suppress = true;
        }

        let proc_route = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let mut active_slots = BTreeSet::new();

        for wan in wans {
            if !wan.enabled {
                continue;
            }
            active_slots.insert(wan.slot);
            set_wan_iface_sysctls(&wan.dev);

            let gw = wan
                .gateway
                .or_else(|| parse_gateway_from_proc_route(&proc_route, &wan.dev));
            let wan_ip = discover_iface_ipv4(&wan.dev);
            let tbl = wan.table_id.to_string();

            // Populate connected subnet routes in the per-WAN table so same-subnet macvlan
            // nexthop/source lookups never depend exclusively on `main`.
            for (net_ip, plen) in parse_connected_routes_from_proc_route(&proc_route, &wan.dev) {
                let cidr = format!("{net_ip}/{plen}");
                if let Some(ip) = wan_ip {
                    let ip_s = ip.to_string();
                    if !run_ip(&[
                        "route", "replace", &cidr, "dev", &wan.dev, "scope", "link", "src", &ip_s,
                        "table", &tbl,
                    ]) {
                        let _ = run_ip(&[
                            "route", "replace", &cidr, "dev", &wan.dev, "scope", "link", "table",
                            &tbl,
                        ]);
                    }
                } else {
                    let _ = run_ip(&[
                        "route", "replace", &cidr, "dev", &wan.dev, "scope", "link", "table", &tbl,
                    ]);
                }
            }

            if let Some(gw_ip) = gw {
                let gw_s = gw_ip.to_string();
                let mut ok = false;
                if let Some(ip) = wan_ip {
                    let ip_s = ip.to_string();
                    ok = run_ip(&[
                        "route", "replace", "default", "via", &gw_s, "dev", &wan.dev, "src", &ip_s,
                        "onlink", "table", &tbl,
                    ]);
                }
                if !ok {
                    ok = run_ip(&[
                        "route", "replace", "default", "via", &gw_s, "dev", &wan.dev, "onlink",
                        "table", &tbl,
                    ]);
                }
                if !ok {
                    let _ = run_ip(&[
                        "route", "replace", "default", "via", &gw_s, "dev", &wan.dev, "table",
                        &tbl,
                    ]);
                }
            } else if is_p2p_dev(&wan.dev) {
                // Point-to-point / PPPoE / WireGuard WANs legitimately have no L3 gateway IP.
                let _ = run_ip(&[
                    "route", "replace", "default", "dev", &wan.dev, "table", &tbl,
                ]);
            }
            // Note: on broadcast Ethernet/macvlan without a DHCP gateway yet, intentionally do
            // NOT install a gateway-less `default dev <dev>` route (which causes ARP failures
            // for every external IP); the 2s fast-sync loop & hotplug will populate it as soon
            // as DHCP finishes.

            let fw_pref_u32 = WAN_RULE_PREF_BASE + wan.slot;
            let prev = self.managed_slots.get(&wan.slot);
            let fw_rule_ok = prev.is_some_and(|p| p.table_id == wan.table_id && p.fwmark == wan.fwmark)
                && has_fwmark_rule(&existing_rules, fw_pref_u32, wan.fwmark, wan.table_id);
            if !fw_rule_ok {
                let pref = fw_pref_u32.to_string();
                let mark_spec = format!("{:#x}/{:#x}", wan.fwmark, MWAN_MARK_MASK);
                while run_ip(&["rule", "del", "pref", &pref]) {}
                let _ = run_ip(&[
                    "rule", "add", "pref", &pref, "fwmark", &mark_spec, "lookup", &tbl,
                ]);
            }

            let src_pref_u32 = WAN_SRC_RULE_PREF_BASE + wan.slot;
            if let Some(ip) = wan_ip {
                let src_rule_ok =
                    prev.is_some_and(|p| p.table_id == wan.table_id && p.wan_ip == Some(ip))
                        && has_src_rule(&existing_rules, src_pref_u32, ip, wan.table_id);
                if !src_rule_ok {
                    let pref = src_pref_u32.to_string();
                    let from_spec = format!("{ip}/32");
                    while run_ip(&["rule", "del", "pref", &pref]) {}
                    let _ = run_ip(&[
                        "rule", "add", "pref", &pref, "from", &from_spec, "lookup", &tbl,
                    ]);
                }
            } else if prev.is_some_and(|p| p.wan_ip.is_some()) {
                let pref = src_pref_u32.to_string();
                while run_ip(&["rule", "del", "pref", &pref]) {}
            }

            self.managed_slots.insert(
                wan.slot,
                ManagedSlot {
                    table_id: wan.table_id,
                    fwmark: wan.fwmark,
                    gateway: gw,
                    wan_ip,
                },
            );
        }

        // Remove stale slots from previous config
        let stale: Vec<u32> = self
            .managed_slots
            .keys()
            .copied()
            .filter(|s| !active_slots.contains(s))
            .collect();
        for slot in stale {
            if let Some(old) = self.managed_slots.remove(&slot) {
                let fw_pref = (WAN_RULE_PREF_BASE + slot).to_string();
                let src_pref = (WAN_SRC_RULE_PREF_BASE + slot).to_string();
                while run_ip(&["rule", "del", "pref", &fw_pref]) {}
                while run_ip(&["rule", "del", "pref", &src_pref]) {}
                let _ = run_ip(&["route", "flush", "table", &old.table_id.to_string()]);
            }
        }
    }

    /// Routes router-originated internet traffic (sysntpd NTP, QoS latency prober, opkg/curl)
    /// through the lowest-metric healthy managed WAN (`pref 1150 iif lo lookup <tbl>`).
    /// Runs AFTER `pref 900` (connected subnets), `1000+slot` (fwmark auth), and `1100+slot`
    /// (`from <wan_ip>` health prober), and BEFORE `main` (which may have an unauthenticated
    /// parent `wan` default route in single-line macvlan multi-dial setups).
    pub fn sync_local_out_rule(
        &mut self,
        wans: &[WanConfig],
        runtime_up: &[bool],
        manage_routes: bool,
    ) {
        if !manage_routes {
            return;
        }
        let target = pick_local_out_table(wans, runtime_up, &self.managed_slots);
        let pref = LOCAL_OUT_RULE_PREF.to_string();
        match target {
            Some(tbl) => {
                let existing = read_ip_rules();
                if self.local_out_table == Some(tbl)
                    && has_local_out_rule(&existing, LOCAL_OUT_RULE_PREF, tbl)
                {
                    return;
                }
                while run_ip(&["rule", "del", "pref", &pref]) {}
                let tbl_s = tbl.to_string();
                if run_ip(&["rule", "add", "pref", &pref, "iif", "lo", "lookup", &tbl_s]) {
                    self.local_out_table = Some(tbl);
                }
            }
            None => {
                if self.local_out_table.is_some() {
                    while run_ip(&["rule", "del", "pref", &pref]) {}
                    self.local_out_table = None;
                }
            }
        }
    }

    /// Optional targeted conntrack flush ONLY for the failed WAN's IP (never global flush).
    pub fn flush_conntrack_for_wan(&self, dev: &str) {
        if let Some(wan_ip) = discover_iface_ipv4(dev) {
            let ip_s = wan_ip.to_string();
            let _ = Command::new("conntrack")
                .args(["-D", "--reply-dst", &ip_s])
                .output();
        }
    }

    /// Cleanly removes all `campus-mwan`-managed `ip rule` and routing table entries.
    pub fn cleanup(&mut self) {
        if self.local_out_table.is_some() {
            let pref = LOCAL_OUT_RULE_PREF.to_string();
            while run_ip(&["rule", "del", "pref", &pref]) {}
            self.local_out_table = None;
        }
        if self.installed_suppress {
            let pref = SUPPRESS_RULE_PREF.to_string();
            while run_ip(&["rule", "del", "pref", &pref]) {}
            self.installed_suppress = false;
        }
        let slots: Vec<(u32, u32)> = self
            .managed_slots
            .iter()
            .map(|(&s, m)| (s, m.table_id))
            .collect();
        self.managed_slots.clear();
        for (slot, tbl_id) in slots {
            let fw_pref = (WAN_RULE_PREF_BASE + slot).to_string();
            let src_pref = (WAN_SRC_RULE_PREF_BASE + slot).to_string();
            while run_ip(&["rule", "del", "pref", &fw_pref]) {}
            while run_ip(&["rule", "del", "pref", &src_pref]) {}
            let _ = run_ip(&["route", "flush", "table", &tbl_id.to_string()]);
        }
    }
}

fn run_ip(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn read_ip_rules() -> String {
    Command::new("ip")
        .args(["-4", "rule", "show"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

pub fn is_p2p_dev(dev: &str) -> bool {
    dev.starts_with("ppp")
        || dev.starts_with("l2tp-")
        || dev.starts_with("wg")
        || dev.starts_with("tun")
        || dev.starts_with("tap")
        || dev.starts_with("utun")
        || dev.starts_with("singtun")
}

fn has_suppress_rule(rules: &str, pref: u32) -> bool {
    let prefix = format!("{pref}:");
    rules.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with(&prefix) && t.contains("lookup main") && t.contains("suppress_prefixlength 0")
    })
}

fn has_fwmark_rule(rules: &str, pref: u32, fwmark: u32, table_id: u32) -> bool {
    let prefix = format!("{pref}:");
    let mark_tok = format!("fwmark {fwmark:#x}/{MWAN_MARK_MASK:#x}");
    let tbl_tok = format!("lookup {table_id}");
    rules.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with(&prefix) && t.contains(&mark_tok) && t.contains(&tbl_tok)
    })
}

fn has_src_rule(rules: &str, pref: u32, wan_ip: Ipv4Addr, table_id: u32) -> bool {
    let prefix = format!("{pref}:");
    let from_host = format!("from {wan_ip} ");
    let from_cidr = format!("from {wan_ip}/32 ");
    let tbl_tok = format!("lookup {table_id}");
    rules.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with(&prefix)
            && (t.contains(&from_host) || t.contains(&from_cidr))
            && t.contains(&tbl_tok)
    })
}

fn has_local_out_rule(rules: &str, pref: u32, table_id: u32) -> bool {
    let prefix = format!("{pref}:");
    let tbl_tok = format!("lookup {table_id}");
    rules.lines().any(|line| {
        let t = line.trim_start();
        t.starts_with(&prefix) && t.contains("iif lo") && t.contains(&tbl_tok)
    })
}

fn pick_local_out_table(
    wans: &[WanConfig],
    runtime_up: &[bool],
    managed_slots: &BTreeMap<u32, ManagedSlot>,
) -> Option<u32> {
    let mut best: Option<(u32, u32, u32)> = None; // (metric, slot, table_id)
    for (idx, wan) in wans.iter().enumerate() {
        if !wan.enabled {
            continue;
        }
        let is_up = runtime_up.get(idx).copied().unwrap_or(false);
        if !is_up {
            continue;
        }
        let has_route = is_p2p_dev(&wan.dev)
            || wan.gateway.is_some()
            || managed_slots
                .get(&wan.slot)
                .and_then(|s| s.gateway)
                .is_some();
        if !has_route {
            continue;
        }
        let key = (wan.metric, wan.slot, wan.table_id);
        if best.map_or(true, |b| (key.0, key.1) < (b.0, b.1)) {
            best = Some(key);
        }
    }
    best.map(|(_, _, tbl)| tbl)
}

fn set_global_multiwan_arp_sysctls() {
    // Prevent ARP flux on same-subnet macvlan / multi-WAN setups so upstream switches
    // and campus BRAS gateways never bind WAN3+'s IP to WAN1's MAC address.
    for scope in ["all", "default"] {
        let _ = fs::write(format!("/proc/sys/net/ipv4/conf/{scope}/arp_ignore"), b"1\n");
        let _ = fs::write(
            format!("/proc/sys/net/ipv4/conf/{scope}/arp_announce"),
            b"2\n",
        );
        let _ = fs::write(format!("/proc/sys/net/ipv4/conf/{scope}/arp_filter"), b"1\n");
    }
}

fn set_wan_iface_sysctls(dev: &str) {
    if dev.is_empty() || dev.contains('/') || dev.contains("..") {
        return;
    }
    let _ = fs::write(format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter"), b"2\n");
    let _ = fs::write(format!("/proc/sys/net/ipv4/conf/{dev}/arp_ignore"), b"1\n");
    let _ = fs::write(
        format!("/proc/sys/net/ipv4/conf/{dev}/arp_announce"),
        b"2\n",
    );
    let _ = fs::write(format!("/proc/sys/net/ipv4/conf/{dev}/arp_filter"), b"1\n");
}

pub fn parse_gateway_from_proc_route(content: &str, dev: &str) -> Option<Ipv4Addr> {
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 7 {
            continue;
        }
        if cols[0] != dev {
            continue;
        }
        // Destination == 00000000 (default route)
        if cols[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if (flags & 0x3) != 0x3 {
            continue;
        }
        let gw_raw = u32::from_str_radix(cols[2], 16).ok()?;
        let gw = Ipv4Addr::from(gw_raw.to_ne_bytes());
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        if best.map_or(true, |(bm, _)| metric < bm) {
            best = Some((metric, gw));
        }
    }
    best.map(|(_, ip)| ip)
}

/// Parses direct connected subnet routes (`RTF_UP` without `RTF_GATEWAY`) for `dev`.
pub fn parse_connected_routes_from_proc_route(content: &str, dev: &str) -> Vec<(Ipv4Addr, u32)> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[0] != dev {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_UP (0x1) and NOT RTF_GATEWAY (0x2)
        if (flags & 0x3) != 0x1 {
            continue;
        }
        let Ok(dst_raw) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(mask_raw) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };
        let mask_host = u32::from_be_bytes(mask_raw.to_ne_bytes());
        if mask_host == 0 {
            continue;
        }
        let plen = mask_host.leading_ones();
        // Skip non-contiguous masks or /32 host routes
        if plen == 0 || plen > 32 || (plen < 32 && (mask_host << plen) != 0) {
            continue;
        }
        let net_ip = Ipv4Addr::from(dst_raw.to_ne_bytes());
        if !out.contains(&(net_ip, plen)) {
            out.push((net_ip, plen));
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn discover_iface_ipv4(dev: &str) -> Option<Ipv4Addr> {
    use std::ffi::CString;
    use std::mem;

    let cdev = CString::new(dev).ok()?;
    let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifaddrs) } != 0 || ifaddrs.is_null() {
        return None;
    }

    let mut found = None;
    let mut cur = ifaddrs;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let name_match = unsafe { libc::strcmp(ifa.ifa_name, cdev.as_ptr()) == 0 };
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if name_match && family == libc::AF_INET {
                let sa = unsafe { *(ifa.ifa_addr as *const libc::sockaddr_in) };
                let _ = mem::size_of_val(&sa);
                found = Some(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)));
                break;
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe {
        libc::freeifaddrs(ifaddrs);
    }
    found
}

#[cfg(not(target_os = "linux"))]
fn discover_iface_ipv4(_dev: &str) -> Option<Ipv4Addr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lowest_metric_default_gateway_from_proc_net_route() {
        let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth1\t00000000\t0101630A\t0003\t0\t0\t10\t00000000\t0\t0\t0
eth2\t00000000\t0102630A\t0003\t0\t0\t20\t00000000\t0\t0\t0
eth2\t0002630A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_gateway_from_proc_route(sample, "eth1"),
            Some(Ipv4Addr::new(10, 99, 1, 1))
        );
        assert_eq!(
            parse_gateway_from_proc_route(sample, "eth2"),
            Some(Ipv4Addr::new(10, 99, 2, 1))
        );
        assert_eq!(parse_gateway_from_proc_route(sample, "eth3"), None);
    }

    #[test]
    fn parses_connected_subnets_and_matches_existing_ip_rules() {
        let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
mdw1\t00000000\tFED4090A\t0003\t0\t0\t100\t00000000\t0\t0\t0
mdw1\t00D4090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
mdm2\t00D4090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_connected_routes_from_proc_route(sample, "mdw1"),
            vec![(Ipv4Addr::new(10, 9, 212, 0), 24)]
        );
        assert_eq!(
            parse_connected_routes_from_proc_route(sample, "mdm2"),
            vec![(Ipv4Addr::new(10, 9, 212, 0), 24)]
        );
        assert!(is_p2p_dev("pppoe-wan"));
        assert!(is_p2p_dev("wg0"));
        assert!(!is_p2p_dev("mdw1"));
        assert!(!is_p2p_dev("eth1"));

        let rules = "\
0:\tfrom all lookup local
900:\tfrom all lookup main suppress_prefixlength 0
1000:\tfrom all fwmark 0x4000000/0xfc000000 lookup 1000
1002:\tfrom all fwmark 0xc000000/0xfc000000 lookup 1002
1102:\tfrom 10.9.212.155 lookup 1002
";
        assert!(has_suppress_rule(rules, 900));
        assert!(has_fwmark_rule(rules, 1000, 0x0400_0000, 1000));
        assert!(has_fwmark_rule(rules, 1002, 0x0c00_0000, 1002));
        assert!(!has_fwmark_rule(rules, 1001, 0x0800_0000, 1001));
        assert!(has_src_rule(
            rules,
            1102,
            Ipv4Addr::new(10, 9, 212, 155),
            1002
        ));
        assert!(!has_src_rule(
            rules,
            1102,
            Ipv4Addr::new(10, 9, 212, 156),
            1002
        ));

        let local_rules = "1150:\tfrom all iif lo lookup 1001\n";
        assert!(has_local_out_rule(local_rules, 1150, 1001));
        assert!(!has_local_out_rule(local_rules, 1150, 1000));
    }

    #[test]
    fn picks_lowest_metric_healthy_wan_for_local_out_rule() {
        let make_wan = |slot: u32, dev: &str, metric: u32, gw: Option<Ipv4Addr>| WanConfig {
            slot,
            name: format!("md_{slot}"),
            dev: dev.to_string(),
            enabled: true,
            weight: 1,
            metric,
            table_id: 1000 + slot,
            fwmark: (slot + 1) << 26,
            gateway: gw,
            probe_mode: crate::config::ProbeMode::Tcp,
            targets: vec![],
            interval_ms: 3000,
            timeout_ms: 1500,
            down_count: 5,
            up_count: 2,
        };
        let wans = vec![
            make_wan(0, "mdw1", 100, Some(Ipv4Addr::new(10, 9, 212, 254))),
            make_wan(1, "mdm2", 110, Some(Ipv4Addr::new(10, 9, 212, 254))),
        ];
        let slots = BTreeMap::new();
        assert_eq!(pick_local_out_table(&wans, &[true, true], &slots), Some(1000));
        // Fails over router-local NTP/prober traffic to mdm2 when mdw1 is down
        assert_eq!(pick_local_out_table(&wans, &[false, true], &slots), Some(1001));
        // Returns None when all WANs are down
        assert_eq!(pick_local_out_table(&wans, &[false, false], &slots), None);
    }
}
