use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

use mwan_common::MWAN_MARK_MASK;

use crate::config::WanConfig;

const SUPPRESS_RULE_PREF: u32 = 900;
const WAN_RULE_PREF_BASE: u32 = 1000;

pub struct RouteManager {
    installed_suppress: bool,
    /// slot -> (table_id, resolved_gateway)
    managed_slots: BTreeMap<u32, (u32, Option<Ipv4Addr>)>,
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
            managed_slots: BTreeMap::new(),
        }
    }

    pub fn resolved_gateway(&self, slot: u32) -> Option<Ipv4Addr> {
        self.managed_slots.get(&slot).and_then(|(_, gw)| *gw)
    }

    /// Synchronizes Linux per-WAN routing tables (`table 1000+slot`), `ip rule fwmark`,
    /// and loose `rp_filter=2` so symmetric/asymmetric multi-WAN replies are never dropped.
    pub fn sync_routes(&mut self, wans: &[WanConfig], manage_routes: bool) {
        if !manage_routes {
            return;
        }

        // Ensure connected/static routes in `main` win over fwmark policy rules, while
        // default route (prefix length 0) falls through to per-WAN fwmark tables.
        if !self.installed_suppress {
            let _ = run_ip(&["rule", "del", "pref", &SUPPRESS_RULE_PREF.to_string()]);
            if run_ip(&[
                "rule",
                "add",
                "pref",
                &SUPPRESS_RULE_PREF.to_string(),
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]) {
                self.installed_suppress = true;
            }
        }

        let proc_route = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let mut active_slots = BTreeSet::new();

        for wan in wans {
            if !wan.enabled {
                continue;
            }
            active_slots.insert(wan.slot);
            set_loose_rp_filter(&wan.dev);

            let gw = wan
                .gateway
                .or_else(|| parse_gateway_from_proc_route(&proc_route, &wan.dev));
            let tbl = wan.table_id.to_string();

            if let Some(gw_ip) = gw {
                let gw_s = gw_ip.to_string();
                let _ = run_ip(&[
                    "route", "replace", "default", "via", &gw_s, "dev", &wan.dev, "table", &tbl,
                ]);
            } else {
                // Point-to-point / PPPoE WANs may have no gateway IP in /proc/net/route
                let _ = run_ip(&[
                    "route", "replace", "default", "dev", &wan.dev, "table", &tbl,
                ]);
            }

            let pref = (WAN_RULE_PREF_BASE + wan.slot).to_string();
            let mark_spec = format!("{:#x}/{:#x}", wan.fwmark, MWAN_MARK_MASK);
            let _ = run_ip(&["rule", "del", "pref", &pref]);
            let _ = run_ip(&[
                "rule", "add", "pref", &pref, "fwmark", &mark_spec, "lookup", &tbl,
            ]);

            self.managed_slots.insert(wan.slot, (wan.table_id, gw));
        }

        // Remove stale slots from previous config
        let stale: Vec<u32> = self
            .managed_slots
            .keys()
            .copied()
            .filter(|s| !active_slots.contains(s))
            .collect();
        for slot in stale {
            if let Some((tbl_id, _)) = self.managed_slots.remove(&slot) {
                let pref = (WAN_RULE_PREF_BASE + slot).to_string();
                let _ = run_ip(&["rule", "del", "pref", &pref]);
                let _ = run_ip(&["route", "flush", "table", &tbl_id.to_string()]);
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
        if self.installed_suppress {
            let _ = run_ip(&["rule", "del", "pref", &SUPPRESS_RULE_PREF.to_string()]);
            self.installed_suppress = false;
        }
        let slots: Vec<(u32, u32)> = self
            .managed_slots
            .iter()
            .map(|(&s, &(t, _))| (s, t))
            .collect();
        self.managed_slots.clear();
        for (slot, tbl_id) in slots {
            let pref = (WAN_RULE_PREF_BASE + slot).to_string();
            let _ = run_ip(&["rule", "del", "pref", &pref]);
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

fn set_loose_rp_filter(dev: &str) {
    if dev.is_empty() || dev.contains('/') || dev.contains("..") {
        return;
    }
    let path = format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter");
    let _ = fs::write(&path, b"2\n");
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
}
