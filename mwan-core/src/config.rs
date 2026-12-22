use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use mwan_common::{
    wan_slot_mark, GlobalConfig, PolicyRule, CFG_FLAG_PRESERVE_MARK, MAX_WANS, MODE_FAILOVER,
    MODE_LOWEST_RTT, MODE_WEIGHTED, RULE_ACTION_MODE, RULE_ACTION_PIN, STICKY_DST, STICKY_FLOW,
    STICKY_NONE, STICKY_SRC,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeMode {
    Tcp,
    Icmp,
    Http,
    None,
}

impl ProbeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeMode::Tcp => "tcp",
            ProbeMode::Icmp => "icmp",
            ProbeMode::Http => "http",
            ProbeMode::None => "none",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "tcp" => ProbeMode::Tcp,
            "icmp" | "ping" => ProbeMode::Icmp,
            "http" => ProbeMode::Http,
            "none" | "off" | "disabled" => ProbeMode::None,
            _ => ProbeMode::Tcp,
        }
    }
}

#[derive(Clone, Debug)]
pub struct WanConfig {
    pub slot: u32,
    pub name: String,
    pub dev: String,
    pub enabled: bool,
    pub weight: u32,
    pub metric: u32,
    pub table_id: u32,
    pub fwmark: u32,
    pub gateway: Option<Ipv4Addr>,
    pub probe_mode: ProbeMode,
    pub targets: Vec<String>,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub down_count: u32,
    pub up_count: u32,
}

#[derive(Clone, Debug)]
pub struct LpmPolicyEntry {
    pub net_host: u32,
    pub prefix_len: u32,
    pub cidr_str: String,
    pub rule: PolicyRule,
}

#[derive(Clone, Debug)]
pub struct ClientPolicyEntry {
    pub ip_host: u32,
    pub rule: PolicyRule,
}

#[derive(Clone, Debug)]
pub struct LoadedConfig {
    pub global: GlobalConfig,
    pub manage_routes: bool,
    pub flush_ct_on_fail: bool,
    pub wans: Vec<WanConfig>,
    pub lpm_rules: Vec<LpmPolicyEntry>,
    pub client_rules: Vec<ClientPolicyEntry>,
}

impl Default for LoadedConfig {
    fn default() -> Self {
        Self {
            global: GlobalConfig::default(),
            manage_routes: true,
            flush_ct_on_fail: false,
            wans: Vec::new(),
            lpm_rules: Vec::new(),
            client_rules: Vec::new(),
        }
    }
}

pub fn parse_ipv4_host(s: &str) -> Option<u32> {
    let addr: Ipv4Addr = s.trim().parse().ok()?;
    Some(u32::from(addr))
}

pub fn format_ipv4_host(ip_host: u32) -> String {
    Ipv4Addr::from(ip_host).to_string()
}

pub fn parse_cidr_host(s: &str) -> Option<(u32, u32)> {
    let trimmed = s.trim();
    if let Some((ip_s, plen_s)) = trimmed.split_once('/') {
        let ip = parse_ipv4_host(ip_s)?;
        let plen: u32 = plen_s.parse().ok()?;
        if plen > 32 {
            return None;
        }
        let mask = if plen == 0 {
            0u32
        } else {
            !0u32 << (32 - plen)
        };
        Some((ip & mask, plen))
    } else {
        let ip = parse_ipv4_host(trimmed)?;
        Some((ip, 32))
    }
}

pub fn parse_mode(s: &str) -> u32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "weighted" | "balance" | "balanced" | "lb" => MODE_WEIGHTED,
        "lowest_rtt" | "rtt" | "latency" => MODE_LOWEST_RTT,
        _ => MODE_FAILOVER,
    }
}

pub fn mode_name(mode: u32) -> &'static str {
    match mode {
        MODE_WEIGHTED => "weighted",
        MODE_LOWEST_RTT => "lowest_rtt",
        _ => "failover",
    }
}

pub fn parse_sticky_mode(s: &str) -> u32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "none" | "off" | "0" => STICKY_NONE,
        "flow" | "5tuple" => STICKY_FLOW,
        "src" | "client" => STICKY_SRC,
        _ => STICKY_DST,
    }
}

pub fn sticky_name(mode: u32) -> &'static str {
    match mode {
        STICKY_NONE => "none",
        STICKY_FLOW => "flow",
        STICKY_SRC => "src",
        _ => "dst",
    }
}

fn parse_bool(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[derive(Clone, Debug)]
struct RawRule {
    is_lpm: bool,
    selector: String,
    action_kind: String,
    target: String,
    fallback: u32,
}

pub fn parse_config_str(text: &str) -> Result<LoadedConfig, String> {
    let mut cfg = LoadedConfig::default();
    let mut raw_rules: Vec<RawRule> = Vec::new();
    let mut used_tables: HashSet<u32> = HashSet::new();
    let mut preserve_mark = false;

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "enabled" => cfg.global.enabled = u32::from(parse_bool(val)),
                "mode" | "default_mode" => cfg.global.default_mode = parse_mode(val),
                "sticky_mode" => cfg.global.sticky_mode = parse_sticky_mode(val),
                "sticky_timeout_s" => {
                    cfg.global.sticky_timeout_s = val.parse::<u32>().unwrap_or(600).min(86_400);
                }
                "lan_ip" => {
                    if let Some(ip) = parse_ipv4_host(val) {
                        cfg.global.lan_ip_host = ip;
                    }
                }
                "lan_mask" => {
                    if let Some(mask) = parse_ipv4_host(val) {
                        cfg.global.lan_mask_host = mask;
                    }
                }
                "preserve_mark" => preserve_mark = parse_bool(val),
                "manage_routes" => cfg.manage_routes = parse_bool(val),
                "flush_ct_on_fail" => cfg.flush_ct_on_fail = parse_bool(val),
                _ => {}
            }
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }

        match parts[0] {
            "wan" => {
                // wan <name> <dev> <weight> <metric> <table_id> <probe_mode> <targets_csv> <interval_ms> <timeout_ms> <down_count> <up_count> [gateway]
                if parts.len() < 12 {
                    return Err(format!(
                        "line {}: wan directive expects at least 12 fields, got {}",
                        line_no + 1,
                        parts.len()
                    ));
                }
                if cfg.wans.len() >= MAX_WANS {
                    return Err(format!(
                        "line {}: maximum of {} WAN interfaces exceeded",
                        line_no + 1,
                        MAX_WANS
                    ));
                }
                let slot = cfg.wans.len() as u32;
                let name = parts[1].to_string();
                let dev = parts[2].to_string();
                let weight = parts[3].parse::<u32>().unwrap_or(1).clamp(1, 100);
                let metric = parts[4].parse::<u32>().unwrap_or(10 + slot * 10);
                let req_table_id = parts[5]
                    .parse::<u32>()
                    .ok()
                    .filter(|&t| t >= 100 && t <= 65000)
                    .unwrap_or(1000 + slot);
                let mut table_id = req_table_id;
                if used_tables.contains(&table_id) {
                    let mut cand = 1000 + slot;
                    while used_tables.contains(&cand) && cand < 65000 {
                        cand += 1;
                    }
                    eprintln!(
                        "campus-mwan: warning: WAN {} ({}) had duplicate table_id {}; reassigned to {}",
                        name, dev, req_table_id, cand
                    );
                    table_id = cand;
                }
                used_tables.insert(table_id);
                let probe_mode = ProbeMode::parse(parts[6]);
                let targets: Vec<String> = if parts[7] == "-" {
                    Vec::new()
                } else {
                    parts[7]
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect()
                };
                let interval_ms = parts[8].parse::<u64>().unwrap_or(2000).clamp(200, 60_000);
                let timeout_ms = parts[9].parse::<u64>().unwrap_or(1000).clamp(100, 15_000);
                let down_count = parts[10].parse::<u32>().unwrap_or(3).clamp(1, 20);
                let up_count = parts[11].parse::<u32>().unwrap_or(2).clamp(1, 20);
                let gateway = parts
                    .get(12)
                    .filter(|&&s| s != "-" && !s.is_empty())
                    .and_then(|s| s.parse::<Ipv4Addr>().ok());

                cfg.wans.push(WanConfig {
                    slot,
                    name,
                    dev,
                    enabled: true,
                    weight,
                    metric,
                    table_id,
                    fwmark: wan_slot_mark(slot),
                    gateway,
                    probe_mode,
                    targets,
                    interval_ms,
                    timeout_ms,
                    down_count,
                    up_count,
                });
            }
            "lpm" | "client" => {
                // lpm <cidr> <pin|mode> <target> [fallback]
                // client <ipv4> <pin|mode> <target> [fallback]
                if parts.len() < 4 {
                    continue;
                }
                let fallback = parts
                    .get(4)
                    .map(|s| u32::from(parse_bool(s)))
                    .unwrap_or(1);
                raw_rules.push(RawRule {
                    is_lpm: parts[0] == "lpm",
                    selector: parts[1].to_string(),
                    action_kind: parts[2].to_ascii_lowercase(),
                    target: parts[3].to_string(),
                    fallback,
                });
            }
            _ => {}
        }
    }

    cfg.global.wan_count = cfg.wans.len() as u32;
    cfg.global.flags = if preserve_mark {
        CFG_FLAG_PRESERVE_MARK
    } else {
        0
    };

    let mut name_to_slot: HashMap<String, u32> = HashMap::new();
    for w in &cfg.wans {
        name_to_slot.insert(w.name.clone(), w.slot);
        name_to_slot.insert(w.dev.clone(), w.slot);
    }

    for rr in raw_rules {
        let rule = match rr.action_kind.as_str() {
            "pin" => {
                let slot = name_to_slot
                    .get(&rr.target)
                    .copied()
                    .or_else(|| rr.target.parse::<u32>().ok().filter(|&i| (i as usize) < cfg.wans.len()));
                let Some(wan_idx) = slot else {
                    continue;
                };
                PolicyRule {
                    action: RULE_ACTION_PIN,
                    wan_idx,
                    mode: 0,
                    fallback: rr.fallback,
                }
            }
            "mode" => PolicyRule {
                action: RULE_ACTION_MODE,
                wan_idx: 0,
                mode: parse_mode(&rr.target),
                fallback: 1,
            },
            _ => continue,
        };

        if rr.is_lpm {
            if let Some((net_host, prefix_len)) = parse_cidr_host(&rr.selector) {
                cfg.lpm_rules.push(LpmPolicyEntry {
                    net_host,
                    prefix_len,
                    cidr_str: format!("{}/{}", format_ipv4_host(net_host), prefix_len),
                    rule,
                });
            }
        } else if let Some(ip_host) = parse_ipv4_host(&rr.selector) {
            cfg.client_rules.push(ClientPolicyEntry { ip_host, rule });
        }
    }

    Ok(cfg)
}

pub fn load_config_file(path: &Path) -> Result<LoadedConfig, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    parse_config_str(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_policy_config_and_resolves_wan_names() {
        let sample = r#"
# Campus-MWAN test policy
enabled=1
mode=weighted
sticky_mode=flow
sticky_timeout_s=300
lan_ip=192.168.100.1
lan_mask=255.255.255.0
preserve_mark=1
manage_routes=1
flush_ct_on_fail=1

lpm 10.88.5.7/16 pin wan2 0
client 192.168.100.55 mode lowest_rtt

wan wan1 eth1 3 10 1000 tcp 223.5.5.5:53,119.29.29.29:53 1500 800 3 2 10.0.1.1
wan wan2 eth2 1 20 1001 icmp 114.114.114.114 2000 1000 2 2 -
"#;
        let cfg = parse_config_str(sample).expect("parse should succeed");
        assert_eq!(cfg.global.enabled, 1);
        assert_eq!(cfg.global.default_mode, MODE_WEIGHTED);
        assert_eq!(cfg.global.sticky_mode, STICKY_FLOW);
        assert_eq!(cfg.global.sticky_timeout_s, 300);
        assert_eq!(cfg.global.lan_ip_host, u32::from(Ipv4Addr::new(192, 168, 100, 1)));
        assert_eq!(cfg.global.lan_mask_host, u32::from(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(cfg.global.flags, CFG_FLAG_PRESERVE_MARK);
        assert_eq!(cfg.global.wan_count, 2);
        assert!(cfg.manage_routes);
        assert!(cfg.flush_ct_on_fail);

        assert_eq!(cfg.wans[0].name, "wan1");
        assert_eq!(cfg.wans[0].fwmark, 0x0400_0000);
        assert_eq!(cfg.wans[0].gateway, Some(Ipv4Addr::new(10, 0, 1, 1)));
        assert_eq!(cfg.wans[0].targets.len(), 2);

        assert_eq!(cfg.wans[1].name, "wan2");
        assert_eq!(cfg.wans[1].fwmark, 0x0800_0000);
        assert_eq!(cfg.wans[1].gateway, None);
        assert_eq!(cfg.wans[1].probe_mode, ProbeMode::Icmp);

        // Two-pass rule resolution works even when rules appear before wan definitions
        assert_eq!(cfg.lpm_rules.len(), 1);
        assert_eq!(cfg.lpm_rules[0].cidr_str, "10.88.0.0/16");
        assert_eq!(cfg.lpm_rules[0].rule.action, RULE_ACTION_PIN);
        assert_eq!(cfg.lpm_rules[0].rule.wan_idx, 1);
        assert_eq!(cfg.lpm_rules[0].rule.fallback, 0);

        assert_eq!(cfg.client_rules.len(), 1);
        assert_eq!(cfg.client_rules[0].rule.action, RULE_ACTION_MODE);
        assert_eq!(cfg.client_rules[0].rule.mode, MODE_LOWEST_RTT);
    }

    #[test]
    fn rejects_invalid_cidrs_silently_and_enforces_max_wans() {
        assert_eq!(parse_cidr_host("192.168.1.1/33"), None);
        assert_eq!(parse_cidr_host("not-an-ip/24"), None);
        assert_eq!(
            parse_cidr_host("203.0.113.99"),
            Some((u32::from(Ipv4Addr::new(203, 0, 113, 99)), 32))
        );

        let mut text = String::new();
        for i in 0..=MAX_WANS {
            text.push_str(&format!(
                "wan w{i} eth{i} 1 10 {} none - 1000 500 3 2 -\n",
                1000 + i
            ));
        }
        assert!(parse_config_str(&text).is_err());
    }

    #[test]
    fn deduplicates_conflicting_table_ids_across_multiple_wans() {
        let sample = "\
enabled=1
mode=weighted
sticky_mode=flow
wan wan1 eth1 1 10 1000 tcp 223.5.5.5:53 2000 1000 3 2 -
wan wan2 eth2 1 20 1001 tcp 223.5.5.5:53 2000 1000 3 2 -
wan wan3 eth3 1 30 1000 tcp 223.5.5.5:53 2000 1000 3 2 -
wan wan4 eth4 1 40 1000 tcp 223.5.5.5:53 2000 1000 3 2 -
";
        let cfg = parse_config_str(sample).expect("parse should succeed");
        assert_eq!(cfg.wans.len(), 4);
        assert_eq!(cfg.wans[0].table_id, 1000);
        assert_eq!(cfg.wans[1].table_id, 1001);
        assert_eq!(cfg.wans[2].table_id, 1002);
        assert_eq!(cfg.wans[3].table_id, 1003);
        assert_eq!(cfg.wans[2].fwmark, 0x0c00_0000);
        assert_eq!(cfg.wans[3].fwmark, 0x1000_0000);
    }
}
