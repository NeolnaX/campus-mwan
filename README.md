# campus-mwan

A standalone **Rust + Aya eBPF (`SchedClassifier` — TCX on Linux 6.6+ / `clsact` fallback on older kernels)** Multi-WAN policy router for OpenWrt and Linux — designed as a modern, compiled, lock-free replacement for shell/iptables-based `mwan3`.

## Architecture

```
LAN Client ──► br-lan (clsact ingress: mwan_lan_ingress)
                  │
                  ├─ 1. Bypass local / router / LAN-to-LAN / multicast traffic
                  ├─ 2. CLIENT_POLICY (HashMap<src_ipv4, PolicyRule>) — per-client pin/mode override
                  ├─ 3. POLICY_LPM    (LpmTrie<dst_cidr, PolicyRule>) — destination CIDR routing
                  ├─ 4. STICKY_FLOW   (LruHashMap<hash, StickyEntry>, 16K slots) — session stickiness
                  ├─ 5. WAN_TABLE     (Array<WanState>, up to 24 WANs) — Failover / Weighted / Lowest-RTT
                  └─ 6. Stamp skb->mark high 6 bits (0xFC00_0000), return TCX_NEXT / TC_ACT_UNSPEC (-1)
                                          │
                                          ▼
                  Linux FIB (`ip rule fwmark 0x04000000/0xfc000000 lookup 1000..1023`)
                                          │
                                          ▼
                  Standard nftables/iptables MASQUERADE on WAN1..WAN8
```

### Why `skb->mark` + Linux FIB instead of `bpf_redirect_neigh`?

`campus-mwan` performs packet classification, LPM CIDR lookup, session stickiness, and atomic failover in eBPF, then hands the chosen WAN slot to standard Linux policy routing (`ip rule fwmark` + per-WAN tables) and `nftables` MASQUERADE. This preserves full conntrack/NAT compatibility, clean coexistence with other `clsact` classifiers, and zero custom ARP/neighbour re-implementation.

### Coexistence Contract (`skb->mark`)

`campus-mwan` returns `TC_ACT_UNSPEC (-1)` and modifies **only** the top 4 bits of `skb->mark`:

| Component | `skb->mark` Mask | Values | Hook on `br-lan` |
|---|---|---|---|
| `ua2f-rs` | `0x000F_FFFF` | Pass-through / HTTP rewrite marks | `clsact` (`SchedClassifier`) |
| `campus-qos` | `0x0100_0000` | P1-Media mark | `clsact` (`SchedClassifier`) |
| **`campus-mwan`** | **`0xFC00_0000`** | `0x0400_0000` (WAN0) .. `0x6000_0000` (WAN23) | **`SchedClassifier` (TCX / `clsact`) ingress** |

> **Note on Flow Offloading**: Software/hardware flow offloading bypasses `clsact` ingress for already-offloaded established flows. Existing sticky sessions continue on their assigned WAN, while mid-stream failover on offloaded flows requires disabling flow offloading or enabling `flush_ct_on_fail`.

## Features (v0.1)

- **Up to 24 IPv4 WANs** (`MAX_WANS = 24`, sufficient for 10×2 dual-channel single-line multi-dial) with three routing modes:
  - `failover`: lowest `metric` among healthy WANs
  - `weighted`: deterministic hash-based weighted load balancing across healthy WANs
  - `lowest_rtt`: automatically routes new flows via the healthy WAN with lowest EWMA RTT
- **Session Stickiness**: 16,384-entry `BPF_MAP_TYPE_LRU_HASH` supporting `dst` (src+dst), `flow` (5-tuple), `src` (per-client), or `none`, with immediate reroute if the pinned WAN goes down.
- **LPM CIDR & Per-Client Overrides**: kernel `BPF_MAP_TYPE_LPM_TRIE` for destination subnets (e.g., campus intranet, VPN endpoints) and `HashMap` for per-client LAN IP pinning or mode overrides, with configurable `fallback`.
- **Multi-Protocol Health Prober (`mwan-core`)**: per-WAN lightweight threads using **both** `SO_BINDTODEVICE` and `SO_MARK` supporting `tcp`, `icmp`, and `http` probes, configurable hysteresis (`down_count` / `up_count`), 20-sample sliding-window packet loss, and EWMA RTT pushed into `WAN_TABLE` in <1 ms.
- **Automatic Route & Rule Management**: manages per-WAN routing tables (`table 1000..1007`), `ip rule pref 900 lookup main suppress_prefixlength 0`, `ip rule pref 1000..1007 fwmark`, loose `rp_filter=2` on WAN devices, and clean teardown on exit.
- **Zero-Downtime Hot Reload (`SIGHUP`)**: updates `GLOBAL_CFG`, `WAN_TABLE`, `CLIENT_POLICY`, and `POLICY_LPM` in-place without detaching the eBPF program.
- **OpenWrt & LuCI Integration**: flat UCI config (`/etc/config/campusmwan`), `procd` init script, zero-fork `ucode` rpcd telemetry backend, and live LuCI dashboard.

## Building

### Prerequisites

- Stable Rust toolchain (for `mwan-common`, `mwan-core`, `xtask`)
- Rust nightly (`nightly-2025-12-01` with `rust-src`) + `bpf-linker` (for `mwan-ebpf`)

### Commands

```bash
# Run workspace unit tests (WAN selection, config parser, health hysteresis, ICMP checksum, /proc/net/route)
cargo test --workspace

# Build the eBPF ELF (also copies artifact to openwrt/campus-mwan/files/mwan-ebpf)
cargo run -p xtask -- build-ebpf --release

# Build the userspace daemon
cargo build -p mwan-core --release

# Run the isolated 3-netns live Linux Dual-WAN E2E test suite (requires root, nft, ip, tc, curl, python3)
sudo ./scripts/e2e-dual-wan.sh
```

## Standalone Linux Usage

Create a policy file (e.g. `/tmp/campus-mwan/policy.conf`):

```ini
enabled=1
mode=failover
sticky_mode=dst
sticky_timeout_s=600
lan_ip=192.168.100.1
lan_mask=255.255.255.0
preserve_mark=0
manage_routes=1
flush_ct_on_fail=0

# wan <name> <dev> <weight> <metric> <table_id> <probe_mode> <targets_csv> <interval_ms> <timeout_ms> <down_count> <up_count> [gateway]
wan wan1 eth1 3 10 1000 tcp 223.5.5.5:53,119.29.29.29:53 2000 1000 3 2 -
wan wan2 eth2 1 20 1001 tcp 223.5.5.5:53,119.29.29.29:53 2000 1000 3 2 -

# Optional rules
lpm 10.0.0.0/8 pin wan1 1
client 192.168.100.50 mode lowest_rtt
```

Run `mwan-core` as root:

```bash
sudo target/release/mwan-core \
  --ebpf openwrt/campus-mwan/files/mwan-ebpf \
  --iface br-lan \
  --config /tmp/campus-mwan/policy.conf \
  --stats-file /tmp/campus-mwan/mwan_stats.json \
  --stats-interval-ms 1000
```

Send `SIGHUP` to hot-reload policy changes without detaching eBPF:

```bash
sudo kill -HUP $(pidof mwan-core)
```

## OpenWrt Packaging

OpenWrt packages live under:

- `openwrt/campus-mwan/` — daemon, prebuilt `mwan-ebpf` ELF, `/etc/config/campusmwan`, `/etc/init.d/campusmwan`
- `openwrt/luci-app-campus-mwan/` — LuCI client-side view (`Network -> CampusMWAN`), `ucode` rpcd backend, ACL/menu definitions

## Scope & Limitations (v0.1)

- **IPv4 only**: IPv6 multi-WAN policy routing is planned for a future release.
- **Pre-NAT LAN ingress**: `mwan_lan_ingress` runs on `br-lan` ingress (per-packet classifier; does not classify router-originated traffic unless marked by the caller).
- **Kernel requirements**: Linux 5.15+ with `clsact` qdisc and BPF `LPM_TRIE` + `LRU_HASH` support (tested on Linux 7.0).

## License

MIT — see [LICENSE](LICENSE).
