#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Isolated 3-netns Dual-WAN live kernel E2E test suite for campus-mwan.
# Verifies: clsact attach, auto ip-rule/route/rp_filter sync, TCP/ICMP/HTTP probes,
# failover + recovery, LPM CIDR pin, per-client pin, SIGHUP weighted 3:1 load balance,
# SIGHUP lowest-RTT selection under netem delay, and clean SIGTERM teardown.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MWAN_BIN="${MWAN_BIN:-$ROOT_DIR/target/release/mwan-core}"
MWAN_EBPF="${MWAN_EBPF:-$ROOT_DIR/openwrt/campus-mwan/files/mwan-ebpf}"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root (sudo $0)" >&2
    exit 1
fi
if [ ! -x "$MWAN_BIN" ] || [ ! -s "$MWAN_EBPF" ]; then
    echo "error: build mwan-ebpf and mwan-core first:" >&2
    echo "  cargo run -p xtask -- build-ebpf --release && cargo build -p mwan-core --release" >&2
    exit 1
fi

PASS=0
FAIL=0
pass() { echo "  [PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $1"; FAIL=$((FAIL + 1)); }

MWAN_PID=""
SRV_PID=""
TMP_DIR="/tmp/campus-mwan-e2e"

cleanup() {
    set +e
    [ -n "$MWAN_PID" ] && kill -TERM "$MWAN_PID" 2>/dev/null && wait "$MWAN_PID" 2>/dev/null
    [ -n "$SRV_PID" ] && kill -TERM "$SRV_PID" 2>/dev/null && wait "$SRV_PID" 2>/dev/null
    ip netns del ns_mw_lan 2>/dev/null
    ip netns del ns_mw_rtr 2>/dev/null
    ip netns del ns_mw_isp 2>/dev/null
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR"

# 1. Build isolated 3-netns Dual-WAN lab (does not touch host networking)
ip netns del ns_mw_lan 2>/dev/null || true
ip netns del ns_mw_rtr 2>/dev/null || true
ip netns del ns_mw_isp 2>/dev/null || true

ip netns add ns_mw_lan
ip netns add ns_mw_rtr
ip netns add ns_mw_isp

for ns in ns_mw_lan ns_mw_rtr ns_mw_isp; do
    ip -n "$ns" link set lo up
done

# LAN <-> Router bridge
ip link add veth_lan_c type veth peer name veth_lan_r
ip link set veth_lan_c netns ns_mw_lan
ip link set veth_lan_r netns ns_mw_rtr

ip -n ns_mw_rtr link add br_mw_lan type bridge
ip -n ns_mw_rtr link set veth_lan_r master br_mw_lan
ip -n ns_mw_rtr link set veth_lan_r up
ip -n ns_mw_rtr link set br_mw_lan up
ip -n ns_mw_rtr addr add 192.168.200.1/24 dev br_mw_lan

ip -n ns_mw_lan link set veth_lan_c up
ip -n ns_mw_lan addr add 192.168.200.10/24 dev veth_lan_c
ip -n ns_mw_lan addr add 192.168.200.20/24 dev veth_lan_c
ip -n ns_mw_lan route add default via 192.168.200.1 dev veth_lan_c

# Router <-> ISP WAN1 & WAN2
ip link add veth_w1_r type veth peer name veth_w1_i
ip link set veth_w1_r netns ns_mw_rtr
ip link set veth_w1_i netns ns_mw_isp

ip link add veth_w2_r type veth peer name veth_w2_i
ip link set veth_w2_r netns ns_mw_rtr
ip link set veth_w2_i netns ns_mw_isp

ip -n ns_mw_rtr link set veth_w1_r up
ip -n ns_mw_rtr addr add 10.99.1.2/24 dev veth_w1_r
ip -n ns_mw_rtr link set veth_w2_r up
ip -n ns_mw_rtr addr add 10.99.2.2/24 dev veth_w2_r
ip -n ns_mw_rtr route add default via 10.99.1.1 dev veth_w1_r metric 10
ip -n ns_mw_rtr route add default via 10.99.2.1 dev veth_w2_r metric 20

ip -n ns_mw_isp link set veth_w1_i up
ip -n ns_mw_isp addr add 10.99.1.1/24 dev veth_w1_i
ip -n ns_mw_isp link set veth_w2_i up
ip -n ns_mw_isp addr add 10.99.2.1/24 dev veth_w2_i
ip -n ns_mw_isp addr add 203.0.113.50/32 dev lo
ip -n ns_mw_isp addr add 203.0.113.99/32 dev lo

# Enable forwarding & SNAT MASQUERADE on router (strict all.rp_filter=1 to verify loose override)
ip netns exec ns_mw_rtr sysctl -q -w net.ipv4.ip_forward=1
ip netns exec ns_mw_rtr sysctl -q -w net.ipv4.conf.all.rp_filter=1
ip netns exec ns_mw_rtr nft -f - <<'EOF'
table ip nat {
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        oifname "veth_w1_r" masquerade
        oifname "veth_w2_r" masquerade
    }
}
EOF

# Lightweight HTTP source-IP echo server inside ns_mw_isp (binds 0.0.0.0:8080)
cat > "$TMP_DIR/echo_srv.py" <<'PYEOF'
import http.server, socketserver

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (self.client_address[0] + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *args):
        pass

class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

S(("0.0.0.0", 8080), H).serve_forever()
PYEOF

ip netns exec ns_mw_isp python3 "$TMP_DIR/echo_srv.py" &
SRV_PID=$!
sleep 0.4

# Initial policy: failover mode, WAN1 (tcp probe) metric 10, WAN2 (icmp probe) metric 20
# + LPM pin 203.0.113.99/32 -> wan2, + Client pin 192.168.200.20 -> wan2
cat > "$TMP_DIR/policy.conf" <<'EOF'
enabled=1
mode=failover
sticky_mode=dst
sticky_timeout_s=600
lan_ip=192.168.200.1
lan_mask=255.255.255.0
preserve_mark=0
manage_routes=1
flush_ct_on_fail=0

wan wan1 veth_w1_r 3 10 1000 tcp 203.0.113.50:8080 400 250 3 2 -
wan wan2 veth_w2_r 1 20 1001 icmp 203.0.113.50 400 250 3 2 -

lpm 203.0.113.99/32 pin wan2 1
client 192.168.200.20 pin wan2 1
EOF

echo "=== Starting mwan-core in ns_mw_rtr ==="
ip netns exec ns_mw_rtr "$MWAN_BIN" \
    --ebpf "$MWAN_EBPF" \
    --iface br_mw_lan \
    --config "$TMP_DIR/policy.conf" \
    --stats-file "$TMP_DIR/stats.json" \
    --stats-interval-ms 500 > "$TMP_DIR/mwan.log" 2>&1 &
MWAN_PID=$!

sleep 1.8
cat "$TMP_DIR/mwan.log"

# Test 1: eBPF attach (TCX on Linux >= 6.6 or clsact on < 6.6) + ip rule + route tables + rp_filter + probes
is_mwan_attached() {
    if command -v bpftool >/dev/null 2>&1 && \
       ip netns exec ns_mw_rtr bpftool net show dev br_mw_lan 2>/dev/null | grep -q "mwan_lan_ingres"; then
        return 0
    fi
    if ip netns exec ns_mw_rtr tc filter show dev br_mw_lan ingress 2>/dev/null | grep -q "mwan_lan_ingres"; then
        return 0
    fi
    return 1
}

if is_mwan_attached; then
    pass "eBPF mwan_lan_ingress attached to br_mw_lan ingress (Linux $(uname -r))"
else
    fail "eBPF mwan_lan_ingress not found on br_mw_lan"
    ip netns exec ns_mw_rtr bpftool net show dev br_mw_lan 2>&1 || true
    ip netns exec ns_mw_rtr tc filter show dev br_mw_lan ingress 2>&1 || true
fi

if ip -n ns_mw_rtr rule show | grep -q "0x10000000/0xf0000000 lookup 1000" && \
   ip -n ns_mw_rtr rule show | grep -q "0x20000000/0xf0000000 lookup 1001" && \
   ip -n ns_mw_rtr rule show | grep -q "suppress_prefixlength 0"; then
    pass "Automatic ip rule fwmark (1000/1001) + suppress_prefixlength 0 configured"
else
    fail "ip rule sync missing expected entries"
    ip -n ns_mw_rtr rule show
fi

if [ "$(ip netns exec ns_mw_rtr cat /proc/sys/net/ipv4/conf/veth_w2_r/rp_filter)" = "2" ]; then
    pass "Loose rp_filter=2 automatically applied on WAN interfaces"
else
    fail "rp_filter not set to 2"
fi

python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["global"]["healthy_wans"] == 2, f"expected 2 healthy wans: {d}"
assert d["wans"][0]["up"] and d["wans"][0]["rtt_ms"] > 0, f"wan1 tcp probe failed: {d['wans'][0]}"
assert d["wans"][1]["up"] and d["wans"][1]["rtt_ms"] > 0, f"wan2 icmp probe failed: {d['wans'][1]}"
print(f"  probed rtt: wan1(tcp)={d['wans'][0]['rtt_ms']}ms, wan2(icmp)={d['wans'][1]['rtt_ms']}ms")
PYEOF
pass "TCP (wan1) and ICMP (wan2) SO_BINDTODEVICE+SO_MARK probes both UP with RTT > 0"

# Test 2: Failover primary + sticky hits
W1_OK=0
for _ in 1 2 3 4 5; do
    SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.50:8080/)
    [ "$SRC" = "10.99.1.2" ] && W1_OK=$((W1_OK + 1))
done
if [ "$W1_OK" -eq 5 ]; then
    pass "Failover primary: 5/5 requests from 192.168.200.10 exited WAN1 (10.99.1.2)"
else
    fail "Failover primary expected 5/5 via 10.99.1.2, got $W1_OK"
fi

# Test 3: LPM CIDR pin (203.0.113.99/32 -> wan2)
LPM_SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.99:8080/)
if [ "$LPM_SRC" = "10.99.2.2" ]; then
    pass "LPM CIDR rule: 203.0.113.99/32 pinned cleanly to WAN2 (10.99.2.2)"
else
    fail "LPM CIDR rule expected 10.99.2.2, got '$LPM_SRC'"
fi

# Test 4: Per-client LAN IP pin (192.168.200.20 -> wan2)
CLI_SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.20 http://203.0.113.50:8080/)
if [ "$CLI_SRC" = "10.99.2.2" ]; then
    pass "Per-client LAN rule: 192.168.200.20 pinned cleanly to WAN2 (10.99.2.2)"
else
    fail "Per-client LAN rule expected 10.99.2.2, got '$CLI_SRC'"
fi

sleep 0.7
python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
g = json.load(open(sys.argv[1]))["global"]
assert g["sticky_hits"] > 0, f"sticky_hits=0: {g}"
assert g["lpm_hits"] > 0, f"lpm_hits=0: {g}"
assert g["client_hits"] > 0, f"client_hits=0: {g}"
print(f"  counters: sticky_hits={g['sticky_hits']} lpm_hits={g['lpm_hits']} client_hits={g['client_hits']}")
PYEOF
pass "BPF telemetry counters recorded sticky_hits, lpm_hits, and client_hits"

# Test 5: Simulate upstream blackhole on WAN1 -> automatic failover to WAN2 -> recovery
echo "=== Simulating WAN1 upstream blackhole ==="
ip netns exec ns_mw_isp nft -f - <<'EOF'
table ip blk {
    chain input {
        type filter hook input priority 0; policy accept;
        iifname "veth_w1_i" drop
    }
}
EOF
sleep 2.2

FO_SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.50:8080/)
sleep 0.7
if [ "$FO_SRC" = "10.99.2.2" ]; then
    pass "Automatic failover: WAN1 blackholed -> traffic immediately rerouted to WAN2 (10.99.2.2)"
else
    fail "Automatic failover expected 10.99.2.2, got '$FO_SRC'"
fi

python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["wans"][0]["up"] is False, f"wan1 should be DOWN: {d['wans'][0]}"
assert d["wans"][1]["up"] is True, f"wan2 should be UP: {d['wans'][1]}"
assert d["global"]["failover_reroutes"] > 0, f"expected failover_reroutes>0: {d['global']}"
print(f"  failover verified: wan1.up=False, failover_reroutes={d['global']['failover_reroutes']}")
PYEOF
pass "Prober marked wan1 DOWN and eBPF recorded failover_reroutes > 0"

ip netns exec ns_mw_isp nft delete table ip blk
sleep 1.6
python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["wans"][0]["up"] is True, f"wan1 failed to recover UP: {d['wans'][0]}"
PYEOF
pass "WAN1 recovered automatically to UP after upstream restoration"

# Test 6: SIGHUP hot-reload to weighted (3:1) + sticky_mode=flow
echo "=== Hot-reloading via SIGHUP -> weighted (3:1) + sticky_mode=flow ==="
cat > "$TMP_DIR/policy.conf" <<'EOF'
enabled=1
mode=weighted
sticky_mode=flow
sticky_timeout_s=60
lan_ip=192.168.200.1
lan_mask=255.255.255.0
preserve_mark=0
manage_routes=1
flush_ct_on_fail=0

wan wan1 veth_w1_r 3 10 1000 tcp 203.0.113.50:8080 400 250 3 2 -
wan wan2 veth_w2_r 1 20 1001 icmp 203.0.113.50 400 250 3 2 -
EOF
kill -HUP "$MWAN_PID"
sleep 0.6

C1=0
C2=0
for _ in $(seq 1 40); do
    SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.50:8080/)
    if [ "$SRC" = "10.99.1.2" ]; then C1=$((C1 + 1)); fi
    if [ "$SRC" = "10.99.2.2" ]; then C2=$((C2 + 1)); fi
done
echo "  weighted 3:1 split across 40 flows -> WAN1=$C1, WAN2=$C2"
if [ "$C1" -ge 15 ] && [ "$C2" -ge 3 ] && [ "$((C1 + C2))" -eq 40 ] && [ "$C1" -gt "$C2" ]; then
    pass "Weighted 3:1 load balance distributed 40 flows across both WANs (WAN1=$C1, WAN2=$C2)"
else
    fail "Weighted 3:1 unexpected split: WAN1=$C1, WAN2=$C2"
fi

# Test 7: SIGHUP hot-reload to lowest_rtt + HTTP probe on WAN1 + netem 60ms delay on WAN1
echo "=== Hot-reloading via SIGHUP -> lowest_rtt + HTTP probe + netem 60ms on WAN1 ==="
ip netns exec ns_mw_isp tc qdisc add dev veth_w1_i root netem delay 60ms
cat > "$TMP_DIR/policy.conf" <<'EOF'
enabled=1
mode=lowest_rtt
sticky_mode=flow
sticky_timeout_s=60
lan_ip=192.168.200.1
lan_mask=255.255.255.0
preserve_mark=0
manage_routes=1
flush_ct_on_fail=0

wan wan1 veth_w1_r 1 10 1000 http http://203.0.113.50:8080/health 350 250 3 2 -
wan wan2 veth_w2_r 1 20 1001 tcp 203.0.113.50:8080 350 250 3 2 -
EOF
kill -HUP "$MWAN_PID"
sleep 2.2

python3 - "$TMP_DIR/stats.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
r1 = d["wans"][0]["rtt_ms"]
r2 = d["wans"][1]["rtt_ms"]
print(f"  lowest_rtt measured: wan1(http+netem60ms)={r1}ms, wan2(tcp)={r2}ms")
assert d["wans"][0]["up"] and r1 > 20.0, f"expected wan1 http rtt > 20ms: {d['wans'][0]}"
assert d["wans"][1]["up"] and r2 < r1, f"expected wan2 faster than wan1: {d['wans']}"
PYEOF
pass "HTTP probe + netem measured WAN1 higher RTT than WAN2"

LR_W2=0
for _ in $(seq 1 10); do
    SRC=$(ip netns exec ns_mw_lan curl -s --max-time 2 --interface 192.168.200.10 http://203.0.113.50:8080/)
    [ "$SRC" = "10.99.2.2" ] && LR_W2=$((LR_W2 + 1))
done
if [ "$LR_W2" -eq 10 ]; then
    pass "Lowest-RTT mode routed 10/10 flows via lower-latency WAN2 (10.99.2.2)"
else
    fail "Lowest-RTT expected 10/10 via WAN2, got $LR_W2"
fi

# Test 8: Clean SIGTERM shutdown & teardown of ip rules + clsact filter
echo "=== Verifying clean SIGTERM teardown ==="
kill -TERM "$MWAN_PID"
wait "$MWAN_PID" || true
MWAN_PID=""
sleep 0.3

if ! ip -n ns_mw_rtr rule show | grep -q "0x10000000/0xf0000000" && \
   ! ip -n ns_mw_rtr rule show | grep -q "0x20000000/0xf0000000" && \
   ! is_mwan_attached; then
    pass "Clean SIGTERM teardown removed ip rules and detached eBPF classifier"
else
    fail "Leftover ip rules or eBPF classifier after SIGTERM"
    ip -n ns_mw_rtr rule show
    ip netns exec ns_mw_rtr bpftool net show dev br_mw_lan 2>&1 || true
    ip netns exec ns_mw_rtr tc filter show dev br_mw_lan ingress 2>&1 || true
fi

echo "=== Daemon log ==="
cat "$TMP_DIR/mwan.log"
echo "=== SUMMARY: PASS=$PASS FAIL=$FAIL ==="
[ "$FAIL" -eq 0 ]
