#!/usr/bin/env bash
# Shieldwall Layer 3/4 hardening for an edge server (Ubuntu/Debian, nftables).
#
# What this does on ONE server:
#   - SYN flood defence (SYN cookies, bigger backlogs, shorter timeouts)
#   - Drops invalid/fragmented/spoofed-looking packets in the kernel
#   - Drops all unsolicited UDP (stops UDP/amplification floods from reaching apps)
#   - Caps new TCP connections per source IP per second
#   - Rate-limits ICMP and SSH
#   - With --behind-cloudflare: ports 80/443 accept ONLY Cloudflare's IPs, so
#     attackers can't skip Cloudflare by hitting your server IP directly
#
# What it CANNOT do: stop an attack bigger than your server's network port
# (for example 10 Gbps of junk on a 1 Gbps link). That must be absorbed upstream
# by Cloudflare or your host's DDoS protection. See README.
#
# Usage:  sudo ./l4-harden.sh --behind-cloudflare --ssh-from 198.51.100.7
#         sudo ./l4-harden.sh --direct
#         add  --controller 7946  on the controller so nodes can sync
set -euo pipefail

MODE=""; SSH_FROM=""; SSH_PORT=22; CLUSTER_PORT=""; PANEL_PORT=""; ASSUME_YES=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --behind-cloudflare) MODE=cf ;;
    --direct) MODE=direct ;;
    --ssh-from) SSH_FROM="$2"; shift ;;
    --ssh-port) SSH_PORT="$2"; shift ;;
    --controller) CLUSTER_PORT="${2:-7946}"; shift ;;
    --panel-port) PANEL_PORT="$2"; shift ;;
    --yes) ASSUME_YES=1 ;;
    *) echo "unknown option $1"; exit 1 ;;
  esac
  shift
done
[[ -z "$MODE" ]] && { echo "choose --behind-cloudflare or --direct"; exit 1; }
[[ $EUID -ne 0 ]] && { echo "run as root"; exit 1; }

command -v nft >/dev/null || apt-get install -y nftables

echo "==> Kernel network tuning"
cat > /etc/sysctl.d/90-shieldwall.conf <<'EOF'
# SYN flood protection
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 65536
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 2
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 250000
# Recycle dead connections faster
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_intvl = 15
net.ipv4.tcp_keepalive_probes = 4
net.ipv4.tcp_max_tw_buckets = 2000000
net.ipv4.tcp_tw_reuse = 1
net.ipv4.ip_local_port_range = 1024 65535
# Anti-spoofing and ICMP abuse
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.icmp_ratelimit = 100
# Connection tracking table large enough for floods
net.netfilter.nf_conntrack_max = 2000000
net.netfilter.nf_conntrack_tcp_timeout_established = 3600
net.netfilter.nf_conntrack_tcp_timeout_syn_recv = 10
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 15
# Buffers
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
fs.file-max = 2097152
EOF
modprobe nf_conntrack || true
sysctl --system >/dev/null

CF4="173.245.48.0/20, 103.21.244.0/22, 103.22.200.0/22, 103.31.4.0/22, 141.101.64.0/18, 108.162.192.0/18, 190.93.240.0/20, 188.114.96.0/20, 197.234.240.0/22, 198.41.128.0/17, 162.158.0.0/15, 104.16.0.0/13, 104.24.0.0/14, 172.64.0.0/13, 131.0.72.0/22"
CF6="2400:cb00::/32, 2606:4700::/32, 2803:f800::/32, 2405:b500::/32, 2405:8100::/32, 2a06:98c0::/29, 2c0f:f248::/32"

if [[ "$MODE" == cf ]]; then
  WEB_RULES="    ip saddr @cloudflare4 tcp dport { 80, 443 } ct state new accept
    ip6 saddr @cloudflare6 tcp dport { 80, 443 } ct state new accept"
else
  WEB_RULES="    tcp dport { 80, 443 } ct state new meter web4 { ip saddr limit rate over 50/second burst 100 packets } drop
    tcp dport { 80, 443 } ct state new meter web6 { ip6 saddr and ffff:ffff:ffff:ffff:: limit rate over 50/second burst 100 packets } drop
    tcp dport { 80, 443 } ct state new accept"
fi

if [[ -n "$SSH_FROM" ]]; then
  SSH_RULE="    ip saddr $SSH_FROM tcp dport $SSH_PORT accept"
else
  SSH_RULE="    tcp dport $SSH_PORT ct state new meter ssh4 { ip saddr limit rate 6/minute burst 6 packets } accept"
fi

CLUSTER_RULE=""
if [[ -n "$CLUSTER_PORT" ]]; then
  # Nodes authenticate with the cluster token over pinned TLS; still rate-limit new connections.
  CLUSTER_RULE="    tcp dport $CLUSTER_PORT ct state new meter cl4 { ip saddr limit rate 30/minute burst 30 packets } accept"
fi

if [[ -n "$PANEL_PORT" ]]; then
  CLUSTER_RULE="$CLUSTER_RULE
    tcp dport $PANEL_PORT ct state new meter panel4 { ip saddr limit rate 60/minute burst 60 packets } accept"
fi

echo "==> Firewall rules (nftables)"
cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset

table inet shieldwall {
  set cloudflare4 { type ipv4_addr; flags interval; elements = { $CF4 } }
  set cloudflare6 { type ipv6_addr; flags interval; elements = { $CF6 } }

  # Filled by Shieldwall with auto-banned IPs (dropped on web ports only).
  set sw_ban4 { type ipv4_addr; flags timeout; size 500000; }
  set sw_ban6 { type ipv6_addr; flags timeout; size 500000; }
  counter sw_dropped {}

  chain prerouting {
    type filter hook prerouting priority raw; policy accept;
    # Banned IPs: drop before connection tracking, costs almost nothing.
    ip saddr @sw_ban4 tcp dport { 80, 443 } counter name sw_dropped drop
    ip6 saddr @sw_ban6 tcp dport { 80, 443 } counter name sw_dropped drop
    # Bogus TCP flag combinations used by scanners and some floods
    tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 drop
    tcp flags & (fin|syn) == (fin|syn) drop
    tcp flags & (syn|rst) == (syn|rst) drop
    tcp flags & (fin|syn|rst|psh|ack|urg) == (fin|psh|urg) drop
    # IP fragments (fragment floods)
    ip frag-off & 0x1fff != 0 drop
    # Spoofed private/reserved sources arriving from the internet
    iifname != "lo" ip saddr { 127.0.0.0/8, 0.0.0.0/8, 240.0.0.0/4 } drop
  }

  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state invalid drop
    ct state established,related accept
    # New TCP connections must start with SYN
    tcp flags & (fin|syn|rst|ack) != syn ct state new drop
    # ICMP: allow, but rate limited
    ip protocol icmp icmp type { echo-request } limit rate 10/second accept
    ip protocol icmp icmp type { destination-unreachable, time-exceeded } accept
    ip6 nexthdr icmpv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, packet-too-big, destination-unreachable, time-exceeded } accept
    ip6 nexthdr icmpv6 icmpv6 type echo-request limit rate 10/second accept
$SSH_RULE
$CLUSTER_RULE
$WEB_RULES
    # Everything else (including all unsolicited UDP) is dropped by policy.
  }

  chain forward { type filter hook forward priority filter; policy drop; }
  chain output  { type filter hook output priority filter; policy accept; }
}
EOF

nft -c -f /etc/nftables.conf
echo "==> Applying. If SSH drops, the rules auto-revert in 60 seconds."
cp /etc/nftables.conf /root/nftables.shieldwall.conf
( sleep 60; if [[ -f /root/.shieldwall-revert ]]; then nft flush ruleset; echo "reverted"; fi ) &
touch /root/.shieldwall-revert
nft -f /etc/nftables.conf
if [[ -n "$ASSUME_YES" ]]; then
  ans=yes
else
  read -r -t 55 -p "Still connected? Type yes to keep the new firewall: " ans </dev/tty || true
fi
if [[ "${ans:-}" == "yes" ]]; then
  rm -f /root/.shieldwall-revert
  systemctl enable --now nftables >/dev/null
  echo "==> Done. Firewall saved and enabled at boot."
else
  echo "==> No confirmation; rules will be reverted."
fi
