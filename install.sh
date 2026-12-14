#!/usr/bin/env bash
# Shieldwall one-line installer for Ubuntu 22.04 / 24.04 / 26.04 (x86_64 or ARM).
#
# Panel server (controller):
#   curl -fsSL https://raw.githubusercontent.com/404deleted404/shieldwall/main/install.sh | sudo bash -s -- --controller
#
# Edge server (node) — the panel's Servers page shows this line ready to copy:
#   curl -fsSL .../install.sh | sudo bash -s -- --node --controller-ip 1.2.3.4 \
#        --fingerprint abc... --token xyz... --name nyc-1
#
# Cloudflare in front? Add --behind-cloudflare (trusts Cloudflare's visitor-IP
# headers and lets only Cloudflare reach ports 80/443).
#
# Telegram attack alerts? Add --telegram-token 123:ABC (send your bot a message
# first; the chat is found automatically).
#
# Private repo? Add  GITHUB_TOKEN=ghp_...  before "bash" (sudo GITHUB_TOKEN=... bash -s -- ...).
# Safe to re-run: it updates the code and keeps your existing config and data.
set -euo pipefail

REPO="${SHIELDWALL_REPO:-404deleted404/shieldwall}"
BRANCH="${SHIELDWALL_BRANCH:-main}"
GO_VERSION="1.24.7"
ROLE=""; CTRL_IP=""; FP=""; TOKEN=""; NAME="$(hostname -s)"; SSH_FROM=""; NO_FIREWALL=""; CLOUDFLARE=""; TG_TOKEN=""; TG_CHAT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --controller) ROLE=controller ;;
    --node) ROLE=node ;;
    --controller-ip) CTRL_IP="$2"; shift ;;
    --fingerprint) FP="$2"; shift ;;
    --token) TOKEN="$2"; shift ;;
    --name) NAME="$2"; shift ;;
    --ssh-from) SSH_FROM="$2"; shift ;;
    --no-firewall) NO_FIREWALL=1 ;;
    --behind-cloudflare) CLOUDFLARE=1 ;;
    --telegram-token) TG_TOKEN="$2"; shift ;;
    --telegram-chat) TG_CHAT="$2"; shift ;;
    --repo) REPO="$2"; shift ;;
    *) echo "unknown option: $1"; exit 1 ;;
  esac
  shift
done

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die()  { printf '\n\033[1;31mERROR: %s\033[0m\n' "$*"; exit 1; }
[[ $EUID -eq 0 ]] || die "run with sudo"
[[ -n "$ROLE" ]] || die "choose --controller (panel server) or --node (edge server)"
if [[ "$ROLE" == node ]]; then
  [[ -n "$CTRL_IP" && -n "$FP" && -n "$TOKEN" ]] || die "--node needs --controller-ip, --fingerprint and --token (copy the line from the panel's Servers page)"
fi
[[ "$NAME" =~ ^[A-Za-z0-9._-]+$ ]] || die "--name may only use letters, digits, . _ -"

say "Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq git curl ca-certificates openssl nftables python3 >/dev/null

say "Installing Go $GO_VERSION"
case "$(uname -m)" in
  x86_64) GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  *) die "unsupported CPU $(uname -m)" ;;
esac
if ! /usr/local/go/bin/go version 2>/dev/null | grep -q "go$GO_VERSION"; then
  curl -fsSL "https://go.dev/dl/go$GO_VERSION.linux-$GOARCH.tar.gz" -o /tmp/go.tgz
  rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz
fi

say "Downloading Shieldwall ($REPO)"
URL="https://github.com/$REPO.git"
[[ -n "${GITHUB_TOKEN:-}" ]] && URL="https://x-access-token:$GITHUB_TOKEN@github.com/$REPO.git"
if [[ -d /opt/shieldwall/.git ]]; then
  git -C /opt/shieldwall remote set-url origin "$URL"
  git -C /opt/shieldwall fetch -q origin "$BRANCH" && git -C /opt/shieldwall reset -q --hard "origin/$BRANCH"
else
  rm -rf /opt/shieldwall && git clone -q --depth 1 -b "$BRANCH" "$URL" /opt/shieldwall
fi
git -C /opt/shieldwall remote set-url origin "https://github.com/$REPO.git"   # don't leave the token on disk

say "Building"
cd /opt/shieldwall
GOTOOLCHAIN=local /usr/local/go/bin/go build -mod=vendor -trimpath -ldflags="-s -w" -o /usr/local/bin/shieldwall.new ./cmd/shieldwall
mv /usr/local/bin/shieldwall.new /usr/local/bin/shieldwall

say "Setting up service user and folders"
id shieldwall >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin shieldwall
mkdir -p /etc/shieldwall /var/lib/shieldwall
touch /var/log/shieldwall.log
chown -R shieldwall:shieldwall /var/lib/shieldwall /var/log/shieldwall.log

PUBLIC_IP="$(curl -fsS --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')"
CFG=/etc/shieldwall/shieldwall.json
if [[ -f "$CFG" ]]; then
  say "Keeping existing config at $CFG"
else
  say "Writing config"
  if [[ "$ROLE" == controller ]]; then
    ADMIN_TOKEN="$(openssl rand -hex 16)"
    CLUSTER_TOKEN="$(openssl rand -hex 24)"
    cat > "$CFG" <<EOF
{
  "role": "controller",
  "node_name": "$NAME",
  "cluster_token": "$CLUSTER_TOKEN",
  "cluster_addr": ":7946",
  "data_dir": "/var/lib/shieldwall",
  "http_addr": ":80",
  "https_addr": ":443",
  "tls_mode": "autocert",
  "acme_cache_dir": "/var/lib/shieldwall/acme",
  "admin_addr": ":9443",
  "admin_tls": true,
  "admin_token": "$ADMIN_TOKEN",
  "tenants_file": "/var/lib/shieldwall/tenants.json",
  "users_file": "/var/lib/shieldwall/users.json",
  "public_ip": "$PUBLIC_IP",
  "install_repo": "$REPO",
  "edge_hostname": "",
  "trusted_proxies": [],
  "max_conns_per_ip": 100,
  "alert_webhook": "",
  "log_file": "/var/log/shieldwall.log"
}
EOF
  else
    cat > "$CFG" <<EOF
{
  "role": "node",
  "node_name": "$NAME",
  "cluster_token": "$TOKEN",
  "controller_url": "https://$CTRL_IP:7946",
  "controller_fingerprint": "$FP",
  "public_ip": "$PUBLIC_IP",
  "sync_interval_secs": 3,
  "data_dir": "/var/lib/shieldwall",
  "http_addr": ":80",
  "https_addr": ":443",
  "tls_mode": "autocert",
  "acme_cache_dir": "/var/lib/shieldwall/acme",
  "tenants_file": "/var/lib/shieldwall/tenants.json",
  "trusted_proxies": [],
  "max_conns_per_ip": 100,
  "log_file": "/var/log/shieldwall.log"
}
EOF
  fi
  chown root:shieldwall "$CFG"; chmod 640 "$CFG"
fi

if [[ -n "$CLOUDFLARE" ]]; then
  say "Configuring for Cloudflare in front (real visitor IPs + country from Cloudflare headers)"
  python3 - "$CFG" <<'PY'
import json, sys
p = sys.argv[1]; c = json.load(open(p))
c["trusted_proxies"] = ["cloudflare", "127.0.0.1", "::1"]  # loopback = Cloudflare Tunnel (cloudflared)
c["client_ip_header"] = "CF-Connecting-IP"
c["country_header"] = "CF-IPCountry"
json.dump(c, open(p, "w"), indent=2)
PY
fi

if [[ -n "$TG_TOKEN" ]]; then
  say "Setting up Telegram alerts"
  python3 - "$CFG" "$TG_TOKEN" "$TG_CHAT" <<'PY' || die "Telegram setup failed (message above)"
import json, sys, urllib.request
p, token, chat = sys.argv[1], sys.argv[2], sys.argv[3]
api = "https://api.telegram.org/bot" + token
def get(method, data=None):
    req = urllib.request.Request(api + "/" + method, data=None if data is None else json.dumps(data).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)
try:
    me = get("getMe")["result"]
except Exception as e:
    sys.exit("That bot token doesn't work: %s" % e)
if not chat:
    ups = get("getUpdates").get("result", [])
    chats = [u.get("message", u.get("channel_post", {})).get("chat", {}) for u in ups]
    chats = [c for c in chats if c.get("id")]
    if not chats:
        sys.exit("Open Telegram, send any message to @%s, then run this command again." % me["username"])
    chat = str(chats[-1]["id"])
    print("Found your chat:", chats[-1].get("first_name") or chats[-1].get("title") or chat)
get("sendMessage", {"chat_id": chat, "text": "🛡 Shieldwall\n✅ Alerts connected. You'll get a message here when an attack starts or ends, or a server goes offline."})
c = json.load(open(p)); c["telegram_bot_token"] = token; c["telegram_chat_id"] = chat
json.dump(c, open(p, "w"), indent=2)
print("Telegram alerts on, via @%s" % me["username"])
PY
fi

say "Checking ports"
systemctl stop shieldwall 2>/dev/null || true
BUSY=""
for p in 80 443 9443 7946; do
  if [[ "$ROLE" == node ]] && { [[ $p == 9443 ]] || [[ $p == 7946 ]]; }; then continue; fi
  who="$(ss -Hltnp "sport = :$p" 2>/dev/null | grep -o 'users:(("[^"]*"' | head -1 | cut -d'"' -f2 || true)"
  if [[ -n "$who" ]]; then BUSY+="  port $p is used by: $who\n"; fi
done
if [[ -n "$BUSY" ]]; then
  printf "\n%b" "$BUSY"
  die "Shieldwall needs these ports. Stop that program first (for example: systemctl disable --now nginx), then run this installer again."
fi

say "Starting service"
cp /opt/shieldwall/deploy/shieldwall.service /etc/systemd/system/shieldwall.service
systemctl daemon-reload
systemctl enable -q shieldwall
systemctl restart shieldwall
sleep 3
systemctl is-active -q shieldwall || { journalctl -u shieldwall -n 30 --no-pager; die "service failed to start (log above)"; }

if [[ -z "$NO_FIREWALL" ]]; then
  say "Firewall + kernel hardening"
  # Shieldwall's nftables rules replace UFW (running both would fight each other).
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    echo "Turning off UFW (replaced by Shieldwall's firewall, which still allows SSH)"
    ufw --force disable >/dev/null
    systemctl disable -q --now ufw 2>/dev/null || true
  fi
  if [[ -n "$CLOUDFLARE" ]]; then FW=(--behind-cloudflare --yes); else FW=(--direct --yes); fi
  [[ -n "$SSH_FROM" ]] && FW+=(--ssh-from "$SSH_FROM")
  [[ "$ROLE" == controller ]] && FW+=(--controller 7946 --panel-port 9443)
  bash /opt/shieldwall/deploy/l4-harden.sh "${FW[@]}"
fi

if [[ "$ROLE" == controller ]]; then
  ADMIN_TOKEN="$(python3 -c "import json;print(json.load(open('$CFG'))['admin_token'])")"
  CLUSTER_TOKEN="$(python3 -c "import json;print(json.load(open('$CFG'))['cluster_token'])")"
  FPRINT="$(openssl x509 -in /var/lib/shieldwall/cluster-cert.pem -outform DER | sha256sum | cut -d' ' -f1)"
  cat <<EOF

────────────────────────────────────────────────────────────
  ✅ Shieldwall panel is running

  Open:      https://$PUBLIC_IP:9443
             (your browser warns about the certificate once —
              tap "Advanced" → "Proceed". It's your own server.)
  Username:  admin
  Password:  $ADMIN_TOKEN

  Save the password now. It's also in $CFG

  To add an edge server later, run this on it:
  curl -fsSL https://raw.githubusercontent.com/$REPO/$BRANCH/install.sh | sudo bash -s -- \\
    --node --controller-ip $PUBLIC_IP --fingerprint $FPRINT \\
    --token $CLUSTER_TOKEN --name edge-1
────────────────────────────────────────────────────────────
EOF
else
  cat <<EOF

────────────────────────────────────────────────────────────
  ✅ Edge server "$NAME" is running ($PUBLIC_IP)
  It should appear on the panel's Servers page within seconds.
  Log: journalctl -u shieldwall -f
────────────────────────────────────────────────────────────
EOF
fi
