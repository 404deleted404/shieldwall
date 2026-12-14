# Shieldwall — DDoS & WAF protection you can sell (v1.1, multi-server)

Shieldwall is a protection edge with a Cloudflare-style control panel. Your
clients point their domains at it. It filters attacks and forwards clean
traffic to each client's real server (the "origin").

```
 Visitors / attackers
        │
        ▼
 ┌──────────────────────────────┐   Layer 3/4: absorbs volumetric floods
 │ Upstream scrubbing network   │   (SYN/UDP/amplification, 100+ Gbps)
 │ Cloudflare for SaaS, or a    │   — you cannot do this part on one server
 │ DDoS-protected host (OVH…)   │
 └──────────────┬───────────────┘
                ▼
 ┌──────────────────────────────┐   Layer 4 on the box: nftables + kernel tuning
 │ SHIELDWALL EDGE (this code)  │   Layer 7: WAF, rate limits, auto-bans,
 │  + control panel (:9090)     │   browser challenge, per-client rules
 └──────────────┬───────────────┘
                ▼
   Client origin servers (firewalled to accept only your edge)
```

## What's built in

**Protection (per client site)**
- **WAF**: 28 rules covering SQL injection, XSS, path traversal, remote code execution, Log4Shell, Shellshock, SSRF, template injection, CRLF injection, secrets probing (`.env`, `.git`) and attack-tool user agents. It scores requests the way the OWASP Core Rule Set does and decodes evasion tricks first (double URL-encoding, HTML entities, SQL comments). Modes: block, log only, or off. Sensitivity is adjustable, each rule can be switched off per site, and you can add your own regex rules.
- **Rate limiting**: a per-IP limit for the whole site, plus stricter per-path limits (login, search, API). IPs that keep breaking the limit are banned automatically.
- **Browser challenge (Under Attack mode)**: a proof-of-work JavaScript check, like Cloudflare's "Checking your browser" page. Three modes:
  - **Automatic**: turns on when a site's traffic passes its threshold and stays on for 10 minutes after the spike.
  - **Always**: manual Under Attack mode.
  - **Off**: for APIs and app backends.
  You can also list paths that skip the check.
- **Firewall rules**: IP and CIDR allow and block lists, country blocking (uses Cloudflare's country header), allowed HTTP methods, maximum upload size and URL length, and blocking of requests with no User-Agent.
- **Connection-level**: a cap on simultaneous connections per IP, plus header and idle timeouts that stop slowloris.
- **Alerts**: a webhook (Slack, Discord or a Telegram relay) fires when an attack starts and ends.

**Control panel**
- Overview of every site: live requests/sec, blocked and challenged counts, a traffic chart and an attack banner.
- Each site has these tabs: **Analytics**, **Under Attack**, **WAF**, **Rate limiting**, **Firewall rules**, **Events**, **DNS setup** and **Settings**.
  - Analytics shows the traffic chart, top IPs, top paths, top countries, status codes, and what happened to requests.
  - Under Attack is the one-click switch.
  - WAF has the rule toggles.
  - Events shows details for each request, with "ban this IP" buttons.
  - DNS setup gives the exact records to send each client.
- The security event log covers all sites and can be filtered by site, action or IP. It has a live mode.
- The IP ban manager handles bans for one site or for the whole network.
- **Client logins**: each client sees and controls only their own sites. They can't change domains or their plan. Admins see everything.
- Works on a phone.

## Be honest with clients about Layer 4

A big Layer 4 flood fills the server's network link before any software sees
it. One server cannot stop a 100 Gbps flood, whatever runs on it. Real
providers handle this with huge spare bandwidth spread across many locations.
**Put one of these in front of Shieldwall:**

1. **Cloudflare for SaaS** (recommended to start). Your clients' domains go through your Cloudflare account, and Cloudflare absorbs the volumetric floods. Shieldwall then adds your own WAF, the panel, per-client control and your branding. Set `trusted_proxies: ["cloudflare"]` and lock the server to Cloudflare IPs with `l4-harden.sh --behind-cloudflare`. Check Cloudflare's terms for resellers before you sign clients.
2. **A server host that includes DDoS scrubbing** (OVHcloud, Path.net, Voxility and others). Run Shieldwall directly on their servers with `l4-harden.sh --direct`. Ask the host how large an attack they mitigate and whether it costs extra.
3. **Your own network** (your own ASN and IP space, BGP anycast, several PoPs, transit contracts). This is the long-term goal once you have revenue. Shieldwall runs on every PoP unchanged, and every node must share the same `challenge_secret`.

Promise clients only what your upstream can absorb.

## Easiest: one-line install

On a fresh Ubuntu 22.04/24.04 VPS, logged in as root:

```bash
curl -fsSL https://raw.githubusercontent.com/404deleted404/shieldwall/main/install.sh | sudo bash -s -- --controller
```

It installs Go, builds Shieldwall, writes the config with random passwords,
starts the service and sets up the firewall. Then it prints your panel address
(`https://SERVER-IP:9443`), the admin password, and the exact line to paste on
each edge server. Re-running it updates the code and keeps your config. For a
private repo, put `GITHUB_TOKEN=...` after `sudo`. Options: `--ssh-from YOUR.IP`
to lock SSH to your IP, `--no-firewall` to skip the firewall.

## Manual install (Ubuntu 22.04/24.04)

```bash
# 1. Build (Go 1.24+). The vendor/ folder means no downloads are needed.
go build -mod=vendor -o shieldwall ./cmd/shieldwall
sudo install shieldwall /usr/local/bin/

# 2. Config
sudo useradd -r -s /usr/sbin/nologin shieldwall
sudo mkdir -p /etc/shieldwall /var/lib/shieldwall
sudo chown shieldwall /var/lib/shieldwall
sudo cp deploy/shieldwall.example.json /etc/shieldwall/shieldwall.json
openssl rand -hex 24   # paste as admin_token
openssl rand -hex 32   # paste as challenge_secret
sudo nano /etc/shieldwall/shieldwall.json

# 3. Run
sudo cp deploy/shieldwall.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now shieldwall
journalctl -u shieldwall -f

# 4. Firewall + kernel hardening (keep your SSH session open; it auto-reverts if you get locked out)
sudo ./deploy/l4-harden.sh --behind-cloudflare --ssh-from YOUR.HOME.IP
```

Docker: `docker compose up -d --build` (it uses `deploy/shieldwall.json`).

### Opening the panel

The panel listens on `127.0.0.1:9090`, so the internet can't reach it. From your computer:

```bash
ssh -L 9090:127.0.0.1:9090 you@your-edge-server
# then open http://localhost:9090 and sign in as  admin / <admin_token>
```

To give clients their own panel URL, set `admin_addr` to `127.0.0.1:9090` and
add the panel as a site in itself. For example, `panel.yourbrand.com` with
origin `http://127.0.0.1:9090`. It then gets HTTPS and full protection. Turn
the challenge **off** for that site, or allow-list your IP.

### TLS options (`tls_mode`)
- `files`: one certificate for everything. Behind Cloudflare, use a free **Cloudflare Origin CA** certificate and set SSL to *Full (strict)*.
- `autocert`: free Let's Encrypt certificates issued automatically for every client domain. Use it when clients point DNS straight at your edge. It only issues certificates for domains that belong to an active site.
- `off`: plain HTTP only (testing).

## Onboarding a paying client (about 5 minutes)

1. Go to **Sites → Add site**. Enter the client's domains and origin IP, then pick a preset: Standard, Strict, or API/mobile.
2. Open the **DNS setup** tab and send the client the records it shows.
3. Have the client **firewall their origin** so ports 80 and 443 accept traffic only from your edge IPs. If attackers find the origin IP, they bypass you. Moving to a new origin IP is even better.
4. Go to **Users & clients → Add user**, choose role *Client*, and tick their site. Send them the login.
5. Keep the WAF on *Log only* for a day, check the **Events** tab for false positives, then switch to *Block*.

## Running many servers (cluster)

You can run any number of edge servers, all managed from one panel. There's
no limit: a new server joins by starting with the right config.

```
                     ┌─────────────────────────────┐
                     │ CONTROLLER (panel + edge)   │
                     │ sites · users · bans        │
                     └──────▲───────▲───────▲──────┘
            sync every 3s   │       │       │   (TLS, pinned cert + token)
                 ┌──────────┘       │       └──────────┐
           ┌─────┴─────┐      ┌─────┴─────┐      ┌─────┴─────┐
           │ node nyc-1│      │node mia-1 │ ...  │ node lax-1│   ← visitors hit these
           └───────────┘      └───────────┘      └───────────┘
```

**What's shared automatically**
- **Sites and rules:** change anything in the panel and every server has it within about 3 seconds.
- **Bans:** an IP banned anywhere, by hand or automatically by any server, is blocked on every server.
- **Attack detection:** traffic is added up across all servers. An attack spread thinly over 10 servers still triggers Under Attack mode everywhere.
- **Browser challenge:** a visitor who passes the check on one server is cleared on all of them.
- **Stats and events:** the panel shows combined analytics, and each event says which server saw it.
- **Servers page:** shows each server's status, requests/sec, CPU load and dropped connections, with a **Drain** button that takes a server out of rotation for maintenance.
- **If the controller goes down:** nodes keep filtering with the last config they received, which is cached on disk, and catch up when it's back.

**Set it up**
1. **Controller:** use `deploy/controller.example.json`. Start it and copy the fingerprint from the panel's **Servers** page (it's also in the log). Firewall with `l4-harden.sh ... --controller 7946`.
2. **Each node:** install the same binary and use `deploy/node.example.json` with the controller's IP, fingerprint and `cluster_token`. Start it and it appears in the panel.
3. **Send visitors to every server:**
   - **Round-robin DNS (easy):** put every serving server's IP (listed on the Servers page) as A records for your `edge_hostname`. Use a DNS provider with health checks against `http://IP/__shield/health`, so drained or dead servers drop out.
   - **Anycast (best for DDoS):** all servers share one IP block and the internet splits attacks across them. You need your own IP block and ASN, and BGP enabled at your host (Vultr supports this). Templates are in `deploy/anycast/`: `bird.conf` announces the block, and `healthcheck.sh` withdraws it when the server is unhealthy or drained.

Tips: keep the controller on a separate small VPS if you can, so the panel stays
reachable while edges are under fire. Total capacity is the sum of all your
servers' bandwidth, so add servers in different cities and different providers.

## API

Everything in the panel is also available as a JSON API. Authenticate with
`Authorization: Bearer <admin_token>`. For example, this turns on Under Attack
mode from a script or bot:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9090/api/tenants/acme/mode -d '{"mode":"always"}'
```

Endpoints: `/api/overview`, `/api/tenants[/{id}]`, `/api/tenants/{id}/analytics?range=1h|6h|24h`,
`/api/tenants/{id}/mode`, `/api/events?tenant=&action=&ip=`, `/api/bans`, `/api/users`,
`/api/waf/rules`, `/api/system`.

## Tested

- Unit tests cover 24 attack payloads, which are all blocked. 11 realistic normal requests pass, including `O'Brien`, "select a trailer from our inventory", JSON orders and form posts. The tests also cover the challenge flow (IP- and site-bound cookies, open-redirect protection), the token buckets and the bans.
- Live run:
  - An IP flooding at 300 requests was allowed for its burst of 20, rate-limited, then auto-banned.
  - Automatic attack mode switched on and the alert fired.
  - A real proof-of-work solve passed the challenge, while a bot without the cookie was held at the challenge.
  - 250 slowloris connections were capped per IP and closed by the header timeout.
  - A client account couldn't see or claim another client's domains.
- Both nftables rule sets pass `nft -c`.
- Local cluster test with a controller and 2 nodes:
  - Nodes joined in about 1 second. A node with the wrong fingerprint and a request with the wrong token were both refused.
  - A WAF change in the panel reached both nodes within 3 seconds.
  - A panel ban, and an auto-ban made by one node, were enforced on every server.
  - An attack spread at about 23 req/s per server (each one below the site's threshold of 40) triggered Under Attack mode on all three.
  - A challenge solved on one server was accepted by the others.
  - Drain made the health check return 503 and removed the server from the DNS list.
  - With the controller killed, nodes kept serving and blocking, and they reconnected when it came back.

Run the tests with `go test ./...`.

## Limits and next steps

- Sites, users and bans are saved to disk. Traffic stats and the event log are kept in memory (24 hours / last 5,000 events) and reset when the controller restarts. Add ClickHouse if you need long-term history for invoicing.
- The challenge cookie is tied to the visitor's IP. Mobile users who change networks see one extra check.
- The WAF is solid against common attacks but isn't the full OWASP CRS. For high-value clients you could add Coraza (a Go version of ModSecurity).
- Bandwidth billing: the panel tracks bytes served per site, which you can use for invoicing.
- Update `CloudflareIPs` in `internal/proxy/proxy.go` and in `l4-harden.sh` from https://www.cloudflare.com/ips/ now and then.
