#!/usr/bin/env python3
"""Apply strict protection to every site (run on the panel server as root).
Usage:  python3 /opt/shieldwall/deploy/strict.py          # apply
        python3 /opt/shieldwall/deploy/strict.py --undo   # back to standard
"""
import json, ssl, sys, urllib.request

cfg = json.load(open("/etc/shieldwall/shieldwall.json"))
addr = cfg.get("admin_addr", "127.0.0.1:9090")
port = addr.rsplit(":", 1)[1]
base = ("https" if cfg.get("admin_tls") else "http") + f"://127.0.0.1:{port}/api"
ctx = ssl._create_unverified_context()  # our own self-signed panel on localhost

def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + cfg["admin_token"], "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
        return json.load(r)

STRICT = {
    "waf_mode": "block",
    "waf_threshold": 3,                      # high sensitivity
    "rate_limit_rps": 5, "rate_limit_burst": 20,
    "ban_after_violations": 10, "ban_minutes": 120,
    "block_empty_user_agent": True,
    "allowed_methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "max_body_bytes": 5 << 20, "max_url_length": 2048,
    "challenge_difficulty": 18,              # hard
    "attack_rps_threshold": 50,
    "path_limits": [
        {"prefix": "/login", "rps": 0.2, "burst": 5},
        {"prefix": "/admin", "rps": 0.5, "burst": 10},
        {"prefix": "/wp-login.php", "rps": 0.05, "burst": 1},
        {"prefix": "/xmlrpc.php", "rps": 0.05, "burst": 1},
    ],
    # Paths only scanners ask for: blocked instantly.
    "custom_block_patterns": [
        r"(?i)^/(wp-admin|wp-login\.php|wp-content|wp-includes|xmlrpc\.php|wordpress)",
        r"(?i)^/(phpmyadmin|pma|myadmin|adminer|mysql|sql)(/|$)",
        r"(?i)^/(\.git|\.svn|\.hg|\.env|\.aws|\.ssh|\.docker|\.vscode|\.idea|\.DS_Store)",
        r"(?i)^/(server-status|server-info|actuator|jolokia|console|manager/html|solr|telescope)",
        r"(?i)^/(cgi-bin|boaform|HNAP1|GponForm|setup\.cgi|shell|cmd|eval-stdin\.php|vendor/phpunit)",
        r"(?i)\.(bak|old|orig|swp|sql|sqlite|db|tar|tgz|gz|zip|7z|rar|ini|log|pem|key)$",
    ],
}
STANDARD = {
    "waf_threshold": 5, "rate_limit_rps": 20, "rate_limit_burst": 60,
    "ban_after_violations": 30, "ban_minutes": 15, "block_empty_user_agent": False,
    "allowed_methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    "max_body_bytes": 10 << 20, "max_url_length": 4096, "challenge_difficulty": 16,
    "attack_rps_threshold": 300, "path_limits": [], "custom_block_patterns": [],
}
patch = STANDARD if "--undo" in sys.argv else STRICT
for t in call("GET", "/tenants"):
    for k in ("under_attack", "auto_attack", "attack_until", "rps"):
        t.pop(k, None)
    t.update(patch)
    call("PUT", "/tenants/" + t["id"], t)
    print(("standard" if patch is STANDARD else "STRICT") + " rules applied to", t["id"], "(" + ", ".join(t["domains"]) + ")")
