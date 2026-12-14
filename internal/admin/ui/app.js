"use strict";
/* Shieldwall control panel — plain JS, no build step, no external requests.
   Everything shown from traffic (paths, user agents, IPs) is attacker-controlled,
   so all dynamic text goes through esc(). */

const $app = document.getElementById("app");
let ME = null, SYS = null, timer = null;

const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt = n => { n = +n || 0; if (n >= 1e9) return (n/1e9).toFixed(1)+"B"; if (n >= 1e6) return (n/1e6).toFixed(1)+"M"; if (n >= 1e4) return (n/1e3).toFixed(1)+"k"; return n.toLocaleString(); };
const bytes = n => { n = +n || 0; const u = ["B","KB","MB","GB","TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0)+" "+u[i]; };
const ago = t => { const s = (Date.now() - new Date(t)) / 1000; if (s < 60) return Math.floor(s)+"s ago"; if (s < 3600) return Math.floor(s/60)+"m ago"; if (s < 86400) return Math.floor(s/3600)+"h ago"; return new Date(t).toLocaleDateString(); };
const lines = s => (s || "").split(/[\n,]/).map(x => x.trim()).filter(Boolean);

async function api(method, path, body) {
  const r = await fetch(path, { method, credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Shieldwall": "1" },
    body: body === undefined ? undefined : JSON.stringify(body) });
  let data = null;
  try { data = await r.json(); } catch (e) {}
  if (r.status === 401 && path !== "/api/login") { ME = null; location.hash = "#/login"; throw new Error("login required"); }
  if (!r.ok) throw new Error((data && data.error) || ("HTTP " + r.status));
  return data;
}

function toast(msg, bad) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.className = "show" + (bad ? " bad" : "");
  clearTimeout(t._h); t._h = setTimeout(() => t.className = "", 2600);
}

const ACTIONS = {
  allowed: ["Allowed", "b-ok"], waf: ["WAF block", "b-bad"], waf_logged: ["WAF (logged)", "b-warn"],
  rate_limit: ["Rate limited", "b-warn"], banned: ["Banned IP", "b-bad"], ip_rule: ["IP rule", "b-bad"],
  country: ["Country block", "b-bad"], protocol: ["Bad request", "b-bad"], custom_rule: ["Custom rule", "b-bad"],
  challenged: ["Challenged", "b-info"], challenge_passed: ["Passed challenge", "b-ok"],
  origin_error: ["Origin error", "b-grey"], attack_started: ["Attack started", "b-bad"], attack_ended: ["Attack ended", "b-ok"],
};
const actionBadge = a => { const x = ACTIONS[a] || [a, "b-grey"]; return `<span class="badge ${x[1]}">${esc(x[0])}</span>`; };

const SHIELD = `<svg viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="#4f6bff"/><path d="m11 16 3.5 3.5L21.5 12" stroke="#fff" stroke-width="2.6" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

/* ---------------- layout ---------------- */

function shell(active, content) {
  const admin = ME.role === "admin";
  const link = (h, label, key) => `<a href="${h}" class="${active === key ? "on" : ""}">${label}</a>`;
  $app.innerHTML = `
  <div class="layout">
    <aside class="side" id="side">
      <div class="logo">${SHIELD} Shieldwall</div>
      <nav class="nav">
        ${link("#/", "Overview", "overview")}
        ${link("#/sites", "Sites", "sites")}
        ${link("#/events", "Security events", "events")}
        ${link("#/firewall", "IP bans", "firewall")}
        ${admin ? `<div class="sec">Admin</div>${link("#/servers", "Servers", "servers")}${link("#/users", "Users &amp; clients", "users")}${link("#/system", "System", "system")}` : ""}
      </nav>
      <div class="foot">Signed in as <b style="color:#fff">${esc(ME.username)}</b><br><a href="#" id="logout">Sign out</a></div>
    </aside>
    <main class="main">${content}</main>
  </div>`;
  document.getElementById("logout").onclick = async e => { e.preventDefault(); await api("POST", "/api/logout"); ME = null; location.hash = "#/login"; };
  document.querySelectorAll(".menu-btn").forEach(b => b.onclick = () => document.getElementById("side").classList.toggle("open"));
  document.getElementById("side").onclick = e => { if (e.target.tagName === "A") e.currentTarget.classList.remove("open"); };
}

const menuBtn = `<button class="btn sm menu-btn" aria-label="Menu">☰</button>`;
const header = (title, crumb, right = "") => `<div class="top"><div class="row">${menuBtn}<div>${crumb ? `<div class="crumb">${crumb}</div>` : ""}<h1>${title}</h1></div></div><div class="row">${right}</div></div>`;

/* ---------------- chart ---------------- */

function chart(series, opts = {}) {
  const W = Math.max(320, Math.min(1100, (document.querySelector('.main') || document.body).clientWidth - 80)), H = 240, pl = 44, pr = 10, pt = 10, pb = 26;
  if (!series || !series.length) return `<div class="empty">No data yet</div>`;
  const keys = opts.keys || [["total", "#4f6bff", "Requests"], ["blocked", "#d93a3a", "Blocked"], ["challenged", "#d98a00", "Challenged"]];
  let max = 1; series.forEach(p => keys.forEach(k => max = Math.max(max, p[k[0]] || 0)));
  const nice = Math.pow(10, Math.floor(Math.log10(max))); max = Math.ceil(max / nice) * nice;
  const x = i => pl + (W - pl - pr) * (series.length === 1 ? 0.5 : i / (series.length - 1));
  const y = v => pt + (H - pt - pb) * (1 - v / max);
  let g = "";
  for (let i = 0; i <= 4; i++) { const v = max * i / 4, yy = y(v);
    g += `<line x1="${pl}" x2="${W - pr}" y1="${yy}" y2="${yy}" stroke="#eef0f4"/><text x="${pl - 6}" y="${yy + 4}" text-anchor="end">${fmt(Math.round(v))}</text>`; }
  const step = Math.max(1, Math.ceil(series.length / 6));
  series.forEach((p, i) => { if (i % step === 0) { const d = new Date(p.t * 1000);
    g += `<text x="${x(i)}" y="${H - 6}" text-anchor="middle">${d.getHours().toString().padStart(2,"0")}:${d.getMinutes().toString().padStart(2,"0")}</text>`; } });
  keys.forEach(([k, c], idx) => {
    const pts = series.map((p, i) => `${x(i).toFixed(1)},${y(p[k] || 0).toFixed(1)}`);
    if (idx === 0) g += `<polygon points="${pl},${y(0)} ${pts.join(" ")} ${x(series.length - 1)},${y(0)}" fill="${c}" opacity=".08"/>`;
    g += `<polyline points="${pts.join(" ")}" fill="none" stroke="${c}" stroke-width="2" stroke-linejoin="round"/>`;
  });
  const legend = keys.map(([, c, l]) => `<span><i style="background:${c}"></i>${l}</span>`).join("");
  return `<div class="legend">${legend}</div><svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet">${g}</svg>`;
}

function barList(items, total) {
  if (!items || !items.length) return `<div class="muted small" style="padding:8px 0">No data yet</div>`;
  const m = Math.max(...items.map(i => i.count), 1);
  return `<div class="bars">${items.map(i => `<div class="b"><div class="f" style="width:${(i.count / m * 100).toFixed(1)}%"></div><span class="k mono" title="${esc(i.key)}">${esc(i.key)}</span><span class="c">${fmt(i.count)}</span></div>`).join("")}</div>`;
}

const rangeSel = cur => `<select id="range" style="width:auto">${[["30m","Last 30 min"],["1h","Last hour"],["6h","Last 6 hours"],["24h","Last 24 hours"]].map(([v,l]) => `<option value="${v}" ${v===cur?"selected":""}>${l}</option>`).join("")}</select>`;
let RANGE = "1h";
function bindRange(rerender) { const r = document.getElementById("range"); if (r) r.onchange = () => { RANGE = r.value; rerender(); }; }

function statusBadge(t) {
  if (!t.enabled) return `<span class="badge b-grey">Paused</span>`;
  if (t.under_attack) return `<span class="badge b-bad"><span class="dot r"></span>${t.auto_attack ? "Attack mitigation" : "Under Attack mode"}</span>`;
  return `<span class="badge b-ok"><span class="dot g"></span>Protected</span>`;
}

/* ---------------- pages ---------------- */

async function pageLogin() {
  clearInterval(timer);
  $app.innerHTML = `<div class="login"><form class="card" id="lf">
    <div class="logo">${SHIELD} Shieldwall</div>
    <h2>Sign in to your panel</h2><div id="le"></div>
    <div class="field"><label>Username</label><input type="text" name="u" autocomplete="username" required></div>
    <div class="field"><label>Password</label><input type="password" name="p" autocomplete="current-password" required></div>
    <button class="btn p" style="width:100%;justify-content:center">Sign in</button></form></div>`;
  document.getElementById("lf").onsubmit = async e => {
    e.preventDefault(); const f = e.target;
    try { await api("POST", "/api/login", { username: f.u.value, password: f.p.value }); ME = await api("GET", "/api/me"); location.hash = "#/"; }
    catch (err) { document.getElementById("le").innerHTML = `<div class="err">${esc(err.message)}</div>`; }
  };
}

async function pageOverview() {
  const d = await api("GET", "/api/overview?range=" + RANGE);
  const t = d.totals || {}, sites = d.sites || [];
  shell("overview", `
    ${header("Overview", "", rangeSel(RANGE))}
    ${d.attacks ? `<div class="attack on"><div><b><span class="dot r"></span>${d.attacks} site(s) under attack right now</b><div class="small muted">Browser challenge is active. Check the sites below.</div></div></div>` : ""}
    <div class="grid g4" style="margin-bottom:18px">
      <div class="stat"><div class="l">Live requests/sec</div><div class="v">${(d.rps || 0).toFixed(1)}</div></div>
      <div class="stat"><div class="l">Total requests</div><div class="v">${fmt(t.total)}</div></div>
      <div class="stat"><div class="l">Threats blocked</div><div class="v" style="color:var(--bad)">${fmt(t.blocked)}</div></div>
      <div class="stat"><div class="l">Challenged</div><div class="v" style="color:var(--warn)">${fmt(t.challenged)}</div></div>
    </div>
    <div class="card"><h2>Traffic across all sites</h2>${chart(d.series)}</div>
    <div class="card tight"><div class="row" style="justify-content:space-between;padding:16px 20px 4px"><h2 style="margin:0">Sites</h2>${ME.role === "admin" ? `<a class="btn p sm" href="#/sites/new">+ Add site</a>` : ""}</div>
      ${sitesTable(sites)}</div>`);
  bindRange(pageOverview);
  bindSiteRows();
}

function sitesTable(sites) {
  if (!sites.length) return `<div class="empty">No sites yet.${ME.role === "admin" ? ` <a href="#/sites/new">Add your first client site</a>.` : ""}</div>`;
  return `<div class="scroll"><table><thead><tr><th>Site</th><th>Status</th><th>Req/s</th><th class="hide-m">Requests</th><th class="hide-m">Blocked</th><th class="hide-m">WAF</th></tr></thead><tbody>
    ${sites.map(s => `<tr class="click" data-id="${esc(s.id)}"><td><b>${esc(s.name || s.id)}</b><div class="small muted">${esc((s.domains || []).join(", "))}</div></td>
      <td>${statusBadge(s)}</td><td>${(s.rps || 0).toFixed(1)}</td>
      <td class="hide-m">${s.totals ? fmt(s.totals.total) : "–"}</td><td class="hide-m">${s.totals ? fmt(s.totals.blocked) : "–"}</td>
      <td class="hide-m"><span class="badge ${s.waf_mode === "block" ? "b-ok" : s.waf_mode === "detect" ? "b-warn" : "b-grey"}">${esc(s.waf_mode)}</span></td></tr>`).join("")}
    </tbody></table></div>`;
}
function bindSiteRows() { document.querySelectorAll("tr[data-id]").forEach(r => r.onclick = () => location.hash = "#/site/" + encodeURIComponent(r.dataset.id) + "/overview"); }

async function pageSites() {
  const sites = await api("GET", "/api/tenants");
  shell("sites", `${header("Sites", "", ME.role === "admin" ? `<a class="btn p" href="#/sites/new">+ Add site</a>` : "")}
    <div class="card tight">${sitesTable(sites)}</div>`);
  bindSiteRows();
}

/* ---- new site ---- */
async function pageNewSite() {
  if (!SYS) SYS = await api("GET", "/api/system");
  shell("sites", `${header("Add a site", `<a href="#/sites">Sites</a> /`)}
  <form class="card" id="nf" style="max-width:720px">
    <div class="row"><div class="field"><label>Site ID</label><input type="text" name="id" placeholder="acme-shop" required pattern="[a-z0-9][a-z0-9-]*"><div class="hint">Lowercase letters, digits and dashes. Can't be changed later.</div></div>
    <div class="field"><label>Display name</label><input type="text" name="name" placeholder="Acme Shop"></div></div>
    <div class="field"><label>Domains</label><textarea name="domains" placeholder="acme.com&#10;www.acme.com" required></textarea><div class="hint">One per line. Use *.acme.com for all subdomains.</div></div>
    <div class="row"><div class="field"><label>Origin server</label><input type="text" name="origin" placeholder="https://203.0.113.10" required><div class="hint">Where the client's real website runs. Use its IP so attackers can't go around you.</div></div>
    <div class="field"><label>Origin Host header</label><input type="text" name="origin_host" placeholder="(keep visitor's host)"><div class="hint">Only if the origin expects a different hostname.</div></div></div>
    <div class="row"><div class="field"><label>Plan</label><input type="text" name="plan" placeholder="pro"></div>
    <div class="field"><label>Starting protection</label><select name="preset"><option value="std">Standard (recommended)</option><option value="strict">Strict</option><option value="api">API / mobile app backend</option></select></div></div>
    <button class="btn p">Create site</button>
  </form>`);
  document.getElementById("nf").onsubmit = async e => {
    e.preventDefault(); const f = e.target;
    const t = { id: f.id.value.trim(), name: f.name.value.trim(), domains: lines(f.domains.value), origin: f.origin.value.trim(),
      origin_host: f.origin_host.value.trim(), plan: f.plan.value.trim(), enabled: true, waf_mode: "block", challenge_mode: "auto" };
    if (f.preset.value === "strict") Object.assign(t, { rate_limit_rps: 8, rate_limit_burst: 30, waf_threshold: 4, attack_rps_threshold: 150, block_empty_user_agent: true, ban_after_violations: 15, ban_minutes: 60 });
    if (f.preset.value === "api") Object.assign(t, { challenge_mode: "off", rate_limit_rps: 30, rate_limit_burst: 100 });
    try { await api("POST", "/api/tenants", t); toast("Site created"); location.hash = "#/site/" + t.id + "/dns"; }
    catch (err) { toast(err.message, true); }
  };
}

/* ---- site detail ---- */
const TABS = [["overview", "Analytics"], ["security", "Under Attack"], ["waf", "WAF"], ["rate", "Rate limiting"], ["firewall", "Firewall rules"], ["events", "Events"], ["dns", "DNS setup"], ["settings", "Settings"]];

async function pageSite(id, tab) {
  const t = await api("GET", "/api/tenants/" + encodeURIComponent(id));
  const tabs = `<div class="tabs">${TABS.map(([k, l]) => `<a href="#/site/${esc(id)}/${k}" class="${k === tab ? "on" : ""}">${l}</a>`).join("")}</div>`;
  const head = header(esc(t.name || t.id), `<a href="#/sites">Sites</a> / ${esc((t.domains || [])[0] || "")}`, statusBadge(t));
  const body = await (SITE_TABS[tab] || SITE_TABS.overview)(t);
  shell("sites", head + tabs + body.html);
  body.bind && body.bind(t);
}

async function save(t, patch, msg) {
  const next = Object.assign({}, t, patch);
  ["under_attack", "auto_attack", "attack_until", "rps"].forEach(k => delete next[k]);
  try { await api("PUT", "/api/tenants/" + encodeURIComponent(t.id), next); toast(msg || "Saved"); route(); }
  catch (e) { toast(e.message, true); }
}

const SITE_TABS = {
  async overview(t) {
    const a = await api("GET", `/api/tenants/${encodeURIComponent(t.id)}/analytics?range=${RANGE}`);
    const tot = a.totals || {};
    const acts = Object.entries(a.actions || {}).sort((x, y) => y[1] - x[1]);
    return { html: `
      <div class="row" style="justify-content:flex-end;margin:-8px 0 14px">${rangeSel(RANGE)}</div>
      <div class="grid g4" style="margin-bottom:18px">
        <div class="stat"><div class="l">Live requests/sec</div><div class="v">${(a.rps || 0).toFixed(1)}</div></div>
        <div class="stat"><div class="l">Requests</div><div class="v">${fmt(tot.total)}</div></div>
        <div class="stat"><div class="l">Blocked</div><div class="v" style="color:var(--bad)">${fmt(tot.blocked)}</div></div>
        <div class="stat"><div class="l">Bandwidth served</div><div class="v">${bytes(tot.bytes)}</div></div>
      </div>
      <div class="card"><h2>Traffic</h2>${chart(a.series)}</div>
      <div class="grid g2">
        <div class="card"><h2>Top client IPs</h2>${barList(a.top_ips)}</div>
        <div class="card"><h2>Top paths</h2>${barList(a.top_paths)}</div>
        <div class="card"><h2>Top countries</h2>${barList(a.top_countries)}<div class="hint small muted">Needs a country header from your upstream (Cloudflare adds CF-IPCountry).</div></div>
        <div class="card"><h2>What happened to requests</h2>${acts.length ? `<table>${acts.map(([k, v]) => `<tr><td>${actionBadge(k)}</td><td style="text-align:right">${fmt(v)}</td></tr>`).join("")}</table>` : `<div class="muted small">No data yet</div>`}
          <h3 style="margin-top:16px">Status codes</h3>${barList(a.status_codes)}</div>
      </div>`, bind: () => bindRange(route) };
  },

  async security(t) {
    const opt = (v, title, desc) => `<label class="opt ${t.challenge_mode === v ? "on" : ""}"><input type="radio" name="cm" value="${v}" ${t.challenge_mode === v ? "checked" : ""}><div><b>${title}</b><span class="muted small">${desc}</span></div></label>`;
    return { html: `
      <div class="attack ${t.under_attack ? "on" : "off"}">
        <div><h2 style="margin:0 0 4px">${t.under_attack ? `<span class="dot r"></span>Browser challenge is ON` : `<span class="dot g"></span>Browser challenge is off`}</h2>
          <div class="muted small">${t.under_attack ? (t.auto_attack ? "Turned on automatically because traffic spiked. It switches off 10 minutes after the attack stops." : "Under Attack mode: every new visitor gets a quick browser check.") : "Visitors go straight through. The challenge turns on by itself if traffic spikes (when set to Automatic)."}</div></div>
        <div class="row">${t.challenge_mode !== "always" ? `<button class="btn d" id="uam">⚡ Turn on Under Attack mode</button>` : `<button class="btn" id="uamoff">Turn off Under Attack mode</button>`}
        ${t.auto_attack ? `<button class="btn" id="endauto">End automatic mitigation</button>` : ""}</div>
      </div>
      <div class="card"><h2>Browser challenge mode</h2>
        ${opt("auto", "Automatic (recommended)", " — Off normally. Turns on by itself when requests to this site jump above the threshold below.")}
        ${opt("always", "Under Attack mode", " — Every new visitor solves a short proof-of-work check (about one second) before reaching the site. Use during a large attack.")}
        ${opt("off", "Off", " — Never challenge. Use for APIs and mobile app backends that can't run JavaScript.")}
      </div>
      <form class="card" id="cf"><h2>Challenge settings</h2>
        <div class="row"><div class="field"><label>Attack threshold (requests/sec to this site)</label><input type="number" name="thr" min="1" value="${t.attack_rps_threshold}"><div class="hint">Set to about 3–5× the site's normal peak traffic.</div></div>
        <div class="field"><label>Challenge difficulty</label><select name="diff">${[[14,"Easy (fast phones)"],[16,"Normal"],[18,"Hard"],[20,"Very hard (slow phones may take ~10s)"]].map(([v,l]) => `<option value="${v}" ${t.challenge_difficulty == v ? "selected" : ""}>${l}</option>`).join("")}</select></div></div>
        <div class="field"><label>Paths that skip the challenge</label><textarea name="bypass" placeholder="/api/&#10;/webhooks/">${esc((t.challenge_bypass_paths || []).join("\n"))}</textarea><div class="hint">APIs, webhooks and app endpoints. They're still covered by the WAF and rate limits.</div></div>
        <button class="btn p">Save</button></form>`,
      bind() {
        document.querySelectorAll("input[name=cm]").forEach(r => r.onchange = () => setMode(t, r.value));
        const b1 = document.getElementById("uam"); if (b1) b1.onclick = () => setMode(t, "always");
        const b2 = document.getElementById("uamoff"); if (b2) b2.onclick = () => setMode(t, "auto");
        const b3 = document.getElementById("endauto"); if (b3) b3.onclick = () => setMode(t, "end");
        document.getElementById("cf").onsubmit = e => { e.preventDefault(); const f = e.target;
          save(t, { attack_rps_threshold: +f.thr.value, challenge_difficulty: +f.diff.value, challenge_bypass_paths: lines(f.bypass.value) }); };
      } };
  },

  async waf(t) {
    const rules = await api("GET", "/api/waf/rules");
    const dis = new Set(t.waf_disabled_rules || []);
    const cats = {}; rules.forEach(r => (cats[r.Category] = cats[r.Category] || []).push(r));
    const names = { sqli: "SQL injection", xss: "Cross-site scripting (XSS)", lfi: "File inclusion / path traversal", rce: "Remote code execution", ssrf: "Server-side request forgery", scanner: "Scanners & probing", protocol: "Protocol attacks" };
    return { html: `
      <form class="card" id="wf"><h2>Web application firewall</h2>
        <div class="row"><div class="field"><label>Mode</label><select name="mode">
          <option value="block" ${t.waf_mode === "block" ? "selected" : ""}>Block attacks</option>
          <option value="detect" ${t.waf_mode === "detect" ? "selected" : ""}>Log only (testing)</option>
          <option value="off" ${t.waf_mode === "off" ? "selected" : ""}>Off</option></select>
          <div class="hint">Start new sites on "Log only" for a day if you're worried about false positives, then switch to Block.</div></div>
        <div class="field"><label>Sensitivity (block at score)</label><select name="thr">${[[3,"High — 3 (catches more, more false positives)"],[5,"Medium — 5 (recommended)"],[8,"Low — 8"]].map(([v,l]) => `<option value="${v}" ${t.waf_threshold == v ? "selected" : ""}>${l}</option>`).join("")}</select></div></div>
        <div class="field"><label>Custom block rules (regex on path + query)</label><textarea name="custom" placeholder="^/wp-login\\.php&#10;^/xmlrpc\\.php">${esc((t.custom_block_patterns || []).join("\n"))}</textarea><div class="hint">One per line. Any match is blocked straight away.</div></div>
        <button class="btn p">Save</button></form>
      <div class="card tight"><div style="padding:16px 20px 6px"><h2 style="margin:0">Managed rules</h2><div class="muted small">Turn off a rule if it blocks real visitors on this site.</div></div>
        <div class="scroll"><table><thead><tr><th>On</th><th>Rule</th><th class="hide-m">ID</th><th>Score</th></tr></thead><tbody>
        ${Object.entries(cats).map(([c, rs]) => `<tr><td colspan="4" style="background:#fafbfd;font-weight:600">${esc(names[c] || c)}</td></tr>` +
          rs.map(r => `<tr><td><label class="sw"><input type="checkbox" data-rule="${esc(r.ID)}" ${dis.has(r.ID) ? "" : "checked"}><span></span></label></td><td>${esc(r.Desc)}</td><td class="mono hide-m">${esc(r.ID)}</td><td>${r.Score}</td></tr>`).join("")).join("")}
        </tbody></table></div></div>`,
      bind() {
        document.getElementById("wf").onsubmit = e => { e.preventDefault(); const f = e.target;
          save(t, { waf_mode: f.mode.value, waf_threshold: +f.thr.value, custom_block_patterns: f.custom.value.split("\n").map(x => x.trim()).filter(Boolean) }); };
        document.querySelectorAll("[data-rule]").forEach(c => c.onchange = () => {
          const s = new Set(t.waf_disabled_rules || []); c.checked ? s.delete(c.dataset.rule) : s.add(c.dataset.rule);
          save(t, { waf_disabled_rules: [...s] }, c.checked ? "Rule enabled" : "Rule disabled"); });
      } };
  },

  async rate(t) {
    const pl = t.path_limits || [];
    return { html: `
      <form class="card" id="rf"><h2>Per-visitor rate limit</h2>
        <div class="row"><div class="field"><label>Requests per second (sustained)</label><input type="number" step="0.1" min="0.1" name="rps" value="${t.rate_limit_rps}"></div>
        <div class="field"><label>Burst</label><input type="number" min="1" name="burst" value="${t.rate_limit_burst}"><div class="hint">Short spikes allowed, e.g. a page loading many images.</div></div></div>
        <div class="row"><div class="field"><label>Auto-ban after (blocked requests in 1 minute)</label><input type="number" min="1" name="viol" value="${t.ban_after_violations}"></div>
        <div class="field"><label>Ban length (minutes)</label><input type="number" min="1" name="ban" value="${t.ban_minutes}"></div></div>
        <h3 style="margin-top:8px">Stricter limits for specific paths</h3>
        <div class="hint small muted" style="margin-bottom:10px">Good for login pages, search, checkout and APIs. Example: /wp-login.php at 0.2/sec, burst 5.</div>
        <div class="plist" id="pl">${pl.map(p => plRow(p)).join("")}</div>
        <button type="button" class="btn sm" id="addpl">+ Add path limit</button>
        <div style="margin-top:18px"><button class="btn p">Save</button></div></form>`,
      bind() {
        document.getElementById("addpl").onclick = () => document.getElementById("pl").insertAdjacentHTML("beforeend", plRow({ prefix: "/login", rps: 1, burst: 5 }));
        document.getElementById("pl").onclick = e => { if (e.target.dataset.del !== undefined) e.target.closest(".pl").remove(); };
        document.getElementById("rf").onsubmit = e => { e.preventDefault(); const f = e.target;
          const pls = [...document.querySelectorAll("#pl .pl")].map(r => ({ prefix: r.querySelector("[name=p]").value.trim(), rps: +r.querySelector("[name=r]").value, burst: +r.querySelector("[name=b]").value })).filter(p => p.prefix);
          save(t, { rate_limit_rps: +f.rps.value, rate_limit_burst: +f.burst.value, ban_after_violations: +f.viol.value, ban_minutes: +f.ban.value, path_limits: pls }); };
      } };
  },

  async firewall(t) {
    const bans = await api("GET", "/api/bans?tenant=" + encodeURIComponent(t.id));
    return { html: `
      <form class="card" id="ff"><h2>Access rules</h2>
        <div class="row"><div class="field"><label>Always allow (IPs / CIDR)</label><textarea name="allow" placeholder="203.0.113.5&#10;198.51.100.0/24">${esc((t.allow_ips || []).join("\n"))}</textarea><div class="hint">Office, monitoring and payment provider IPs. These skip every check.</div></div>
        <div class="field"><label>Always block (IPs / CIDR)</label><textarea name="block">${esc((t.block_ips || []).join("\n"))}</textarea></div></div>
        <div class="row"><div class="field"><label>Block countries</label><input type="text" name="ctry" value="${esc((t.block_countries || []).join(", "))}" placeholder="e.g. KP, IR"><div class="hint">Two-letter codes, comma separated. Needs Cloudflare (or another upstream) in front to supply the country.</div></div>
        <div class="field"><label>Allowed HTTP methods</label><input type="text" name="methods" value="${esc((t.allowed_methods || []).join(", "))}"></div></div>
        <div class="row"><div class="field"><label>Max upload size (MB)</label><input type="number" min="1" name="body" value="${Math.round((t.max_body_bytes || 0) / 1048576)}"></div>
        <div class="field"><label>Max URL length</label><input type="number" min="256" name="url" value="${t.max_url_length}"></div></div>
        <div class="row field"><label class="sw"><input type="checkbox" name="ua" ${t.block_empty_user_agent ? "checked" : ""}><span></span></label> Block requests with no User-Agent (most simple flood scripts)</div>
        <button class="btn p">Save</button></form>
      <div class="card"><h2>Ban an IP</h2><form class="row" id="bf">
        <input type="text" name="ip" placeholder="IP address" style="flex:2;min-width:150px" required>
        <select name="min" style="flex:1;min-width:120px"><option value="60">1 hour</option><option value="1440">1 day</option><option value="10080">7 days</option><option value="525600">1 year</option></select>
        <button class="btn d">Ban</button></form></div>
      <div class="card tight"><div style="padding:16px 20px 6px"><h2 style="margin:0">Active bans on this site</h2></div>${bansTable(bans)}</div>`,
      bind() {
        document.getElementById("ff").onsubmit = e => { e.preventDefault(); const f = e.target;
          save(t, { allow_ips: lines(f.allow.value), block_ips: lines(f.block.value), block_countries: lines(f.ctry.value).map(c => c.toUpperCase()),
            allowed_methods: lines(f.methods.value).map(m => m.toUpperCase()), max_body_bytes: (+f.body.value || 10) * 1048576, max_url_length: +f.url.value, block_empty_user_agent: f.ua.checked }); };
        document.getElementById("bf").onsubmit = async e => { e.preventDefault(); const f = e.target;
          try { await api("POST", "/api/bans", { tenant: t.id, ip: f.ip.value.trim(), minutes: +f.min.value }); toast("IP banned"); route(); } catch (err) { toast(err.message, true); } };
        bindUnban();
      } };
  },

  async events(t) {
    const ev = await api("GET", "/api/events?limit=300&tenant=" + encodeURIComponent(t.id));
    return { html: `<div class="card tight">${eventsTable(ev, false)}</div>`, bind: bindEventRows };
  },

  async dns(t) {
    if (!SYS) SYS = await api("GET", "/api/system");
    const host = SYS.edge_hostname;
    const ips = (SYS.edge_ips && SYS.edge_ips.length) ? SYS.edge_ips : [SYS.public_ip || "<edge IP>"];
    const auto = d => /\.(sslip\.io|nip\.io)$/.test(d);
    const recs = (t.domains || []).map(d => {
      if (auto(d)) return `${d.padEnd(28)} (no record needed: this address already points to its IP)`;
      const apex = d.split(".").length === 2;
      return (apex || !host) ? ips.map(ip => `${d.padEnd(28)} A      ${ip}`).join("\n") : `${d.padEnd(28)} CNAME  ${host}`;
    }).join("\n");
    return { html: `
      <div class="card"><h2>Send the client these DNS records</h2>
        <p class="muted">Traffic only goes through protection once the domain points at your network. The client adds these at their DNS provider (GoDaddy, Namecheap, Cloudflare and so on).</p>
        <div class="code">${esc(recs)}</div>
        <p class="small muted" style="margin-top:10px">Root domains (example.com) can't use CNAME at most providers, so they use A records instead.</p></div>
      <div class="card"><h2>Lock down the origin</h2>
        <p class="muted" style="margin-top:0">Attackers who learn the origin's real IP can skip the protection entirely. After DNS is switched, the client should:</p>
        <ol class="muted" style="line-height:1.7;padding-left:20px;margin:0">
          <li>Firewall their server so ports 80 and 443 accept connections <b>only from your edge IPs</b>.</li>
          <li>Ideally move the origin to a new IP, because the old one may be in DNS history sites.</li>
          <li>Make sure no other DNS record (mail, ftp, a dev subdomain) points at the origin IP.</li>
        </ol></div>
      <div class="card"><h2>Check it's working</h2><div class="code">curl -sI https://${esc((t.domains || [""])[0])} | grep -i x-protected-by</div>
        <p class="small muted">The answer should include <span class="mono">X-Protected-By: Shieldwall</span>.</p></div>` };
  },

  async settings(t) {
    const admin = ME.role === "admin";
    return { html: `
      <form class="card" id="sf" style="max-width:760px"><h2>Site settings</h2>
        <div class="row"><div class="field"><label>Display name</label><input type="text" name="name" value="${esc(t.name)}"></div>
        <div class="field"><label>Plan</label><input type="text" name="plan" value="${esc(t.plan)}" ${admin ? "" : "disabled"}></div></div>
        <div class="field"><label>Domains</label><textarea name="domains" ${admin ? "" : "disabled"}>${esc((t.domains || []).join("\n"))}</textarea>${admin ? "" : `<div class="hint">Ask your provider to change domains.</div>`}</div>
        <div class="row"><div class="field"><label>Origin server</label><input type="text" name="origin" value="${esc(t.origin)}"></div>
        <div class="field"><label>Origin Host header</label><input type="text" name="ohost" value="${esc(t.origin_host)}" placeholder="(keep visitor's host)"></div></div>
        <div class="row field"><label class="sw"><input type="checkbox" name="insecure" ${t.origin_insecure ? "checked" : ""}><span></span></label> Origin uses a self-signed certificate (skip verification)</div>
        ${admin ? `<div class="row field"><label class="sw"><input type="checkbox" name="enabled" ${t.enabled ? "checked" : ""}><span></span></label> Site enabled (when off, visitors get an error page)</div>` : ""}
        <button class="btn p">Save</button></form>
      ${admin ? `<div class="card" style="border-color:#f3c4c4;max-width:760px"><h2>Delete site</h2><p class="muted">Stops protecting and routing this site immediately. Make sure the client has moved their DNS first.</p><button class="btn d" id="del">Delete ${esc(t.id)}</button></div>` : ""}`,
      bind() {
        document.getElementById("sf").onsubmit = e => { e.preventDefault(); const f = e.target;
          const p = { name: f.name.value, origin: f.origin.value.trim(), origin_host: f.ohost.value.trim(), origin_insecure: f.insecure.checked };
          if (admin) Object.assign(p, { plan: f.plan.value, domains: lines(f.domains.value), enabled: f.enabled.checked });
          save(t, p); };
        const d = document.getElementById("del"); if (d) d.onclick = async () => {
          if (prompt(`Type ${t.id} to delete this site`) !== t.id) return;
          try { await api("DELETE", "/api/tenants/" + encodeURIComponent(t.id)); toast("Site deleted"); location.hash = "#/sites"; } catch (e) { toast(e.message, true); } };
      } };
  },
};

const plRow = p => `<div class="pl"><input type="text" name="p" value="${esc(p.prefix)}" placeholder="/login"><input type="number" step="0.1" min="0.1" name="r" value="${p.rps}" title="req/sec" style="max-width:90px"><input type="number" min="1" name="b" value="${p.burst}" title="burst" style="max-width:80px"><button type="button" class="btn sm d" data-del>✕</button></div>`;

async function setMode(t, mode) {
  try { await api("POST", `/api/tenants/${encodeURIComponent(t.id)}/mode`, { mode });
    toast(mode === "always" ? "Under Attack mode ON" : mode === "end" ? "Automatic mitigation ended" : "Challenge mode: " + mode); route(); }
  catch (e) { toast(e.message, true); }
}

/* ---- events ---- */
function eventsTable(ev, showSite) {
  EVCACHE = ev;
  if (!ev.length) return `<div class="empty">No security events yet. Blocked and challenged requests show up here.</div>`;
  return `<div class="scroll"><table><thead><tr><th>Time</th><th>Action</th>${showSite ? "<th>Site</th>" : ""}<th>IP</th><th class="hide-m">Country</th><th>Request</th><th class="hide-m">Reason</th></tr></thead><tbody>
  ${ev.map((e, i) => `<tr class="click" data-ev="${i}"><td class="small" style="white-space:nowrap">${ago(e.time)}</td><td>${actionBadge(e.action)}</td>${showSite ? `<td>${esc(e.tenant)}</td>` : ""}
    <td class="mono">${esc(e.ip)}</td><td class="hide-m">${esc(e.country)}</td><td><div class="trunc mono">${esc(e.method)} ${esc(e.path)}</div></td><td class="hide-m small"><div class="trunc">${esc(e.detail)}</div></td></tr>`).join("")}
  </tbody></table></div>`;
}
let EVCACHE = [];
function bindEventRows() {
  document.querySelectorAll("tr[data-ev]").forEach(r => r.onclick = () => {
    const e = EVCACHE[+r.dataset.ev]; if (!e) return;
    const next = r.nextElementSibling;
    if (next && next.classList.contains("evd")) { next.remove(); return; }
    r.insertAdjacentHTML("afterend", `<tr class="evd"><td colspan="7" style="background:#fafbfd"><div class="code" style="white-space:pre-wrap">${esc(
      `Time:      ${new Date(e.time).toLocaleString()}\nSite:      ${e.tenant}\nIP:        ${e.ip} ${e.country ? "(" + e.country + ")" : ""}\nRequest:   ${e.method} ${e.host}${e.path}\nUser-Agent: ${e.user_agent}\nServer:    ${e.node || "controller"}\nAction:    ${e.action}\nReason:    ${e.detail}${e.rules ? "\nRules:     " + e.rules.join(", ") + "  (score " + e.score + ")" : ""}`)}</div>
      ${e.ip ? `<div class="row" style="margin-top:10px"><button class="btn sm d" data-ban="${esc(e.ip)}" data-t="${esc(e.tenant)}">Ban this IP for 24h</button><a class="btn sm" href="#/events?ip=${encodeURIComponent(e.ip)}">All events from this IP</a></div>` : ""}</td></tr>`);
    const b = r.nextElementSibling.querySelector("[data-ban]");
    if (b) b.onclick = async () => { try { await api("POST", "/api/bans", { tenant: b.dataset.t, ip: b.dataset.ban, minutes: 1440 }); toast("IP banned for 24 hours"); } catch (er) { toast(er.message, true); } };
  });
}

async function pageEvents(q) {
  const sites = await api("GET", "/api/tenants");
  const p = new URLSearchParams(q);
  const ev = await api("GET", "/api/events?limit=500&" + p.toString());
  shell("events", `${header("Security events", "", `<label class="row small muted"><label class="sw"><input type="checkbox" id="live" ${timer ? "checked" : ""}><span></span></label>Live</label>`)}
    <form class="card row" id="ef" style="padding:14px 16px">
      <select name="tenant" style="flex:1;min-width:140px"><option value="">All sites</option>${sites.map(s => `<option value="${esc(s.id)}" ${p.get("tenant") === s.id ? "selected" : ""}>${esc(s.name || s.id)}</option>`).join("")}</select>
      <select name="action" style="flex:1;min-width:140px"><option value="">All actions</option>${Object.entries(ACTIONS).filter(([k]) => k !== "allowed").map(([k, v]) => `<option value="${k}" ${p.get("action") === k ? "selected" : ""}>${v[0]}</option>`).join("")}</select>
      <input type="text" name="ip" placeholder="Filter by IP" value="${esc(p.get("ip") || "")}" style="flex:1;min-width:140px">
      <button class="btn">Filter</button></form>
    <div class="card tight">${eventsTable(ev, true)}</div>`);
  bindEventRows();
  document.getElementById("ef").onsubmit = e => { e.preventDefault(); const f = new FormData(e.target); const qs = new URLSearchParams();
    for (const [k, v] of f) if (v) qs.set(k, v); location.hash = "#/events?" + qs.toString(); };
  document.getElementById("live").onchange = e => { clearInterval(timer); timer = null; if (e.target.checked) timer = setInterval(() => { if (!document.querySelector(".evd")) route(); }, 5000); };
}

/* ---- bans ---- */
function bansTable(bans) {
  if (!bans.length) return `<div class="empty">No active bans.</div>`;
  return `<div class="scroll"><table><thead><tr><th>IP</th><th>Site</th><th class="hide-m">Reason</th><th>Expires</th><th></th></tr></thead><tbody>
  ${bans.map(b => `<tr><td class="mono">${esc(b.ip)}</td><td>${b.tenant ? esc(b.tenant) : `<span class="badge b-info">All sites</span>`}</td><td class="hide-m small">${esc(b.reason)}</td>
  <td class="small">${new Date(b.until).toLocaleString()}</td><td><button class="btn sm" data-unban="${esc(b.ip)}" data-t="${esc(b.tenant)}">Unban</button></td></tr>`).join("")}</tbody></table></div>`;
}
function bindUnban() {
  document.querySelectorAll("[data-unban]").forEach(b => b.onclick = async () => {
    try { await api("DELETE", `/api/bans?tenant=${encodeURIComponent(b.dataset.t)}&ip=${encodeURIComponent(b.dataset.unban)}`); toast("Unbanned"); route(); } catch (e) { toast(e.message, true); } });
}

async function pageFirewall() {
  const [bans, sites] = await Promise.all([api("GET", "/api/bans"), api("GET", "/api/tenants")]);
  const admin = ME.role === "admin";
  shell("firewall", `${header("IP bans", "")}
    <div class="card"><h2>Ban an IP</h2><form class="row" id="bf">
      <input type="text" name="ip" placeholder="IP address" style="flex:2;min-width:150px" required>
      <select name="tenant" style="flex:1;min-width:140px">${admin ? `<option value="">All sites (network-wide)</option>` : ""}${sites.map(s => `<option value="${esc(s.id)}">${esc(s.name || s.id)}</option>`).join("")}</select>
      <select name="min" style="flex:1;min-width:110px"><option value="60">1 hour</option><option value="1440">1 day</option><option value="10080">7 days</option><option value="525600">1 year</option></select>
      <button class="btn d">Ban</button></form>
      <div class="hint small muted" style="margin-top:8px">Bans are kept in memory and clear on restart. For permanent blocks use a site's Firewall rules tab.</div></div>
    <div class="card tight"><div style="padding:16px 20px 6px"><h2 style="margin:0">Active bans (${bans.length})</h2></div>${bansTable(bans)}</div>`);
  document.getElementById("bf").onsubmit = async e => { e.preventDefault(); const f = e.target;
    try { await api("POST", "/api/bans", { tenant: f.tenant.value, ip: f.ip.value.trim(), minutes: +f.min.value }); toast("IP banned"); route(); } catch (err) { toast(err.message, true); } };
  bindUnban();
}

/* ---- users ---- */
async function pageUsers() {
  const [users, sites] = await Promise.all([api("GET", "/api/users"), api("GET", "/api/tenants")]);
  shell("users", `${header("Users &amp; clients", "")}
    <div class="card tight"><div class="scroll"><table><thead><tr><th>Username</th><th>Role</th><th>Sites</th><th class="hide-m">Email</th><th></th></tr></thead><tbody>
      <tr><td><b>admin</b></td><td><span class="badge b-info">admin</span></td><td class="muted">All</td><td class="hide-m muted">built-in (password = admin_token)</td><td></td></tr>
      ${users.map(u => `<tr><td><b>${esc(u.username)}</b></td><td><span class="badge ${u.role === "admin" ? "b-info" : "b-grey"}">${esc(u.role)}</span></td>
        <td>${u.role === "admin" ? `<span class="muted">All</span>` : esc((u.tenants || []).join(", ")) || `<span class="muted">none</span>`}</td><td class="hide-m">${esc(u.email)}</td>
        <td style="white-space:nowrap"><button class="btn sm" data-edit="${esc(u.username)}">Edit</button> <button class="btn sm d" data-deluser="${esc(u.username)}">Delete</button></td></tr>`).join("")}
    </tbody></table></div></div>
    <form class="card" id="uf" style="max-width:720px"><h2 id="uft">Add a user</h2>
      <div class="hint small muted" style="margin:-6px 0 14px">Give each client a login. They'll only see and change their own sites.</div>
      <div class="row"><div class="field"><label>Username</label><input type="text" name="u" required></div>
      <div class="field"><label>Email</label><input type="email" name="email"></div></div>
      <div class="row"><div class="field"><label>Password</label><input type="password" name="p" autocomplete="new-password" placeholder="10+ characters"><div class="hint" id="pwh">Required for new users.</div></div>
      <div class="field"><label>Role</label><select name="role"><option value="client">Client (own sites only)</option><option value="admin">Admin (everything)</option></select></div></div>
      <div class="field"><label>Sites this user can manage</label><div class="row">${sites.map(s => `<label class="row small" style="gap:6px"><input type="checkbox" name="site" value="${esc(s.id)}">${esc(s.name || s.id)}</label>`).join("") || `<span class="muted small">Create a site first.</span>`}</div></div>
      <button class="btn p">Save user</button></form>`);
  const f = document.getElementById("uf");
  f.onsubmit = async e => { e.preventDefault();
    try { await api("POST", "/api/users", { username: f.u.value.trim(), password: f.p.value, email: f.email.value, role: f.role.value,
      tenants: [...f.querySelectorAll("[name=site]:checked")].map(c => c.value) }); toast("User saved"); route(); } catch (err) { toast(err.message, true); } };
  document.querySelectorAll("[data-edit]").forEach(b => b.onclick = () => {
    const u = users.find(x => x.username === b.dataset.edit);
    f.u.value = u.username; f.u.readOnly = true; f.email.value = u.email || ""; f.role.value = u.role; f.p.value = "";
    document.getElementById("pwh").textContent = "Leave empty to keep the current password.";
    document.getElementById("uft").textContent = "Edit " + u.username;
    f.querySelectorAll("[name=site]").forEach(c => c.checked = (u.tenants || []).includes(c.value));
    f.scrollIntoView({ behavior: "smooth" }); });
  document.querySelectorAll("[data-deluser]").forEach(b => b.onclick = async () => {
    if (!confirm("Delete user " + b.dataset.deluser + "?")) return;
    await api("DELETE", "/api/users/" + encodeURIComponent(b.dataset.deluser)); toast("User deleted"); route(); });
}

/* ---- servers (cluster nodes) ---- */
async function pageServers() {
  SYS = await api("GET", "/api/system");
  if (SYS.role !== "controller") {
    shell("servers", `${header("Servers", "")}<div class="card"><h2>This server runs on its own</h2>
      <p class="muted">To add more edge servers, set <span class="mono">"role": "controller"</span> in this server's shieldwall.json and restart. Every other server then joins with <span class="mono">"role": "node"</span>. You can add as many as you want. See the README section "Running many servers".</p></div>`);
    return;
  }
  const nodes = await api("GET", "/api/nodes");
  const on = nodes.filter(n => n.online), serving = on.filter(n => !n.drain);
  const totalRps = nodes.reduce((a, n) => a + (n.online ? n.rps : 0), 0);
  const up = s => s > 86400 ? Math.floor(s / 86400) + "d" : s > 3600 ? Math.floor(s / 3600) + "h" : Math.floor(s / 60) + "m";
  const st = n => !n.online ? `<span class="badge b-bad"><span class="dot x"></span>Offline</span>` : n.drain ? `<span class="badge b-warn">Draining</span>` : !n.in_sync ? `<span class="badge b-info">Syncing…</span>` : `<span class="badge b-ok"><span class="dot g"></span>Serving</span>`;
  const load = n => { if (!n.cpus) return n.load1.toFixed(2); const p = n.load1 / n.cpus; return `<span style="color:${p > 0.9 ? "var(--bad)" : p > 0.6 ? "var(--warn)" : "inherit"}">${Math.round(p * 100)}%</span>`; };
  shell("servers", `${header("Servers", "")}
    <div class="grid g4" style="margin-bottom:18px">
      <div class="stat"><div class="l">Servers online</div><div class="v">${on.length}<span class="muted" style="font-size:16px"> / ${nodes.length}</span></div></div>
      <div class="stat"><div class="l">Serving traffic</div><div class="v">${serving.length}</div></div>
      <div class="stat"><div class="l">Cluster requests/sec</div><div class="v">${totalRps.toFixed(1)}</div></div>
      <div class="stat"><div class="l">Offline</div><div class="v" style="color:${nodes.length - on.length ? "var(--bad)" : "inherit"}">${nodes.length - on.length}</div></div></div>
    <div class="card tight"><div class="scroll"><table><thead><tr><th>Server</th><th>Status</th><th>IP</th><th>Req/s</th><th class="hide-m">CPU load</th><th class="hide-m">FW drops</th><th class="hide-m">Uptime</th><th class="hide-m">Last seen</th><th></th></tr></thead><tbody>
      ${nodes.map(n => `<tr><td><b>${esc(n.name)}</b><div class="small muted">v${esc(n.version)}</div></td><td>${st(n)}</td><td class="mono">${esc(n.ip)}</td><td>${n.online ? n.rps.toFixed(1) : "–"}</td>
        <td class="hide-m">${n.online ? load(n) : "–"}</td><td class="hide-m">${n.fw_active ? fmt(n.fw_dropped) : `<span class="muted small" title="Firewall drop list not active">off</span>`}</td><td class="hide-m">${n.online ? up(n.uptime_secs) : "–"}</td><td class="hide-m small">${n.local ? "now" : ago(n.last_seen)}</td>
        <td style="white-space:nowrap"><button class="btn sm" data-drain="${esc(n.name)}" data-v="${n.drain ? "0" : "1"}">${n.drain ? "Resume" : "Drain"}</button>
        ${!n.local && !n.online ? ` <button class="btn sm d" data-rm="${esc(n.name)}">Remove</button>` : ""}</td></tr>`).join("")}
    </tbody></table></div></div>
    <div class="grid g2">
      <div class="card"><h2>DNS for client sites</h2><p class="muted small" style="margin-top:0">Online servers that aren't draining. With round-robin DNS, put all of these as A records for <span class="mono">${esc(SYS.edge_hostname || "edge.yourbrand.com")}</span>, and use a DNS provider with health checks so dead servers drop out automatically.</p>
        <div class="code">${esc(serving.map(n => n.ip).filter(Boolean).join("\n") || "no servers serving")}</div></div>
      <div class="card"><h2>Add a server</h2><p class="muted small" style="margin-top:0">Rent an Ubuntu VPS, log in as root and paste this one line. It installs Shieldwall, joins this panel and sets up the firewall. Change <span class="mono">--name</span> for each server. You can add as many as you want.</p>
        <div class="code" id="joincmd">${esc(SYS.install_repo ? `curl -fsSL https://raw.githubusercontent.com/${SYS.install_repo}/main/install.sh | sudo bash -s -- --node --controller-ip ${SYS.public_ip || "<this server's IP>"} --fingerprint ${SYS.cluster_fingerprint} --token ${SYS.cluster_token} --name edge-${nodes.length}` : `"role": "node",\n"node_name": "edge-1",\n"controller_url": "https://${SYS.public_ip || "<this server's IP>"}:7946",\n"controller_fingerprint": "${SYS.cluster_fingerprint}",\n"cluster_token": "${SYS.cluster_token}"`)}</div>
        <button class="btn sm" id="copyjoin" style="margin-top:10px">Copy</button>
        <p class="small muted">It appears in this list within seconds, with every site, rule and ban already loaded. Keep this line private because it contains your cluster password.</div>
    </div>
    <p class="small muted">Drain takes a server out of rotation without stopping it. Its health check starts failing, so DNS health checks or anycast stop sending it traffic, for example before maintenance.</p>`);
  const cj = document.getElementById("copyjoin");
  if (cj) cj.onclick = async () => { try { await navigator.clipboard.writeText(document.getElementById("joincmd").textContent); toast("Copied"); } catch (e) { toast("Select the text and copy it manually", true); } };
  document.querySelectorAll("[data-drain]").forEach(b => b.onclick = async () => {
    const name = b.dataset.drain;
    try { await api("POST", "/api/nodes/drain", { name: name.endsWith(" (controller)") ? "" : name, drain: b.dataset.v === "1" }); toast(b.dataset.v === "1" ? "Server draining" : "Server back in rotation"); route(); } catch (e) { toast(e.message, true); } });
  document.querySelectorAll("[data-rm]").forEach(b => b.onclick = async () => {
    if (!confirm("Remove " + b.dataset.rm + " from the list? If it comes back online it will rejoin.")) return;
    try { await api("DELETE", "/api/nodes?name=" + encodeURIComponent(b.dataset.rm)); toast("Removed"); route(); } catch (e) { toast(e.message, true); } });
}

/* ---- system ---- */
async function pageSystem() {
  SYS = await api("GET", "/api/system");
  const up = SYS.uptime_secs, upS = up > 86400 ? Math.floor(up / 86400) + "d " + Math.floor(up % 86400 / 3600) + "h" : Math.floor(up / 3600) + "h " + Math.floor(up % 3600 / 60) + "m";
  shell("system", `${header("System", "")}
    <div class="grid g4" style="margin-bottom:18px">
      <div class="stat"><div class="l">Uptime</div><div class="v">${upS}</div></div>
      <div class="stat"><div class="l">Version</div><div class="v">${esc(SYS.version)}</div></div>
      <div class="stat"><div class="l">Connections dropped (per-IP cap)</div><div class="v">${fmt(SYS.conns_dropped)}</div></div>
      <div class="stat"><div class="l">Active bans</div><div class="v">${fmt(SYS.active_bans)}</div></div></div>
    <div class="card"><h2>Firewall drop list</h2>${SYS.fw_active
      ? `<p class="muted" style="margin-top:0">Auto-banned IPs are dropped by the server firewall on ports 80/443. They get no reply at all, so floods from them cost almost nothing. SSH and this panel stay reachable.</p>
         <div class="grid g3"><div class="stat"><div class="l">IPs in firewall</div><div class="v">${fmt(SYS.fw_banned_ips)}</div></div>
         <div class="stat"><div class="l">Packets dropped</div><div class="v">${fmt(SYS.fw_dropped_packets)}</div></div>
         <div class="stat"><div class="l">Traffic dropped</div><div class="v">${bytes(SYS.fw_dropped_bytes)}</div></div></div>`
      : `<p><span class="badge b-warn">Not active</span></p><p class="muted small">Banned IPs are still blocked by Shieldwall itself. To drop them in the firewall instead, re-run the installer on this server.</p>`}</div>
    <div class="card"><h2>Edge configuration</h2><table>
      <tr><td class="muted">Mode</td><td>${SYS.role === "controller" ? `Controller · ${SYS.nodes_online}/${SYS.nodes} servers online · <a href="#/servers">manage</a>` : "Standalone (single server)"}</td></tr>
      ${SYS.cluster_fingerprint ? `<tr><td class="muted">Cluster fingerprint</td><td class="mono" style="word-break:break-all">${esc(SYS.cluster_fingerprint)}</td></tr>` : ""}
      <tr><td class="muted">Edge hostname (client CNAME target)</td><td class="mono">${esc(SYS.edge_hostname || "not set")}</td></tr>
      <tr><td class="muted">Edge IPs</td><td class="mono">${esc((SYS.edge_ips || []).join(", ") || "not set")}</td></tr>
      <tr><td class="muted">TLS</td><td>${esc(SYS.tls_mode)}</td></tr>
      <tr><td class="muted">Max connections per IP</td><td>${esc(SYS.max_conns_per_ip)}</td></tr>
      <tr><td class="muted">Trusted upstream proxies</td><td class="mono">${esc((SYS.trusted_proxies || []).join(", ") || "none (visitors connect directly)")}</td></tr>
      <tr><td class="muted">Attack alerts</td><td>${SYS.alerts_configured ? `<span class="badge b-ok">${SYS.telegram_configured ? "Telegram on" : "webhook on"}</span> <button class="btn sm" id="testalert">Send test alert</button>` : `<span class="badge b-warn">not set</span><div class="small muted" style="margin-top:6px">Re-run the installer with <span class="mono">--telegram-token YOUR_BOT_TOKEN</span> to get alerts in Telegram.</div>`}</td></tr>
    </table><p class="small muted">These come from shieldwall.json on the server. Change them there and restart the service.</p></div>`);
  const ta = document.getElementById("testalert");
  if (ta) ta.onclick = async () => { ta.disabled = true; try { await api("POST", "/api/alerts/test"); toast("Test alert sent. Check Telegram"); } catch (e) { toast(e.message, true); } ta.disabled = false; };
}

/* ---------------- router ---------------- */

async function route() {
  const h = location.hash.slice(1) || "/";
  const [path, q] = h.split("?");
  const parts = path.split("/").filter(Boolean);
  if (parts[0] !== "events") { clearInterval(timer); timer = null; }
  try {
    if (!ME && parts[0] !== "login") { try { ME = await api("GET", "/api/me"); } catch (e) { return; } }
    if (parts[0] === "login") return pageLogin();
    if (!parts.length) return pageOverview();
    if (parts[0] === "sites" && parts[1] === "new") return pageNewSite();
    if (parts[0] === "sites") return pageSites();
    if (parts[0] === "site") return pageSite(decodeURIComponent(parts[1]), parts[2] || "overview");
    if (parts[0] === "events") return pageEvents(q || "");
    if (parts[0] === "firewall") return pageFirewall();
    if (parts[0] === "users") return pageUsers();
    if (parts[0] === "servers") return pageServers();
    if (parts[0] === "system") return pageSystem();
    location.hash = "#/";
  } catch (e) { if (e.message !== "login required") toast(e.message, true); }
}
window.addEventListener("hashchange", route);
route();
// Refresh the overview and analytics every 10s so live numbers stay current.
setInterval(() => { const h = location.hash; if ((h === "" || h === "#/" || h === "#/servers" || /\/overview$/.test(h)) && !document.querySelector("input:focus,select:focus")) route(); }, 10000);
