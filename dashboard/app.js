// Honeytrail dashboard.
// Every string in stats.json came from an attacker at some point, so this file
// builds the page with createElement + textContent only. There is no innerHTML,
// no eval and no inline HTML anywhere (tests/test_dashboard.py checks this).
"use strict";

const SVG = "http://www.w3.org/2000/svg";
const fmt = new Intl.NumberFormat("en-US");
const tip = document.getElementById("tooltip");

function el(tag, attrs, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") node.className = v; else node.setAttribute(k, v);
  }
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
function svg(tag, attrs) {
  const node = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, String(v));
  return node;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

function showTip(evt, title, lines) {
  clear(tip);
  tip.appendChild(el("strong", {}, title));
  for (const line of lines) tip.appendChild(el("div", {}, line));
  tip.hidden = false;
  const pad = 14, w = tip.offsetWidth, h = tip.offsetHeight;
  let x = evt.clientX + pad, y = evt.clientY + pad;
  if (x + w > window.innerWidth - 8) x = evt.clientX - w - pad;
  if (y + h > window.innerHeight - 8) y = evt.clientY - h - pad;
  tip.style.left = x + "px";
  tip.style.top = y + "px";
}
function hideTip() { tip.hidden = true; }

function ago(iso) {
  const mins = Math.round((Date.now() - Date.parse(iso)) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return mins + " min ago";
  return Math.round(mins / 60) + " h ago";
}
function duration(mins) {
  if (mins === null || mins === undefined) return "-";
  if (mins < 60) return Math.max(0, Math.round(mins)) + " min";
  if (mins < 2880) return (mins / 60).toFixed(1) + " h";
  return (mins / 1440).toFixed(1) + " days";
}

// --- KPI row ------------------------------------------------------------------
function flood(s) {
  const t = s.totals, m = s.method;
  document.getElementById("flood-n").textContent = fmt.format(t.fake_people_released || 0);
  document.getElementById("flood-sub").textContent =
    fmt.format(t.people_files_completed || 0) + " full downloads and " + fmt.format(t.people_files_partial || 0) +
    " partial (" + fmt.format(t.people_files_started || 0) + " started). " +
    "A full one holds " + fmt.format(m.people_per_download || 0) + " people who exist nowhere else. A partial one counts only the people who were sent.";
  document.getElementById("config-n").textContent = fmt.format(t.config_files_taken || 0);
  const uses = t.decoy_key_uses || 0, users = t.decoy_key_users || 0;
  document.getElementById("config-sub").textContent = "Each has its own planted passwords and a decoy AWS key, but no customers." +
    (uses ? " Stolen decoy keys have been tried at least " + fmt.format(uses) + (uses === 1 ? " time" : " times") +
      " from " + fmt.format(users) + (users === 1 ? " IP." : " IPs.") : "");
}

function kpis(s) {
  const t = s.totals, root = document.getElementById("kpis");
  const tiles = [
    ["Requests", fmt.format(t.requests), fmt.format(t.unique_ips) + " different IPs"],
    ["Countries", fmt.format(t.countries), "by IP location"],
    ["Login attempts", fmt.format(t.login_attempts), fmt.format(t.fake_logins_succeeded) + " got into the fake admin"],
    ["Tracker hits", fmt.format(t.tracker_hits), fmt.format(t.tracker_hits_high) + " high confidence"],
    ["First request after launch", duration(t.minutes_to_first_request), "time until anyone found it"],
  ];
  for (const [label, value, sub] of tiles) {
    const k = el("div", { class: "kpi" });
    k.append(el("div", { class: "label" }, label), el("div", { class: "value" }, value), el("div", { class: "sub" }, sub));
    root.appendChild(k);
  }
}

// --- Map ----------------------------------------------------------------------
// Equirectangular, same projection as land.path.txt: lon -180..180, lat 84..-60.
function project(lat, lon) { return [(lon + 180) / 360 * 1000, (84 - lat) / 144 * 500]; }

async function map(s) {
  const root = document.getElementById("map");
  const box = svg("svg", { viewBox: "0 0 1000 500", role: "img", "aria-label": "World map of request locations" });
  try {
    const d = await (await fetch("land.path.txt")).text();
    box.appendChild(svg("path", { d: d, class: "land" }));
  } catch (e) { /* map outline is decoration; dots still work */ }
  const pts = (s.map || []).filter(p => p.lat >= -60 && p.lat <= 84);
  const max = Math.max(1, ...pts.map(p => p.n));
  // Biggest first so small dots stay on top and stay hoverable.
  for (const p of pts.slice().sort((a, b) => b.n - a.n)) {
    const [x, y] = project(p.lat, p.lon);
    const r = 4 + 14 * Math.sqrt(p.n / max);
    const g = svg("g");
    const dot = svg("circle", { cx: x, cy: y, r: r, class: "dot" });
    const hit = svg("circle", { cx: x, cy: y, r: Math.max(r, 10), class: "hit" });
    const place = [p.city, p.country].filter(Boolean).join(", ") || "Unknown place";
    hit.addEventListener("mousemove", e => { dot.classList.add("active"); showTip(e, place, [fmt.format(p.n) + " requests", fmt.format(p.ips) + " IPs"]); });
    hit.addEventListener("mouseleave", () => { dot.classList.remove("active"); hideTip(); });
    g.append(dot, hit);
    box.appendChild(g);
  }
  root.appendChild(box);
  if (!pts.length) root.appendChild(el("p", { class: "empty" }, "No located requests yet."));
}

// --- Hourly bars -------------------------------------------------------------------
function hourly(s) {
  const root = document.getElementById("hourly");
  const data = s.hourly || [];
  if (!data.length) { root.appendChild(el("p", { class: "empty" }, "No requests in the last 7 days.")); return; }
  const draw = () => {
    clear(root);
    const W = Math.max(320, root.clientWidth), H = 220, m = { l: 44, r: 8, t: 8, b: 26 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const max = Math.max(1, ...data.map(d => d.n));
    const step = niceStep(max);
    const top = Math.ceil(max / step) * step;
    const box = svg("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": "Requests per hour over the last 7 days" });
    const axis = svg("g", { class: "axis" });
    for (let v = 0; v <= top; v += step) {
      const y = m.t + ih - (v / top) * ih;
      axis.appendChild(svg("line", { x1: m.l, x2: W - m.r, y1: y, y2: y, class: "gridline" }));
      const t = svg("text", { x: m.l - 6, y: y + 4, "text-anchor": "end" }); t.textContent = fmt.format(v); axis.appendChild(t);
    }
    const bw = iw / data.length, gap = bw > 4 ? 1 : 0;
    data.forEach((d, i) => {
      if (d.t.endsWith("T00:00Z")) {
        const t = svg("text", { x: m.l + i * bw, y: H - 8 });
        t.textContent = new Date(d.t).toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric", timeZone: "UTC" });
        axis.appendChild(t);
      }
    });
    box.appendChild(axis);
    const bars = svg("g");
    data.forEach((d, i) => {
      if (!d.n) return;
      const h = Math.max(1, (d.n / top) * ih);
      bars.appendChild(svg("rect", { x: m.l + i * bw + gap / 2, y: m.t + ih - h, width: Math.max(1, bw - gap), height: h, class: "bar" }));
    });
    box.appendChild(bars);
    const cross = svg("line", { y1: m.t, y2: m.t + ih, class: "crosshair", visibility: "hidden" });
    box.appendChild(cross);
    const overlay = svg("rect", { x: m.l, y: m.t, width: iw, height: ih, fill: "transparent" });
    overlay.addEventListener("mousemove", e => {
      const rect = box.getBoundingClientRect();
      const px = (e.clientX - rect.left) * (W / rect.width) - m.l;
      const i = Math.min(data.length - 1, Math.max(0, Math.floor(px / bw)));
      const x = m.l + i * bw + bw / 2;
      cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
      const when = new Date(data[i].t).toLocaleString("en-US", { weekday: "short", month: "short", day: "numeric", hour: "numeric", timeZone: "UTC" }) + " UTC";
      showTip(e, when, [fmt.format(data[i].n) + " requests"]);
    });
    overlay.addEventListener("mouseleave", () => { cross.setAttribute("visibility", "hidden"); hideTip(); });
    box.appendChild(overlay);
    root.appendChild(box);
  };
  draw();
  let timer;
  window.addEventListener("resize", () => { clearTimeout(timer); timer = setTimeout(draw, 150); });

  // Table view of the same numbers.
  const tableBox = document.getElementById("hourly-table");
  const table = el("table");
  const head = el("tr"); head.append(el("th", {}, "Hour (UTC)"), el("th", { class: "num" }, "Requests")); table.appendChild(head);
  for (const d of data.slice().reverse()) {
    const tr = el("tr"); tr.append(el("td", {}, d.t.replace("T", " ").replace(":00Z", ":00")), el("td", { class: "num" }, fmt.format(d.n)));
    table.appendChild(tr);
  }
  tableBox.appendChild(table);
  const btn = document.getElementById("hourly-toggle");
  btn.addEventListener("click", () => {
    const show = tableBox.hidden;
    tableBox.hidden = !show; root.hidden = show;
    btn.textContent = show ? "Show chart" : "Show table";
    btn.setAttribute("aria-pressed", String(show));
  });
}
function niceStep(max) {
  const raw = max / 4, mag = Math.pow(10, Math.floor(Math.log10(raw)));
  for (const f of [1, 2, 5, 10]) if (f * mag >= raw) return f * mag;
  return 10 * mag;
}

// --- Bar lists (they double as the table view: every value is printed) -----------
function barList(title, note, rows, opts) {
  const card = el("div", { class: "card" });
  const head = el("div", { class: "card-head" });
  head.appendChild(el("h2", {}, title));
  if (note) head.appendChild(el("p", { class: "note" }, note));
  card.appendChild(head);
  if (!rows.length) { card.appendChild(el("p", { class: "empty" }, opts.empty || "Nothing to show yet.")); return card; }
  const max = Math.max(...rows.map(r => r.n));
  const ul = el("ul", { class: "barlist" });
  for (const r of rows) {
    const li = el("li");
    li.append(el("span", { class: "name" + (opts.mono ? " mono" : ""), title: r.label }, r.label),
              el("span", { class: "val" }, fmt.format(r.n)));
    const track = el("div", { class: "track" }), fill = el("div", { class: "fill" });
    fill.style.width = Math.max(2, (r.n / max) * 100) + "%";
    track.appendChild(fill);
    li.appendChild(track);
    li.addEventListener("mousemove", e => showTip(e, r.label, [fmt.format(r.n) + (opts.unit || " requests"), ...(r.ips ? [fmt.format(r.ips) + " different IPs"] : [])]));
    li.addEventListener("mouseleave", hideTip);
    ul.appendChild(li);
  }
  card.appendChild(ul);
  return card;
}

function lists(s) {
  const root = document.getElementById("lists");
  root.append(
    barList("Attack techniques", "MITRE ATT&CK, best-effort labels", (s.techniques || []).map(t => ({ label: `${t.id} ${t.name}`, n: t.n, ips: t.ips })), {}),
    barList("Most requested paths", null, s.top_paths || [], { mono: true }),
    barList("Usernames tried", null, s.top_usernames || [], { mono: true, unit: " attempts" }),
    barList("Passwords tried", "Common passwords and planted ones only", s.top_passwords || [], { mono: true, unit: " attempts" }),
    barList("Countries", "By IP location", (s.countries || []).map(c => ({ label: c.name, n: c.n })), {}),
    barList("Networks", "Who owns the IP range", (s.networks || []).map(a => ({ label: `${a.org} (AS${a.asn})`, n: a.n })), {}),
  );
}

// --- What they tried to do ------------------------------------------------------
function intent(s) {
  const x = s.intent;
  if (!x) return;   // stats.json from before this section existed
  const plural = n => fmt.format(n) + (n === 1 ? " IP" : " IPs");
  const missing = x.aws_key_ips_unrecorded
    ? " For " + fmt.format(x.aws_key_ips_unrecorded) + " more " + (x.aws_key_ips_unrecorded === 1 ? "IP" : "IPs") + ", only the time and place were recorded." : "";
  const aws = (x.aws_key || []).map(g => ({ label: g.label + (g.actions.length ? " (" + g.actions.join(", ") + ")" : ""), n: g.n }));
  document.getElementById("intent").append(
    barList("With the stolen AWS key", "What " + plural(x.aws_key_ips) + " asked Amazon to do. The key opens nothing." + missing, aws,
      { unit: " IPs", empty: "No recorded actions yet." }),
    barList("Inside the fake SSH server", "What " + plural(x.ssh_ips) + " did after getting in. Nothing they uploaded was run.", x.ssh || [],
      { unit: " IPs", empty: "Nobody has typed a command yet." }),
  );
  document.getElementById("intent-section").hidden = false;
}

// --- SSH honeypot -------------------------------------------------------------
function tiles(root, rows) {
  for (const [label, value, sub] of rows) {
    const k = el("div", { class: "kpi" });
    k.append(el("div", { class: "label" }, label), el("div", { class: "value" }, value), el("div", { class: "sub" }, sub));
    root.appendChild(k);
  }
}
function ssh(s) {
  const x = s.ssh;
  if (!x) return;
  tiles(document.getElementById("ssh-kpis"), [
    ["SSH connections", fmt.format(x.connections), fmt.format(x.unique_ips) + " different IPs"],
    ["SSH logins tried", fmt.format(x.login_attempts), fmt.format(x.fake_logins_succeeded) + " let into the fake shell"],
    ["Commands typed", fmt.format(x.commands), "in " + fmt.format(x.sessions_with_commands) + " sessions"],
    ["Download attempts", fmt.format(x.download_attempts), "all blocked by the firewall"],
    ["Files uploaded", fmt.format(x.file_uploads), "kept 7 days, hashes kept for good"],
  ]);
  document.getElementById("ssh-lists").append(
    barList("Commands run in the fake shell", "Shortened to 100 characters", x.top_commands || [], { mono: true, unit: " times", empty: "No commands yet." }),
    barList("SSH usernames tried", null, x.top_usernames || [], { mono: true, unit: " attempts" }),
    barList("SSH passwords tried", "Common passwords only", x.top_passwords || [], { mono: true, unit: " attempts" }),
    barList("Hosts bots tried to download from", "Where download commands pointed (never reached)", x.download_hosts || [], { mono: true, unit: " attempts" }),
    barList("SSH clients", "The software bots identify as", x.clients || [], { mono: true, unit: " connections" }),
    barList("SSH countries", "By IP location", (x.countries || []).map(c => ({ label: c.name, n: c.n })), { unit: " connections" }),
  );
}

// --- Campaigns and reputation ---------------------------------------------------
function campaigns(s) {
  const root = document.getElementById("campaigns");
  const rows = s.campaigns || [];
  if (!rows.length) { root.appendChild(el("p", { class: "empty" }, "No campaigns yet. It takes 3 IPs doing the same thing.")); return; }
  const ul = el("ul", { class: "hits" });
  for (const c of rows.slice(0, 6)) {
    const li = el("li");
    li.appendChild(el("span", { class: "badge medium" }, fmt.format(c.ips) + " IPs"));
    li.appendChild(el("span", { class: "mono campaign" }, c.label));
    const meta = [c.kind, fmt.format(c.countries) + " countries", fmt.format(c.networks) + " networks"];
    if (c.top_country) meta.push("mostly " + c.top_country);
    if (c.first_seen) meta.push(c.first_seen === c.last_seen ? c.first_seen : c.first_seen + " to " + c.last_seen);
    li.appendChild(el("div", { class: "meta" }, meta.join(" · ")));
    ul.appendChild(li);
  }
  root.appendChild(ul);
}
function reputation(s) {
  const root = document.getElementById("reputation");
  const r = s.reputation || {};
  if (!r.checked) { root.appendChild(el("p", { class: "empty" }, "AbuseIPDB lookups are not switched on yet.")); return; }
  const grid = el("div", { class: "compare" });
  tiles(grid, [
    ["Already reported", r.pct_already_reported + "%", "of " + fmt.format(r.checked) + " IPs checked"],
    ["Unknown to AbuseIPDB", r.pct_unknown + "%", "no reports there in 90 days"],
  ]);
  root.appendChild(grid);
  root.appendChild(barList("What kind of networks", null, r.usage_types || [], { unit: " IPs" }).lastChild);
}

// --- Trackers -----------------------------------------------------------------
const TRACKER_TEXT = {
  planted_secret_reused: "A password planted in a stolen config file was tried at the login page",
  cracked_canary_password: "A planted customer password was cracked from the stolen database and used",
  canary_password_only: "A planted password was tried with a different username",
  marker_account_used: "An account that existed only in one stolen download was used to log in",
  customer_account_used: "A fake customer's username or email was used to log in",
  aws_canary_key_used: "The decoy AWS key from a stolen config file was tried on Amazon",
  email_to_marker_address: "Email arrived at an address that existed only in one stolen download",
  email_to_stable_address: "Email arrived at a fake customer's address",
  planted_secret_reused_ssh: "A password planted in a stolen config file was tried on the SSH server",
  shop_admin_password_on_ssh: "The fake shop admin's password was tried on the SSH server",
  canary_password_on_ssh: "A planted customer password was tried on the SSH server",
};
function trackers(s) {
  const root = document.getElementById("trackers");
  const rows = (s.trackers && s.trackers.recent) || [];
  if (!rows.length) { root.appendChild(el("p", { class: "empty" }, "No hits yet. Downloads are being watched.")); return; }
  const ul = el("ul", { class: "hits" });
  for (const r of rows.slice(0, 12)) {
    const li = el("li");
    const conf = ["high", "medium", "low"].includes(r.confidence) ? r.confidence : "low";
    li.appendChild(el("span", { class: "badge " + conf }, conf + " confidence"));
    li.appendChild(el("span", {}, TRACKER_TEXT[r.tracker] || r.tracker));
    const meta = [];
    if (r.uses) meta.push(r.uses === 1 ? "1 try" : "at least " + fmt.format(r.uses) + " tries");
    if (r.goals) meta.push("likely goal: " + r.goals.join(", ").toLowerCase());
    if (r.issued_from) meta.push("taken from " + r.issued_from);
    if (r.seen_from) meta.push("used from " + r.seen_from);
    if (r.hours_after_theft !== undefined) meta.push(duration(r.hours_after_theft * 60) + " after it was taken");
    if (r.ts) meta.push(ago(r.ts));
    li.appendChild(el("div", { class: "meta" }, meta.join(" · ")));
    ul.appendChild(li);
  }
  root.appendChild(ul);
}

function mail(s) {
  const root = document.getElementById("mail");
  const m = s.mail || {}, rate = m.rate_per_address;
  if (!rate) { root.appendChild(el("p", { class: "empty" }, "Email tracking is not connected yet.")); return; }
  const hit = m.addresses_hit || {};
  const grid = el("div", { class: "compare" });
  const tile = (label, value, sub) => { const k = el("div", { class: "kpi" }); k.append(el("div", { class: "label" }, label), el("div", { class: "value" }, value), el("div", { class: "sub" }, sub)); return k; };
  grid.append(
    tile("Published addresses getting mail", (rate.published * 100).toFixed(2) + "%", fmt.format(hit.marker || 0) + " of " + fmt.format(m.published_addresses || 0)),
    tile("Control addresses getting mail", (rate.control * 100).toFixed(2) + "%", fmt.format(hit.control || 0) + " of " + fmt.format(s.method.control_addresses)),
  );
  root.appendChild(grid);
  const lift = rate.lift;
  root.appendChild(el("p", {}, lift ? `Published addresses get mail ${lift}× as often as ones never published.` :
    (rate.published > 0 ? "Published addresses are getting mail and the control group is not." : "No mail to published addresses yet.")));
  root.appendChild(el("p", { class: "note" }, fmt.format((m.by_kind || {}).marker || 0) + " emails reached addresses unique to one download. " +
    fmt.format((m.by_kind || {}).other_ours || 0) + " went to made-up addresses on our domains (guessing spam)."));
}

// --- Boot -----------------------------------------------------------------------
async function main() {
  let s;
  try {
    let res = await fetch("stats.json", { cache: "no-store" });
    if (!res.ok) { res = await fetch("demo-stats.json", { cache: "no-store" }); }
    s = await res.json();
  } catch (e) {
    document.getElementById("error-banner").hidden = false;
    document.getElementById("updated").textContent = "";
    return;
  }
  if (s.demo) document.getElementById("demo-banner").hidden = false;
  document.getElementById("updated").textContent = "Updated " + ago(s.generated_at);
  document.getElementById("m-path").textContent = s.method.min_ips_to_publish_path;
  document.getElementById("m-cred").textContent = s.method.min_ips_to_publish_credential;
  if (s.method.min_ips_to_publish_command) document.getElementById("m-cmd").textContent = s.method.min_ips_to_publish_command;
  flood(s); kpis(s); hourly(s); trackers(s); mail(s); intent(s); lists(s); campaigns(s); reputation(s); ssh(s);
  await map(s);
}
main();
