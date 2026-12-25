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
  if (mins < 2880) return Math.round(mins / 60) + " h ago";
  return Math.round(mins / 1440) + " days ago";
}
function duration(mins) {
  if (mins === null || mins === undefined) return "-";
  if (mins < 60) return Math.max(0, Math.round(mins)) + " min";
  if (mins < 2880) return (mins / 60).toFixed(1) + " h";
  return (mins / 1440).toFixed(1) + " days";
}

// --- KPI row ------------------------------------------------------------------
function flood(s) {
  const t = s.totals, m = s.method, root = document.getElementById("flood");
  const uses = t.decoy_key_uses || 0, people = t.fake_people_released || 0;
  const box = (title, n, sub, small) => {
    const d = el("div", small ? { class: "small" } : {});
    d.append(el("h2", {}, title), el("div", { class: "flood-n" }, fmt.format(n)), el("p", { class: "note" }, sub));
    return d;
  };
  const files = (t.people_files_completed || 0) + (t.people_files_partial || 0);
  const flooded = box("Fake people released to thieves", people,
    (people ? "In " + fmt.format(files) + (files === 1 ? " stolen list. " : " stolen lists. ") : "No customer list stolen yet. ") +
    "Each full list holds " + fmt.format(m.people_per_download || 0) + " people who exist nowhere else.", !people);
  const rest = [
    box("Config files stolen", t.config_files_taken || 0, "Each one holds planted passwords and a fake Amazon key."),
    box("Tries with the fake Amazon key", uses, uses ? "At least this many, from " + fmt.format(t.decoy_key_users || 0) + (t.decoy_key_users === 1 ? " IP." : " IPs.") : "Nobody has tried it yet."),
  ];
  // The flood leads as soon as it has something to show.
  root.append(...(people ? [flooded, ...rest] : [...rest, flooded]));
}

// Findings are worked out from the live numbers, so they can't go stale. Each one
// shows only while the data still backs it up.
function learned(s) {
  const t = s.totals, x = s.trackers || {}, r = s.reputation || {}, out = [];
  if (typeof x.fastest_hours === "number") {
    out.push(["Stolen data can be used fast.", "One thief tried the fake Amazon key " + duration(x.fastest_hours * 60) + " after stealing it."]);
  }
  const lists = t.people_files_started || 0, configs = t.config_files_taken || 0;
  if (configs > lists) {
    out.push(["So far, they want passwords more than customers.", fmt.format(configs) + " config files stolen, " + fmt.format(lists) +
      (lists === 1 ? " customer list" : " customer lists") + ". We made the customer lists easier to find and steal on December 23 and 24, so this could change."]);
  }
  const rented = (r.usage_types || []).find(u => u.label === "Data Center/Web Hosting/Transit");
  if (rented && r.checked && rented.n / r.checked > 0.5) {
    out.push(["Most visitors are probably bots.", Math.round(rented.n / r.checked * 100) + "% of the IPs we checked are rented servers, not homes or phones."]);
  }
  if (!out.length) return;
  const root = document.getElementById("learned");
  for (const [head, text] of out) { const li = el("li"); li.append(el("strong", {}, head), el("span", {}, text)); root.appendChild(li); }
  document.getElementById("learned-card").hidden = false;
}

function kpis(s) {
  const t = s.totals, root = document.getElementById("kpis");
  const tiles = [
    ["Requests", fmt.format(t.requests), fmt.format(t.unique_ips) + " different IPs"],
    ["Countries", fmt.format(t.countries), "by IP location"],
    ["Login attempts", fmt.format(t.login_attempts), fmt.format(t.fake_logins_succeeded) + " got into the fake admin"],
    ["Caught using stolen data", fmt.format(t.tracker_hits), "different IPs or emails"],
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
  // Leave out the empty hours before the shop went live.
  const data = (s.hourly || []).filter(d => !s.launch_at || Date.parse(d.t) + 3600000 > Date.parse(s.launch_at));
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
    let free = 0;   // where the next date fits without touching the last one
    data.forEach((d, i) => {
      const x = m.l + i * bw;
      if (x < free || x + 74 > W) return;
      if (d.t.endsWith("T00:00Z") || (i === 0 && Number(d.t.slice(11, 13)) < 18)) {
        const t = svg("text", { x: x, y: H - 8 });
        t.textContent = new Date(d.t).toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric", timeZone: "UTC" });
        axis.appendChild(t);
        free = x + 84;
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
    const name = el("span", { class: "name" + (opts.mono ? " mono" : ""), title: r.raw || r.label }, r.label);
    if (r.raw) name.appendChild(el("span", { class: "raw" }, r.raw));
    li.append(name, el("span", { class: "val" }, fmt.format(r.n) + (r.share ? " (" + r.share + ")" : "")));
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

// Shows the charts that have data, and names the empty ones in a single line.
function addCharts(rootId, charts) {
  const waiting = [];
  for (const [title, note, rows, opts] of charts) {
    if (rows.length) document.getElementById(rootId).appendChild(barList(title, note, rows, opts || {}));
    else waiting.push(title);
  }
  return waiting;
}

// --- Donut: only for splits of one whole into a few parts -------------------------
function donut(title, note, rows, unit) {
  const card = el("div", { class: "card" }), head = el("div", { class: "card-head" });
  head.append(el("h2", {}, title), el("p", { class: "note" }, note));
  card.appendChild(head);
  const total = rows.reduce((a, r) => a + r.n, 0);
  if (!total) { card.appendChild(el("p", { class: "empty" }, "Nothing to show yet.")); return card; }
  const pct = n => { const p = n / total * 100; return p > 0 && p < 1 ? "<1%" : Math.round(p) + "%"; };
  const wrap = el("div", { class: "donut" });
  const box = svg("svg", { viewBox: "0 0 200 200", role: "img", "aria-label": title + ": " + rows.map(r => r.label + " " + pct(r.n)).join(", ") });
  const list = el("ul", { class: "legend" });
  const C = 2 * Math.PI * 78;
  let at = 0;
  rows.forEach((r, i) => {
    const len = r.n / total * C, slot = "s" + (i + 1);
    // The 2-unit gap keeps neighbouring slices apart without an outline.
    const arc = svg("circle", { cx: 100, cy: 100, r: 78, class: "slice " + slot, "stroke-dasharray": Math.max(len - (rows.length > 1 ? 2 : 0), 1) + " " + C,
      "stroke-dashoffset": -at, transform: "rotate(-90 100 100)" });
    const li = el("li");
    li.append(el("span", { class: "swatch " + slot }), el("span", { class: "name" }, r.label),
      el("span", { class: "val" }, fmt.format(r.n)), el("span", { class: "pct" }, pct(r.n)));
    for (const n of [arc, li]) {
      n.addEventListener("mousemove", e => { arc.classList.add("active"); showTip(e, r.label, [fmt.format(r.n) + " " + unit + " (" + pct(r.n) + ")", ...(r.ips ? [fmt.format(r.ips) + " different IPs"] : [])]); });
      n.addEventListener("mouseleave", () => { arc.classList.remove("active"); hideTip(); });
    }
    box.appendChild(arc); list.appendChild(li);
    at += len;
  });
  const n = svg("text", { x: 100, y: 101, class: "donut-n" }), u = svg("text", { x: 100, y: 121, class: "donut-u" });
  n.textContent = fmt.format(total); u.textContent = unit;
  box.append(n, u);
  wrap.append(box, list);
  card.appendChild(wrap);
  return card;
}

// --- Plain names for raw values. The raw value stays beside or behind them. --------
const TECH_TEXT = {
  "T1595.002": "Scanning for weak spots", "T1552.001": "Looking for passwords in files", "T1059.004": "Typing commands on the server",
  T1190: "Trying a known security hole", T1110: "Guessing passwords", T1589: "Listing the site's users", T1105: "Bringing in their own tools",
  T1078: "Logging in with a working password", "T1505.003": "Trying to plant a back door", "T1070.004": "Deleting files to hide tracks",
  T1082: "Checking what the machine is", T1213: "Taking the customer database",
};
const PATH_TEXT = [
  [/^\/$/, "Homepage"], [/^\/favicon/, "Site icon"], [/^\/robots\.txt$/, "Crawler rules (robots.txt)"], [/^\/shop\//, "Shop page"],
  [/^\/cart\//, "Cart"], [/^\/wp-json\/wp\/v2\/users/, "List of site users"], [/^\/wp-json/, "WordPress data feed"],
  [/^\/wp-login\.php/, "Login page"], [/^\/xmlrpc\.php/, "Remote login (XML-RPC)"], [/^\/wp-admin/, "Admin area"],
  [/^\/\.env/, "Secret settings file"], [/^\/wp-config/, "WordPress config backup"], [/^\/\.git/, "Source code history"],
  [/\.(sql|zip|gz|tgz|rar|7z|tar|bak)$/, "Database backup"], [/\.csv$/, "Customer list"], [/^\/wp-content\/uploads/, "Uploads folder"],
  [/\.css$/, "Page styling"], [/\.js$/, "Page script"], [/^\/feed/, "News feed"], [/debug\.log$|error_log$/, "Error log"],
];
function pathName(p) { const m = PATH_TEXT.find(([rx]) => rx.test(p)); return m ? m[1] : null; }

function campaignName(c) {
  const steps = c.label.split(" → "), any = rx => steps.some(p => rx.test(p));
  if (c.kind === "SSH commands") return any(/authorized_keys|\.ssh/) ? "Trying to keep SSH access" : "Running the same SSH commands";
  if (any(/\.env|wp-config|\.git|\.aws|credential/)) return "Hunting for passwords";
  if (any(/\.(sql|csv|zip|gz|tgz|rar|7z|tar|bak)$|backup/)) return "Hunting for customer data";
  if (any(/wp-login|xmlrpc|wp-admin/)) return "Trying to log in";
  if (any(/console|server-status|actuator|manager/)) return "Looking for exposed server tools";
  if (any(/\.(css|js)$/)) return "Loading the whole shop like a real browser";
  if (steps.every(p => /^\/$|favicon|robots/.test(p))) return any(/robots/) ? "Checking the crawler rules" : "Quick look at the homepage";
  return "Checking the same list of pages";
}

function sshClient(v) {
  if (/^(GET|POST|HEAD) /.test(v)) return "Web request at the wrong door";
  if (/^\\x16/.test(v)) return "Encrypted web request at the wrong door";
  if (/OpenSSH/.test(v)) return "OpenSSH, the standard tool";
  if (/SSH-2\.0-Go/.test(v)) return "Script written in Go";
  if (/paramiko|asyncssh/i.test(v)) return "Script written in Python";
  if (/libssh/i.test(v)) return "Script using libssh";
  if (/^SSH-/.test(v)) return "Another SSH program";
  return "Not real SSH";
}
function groupBy(rows, name) {
  const m = new Map();
  for (const r of rows) m.set(name(r.label), (m.get(name(r.label)) || 0) + r.n);
  return [...m].map(([label, n]) => ({ label, n })).sort((a, b) => b.n - a.n);
}

function who(s) {
  const root = document.getElementById("who"), r = s.reputation || {};
  if ((s.wanted || []).length) root.appendChild(donut("What visitors were after", "Every web request, sorted by what it asked for.", s.wanted, "requests"));
  const kinds = { "Data Center/Web Hosting/Transit": "Rented servers", "Fixed Line ISP": "Home or office internet", "Mobile ISP": "Phones" };
  const nets = groupBy((r.usage_types || []), l => kinds[l] || "Everything else").sort((a, b) => (a.label === "Everything else") - (b.label === "Everything else"));
  if (!r.checked) return;
  const card = donut("What kind of internet they use", "What kind of connection each IP uses. Rented servers usually mean bots, not people at home.", nets, "IPs");
  const known = el("div", { class: "meter-row" });
  known.append(el("span", {}, "Already reported by others on AbuseIPDB"), el("strong", {}, r.pct_already_reported + "%"));
  const track = el("div", { class: "track" }), fill = el("div", { class: "fill" });
  fill.style.width = Math.max(0, Math.min(100, Number(r.pct_already_reported) || 0)) + "%";
  track.appendChild(fill); known.appendChild(track);
  card.append(known, el("p", { class: "note" }, "The other " + r.pct_unknown + "% had no reports there in 90 days. " + fmt.format(r.checked) + " IPs checked. Includes harmless crawlers."));
  root.appendChild(card);
}

function lists(s) {
  addCharts("lists", [
    ["How they attacked", "Based on MITRE ATT&CK, the standard list of attack methods. Best-effort labels.",
      (s.techniques || []).slice(0, 8).map(t => ({ label: TECH_TEXT[t.id] || t.name, raw: t.id, n: t.n, ips: t.ips })), { unit: " times" }],
    ["Top countries", "By IP location, which is often a rented server or VPN", (s.countries || []).slice(0, 8).map(c => ({ label: c.name, n: c.n }))],
  ]);
}

function more(s) {
  const x = s.ssh || {};
  const waiting = addCharts("more-lists", [
    ["Pages they asked for most", null, (s.top_paths || []).map(p => { const n = pathName(p.label); return n ? { ...p, label: n, raw: p.label } : p; })],
    ["Top networks", "The company that owns the connection", (s.networks || []).slice(0, 8).map(a => ({ label: a.org, raw: "AS" + a.asn, n: a.n }))],
    ["Usernames tried", null, s.top_usernames || [], { mono: true, unit: " attempts" }],
    ["Passwords tried", "Common passwords and planted ones only", s.top_passwords || [], { mono: true, unit: " attempts" }],
    ["What connected over SSH", "The program each visitor used", groupBy(x.clients || [], sshClient), { unit: " connections" }],
    ["SSH commands typed most", "Shortened to 100 characters", x.top_commands || [], { mono: true, unit: " times" }],
    ["SSH usernames tried", null, x.top_usernames || [], { mono: true, unit: " attempts" }],
    ["SSH passwords tried", "Common passwords only", x.top_passwords || [], { mono: true, unit: " attempts" }],
    ["Sites they tried to download from", "Never reached: the firewall blocks it", x.download_hosts || [], { mono: true, unit: " attempts" }],
  ]);
  document.getElementById("more-waiting").textContent = waiting.length ? "Not enough data yet for: " + waiting.join(", ") + "." : "";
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
  const acts = (s.intent && s.intent.ssh) || [];
  addCharts("ssh-lists", [
    ["What they did inside", acts.length ? "What " + fmt.format(s.intent.ssh_ips) + (s.intent.ssh_ips === 1 ? " IP" : " IPs") + " did after getting in. One IP can count in several. Nothing they uploaded was run." : null, acts, { unit: " IPs" }],
    ["Where SSH visitors came from", "By IP location", (x.countries || []).slice(0, 8).map(c => ({ label: c.name, n: c.n })), { unit: " connections" }],
  ]);
}

// --- Campaigns and reputation ---------------------------------------------------
function campaigns(s) {
  const root = document.getElementById("campaigns");
  const rows = s.campaigns || [];
  if (!rows.length) { root.appendChild(el("p", { class: "empty" }, "No campaigns yet. It takes 3 IPs doing the same thing.")); return; }
  const max = Math.max(...rows.map(c => c.ips));
  const ul = el("ul", { class: "barlist" });
  for (const c of rows.slice(0, 6)) {
    const li = el("li"), track = el("div", { class: "track" }), fill = el("div", { class: "fill" });
    li.append(el("span", { class: "name" }, campaignName(c)), el("span", { class: "val" }, fmt.format(c.ips) + " IPs"));
    fill.style.width = Math.max(2, c.ips / max * 100) + "%";
    track.appendChild(fill); li.appendChild(track);
    const more = el("details", { class: "steps-raw" });
    const places = fmt.format(c.countries) + (c.countries === 1 ? " country" : " countries");
    more.append(el("summary", {}, places + (c.top_country ? ", mostly " + c.top_country : "") + ". Show the exact steps"), el("p", { class: "mono" }, c.label));
    li.appendChild(more);
    ul.appendChild(li);
  }
  root.appendChild(ul);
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
const USED_TEXT = {
  planted_secret_reused: "Password from a config file, at the shop login", cracked_canary_password: "Cracked customer password",
  canary_password_only: "Customer password, wrong user", marker_account_used: "Fake customer's account", customer_account_used: "Fake customer's name or email",
  aws_canary_key_used: "Fake Amazon key", email_to_marker_address: "Fake customer's email address", email_to_stable_address: "Fake customer's email address",
  planted_secret_reused_ssh: "Password from a config file, over SSH", shop_admin_password_on_ssh: "Fake shop admin's password, over SSH",
  canary_password_on_ssh: "Customer password, over SSH",
};
const CONF_TEXT = { high: "Certain", medium: "Likely", low: "Maybe" };
function trackers(s) {
  const t = s.totals, x = s.trackers || {}, rows = x.recent || [], places = x.by_country || [], aims = s.intent || {};
  const files = (t.config_files_taken || 0) + (t.people_files_completed || 0) + (t.people_files_partial || 0);
  const uses = t.decoy_key_uses || 0;
  const many = (n, one, more) => fmt.format(n) + " " + (n === 1 ? one : more);
  const story = document.getElementById("trail-story");
  if (!files && !rows.length) { story.textContent = "Nothing has been stolen yet."; return; }
  story.textContent = !rows.length ? "Files have been stolen, but nobody has been caught using them yet." :
    (uses ? "The fake Amazon key" : "Stolen data") + (places.length ? " has been used from " + many(places.length, "country", "countries") : " has been used") + " so far." +
    (uses ? " It opens nothing, so they got nothing." : "");

  const charts = document.getElementById("trail-charts");
  const shown = (aims.aws_key_ips || 0), hidden = aims.aws_key_ips_unrecorded || 0;
  charts.append(
    barList("What they wanted with the Amazon key", shown ? "Known for " + fmt.format(shown) + " of " + fmt.format(shown + hidden) + " IPs. For the rest, only the time and place were recorded. One IP can want several things." : null,
      (aims.aws_key || []).map(g => ({ label: g.label, n: g.n })), { unit: " IPs", empty: "No recorded actions yet." }),
    barList("Where the stolen data was used", "Tries per country. IP location, often a rented server or VPN.", places.slice(0, 8).map(p => ({ label: p.label, n: p.n, ips: p.hits })),
      { unit: " tries", empty: "Not used anywhere yet." }));

  if (!rows.length) return;
  const root = document.getElementById("trail-table"), scroll = el("div", { class: "table-view tall" }), table = el("table", { class: "stack" }), head = el("tr", { class: "head" });
  const timed = rows.some(r => r.hours_after_theft !== undefined);
  for (const [h, c] of [["When"], ["What they used"], ["From"], ["Tries", "num"], ["What they wanted"], ...(timed ? [["Time since theft"]] : []), ["How sure"]]) head.appendChild(el("th", c ? { class: c } : {}, h));
  table.appendChild(head);
  for (const r of rows) {
    const tr = el("tr"), conf = CONF_TEXT[r.confidence] ? r.confidence : "low", sure = el("td");
    sure.appendChild(el("span", { class: "badge " + conf }, CONF_TEXT[conf]));
    tr.append(el("td", { class: "nowrap" }, r.ts ? ago(r.ts) : "-"), el("td", { title: TRACKER_TEXT[r.tracker] || r.tracker }, USED_TEXT[r.tracker] || r.tracker),
      el("td", {}, r.seen_from || "-"), el("td", { class: "num" }, fmt.format(r.uses || 1)), el("td", {}, r.goals ? r.goals.join(", ") : (r.tracker === "aws_canary_key_used" ? "Not recorded" : "-")));
    if (timed) tr.appendChild(el("td", { class: "nowrap" }, r.hours_after_theft === undefined ? "-" : duration(r.hours_after_theft * 60)));
    tr.appendChild(sure);
    [...tr.children].forEach((td, i) => td.setAttribute("data-label", head.children[i].textContent));
    table.appendChild(tr);
  }
  scroll.appendChild(table);
  root.append(el("h3", {}, "Every time it was used"), scroll,
    el("p", { class: "note" }, "Each row is one IP or one email. Counts are minimums. A time since theft shows only when we can match the use to one exact download."));
}

function mail(s) {
  const root = document.getElementById("mail");
  const m = s.mail || {}, rate = m.rate_per_address;
  if (!rate) return;
  const hit = m.addresses_hit || {};
  // Shown once either group gets mail, not only the stolen one, so the page
  // can't show just the result we hoped for.
  if (!hit.marker && !hit.control) return;
  document.getElementById("mail-card").hidden = false;
  const grid = el("div", { class: "compare" });
  const tile = (label, value, sub) => { const k = el("div", { class: "kpi" }); k.append(el("div", { class: "label" }, label), el("div", { class: "value" }, value), el("div", { class: "sub" }, sub)); return k; };
  grid.append(
    tile("Stolen addresses getting mail", (rate.published * 100).toFixed(2) + "%", fmt.format(hit.marker || 0) + " of " + fmt.format(m.published_addresses || 0)),
    tile("Secret addresses getting mail", (rate.control * 100).toFixed(2) + "%", fmt.format(hit.control || 0) + " of " + fmt.format(s.method.control_addresses)),
  );
  root.appendChild(grid);
  const lift = rate.lift;
  root.appendChild(el("p", {}, lift ? `Stolen addresses get mail ${lift}× as often as ones never published.` :
    (rate.published > 0 ? "Stolen addresses are getting mail and the secret ones are not." : "No mail to stolen addresses yet.")));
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
  flood(s); learned(s); kpis(s); hourly(s); trackers(s); mail(s); who(s); lists(s); campaigns(s); ssh(s); more(s);
  await map(s);
}
main();
