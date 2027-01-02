// Honeytrail dashboard.
// Every string in stats.json came from an attacker at some point, so this file
// builds the page with createElement + textContent only. There is no innerHTML,
// no eval and no inline HTML anywhere (tests/test_honeytrail.py checks this).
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
// Plain meanings for the dotted words. Tap one to read it.
const TERMS = {
  ip: ["IP address", "The number a device or server uses on the internet. One person can use many, and many people can share one, so it is only a rough count of visitors."],
  request: ["Request", "One ask sent to the website, such as opening a page or trying a login. One visitor can send thousands."],
  bot: ["Bot", "A program that does something automatically. Many of the ones here search the internet for websites to break into."],
  botnet: ["Botnet", "Many hacked devices controlled by one person or group."],
  ssh: ["SSH", "The normal way to log in to a server from far away and type commands on it."],
  vpn: ["VPN", "A service that sends your traffic through another computer, so you seem to be somewhere else."],
  server: ["Rented server", "A computer in a data center that anyone can rent by the hour or month. Attackers often use them to run bots and hide where they are."],
  cloud: ["Cloud", "Computers and storage you rent over the internet instead of owning them."],
};
// Adds our own text to a node, turning [[ip|IPs]] into a dotted word. Never pass
// it anything from stats.json except numbers.
function rich(node, text) {
  text.split(/\[\[(\w+\|[^\]]+)\]\]/).forEach((part, i) => {
    if (i % 2 === 0) { if (part) node.append(part); return; }
    const [key, word] = part.split("|");
    node.appendChild(el("span", { role: "button", tabindex: "0", class: "term", "data-term": key }, word));
  });
  return node;
}
function explainTerms() {
  const box = document.getElementById("explain");
  let open = null;
  const close = () => { box.hidden = true; if (open) open.setAttribute("aria-expanded", "false"); open = null; };
  document.addEventListener("click", e => {
    const btn = e.target.closest(".term"), was = open;
    if (box.contains(e.target)) return;
    close();
    if (!btn || btn === was) return;
    const [title, text] = TERMS[btn.dataset.term];
    clear(box);
    box.append(el("strong", {}, title), el("div", {}, text));
    box.hidden = false; hideTip();
    const r = btn.getBoundingClientRect(), w = box.offsetWidth, h = box.offsetHeight;
    box.style.left = window.scrollX + Math.max(8, Math.min(r.left, document.documentElement.clientWidth - w - 8)) + "px";
    box.style.top = window.scrollY + (r.bottom + h + 16 > window.innerHeight ? r.top - h - 8 : r.bottom + 8) + "px";
    open = btn; btn.setAttribute("aria-expanded", "true");
  });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") close();
    if ((e.key === "Enter" || e.key === " ") && e.target.matches(".term")) { e.preventDefault(); e.target.click(); }
  });
  let width = window.innerWidth;   // phones also fire resize when the address bar hides
  window.addEventListener("resize", () => { if (window.innerWidth !== width) { width = window.innerWidth; close(); } });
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
// Times that keep counting while the page is open.
function agoNode(iso) { return el("span", { "data-ago": iso }, ago(iso)); }
setInterval(() => { for (const n of document.querySelectorAll("[data-ago]")) n.textContent = ago(n.dataset.ago); }, 30000);
// Empties a box that was holding its place with a grey skeleton.
function ready(id) { const n = document.getElementById(id); clear(n); n.removeAttribute("aria-busy"); return n; }
const many = (n, one, more) => fmt.format(n) + " " + (n === 1 ? one : more);

function duration(mins) {
  if (mins === null || mins === undefined) return "-";
  if (mins < 60) return Math.max(0, Math.round(mins)) + " min";
  if (mins < 2880) return (mins / 60).toFixed(1) + " h";
  return (mins / 1440).toFixed(1) + " days";
}

// Some times since a theft are rounded to a tenth of an hour, so 0 means under 3 minutes.
function sinceTheft(hours) { return hours * 60 < 3 ? "under 3 min" : duration(hours * 60); }

// --- Live results, right under the intro -------------------------------------------
const SHOP_ONLY = /^\/$|^\/(shop|cart|checkout|my-account|product|feed)\b|favicon|robots\.txt|sitemap|\.(css|js|png|jpe?g|svg|ico|webp|woff2?)$|^\/\.well-known|^\/wp-json\/?$/i;
function strip(s) {
  const t = s.totals, root = ready("strip"), x = s.trackers || {}, people = t.fake_people_released || 0;
  const lists = (t.people_files_completed || 0) + (t.people_files_partial || 0);
  const add = (label, value, sub) => {
    const k = el("div", { class: "kpi" }), v = el("div", { class: "value" });
    v.append(value);
    k.append(el("h2", { class: "label" }, label), v, rich(el("div", { class: "sub" }), sub));
    root.appendChild(k);
  };
  if (people) add("Fake people stolen", fmt.format(people), "in " + many(lists, "customer list", "customer lists"));
  else add("Settings files stolen", fmt.format(t.config_files_taken || 0), "no customer list taken yet");
  const uses = t.decoy_key_uses || 0;
  add("Times the fake Amazon key was tried", fmt.format(uses), uses ? "at least, from " + many(t.decoy_key_users || 0, "[[ip|IP]]", "[[ip|IPs]]") : "the alarm is set and waiting");
  // Older data has only a list of up to 10 groups, so a full list means "10 or more".
  const listed = (s.campaigns || []), probing = listed.filter(c => c.kind !== "web requests" || c.label.split(" → ").some(p => !SHOP_ONLY.test(p))).length;
  const groups = s.bot_groups === undefined ? fmt.format(probing) + (listed.length >= 10 ? "+" : "") : fmt.format(s.bot_groups);
  add("Bot groups spotted", groups, "3 or more IPs doing the exact same thing");
  const last = (x.recent || [])[0];
  add("Last caught", last && last.ts ? agoNode(last.ts) : "-", last ? (USED_SHORT[last.tracker] || "using something they stole") : "nobody yet");
}

// Findings are worked out from the live numbers, so they can't go stale. Each one
// shows only while the data still backs it up.
function learned(s) {
  const t = s.totals, x = s.trackers || {}, r = s.reputation || {}, out = [];
  if (typeof x.fastest_hours === "number") {
    // The fastest use can be any kind of bait, so name the one it really was.
    const first = (x.recent || []).find(r => r.hours_after_theft === x.fastest_hours), kind = first ? first.tracker : "";
    const what = kind === "aws_canary_key_used" ? "the fake Amazon key" : /^planted_secret/.test(kind) ? "a password from a settings file" : "something they stole";
    out.push(["Stolen data can be used fast.", "One thief tried " + what + " " + sinceTheft(x.fastest_hours) + " after stealing it."]);
  }
  const lists = t.people_files_started || 0, configs = t.config_files_taken || 0;
  if (configs > lists) {
    out.push(["So far, they take settings files more than customer lists.", fmt.format(configs) + " settings files stolen, " + fmt.format(lists) +
      (lists === 1 ? " customer list" : " customer lists") + ". We made the customer lists easier to find and steal on December 23 and 24, so this could change."]);
  }
  const rented = (r.usage_types || []).find(u => u.label === "Data Center/Web Hosting/Transit");
  if (rented && r.checked && rented.n / r.checked > 0.5) {
    out.push(["Most visitors are probably bots.", Math.round(rented.n / r.checked * 100) + "% of the [[ip|IPs]] we checked are [[server|rented servers]], not homes or phones."]);
  }
  const root = ready("learned");
  document.getElementById("learned-card").hidden = !out.length;
  for (const [head, text] of out) { const li = el("li"); li.append(el("strong", {}, head), rich(el("span"), text)); root.appendChild(li); }
}

function kpis(s) {
  const t = s.totals, root = ready("kpis");
  const tiles = [
    ["[[request|Requests]]", fmt.format(t.requests), "from " + fmt.format(t.unique_ips) + " different [[ip|IPs]]"],
    ["Countries", fmt.format(t.countries), "where the IPs are"],
    ["Login attempts", fmt.format(t.login_attempts), fmt.format(t.fake_logins_succeeded) + " got into the fake shop's admin page"],
    ["Caught using stolen data", fmt.format(t.tracker_hits), "different IPs or emails"],
    ["Time until someone found it", duration(t.minutes_to_first_request), "after the shop went online"],
  ];
  for (const [label, value, sub] of tiles) {
    const k = el("div", { class: "kpi" });
    k.append(rich(el("div", { class: "label" }), label), el("div", { class: "value" }, value), rich(el("div", { class: "sub" }), sub));
    root.appendChild(k);
  }
}

// --- Map ----------------------------------------------------------------------
// Equirectangular, same projection as land.path.txt: lon -180..180, lat 84..-60.
function project(lat, lon) { return [(lon + 180) / 360 * 1000, (84 - lat) / 144 * 500]; }

async function map(s) {
  const root = document.getElementById("map");   // keeps its skeleton until the outline is here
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
  ready("map").appendChild(box);
  if (!pts.length) root.appendChild(el("p", { class: "empty" }, "No located requests yet."));
}

// --- Requests over time -------------------------------------------------------------
// What changed, drawn as a dashed line so nobody reads a jump as more attacks.
const CHANGE_TEXT = {
  logins: ["Login counting widened", "On the evening of December 24, 2026 (US Eastern) we began counting kinds of login attempts we used to miss, and added more bait. Login attempts before and after the dashed line can't be compared directly."],
};
function hourly(s) {
  const root = ready("hourly");
  const changes = (s.changes || (s.demo ? [] : [{ t: "2026-12-25T02:52:00Z", id: "logins" }])).filter(c => CHANGE_TEXT[c.id]);
  // Leave out the empty hours before the shop went live.
  const week = (s.hourly || []).filter(d => !s.launch_at || Date.parse(d.t) + 3600000 > Date.parse(s.launch_at));
  const all = (s.daily || []).map(d => ({ t: d.d + "T00:00Z", n: d.n }));
  let data = week, hours = 1, timer;
  const tableBox = document.getElementById("hourly-table"), note = document.getElementById("change-note");
  const draw = () => {
    clear(root);
    if (!data.length) { root.appendChild(el("p", { class: "empty" }, "No requests in this period. The shop is online and waiting.")); note.textContent = ""; return; }
    const W = Math.max(280, root.clientWidth), H = 236, m = { l: 48, r: 8, t: 24, b: 26 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const max = Math.max(1, ...data.map(d => d.n));
    const step = niceStep(max);
    const top = Math.ceil(max / step) * step;
    const box = svg("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": hours === 1 ? "Requests per hour over the last 7 days" : "Requests per day since launch" });
    const axis = svg("g", { class: "axis" });
    for (let v = 0; v <= top; v += step) {
      const y = m.t + ih - (v / top) * ih;
      axis.appendChild(svg("line", { x1: m.l, x2: W - m.r, y1: y, y2: y, class: "gridline" }));
      const t = svg("text", { x: m.l - 6, y: y + 4, "text-anchor": "end" }); t.textContent = fmt.format(v); axis.appendChild(t);
    }
    const bw = iw / data.length, gap = bw > 4 ? Math.min(4, bw * 0.15) : 0;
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
    const start = Date.parse(data[0].t), span = data.length * hours * 3600000, shown = [];
    for (const c of changes) {
      const f = (Date.parse(c.t) - start) / span;
      if (!(f >= 0 && f <= 1)) continue;
      const x = m.l + f * iw, right = x > W / 2;
      box.appendChild(svg("line", { x1: x, x2: x, y1: 10, y2: m.t + ih, class: "change" }));
      const t = svg("text", { x: right ? x - 6 : x + 6, y: 14, class: "change-label", "text-anchor": right ? "end" : "start" });
      t.textContent = CHANGE_TEXT[c.id][0];
      box.appendChild(t);
      shown.push(s.demo ? "Example of how a change in counting is marked." : CHANGE_TEXT[c.id][1]);
    }
    note.textContent = shown.join(" ");
    const cross = svg("line", { y1: m.t, y2: m.t + ih, class: "crosshair", visibility: "hidden" });
    box.appendChild(cross);
    const overlay = svg("rect", { x: m.l, y: m.t, width: iw, height: ih, fill: "transparent" });
    overlay.addEventListener("mousemove", e => {
      const rect = box.getBoundingClientRect();
      const px = (e.clientX - rect.left) * (W / rect.width) - m.l;
      const i = Math.min(data.length - 1, Math.max(0, Math.floor(px / bw)));
      const x = m.l + i * bw + bw / 2;
      cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.setAttribute("visibility", "visible");
      const when = new Date(data[i].t).toLocaleString("en-US", { weekday: "short", month: "short", day: "numeric", ...(hours === 1 ? { hour: "numeric" } : {}), timeZone: "UTC" }) + " UTC";
      showTip(e, when, [fmt.format(data[i].n) + " requests"]);
    });
    overlay.addEventListener("mouseleave", () => { cross.setAttribute("visibility", "hidden"); hideTip(); });
    box.appendChild(overlay);
    root.appendChild(box);
  };
  const fillTable = () => {
    clear(tableBox);
    const table = el("table"), head = el("tr");
    head.append(el("th", {}, hours === 1 ? "Hour (UTC)" : "Day (UTC)"), el("th", { class: "num" }, "Requests")); table.appendChild(head);
    for (const d of data.slice().reverse()) {
      const tr = el("tr"); tr.append(el("td", {}, hours === 1 ? d.t.replace("T", " ").replace(":00Z", ":00") : d.t.slice(0, 10)), el("td", { class: "num" }, fmt.format(d.n)));
      table.appendChild(tr);
    }
    tableBox.appendChild(table);
  };
  const weekBtn = document.getElementById("range-week"), allBtn = document.getElementById("range-all");
  const pick = everything => {
    data = everything ? all : week; hours = everything ? 24 : 1;
    weekBtn.setAttribute("aria-pressed", String(!everything)); allBtn.setAttribute("aria-pressed", String(everything));
    document.getElementById("hourly-unit").textContent = everything ? "per day" : "per hour";
    draw(); fillTable();
  };
  weekBtn.addEventListener("click", () => pick(false));
  allBtn.addEventListener("click", () => pick(true));
  if (!all.length) allBtn.hidden = true;
  pick(false);
  window.addEventListener("resize", () => { clearTimeout(timer); timer = setTimeout(draw, 150); });
  const btn = document.getElementById("hourly-toggle");
  btn.addEventListener("click", () => {
    const show = tableBox.hidden;
    tableBox.hidden = !show; root.hidden = show;
    btn.textContent = show ? "Show chart" : "Show table";
    btn.setAttribute("aria-pressed", String(show));
    if (!show) draw();   // the width may have changed while it was hidden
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
  if (note) head.appendChild(rich(el("p", { class: "note" }), note));
  card.appendChild(head);
  if (!rows.length) { card.appendChild(el("p", { class: "empty" }, opts.empty || "Nothing to show yet.")); return card; }
  const max = Math.max(...rows.map(r => r.n));
  const ul = el("ul", { class: "barlist" });
  for (const r of rows) {
    const li = el("li");
    const name = el("span", { class: "name" + (opts.mono ? " mono" : ""), title: r.raw || r.label }, r.label);
    if (r.raw) name.appendChild(el("span", { class: "raw" }, r.raw));
    li.append(name, el("span", { class: "val" }, fmt.format(r.n) + (r.share ? " (" + r.share + ")" : "")));
    if (r.why) li.appendChild(el("span", { class: "why" }, r.why));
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
  head.append(el("h2", {}, title), rich(el("p", { class: "note" }), note));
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

// Why an intruder would want each thing. Keys match the labels in stats/intent.py.
const WHY_TEXT = {
  "Send email or texts": "To send spam or scam messages in the shop's name",
  "Take over the account": "To add their own login so they can come back",
  "Check whether the key works": "Like trying a found key in the door",
  "Find or start servers": "To run their own programs on someone else's bill",
  "Use paid AI models": "To use AI and leave the owner with the bill",
  "Look for stored data or secrets": "To find more files and passwords to steal",
  "Something else": "Actions that don't fit the groups above",
  "Check what the machine is": "To see if it is worth using",
  "Install a program": "To put their own software on it",
  "Delete files or stop programs": "To clean up, or push out other intruders",
  "Look for Telegram accounts": "To take over someone's chat account",
  "Look for a modem or SMS gateway": "To send texts from it",
  "Look for or run crypto miners": "To make digital money with someone else's computer",
  "Keep access for later": "To leave a way back in",
};
const withWhy = rows => rows.map(g => ({ label: g.label, n: g.n, why: WHY_TEXT[g.label] }));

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

// Shown only once we have really reported someone.
function reported(s, root) {
  const r = s.reports;
  if (!r || !r.ips) return;
  for (const id of ["goal-report", "reports-method"]) document.getElementById(id).hidden = false;
  const row = el("div", { class: "meter-row" });
  row.append(el("span", {}, "Attackers we reported to AbuseIPDB"), el("strong", {}, fmt.format(r.ips)));
  root.append(row, el("p", { class: "note" }, (r.new_ips ? fmt.format(r.new_ips) + " of them hadn't been reported by anyone in the year before. " : "") + "How it hurts them: each report adds to an IP's public abuse score. Websites and firewalls that check it can lock out high scores, so that IP becomes less useful for attacks."));
}

// One bar split by kind of connection, beside the map.
function nets(s) {
  const root = document.getElementById("nets"), r = s.reputation || {};
  if (r.checked) {
    const kinds = { "Data Center/Web Hosting/Transit": "Rented servers", "Fixed Line ISP": "Home or office internet", "Mobile ISP": "Phones" };
    const order = ["Rented servers", "Home or office internet", "Phones", "Everything else"];
    const rows = groupBy(r.usage_types || [], l => kinds[l] || "Everything else").sort((a, b) => order.indexOf(a.label) - order.indexOf(b.label));
    const total = rows.reduce((a, x) => a + x.n, 0), pct = n => { const p = n / total * 100; return p < 1 ? "<1%" : Math.round(p) + "%"; };
    root.append(el("h3", {}, "What kind of internet they use"));
    const bar = el("div", { class: "split", role: "img", "aria-label": rows.map(x => x.label + " " + pct(x.n)).join(", ") }), list = el("ul", { class: "legend" });
    for (const x of rows) {
      const slot = "s" + (order.indexOf(x.label) + 1), part = el("div", { class: "swatch " + slot }), li = el("li");
      part.style.flexGrow = x.n;
      li.append(el("span", { class: "swatch " + slot }), el("span", { class: "name" }, x.label), el("span", { class: "val" }, fmt.format(x.n)), el("span", { class: "pct" }, pct(x.n)));
      bar.appendChild(part); list.appendChild(li);
    }
    const known = el("div", { class: "meter-row" }), track = el("div", { class: "track" }), fill = el("div", { class: "fill" });
    known.append(el("span", {}, "Already reported as abusive by others (AbuseIPDB)"), el("strong", {}, r.pct_already_reported + "%"));
    fill.style.width = Math.max(0, Math.min(100, Number(r.pct_already_reported) || 0)) + "%";
    track.appendChild(fill); known.appendChild(track);
    root.append(bar, list, rich(el("p", { class: "note" }), "[[server|Rented servers]] usually mean [[bot|bots]], not people at home. Some of these are [[vpn|VPNs]], but we can't tell which."),
      known, el("p", { class: "note" }, fmt.format(r.checked) + " IPs checked, including the fake server's. Includes harmless crawlers."));
    reported(s, root);
  }
}

function lists(s) {
  if ((s.wanted || []).length) document.getElementById("how").appendChild(donut("What visitors were after", "Every web request, sorted by what it asked for.", s.wanted, "requests"));
  addCharts("how", [
    ["How they attacked", "Best-effort labels. The small codes are ID numbers from MITRE ATT&CK, the list security teams use to name attacks.",
      (s.techniques || []).slice(0, 8).map(t => ({ label: TECH_TEXT[t.id] || t.name, raw: t.id, n: t.n, ips: t.ips })), { unit: " times" }],
  ]);
}

function more(s) {
  const x = s.ssh || {};
  const waiting = addCharts("more-lists", [
    ["Top countries", "Often the location of a [[server|rented server]] or [[vpn|VPN]], not the person", (s.countries || []).slice(0, 8).map(c => ({ label: c.name, n: c.n }))],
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
  document.getElementById("more-waiting").textContent = waiting.length ? "Left out for now: " + waiting.join(", ") + ". Each of these appears only after several different IPs send the same thing, so one person's typing is never published." : "";
}

// --- Replay of commands that several different bots typed in the same order ------------
const CMD_TEXT = [
  [/uname|cpuinfo|nproc|lscpu|free |\bdf\b|ifconfig/, "Asking what kind of computer this is."],
  [/miner|xmrig/i, "Checking whether someone else's money-making program is already here."],
  [/wget|curl|tftp|scp /, "Trying to bring in its own program. The firewall blocks it."],
  [/authorized_keys|crontab|chpasswd|useradd/, "Trying to leave a way back in."],
  [/\brm\b|kill/, "Deleting files or stopping programs."],
  [/Telegram|ttyGSM|smsd/i, "Looking for chat accounts or a way to send texts."],
  [/echo|printf|filter|read |outer|xxxx|PATH/, "Checking that this is a real computer and not a trap."],
];
function replay(s) {
  const box = document.getElementById("replay-box"), note = document.getElementById("replay-note"), r = s.ssh && s.ssh.replay;
  if (!r || !r.commands || !r.commands.length) {
    note.textContent = "";
    box.append(el("p", { class: "empty" }, "No replay yet. We only show commands that at least 3 different IPs typed in the same order, so nobody's one-off session ends up on a public page."));
    return;
  }
  rich(note, (s.demo ? "Example commands" : "Real commands") + ", typed in this order by " + fmt.format(r.ips) + " different [[ip|IPs]]. Random parts are shortened, and web addresses are broken on purpose so nobody can click them. Typing speed is made up.");
  const screen = el("ol", { class: "term-screen" }), why = el("p", { class: "term-why", "aria-live": "polite" });
  const play = el("button", { type: "button", class: "toggle" }, "Play"), next = el("button", { type: "button", class: "toggle" }, "Next command"), again = el("button", { type: "button", class: "toggle" }, "Start over"), count = el("span", { class: "note" });
  const still = window.matchMedia("(prefers-reduced-motion: reduce)");
  let at = 0, timer = null, playing = false, typing = null;
  const show = () => {
    count.textContent = at + " of " + r.commands.length;
    play.textContent = playing ? "Pause" : at >= r.commands.length ? "Play again" : "Play";
    next.disabled = at >= r.commands.length && !typing;
  };
  const explain = c => { const m = CMD_TEXT.find(([rx]) => rx.test(c.cmd)); return (c.goals && c.goals[0] && WHY_TEXT[c.goals[0]] && !m) ? c.goals[0] + "." : m ? m[1] : "Testing how the computer answers."; };
  const finish = () => { if (!typing) return; typing.node.textContent = typing.text; typing = null; clearTimeout(timer); };
  const begin = () => {
    const c = r.commands[at], li = el("li"), text = el("span", { class: "cmd" });
    li.append(el("span", { class: "prompt", "aria-hidden": "true" }, "root@server:~# "), text);
    screen.appendChild(li); at += 1; why.textContent = explain(c);
    typing = { node: text, text: c.cmd, i: 0 };
    if (still.matches || !playing) finish();
    screen.scrollTop = screen.scrollHeight; show();
  };
  const tick = () => {
    if (!playing) return;
    if (typing) {
      typing.i += 1; typing.node.textContent = typing.text.slice(0, typing.i);
      if (typing.i >= typing.text.length) { typing = null; timer = setTimeout(tick, 1800); } else timer = setTimeout(tick, 35);
      screen.scrollTop = screen.scrollHeight;
      return;
    }
    if (at >= r.commands.length) { playing = false; show(); return; }
    begin(); timer = setTimeout(tick, still.matches ? 2500 : 35);
  };
  const reset = () => { clearTimeout(timer); typing = null; at = 0; clear(screen); why.textContent = "Press Play to watch, or step through one command at a time."; };
  play.addEventListener("click", () => {
    if (playing) { playing = false; clearTimeout(timer); show(); return; }
    if (at >= r.commands.length && !typing) reset();
    playing = true; show(); tick();
  });
  next.addEventListener("click", () => { playing = false; if (typing) { finish(); show(); } else if (at < r.commands.length) begin(); });
  again.addEventListener("click", () => { playing = false; reset(); show(); });
  const bar = el("div", { class: "switch" }); bar.append(play, next, again, count);
  reset(); show(); box.append(screen, why, bar);
}

// --- SSH honeypot -------------------------------------------------------------
function tiles(root, rows) {
  for (const [label, value, sub] of rows) {
    const k = el("div", { class: "kpi" });
    k.append(rich(el("div", { class: "label" }), label), el("div", { class: "value" }, value), rich(el("div", { class: "sub" }), sub));
    root.appendChild(k);
  }
}
function ssh(s) {
  const x = s.ssh;
  if (!x) return;
  tiles(document.getElementById("ssh-kpis"), [
    ["Connections", fmt.format(x.connections), "from " + fmt.format(x.unique_ips) + " different [[ip|IPs]]"],
    ["Logins tried", fmt.format(x.login_attempts), fmt.format(x.fake_logins_succeeded) + " let in on purpose"],
    ["Commands typed", fmt.format(x.commands), "in " + fmt.format(x.sessions_with_commands) + " visits"],
    ["Download attempts", fmt.format(x.download_attempts), "all blocked by the firewall"],
    ["Files uploaded", fmt.format(x.file_uploads), "saved for study, never run"],
  ]);
  const acts = (s.intent && s.intent.ssh) || [];
  addCharts("ssh-lists", [
    ["What they did inside", acts.length ? "What " + fmt.format(s.intent.ssh_ips) + (s.intent.ssh_ips === 1 ? " IP" : " IPs") + " did after getting in. One IP can count in several." : null, withWhy(acts), { unit: " IPs" }],
    ["Where they connected from", "Often a [[server|rented server]] or [[vpn|VPN]], not the person", (x.countries || []).slice(0, 8).map(c => ({ label: c.name, n: c.n })), { unit: " connections" }],
  ]);
}

// --- Campaigns and reputation ---------------------------------------------------
function campaigns(s) {
  const root = document.getElementById("campaigns");
  const rows = s.campaigns || [];
  if (!rows.length) { root.appendChild(el("p", { class: "empty" }, "No groups yet. It takes 3 IPs doing exactly the same thing, so a few lone visitors won't show up here.")); return; }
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
  planted_secret_reused: "A password planted in a stolen settings file was tried at the login page",
  cracked_canary_password: "A planted customer password was cracked from the stolen database and used",
  canary_password_only: "A planted password was tried with a different username",
  marker_account_used: "An account that existed only in one stolen download was used to log in",
  customer_account_used: "A fake customer's username or email was used to log in",
  aws_canary_key_used: "The decoy AWS key from a stolen settings file was tried on Amazon",
  email_to_marker_address: "Email arrived at an address that existed only in one stolen download",
  email_to_stable_address: "Email arrived at a fake customer's address",
  planted_secret_reused_ssh: "A password planted in a stolen settings file was tried on the SSH server",
  shop_admin_password_on_ssh: "The fake shop admin's password was tried on the SSH server",
  canary_password_on_ssh: "A planted customer password was tried on the SSH server",
};
const USED_TEXT = {
  planted_secret_reused: "Password from a settings file, at the shop login", cracked_canary_password: "Cracked customer password",
  canary_password_only: "Customer password, wrong user", marker_account_used: "Fake customer's account", customer_account_used: "Fake customer's name or email",
  aws_canary_key_used: "Fake Amazon key", email_to_marker_address: "Fake customer's email address", email_to_stable_address: "Fake customer's email address",
  planted_secret_reused_ssh: "Password from a settings file, over SSH", shop_admin_password_on_ssh: "Fake shop admin's password, over SSH",
  canary_password_on_ssh: "Customer password, over SSH",
};
const USED_SHORT = {
  aws_canary_key_used: "trying the fake Amazon key", planted_secret_reused_ssh: "trying a stolen password", planted_secret_reused: "trying a stolen password",
  shop_admin_password_on_ssh: "trying the fake admin's password", customer_account_used: "logging in as a fake customer", marker_account_used: "logging in as a fake customer",
  email_to_marker_address: "emailing a fake customer", email_to_stable_address: "emailing a fake customer",
};
const CONF_TEXT = { high: "Certain", medium: "Likely", low: "Maybe" };
// Older data has no "loop", so each step falls back to a number it does have.
function loop(s) {
  const t = s.totals, l = s.loop, root = ready("loop"), m = s.mail || {};
  const ipsFor = name => ((s.wanted || []).find(w => w.label === name) || {}).ips || 0;
  const looked = l ? l.looked_ips : Math.max(ipsFor("Passwords and secret files"), ipsFor("Customer files and backups"));
  const files = (t.config_files_taken || 0) + (t.people_files_completed || 0) + (t.people_files_partial || 0);
  const used = l ? l.used_ips : t.decoy_key_users || 0, spam = l ? l.spam_addresses : (m.addresses_hit || {}).marker || 0;
  const step = (title, n, unit, text, zero) => {
    const li = el("li", zero ? { class: "zero" } : {});
    li.append(el("h3", {}, title), el("div", { class: "value" }, n), rich(el("div", { class: "unit" }), unit), rich(el("p", {}), text));
    root.appendChild(li);
  };
  step("1. Went looking", fmt.format(looked), looked === 1 ? "[[ip|IP]]" : "[[ip|IPs]]", (l ? "asked" : "at least, asked") + " for password files or customer files, whether or not we had them.", !looked);
  step("2. Stole a file", fmt.format(files), files === 1 ? "file" : "files", files ? fmt.format(t.config_files_taken || 0) + " settings files and " + fmt.format(files - (t.config_files_taken || 0)) + " customer lists" + (l ? ", taken by " + many(l.took_ips, "IP", "IPs") : "") + "." : "Nothing taken yet. The bait is out.", !files);
  step("3. Tried to use it", fmt.format(used), used === 1 ? "IP" : "IPs", used ? (l ? "tried a stolen password or the fake Amazon key." : "tried the fake Amazon key.") + " None of them got in anywhere real." : "Nobody yet. Some thieves only collect files, or sell them on.", !used);
  step("4. Sent spam", fmt.format(spam), spam === 1 ? "fake person" : "fake people", spam ? "got an email that only a thief with that list could send." : "No spam yet, and that's a real result. Spam could take weeks, or never come." + ((t.config_files_taken || 0) > files / 2 ? " These thieves seem more interested in passwords." : ""), !spam);

  // How long until the first try, for the thefts we can match to a use.
  const line = document.getElementById("first-use"), rows = (s.trackers || {}).recent || [];
  let f = l && l.first_use;
  if (!l) {
    const mins = rows.filter(r => r.tracker === "aws_canary_key_used" && typeof r.hours_after_theft === "number").map(r => r.hours_after_theft * 60).sort((a, b) => a - b);
    const mid = mins.length >> 1;
    if (mins.length) f = { matched: mins.length, median_minutes: mins.length % 2 ? mins[mid] : (mins[mid - 1] + mins[mid]) / 2 };
  }
  if (!f) { line.textContent = ""; return; }
  line.append(el("strong", {}, "Typical time from theft to first try: " + (f.median_minutes < 1 ? "under a minute" : "about " + duration(f.median_minutes)) + "."),
    el("span", { class: "note" }, " That's the median of " + many(f.matched, "theft", "thefts") + " we could match to a later use. Slower thieves, and ones who switch computers, are harder to match, so the true figure may be longer."));
}

// One real case, start to finish. Older data has no "incident", so use one matched row.
function spotlight(s) {
  const root = document.getElementById("spotlight"), rows = (s.trackers || {}).recent || [];
  let c = s.incident;
  if (c === undefined) {
    const r = rows.find(x => typeof x.hours_after_theft === "number" && x.tracker === "aws_canary_key_used" && x.ts) || null;
    c = r && { day: new Date(Date.parse(r.ts) - r.hours_after_theft * 3600000).toISOString().slice(0, 10), country: r.issued_from, network: "other", stole: "settings",
      steps: [{ what: r.tracker, minutes: r.hours_after_theft * 60, uses: r.uses || 1, goals: r.goals || [], from: r.seen_from, same_ip: true }] };
  }
  if (!c || !c.steps || !c.steps.length) return;
  root.hidden = false;
  const day = new Date(c.day + "T00:00Z").toLocaleDateString("en-US", { month: "long", day: "numeric", timeZone: "UTC" });
  const net = { server: "a [[server|rented server]]", home: "a home or office connection", phone: "a phone connection" }[c.network] || "a computer";
  const place = n => !n || n === "Unknown" ? "" : " in " + (/^(Netherlands|United |Philippines|Bahamas|Czech Republic|Dominican Republic)/.test(n) ? "the " : "") + n.replace(/^The /, "the ");   // the country name is added as text below
  const after = m => m < 1 ? "Within a minute" : "About " + duration(m) + " later";
  const did = { aws_canary_key_used: "tried the fake Amazon key", planted_secret_reused_ssh: "tried a password from that file on our fake server", planted_secret_reused: "tried a password from that file on the shop's login page",
    email_to_marker_address: "emailed someone on that list", marker_account_used: "logged in as someone on that list", cracked_canary_password: "used a cracked customer password" };
  const ol = el("ol", { class: "chain" });
  const line = (when, parts) => { const li = el("li"); li.append(el("strong", {}, when), " "); for (const p of parts) li.append(p); ol.appendChild(li); };
  const words = text => rich(el("span"), text);
  line("First,", [words(net), place(c.country) + " downloaded our " + (c.stole === "customers" ? "customer list." : "settings file, full of fake passwords.")]);
  for (const x of c.steps) {
    const who = x.same_ip ? "the same computer" : "a different computer" + place(x.from);
    const goals = (x.goals || []).filter(g => g !== "Something else").map(g => g.toLowerCase());
    line(after(x.minutes) + ",", [who + " " + (did[x.what] || "used something from it") + "." + (x.uses > 1 ? " At least " + fmt.format(x.uses) + " tries in all." : "") + (goals.length ? " Likely goals: " + goals.join("; ") + "." : "")]);
  }
  line("What they got:", ["nothing. Every password and key was fake, and each try told us about it."]);
  root.append(el("h3", {}, (s.demo ? "One made-up case" : "One real case, from " + day)), ol);
}

function trackers(s) {
  const x = s.trackers || {}, rows = x.recent || [], places = x.by_country || [], aims = s.intent || {};
  loop(s); spotlight(s);
  const charts = ready("trail-charts");
  const shown = (aims.aws_key_ips || 0), hidden = aims.aws_key_ips_unrecorded || 0;
  charts.append(
    barList("What they likely wanted with the Amazon key", shown ? "Known for " + fmt.format(shown) + " of " + fmt.format(shown + hidden) + " [[ip|IPs]]. For the rest, only the time and place were recorded. One IP can want several things." : null,
      withWhy(aims.aws_key || []), { unit: " IPs", empty: "Nobody has used the key in a way we could read yet. That can mean they only collected it, or can tell it is a trap." }),
    barList("Where the stolen data was used", "Tries per country. Often the location of a [[server|rented server]] or [[vpn|VPN]], not the person.", places.slice(0, 8).map(p => ({ label: p.label, n: p.n, ips: p.hits })),
      { unit: " tries", empty: "Not used anywhere yet. Stolen data is not always used right away, and some never is." }));

  if (!rows.length) return;
  const root = document.getElementById("trail-table"), scroll = el("div", { class: "table-view tall" }), table = el("table", { class: "stack" }), head = el("tr", { class: "head" });
  const timed = rows.some(r => r.hours_after_theft !== undefined);
  for (const [h, c] of [["When"], ["What they used"], ["From"], ["Tries", "num"], ["Likely goal"], ...(timed ? [["Time since theft"]] : []), ["How sure"]]) head.appendChild(el("th", c ? { class: c } : {}, h));
  table.appendChild(head);
  const FIRST = 8, extra = [];
  for (const [n, r] of rows.entries()) {
    const tr = el("tr"), conf = CONF_TEXT[r.confidence] ? r.confidence : "low", sure = el("td");
    sure.appendChild(el("span", { class: "badge " + conf }, CONF_TEXT[conf]));
    tr.append(el("td", { class: "nowrap" }, r.ts ? ago(r.ts) : "-"), el("td", { title: TRACKER_TEXT[r.tracker] || r.tracker }, USED_TEXT[r.tracker] || r.tracker),
      el("td", {}, r.seen_from || "-"), el("td", { class: "num" }, fmt.format(r.uses || 1)), el("td", {}, r.goals ? r.goals.join(", ") : (r.tracker === "aws_canary_key_used" ? "Not recorded" : "-")));
    if (timed) tr.appendChild(el("td", { class: "nowrap" }, r.hours_after_theft === undefined ? "-" : sinceTheft(r.hours_after_theft)));
    tr.appendChild(sure);
    [...tr.children].forEach((td, i) => td.setAttribute("data-label", head.children[i].textContent));
    if (n >= FIRST) { tr.hidden = true; extra.push(tr); }
    table.appendChild(tr);
  }
  scroll.appendChild(table);
  root.append(el("h3", {}, "The latest times it was used"), scroll);
  if (extra.length) {
    const btn = el("button", { type: "button", class: "toggle", "aria-expanded": "false" }, "Show all " + rows.length);
    btn.addEventListener("click", () => {
      const show = extra[0].hidden;
      for (const tr of extra) tr.hidden = !show;
      btn.textContent = show ? "Show fewer" : "Show all " + rows.length;
      btn.setAttribute("aria-expanded", String(show));
    });
    root.appendChild(btn);
  }
  root.append(
    el("p", { class: "note" }, "Each row is one IP or one email. Counts are minimums. A time since theft shows only when we can match the use to one exact download."));
}

function mail(s) {
  const root = document.getElementById("mail");
  const m = s.mail || {}, rate = m.rate_per_address;
  if (!rate) { root.appendChild(el("p", { class: "empty" }, "Email tracking is not connected yet.")); return; }
  const hit = m.addresses_hit || {};
  const grid = el("div", { class: "compare" });
  const tile = (label, value, sub) => { const k = el("div", { class: "kpi" }); k.append(el("div", { class: "label" }, label), el("div", { class: "value" }, value), el("div", { class: "sub" }, sub)); return k; };
  grid.append(
    tile("Stolen addresses getting mail", (rate.published * 100).toFixed(2) + "%", fmt.format(hit.marker || 0) + " of " + fmt.format(m.published_addresses || 0)),
    tile("Secret addresses getting mail", (rate.control * 100).toFixed(2) + "%", fmt.format(hit.control || 0) + " of " + fmt.format(s.method.control_addresses)),
  );
  root.appendChild(grid);
  const lift = rate.lift;
  const out = m.published_addresses || 0;
  root.appendChild(el("p", {}, lift ? `Stolen addresses get mail ${lift}× as often as ones never published.` :
    rate.published > 0 ? "Stolen addresses are getting mail and the secret ones are not." :
    out ? "No spam yet. With " + fmt.format(out) + " stolen addresses out there, that tells us these thieves aren't mailing the lists right away. Spam could take weeks, or never come." :
    "No customer list has been stolen yet, so there is nothing to compare."));
  root.appendChild(el("p", { class: "note" }, fmt.format((m.by_kind || {}).marker || 0) + " emails reached addresses unique to one download. " +
    fmt.format((m.by_kind || {}).other_ours || 0) + " went to made-up addresses on our domains (guessing spam)."));
}

// --- Settings file: two views of the same lines ---------------------------------------
function envViewer() {
  const box = document.getElementById("env"), btns = [...document.querySelectorAll("#bait .switch button")];
  for (const b of btns) b.addEventListener("click", () => {
    box.dataset.view = b.dataset.view;
    for (const o of btns) o.setAttribute("aria-pressed", String(o === b));
  });
}

// --- Downloads ----------------------------------------------------------------------
// A cell that starts like a formula gets a quote mark first, so a spreadsheet shows it as text.
function csvCell(v) {
  let c = v === null || v === undefined ? "" : String(v);
  if (typeof v !== "number" && /^[\s]*[=+\-@\t\r]/.test(c)) c = "'" + c;
  return /[",\n\r]/.test(c) ? '"' + c.replace(/"/g, '""') + '"' : c;
}
function toCsv(s) {
  const rows = [["section", "item", "count", "different_ips"]], x = s.ssh || {};
  const add = (section, list, name, n) => { for (const r of list || []) rows.push([section, name(r), n ? n(r) : r.n, r.ips]); };
  rows.push(["about", "generated_at " + s.generated_at, "", ""]);
  if (s.demo) rows.push(["about", "SIMULATED demo data, not real results", "", ""]);
  for (const [k, v] of Object.entries(s.totals)) rows.push(["totals", k, v, ""]);
  const label = r => r.label;
  add("requests_per_day", s.daily, r => r.d); add("requests_per_hour_last_7_days", s.hourly, r => r.t);
  add("countries", s.countries, r => r.name); add("networks", s.networks, r => "AS" + r.asn + " " + r.org);
  add("what_visitors_were_after", s.wanted, label); add("attack_methods", s.techniques, r => r.id + " " + r.name);
  add("top_paths", s.top_paths, label); add("top_usernames", s.top_usernames, label); add("top_passwords", s.top_passwords, label);
  add("amazon_key_goals", (s.intent || {}).aws_key, label, r => r.uses); add("stolen_data_used_by_country", (s.trackers || {}).by_country, label);
  add("groups_acting_alike", s.campaigns, label, r => r.ips);
  for (const k of ["top_commands", "top_usernames", "top_passwords", "download_hosts", "clients"]) add("ssh_" + k, x[k], label);
  if (s.reports) add("reported_to_abuseipdb", [{ label: "IPs reported", n: s.reports.ips }, { label: "New to AbuseIPDB", n: s.reports.new_ips }], label);
  add("connection_types", (s.reputation || {}).usage_types, label);
  return rows.map(r => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}
function downloads(s) {
  const json = document.getElementById("get-json");
  if (s.demo) { json.href = "demo-stats.json"; json.setAttribute("download", "honeytrail-demo-stats.json"); }
  document.getElementById("get-csv").addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob(["\ufeff" + toCsv(s)], { type: "text/csv;charset=utf-8" }));
    const a = el("a", { href: url, download: (s.demo ? "honeytrail-demo-" : "honeytrail-") + s.generated_at.slice(0, 10) + ".csv" });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  });
}

// --- Boot -----------------------------------------------------------------------
async function main() {
  explainTerms(); envViewer();
  let s;
  try {
    let res = await fetch("stats.json", { cache: "no-store" });
    if (!res.ok) { res = await fetch("demo-stats.json", { cache: "no-store" }); }
    s = await res.json();
  } catch (e) {
    document.getElementById("error-banner").hidden = false;
    document.getElementById("updated").textContent = "";
    for (const n of document.querySelectorAll(".skel")) n.remove();
    document.getElementById("learned-card").hidden = true;
    return;
  }
  if (s.demo) document.getElementById("demo-banner").hidden = false;
  const up = document.getElementById("updated");
  up.textContent = "Updated "; up.appendChild(agoNode(s.generated_at));
  if (!s.demo && Date.now() - Date.parse(s.generated_at) > 2 * 3600000) up.appendChild(el("span", { class: "late" }, "GitHub publishes this page, and sometimes runs hours late."));
  document.getElementById("m-path").textContent = s.method.min_ips_to_publish_path;
  document.getElementById("m-cred").textContent = s.method.min_ips_to_publish_credential;
  if (s.method.min_ips_to_publish_command) document.getElementById("m-cmd").textContent = s.method.min_ips_to_publish_command;
  strip(s); learned(s); kpis(s); hourly(s); trackers(s); mail(s); nets(s); lists(s); campaigns(s); ssh(s); replay(s); more(s); downloads(s);
  await map(s);
}
main();
