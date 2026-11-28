// Overview: what is happening right now, in one sentence, then the live trace and context.
/* global Chart */
import { api, on, state, currentRun } from "../app.js";
import { $, esc, fmtBits, fmtBytes, fmtNum, fmtTime, fmtValue, throttle, sevDot, detectorBadge, TYPE_NAMES } from "../util.js";
import { C, timeAxis, valueAxis, traceGradient } from "../charts.js";
import { createMap } from "../map.js";

let chart, map, secs, metric = "bits", alertsCache = [], healthCache = [], ticker = [];

export async function mount(el) {
  secs = new Map();
  ticker = [];
  el.innerHTML = `
  <div class="page">
    <div class="headline is-idle" id="hl"><span class="signal"></span>
      <div><h1 id="hl-text">Waiting for traffic</h1><div class="sub" id="hl-sub"></div></div></div>

    <div class="grid g-overview-top">
      <section class="panel">
        <div class="panel-head"><h2>Traffic</h2><span class="note">last 5 minutes, alerts marked where they fired</span>
          <div class="end"><div class="seg" role="group" aria-label="Measure">
            <button data-m="bits" class="is-on">Throughput</button><button data-m="pkts">Packets per second</button></div></div></div>
        <div class="scope"><canvas id="scope" aria-label="Traffic over time"></canvas></div>
        <div class="readouts" id="readouts"></div>
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Alerts</h2><span class="note" id="alert-note"></span>
          <div class="end"><a href="#/alerts">See all</a></div></div>
        <ul class="alist" id="alist"></ul>
      </section>
    </div>

    <div class="grid g-4">
      <section class="panel"><div class="panel-head"><h2>Protocols</h2><span class="note">share of bytes</span></div><div class="bars" id="mix"></div></section>
      <section class="panel"><div class="panel-head"><h2>Top talkers</h2><span class="note">bytes sent</span></div><div class="bars" id="talkers"></div></section>
      <section class="panel"><div class="panel-head"><h2>Risk by host</h2><span class="note">fades over 2 minutes</span></div><div class="bars" id="risk"></div></section>
      <section class="panel health" id="health"><div class="panel-head"><h2>Network health</h2><span class="note">during large transfers</span></div><div id="health-body"></div></section>
    </div>

    <div class="grid g-2">
      <section class="panel"><div class="panel-head"><h2>Who talks to whom</h2><span class="note">click a host to see its flows; Ctrl + scroll to zoom</span></div><div class="map" id="map"></div></section>
      <section class="panel"><div class="panel-head"><h2>Live packets</h2><span class="note">most recent first</span></div>
        <div class="ticker"><table><tbody id="ticker"></tbody></table></div></section>
    </div>
  </div>`;

  el.querySelectorAll(".seg button").forEach((b) => b.addEventListener("click", () => {
    metric = b.dataset.m;
    el.querySelectorAll(".seg button").forEach((x) => x.classList.toggle("is-on", x === b));
    drawChart();
  }));

  map = createMap($("#map"));
  buildChart();
  await refresh();

  const later = throttle(refresh, 1800);
  on("batch", (b) => {
    for (const s of b.seconds) secs.set(s.sec, s);
    trimSecs();
    drawChart();
    readouts(b.stats);
    if (b.health && b.health.length) { healthCache = healthCache.concat(b.health).slice(-60); renderHealth(); }
    if (b.ticker && b.ticker.length) pushTicker(b.ticker);
    later();
  });
}

export function unmount() {
  if (chart) chart.destroy();
  if (map) map.destroy();
  chart = map = null;
}

async function refresh() {
  if (!state.runId) {
    $("#hl-text").textContent = "No sessions yet";
    $("#hl-sub").textContent = "Use Start a session to replay a recording or capture live traffic.";
    readouts(null);
    $("#alist").innerHTML = `<li class="empty"><b>Nothing to show yet</b>Alerts appear here the moment a detector fires.</li>`;
    return;
  }
  const d = await api("/api/overview");
  if (!d.run) return;
  for (const s of d.seconds) secs.set(s.sec, s);
  trimSecs();
  alertsCache = d.recent_alerts;
  healthCache = d.health;
  headline(d);
  drawChart();
  readouts(null, d);
  renderAlerts(d);
  bars("#mix", Object.entries(d.protocol_mix).sort((a, b) => b[1] - a[1]).slice(0, 7), fmtBytes, true);
  const attackers = new Set(d.risk.filter((r) => r.score >= 20).map((r) => r.host));
  bars("#talkers", d.talkers.map((t) => [t.host, t.bytes_out || 0]), fmtBytes, false, attackers);
  renderRisk(d.risk);
  renderHealth();
  api("/api/graph").then((g) => map && map.update(g, (n) => (location.hash = `#/flows?q=${encodeURIComponent(n.id)}`)));
}

function trimSecs() {
  const keys = [...secs.keys()].sort((a, b) => a - b);
  while (keys.length > 300) secs.delete(keys.shift());
}

// ---------------- the live sentence ----------------
function sentence(a) {
  const d = a.details || {};
  const src = `<b>${esc(a.src)}</b>`;
  switch (a.type) {
    case "connection_burst":
      if (d.distinct_ports >= 20 && d.distinct_hosts <= 2) return `${src} is scanning ${esc((d.targets || [])[0] || "a host")}: ${fmtNum(a.observed)} ports probed in ${d.window_s} s`;
      return `${src} is opening connections very fast: ${fmtNum(a.observed)} in ${d.window_s} s`;
    case "failed_connections":
      return `${src} keeps failing to connect: ${fmtNum(a.observed)} refused or unanswered attempts in ${d.window_s} s`;
    case "high_volume":
      return `${src} is sending ${fmtBytes(a.observed)}/s to ${esc(d.top_destination || "one host")}`;
    default:
      return `${src} is far outside its normal behaviour: ${esc(TYPE_NAMES[a.type] || a.title).toLowerCase()}, z = ${d.z ?? "?"}`;
  }
}

function headline(d) {
  const hl = $("#hl");
  const open = d.recent_alerts.filter((a) => a.active);
  const run = d.run;
  hl.classList.toggle("is-alarm", open.length > 0);
  hl.classList.toggle("is-idle", !d.online && open.length === 0);
  if (open.length) {
    // rule alerts read most plainly, so they lead; then severity, then the newest
    const top = open.sort((a, b) => (b.detector === "rule") - (a.detector === "rule") || (b.severity === "high") - (a.severity === "high") || b.detected_ts - a.detected_ts)[0];
    $("#hl-text").innerHTML = sentence(top) + (open.length > 1 ? `<span class="muted">, and ${open.length - 1} more open</span>` : "");
  } else {
    const hosts = d.talkers.length;
    $("#hl-text").innerHTML = d.online
      ? `All quiet. ${fmtNum(hosts)}${hosts >= 8 ? "+" : ""} hosts talking, no open alerts.`
      : `Session finished. ${fmtNum(d.alert_counts.total || 0)} alerts raised, none open.`;
  }
  const dur = run.last_ts && run.first_ts ? Math.round(run.last_ts - run.first_ts) : 0;
  $("#hl-sub").textContent = `${run.source || run.id}. ${fmtNum(run.packets)} packets and ${fmtBytes(run.bytes)} analysed over ${Math.floor(dur / 60)} min ${dur % 60} s` +
    (run.stat_learning ? ". The statistical detector is still learning normal traffic." : ".");
}

// ---------------- trace ----------------
function buildChart() {
  const ctx = $("#scope").getContext("2d");
  chart = new Chart(ctx, {
    type: "line",
    data: { datasets: [{ data: [], borderColor: C.cyan, borderWidth: 1.6, pointRadius: 0, tension: 0.25, fill: true, glow: true,
      backgroundColor: (c) => (c.chart.chartArea ? traceGradient(c.chart.ctx, c.chart.chartArea) : "transparent") }] },
    options: {
      parsing: false, normalized: true, interaction: { mode: "nearest", axis: "x", intersect: false },
      animation: { duration: 900, easing: "easeOutQuart" },
      animations: { colors: false, x: false },   // the trace rises into place; points never slide sideways
      scales: { x: timeAxis(), y: valueAxis((v) => (metric === "bits" ? fmtBits(v) : fmtNum(v))) },
      plugins: {
        tooltip: { callbacks: { title: (it) => fmtTime(it[0].parsed.x), label: (it) => (metric === "bits" ? fmtBits(it.parsed.y) : `${fmtNum(it.parsed.y)} packets/s`) } },
        markers: { items: [] },
      },
    },
  });
}

let firstDraw = true;
function drawChart() {
  if (!chart) return;
  const pts = [...secs.values()].sort((a, b) => a.sec - b.sec).map((s) => ({ x: s.sec, y: metric === "bits" ? s.bytes * 8 : s.pkts }));
  chart.data.datasets[0].data = pts;
  const lo = pts.length ? pts[0].x : 0;
  chart.options.plugins.markers.items = alertsCache.filter((a) => a.detected_ts >= lo).map((a) => ({
    x: a.detected_ts, color: a.severity === "high" ? C.red : C.amber, label: `${TYPE_NAMES[a.type] || a.title}`,
  }));
  chart.update(firstDraw ? undefined : "none");   // the trace draws in once, then updates without motion
  if (pts.length) firstDraw = false;
}

function readouts(stats, d) {
  const box = $("#readouts");
  if (!box) return;
  const sorted = [...secs.values()].sort((a, b) => a.sec - b.sec);
  let last = sorted.length > 1 ? sorted[sorted.length - 2] : sorted[0];  // last COMPLETE second
  const finished = d ? !d.online : readouts.finished;
  if (d) readouts.finished = finished;
  if (finished && sorted.length) {
    // session over: show the average over the recording instead of the final quiet second
    const busy = sorted.filter((x) => x.pkts > 0);
    const n = busy.length || 1;
    last = { pkts: busy.reduce((a, x) => a + x.pkts, 0) / n, bytes: busy.reduce((a, x) => a + x.bytes, 0) / n };
  }
  const run = currentRun() || {};
  if (d) readouts.ctx = d;
  const ctx = readouts.ctx || { flows: {}, alert_counts: {} };
  const activeFlows = stats ? stats.active_flows : run.active_flows;
  const open = ctx.alert_counts.open || 0;
  box.innerHTML = `
    <div class="readout"><div class="v num">${last ? fmtNum(last.pkts) : "–"}<small>pkt/s</small></div><div class="k">${finished ? "Average packets" : "Packets"}</div></div>
    <div class="readout"><div class="v num">${last ? fmtBits(last.bytes * 8).replace(/ (\S+)$/, "<small>$1</small>") : "–"}</div><div class="k">${finished ? "Average throughput" : "Throughput"}</div></div>
    <div class="readout"><div class="v num">${fmtNum(activeFlows ?? 0)}</div><div class="k">Active flows</div></div>
    <div class="readout"><div class="v num">${fmtNum(ctx.flows.failed || 0)}</div><div class="k">Failed connections</div></div>
    <div class="readout ${open ? "is-alarm" : ""}"><div class="v num">${fmtNum(open)}<small>of ${fmtNum(ctx.alert_counts.total || 0)}</small></div><div class="k">Open alerts</div></div>`;
}

function renderAlerts(d) {
  const list = d.recent_alerts;
  $("#alert-note").textContent = d.alert_counts.total ? `${d.alert_counts.rule || 0} rule, ${d.alert_counts.stat || 0} statistical` : "";
  $("#alist").innerHTML = list.length ? list.map((a) => `
    <li><a href="#/why/${esc(a.id)}">${sevDot(a.severity, a.active)}
      <span class="t">${esc(TYPE_NAMES[a.type] || a.title)} <span class="muted" style="font-weight:400">from ${esc(a.src)}</span></span>
      <span class="when">${a.active ? "active" : fmtTime(a.detected_ts)}</span>
      <span class="s">${detectorBadge(a.detector)} ${esc(fmtValue(a.peak, a.unit))} at peak, limit ${esc(fmtValue(a.limit, a.unit))}</span></a></li>`).join("")
    : `<li class="empty"><b>No alerts</b>Every alert will appear here with the reason it fired and the packets that prove it.</li>`;
}

function bars(sel, rows, fmt, share = false, hot = new Set()) {
  const box = $(sel);
  if (!box) return;
  if (!rows.length) { box.innerHTML = `<div class="empty">No traffic yet.</div>`; return; }
  const total = rows.reduce((s, r) => s + r[1], 0) || 1;
  const max = Math.max(...rows.map((r) => r[1])) || 1;
  box.innerHTML = rows.map(([k, v]) => `
    <div class="bar${hot.has(k) ? " is-attacker" : ""}"><span class="lab" title="${esc(k)}">${esc(k)}</span>
      <span class="track"><span class="fill" style="width:${(100 * v) / max}%"></span></span>
      <span class="val">${share ? `${((100 * v) / total).toFixed(v / total < 0.01 ? 1 : 0)}%` : fmt(v)}</span></div>`).join("");
}

function renderRisk(rows) {
  const box = $("#risk");
  if (!rows.length) { box.innerHTML = `<div class="empty"><b>No risky hosts</b>Each alert adds points to its source; points fade with a 2-minute half-life.</div>`; return; }
  box.innerHTML = rows.map((r) => `
    <div class="bar is-risk${r.score >= 60 ? " hot" : ""}"><span class="lab">${esc(r.host)}</span>
      <span class="track"><span class="fill" style="width:${r.score}%"></span></span><span class="val">${r.score.toFixed(0)} / 100</span></div>`).join("");
}

const HCLASS = { Healthy: "ok", "Bandwidth limit": "warn", "High delay": "warn", "Random loss": "warn", Congestion: "bad", Unclear: "unk" };
function renderHealth() {
  const box = $("#health-body");
  if (!box) return;
  const h = healthCache[healthCache.length - 1];
  if (!h) { box.innerHTML = `<div class="empty"><b>No measurement yet</b>Health is judged every 5 seconds while a large transfer is running.</div>`; return; }
  const hc = { low: h.goodput_mbps < 8, delay: h.rtt_ms > 60, jit: h.jitter_ms > 15, loss: h.loss > 0.02 };
  const measured = h.measured != null;
  box.innerHTML = `
    <div class="verdict ${HCLASS[h.diagnosis]}">${esc(h.diagnosis)}</div>
    <div class="reason">${esc(h.reason)}</div>
    ${measured ? `<div class="measures">
      <div class="measure${hc.low ? " flag" : ""}"><div class="v">${h.goodput_mbps.toFixed(1)}</div><div class="k">goodput, Mbit/s</div></div>
      <div class="measure${hc.delay ? " flag" : ""}"><div class="v">${h.rtt_ms.toFixed(1)}</div><div class="k">RTT, ms</div></div>
      <div class="measure${hc.jit ? " flag" : ""}"><div class="v">${h.jitter_ms.toFixed(1)}</div><div class="k">jitter, ms</div></div>
      <div class="measure${hc.loss ? " flag" : ""}"><div class="v">${(h.loss * 100).toFixed(1)}</div><div class="k">loss, %</div></div></div>` : ""}
    <div class="health-strip" title="Last ${healthCache.length} health windows (5 s each), oldest on the left">
      ${healthCache.slice(-30).map((x) => `<i class="${HCLASS[x.diagnosis] === "unk" ? "" : HCLASS[x.diagnosis]}" title="${fmtTime(x.start)} ${esc(x.diagnosis)}"></i>`).join("")}</div>`;
}

function pushTicker(rows) {
  ticker = rows.slice().reverse().concat(ticker).slice(0, 18);
  const fresh = new Set(rows.map((r) => r.id));
  $("#ticker").innerHTML = ticker.map((p) => `
    <tr class="${fresh.has(p.id) ? "fresh" : ""}"><td class="muted">${fmtTime(p.ts, true)}</td>
      <td><span class="ep">${esc(p.src)}<span class="port">${p.sport ? ":" + p.sport : ""}</span></span><span class="arrow">to</span><span class="ep">${esc(p.dst)}<span class="port">${p.dport ? ":" + p.dport : ""}</span></span></td>
      <td><span class="app app-${esc(p.app)}">${esc(p.app)}</span></td><td class="mono">${esc(p.flags || "")}</td>
      <td class="info mono" title="${esc(p.info)}">${esc(p.info)}</td></tr>`).join("");
}
