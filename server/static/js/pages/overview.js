// Overview: what is happening right now, in one sentence, then the live trace and context.
/* global Chart */
import { api, on, state, currentRun } from "../app.js";
import { $, esc, fmtBits, fmtBytes, fmtNum, fmtTime, fmtValue, throttle, detectorBadge, TYPE_NAMES } from "../util.js";
import { C, timeAxis, valueAxis, traceGradient } from "../charts.js";
import { createMap } from "../map.js";

let chart, map, secs, metric = "bytes", volumeLimit = 1e6, alertsCache = [], healthCache = [], ticker = [];

export async function mount(el) {
  secs = new Map();
  ticker = [];
  el.innerHTML = `
  <div class="page">
    <section class="headline is-idle" id="hl">
      <div><span class="tag" id="hl-tag">Waiting</span><h1 id="hl-text">Waiting for traffic</h1>
        <div class="detail" id="hl-detail"></div><div class="sub" id="hl-sub"></div></div>
      <a class="btn alarm" id="hl-go" href="#/flows" hidden>Inspect flows</a>
    </section>

    <div class="readouts" id="readouts"></div>

    <div class="grid g-overview-top">
      <section class="panel scope-panel">
        <div class="panel-head"><h2>Traffic</h2><span class="note">last 5 minutes</span>
          <div class="end"><span class="limit-key" id="limit-key"></span><div class="seg" role="group" aria-label="Measure">
            <button data-m="bytes" class="is-on">MB per second</button><button data-m="pkts">Packets per second</button></div></div></div>
        <div class="scope"><canvas id="scope" aria-label="Traffic over time"></canvas></div>
      </section>
      <section class="panel latest">
        <div class="panel-head"><h2>Latest alerts</h2><span class="note" id="alert-note"></span></div>
        <ul class="alist" id="alist"></ul>
        <a class="btn" id="all-alerts" href="#/alerts">View all alerts</a>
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
    $("#hl-tag").textContent = "No session";
    readouts(null);
    drawChart();
    $("#alist").innerHTML = `<li class="empty"><b>Nothing to show yet</b>Alerts appear here the moment a detector fires.</li>`;
    return;
  }
  const d = await api("/api/overview");
  if (!d.run) return;
  for (const s of d.seconds) secs.set(s.sec, s);
  trimSecs();
  alertsCache = d.recent_alerts;
  volumeLimit = d.volume_limit || volumeLimit;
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
// Every number here comes from the alert the detectors raised; this only puts it into words.
function sentence(a) {
  const d = a.details || {};
  const src = `<b>${esc(a.src)}</b>`;
  const peak = fmtValue(a.peak, a.unit), limit = fmtValue(a.limit, a.unit);
  switch (a.type) {
    case "connection_burst":
      if (d.distinct_ports >= 20 && d.distinct_hosts <= 2) return [`${src} is scanning ${esc((d.targets || [])[0] || "a host")}`,
        `Peak of ${peak} in ${d.window_s} s, over the limit of ${limit}`];
      return [`${src} is opening connections very fast`, `Peak of ${peak} in ${d.window_s} s, over the limit of ${limit}`];
    case "failed_connections":
      return [`${src} keeps failing to connect`, `Peak of ${peak} in ${d.window_s} s (refused or unanswered), over the limit of ${limit}`];
    case "high_volume":
      return [`${src} is sending very heavy traffic`, `Peak of ${peak}${d.top_destination ? ` to ${esc(d.top_destination)}` : ""}, over the ${limit} limit`];
    default:
      return [`${src} is far outside its normal behaviour`, `${esc(TYPE_NAMES[a.type] || a.title)}: peak ${peak}, learned limit ${limit}, z = ${esc(d.z ?? "?")}`];
  }
}

function headline(d) {
  const hl = $("#hl");
  const open = d.recent_alerts.filter((a) => a.active);
  const openCount = Math.max(d.alert_counts.open || 0, open.length);
  const run = d.run;
  const go = $("#hl-go");
  hl.classList.toggle("is-alarm", open.length > 0);
  hl.classList.toggle("is-idle", !d.online && open.length === 0);
  go.hidden = open.length === 0;
  if (open.length) {
    // rule alerts read most plainly, so they lead; then severity, then the newest
    const top = open.sort((a, b) => (b.detector === "rule") - (a.detector === "rule") || (b.severity === "high") - (a.severity === "high") || b.detected_ts - a.detected_ts)[0];
    const [title, detail] = sentence(top);
    $("#hl-tag").textContent = `${fmtNum(openCount)} alert${openCount > 1 ? "s" : ""} open`;
    $("#hl-text").innerHTML = title;
    $("#hl-detail").innerHTML = detail;
    go.href = `#/flows?q=${encodeURIComponent(top.src)}`;
  } else {
    const hosts = d.talkers.length;
    $("#hl-tag").textContent = d.online ? "No open alerts" : "Session finished";
    $("#hl-text").textContent = d.online ? "All quiet on the network" : `${fmtNum(d.alert_counts.total || 0)} alerts raised, none open`;
    $("#hl-detail").textContent = d.online ? `${fmtNum(hosts)}${hosts >= 8 ? "+" : ""} hosts talking.` : "";
  }
  const dur = run.last_ts && run.first_ts ? Math.round(run.last_ts - run.first_ts) : 0;
  $("#hl-sub").textContent = `${run.source || run.id}. ${fmtNum(run.packets)} packets and ${fmtBytes(run.bytes)} analysed over ${Math.floor(dur / 60)} min ${dur % 60} s` +
    (run.stat_learning ? ". The statistical detector is still learning normal traffic." : ".");
}

// ---------------- trace ----------------
// a second is "over the limit" when any single computer sent more than the volume limit in it
const isOver = (s) => (s.top || []).some((h) => h.bytes > volumeLimit);

function buildChart() {
  const ctx = $("#scope").getContext("2d");
  const hot = (c) => {
    const data = c.chart.data.datasets[c.datasetIndex].data;
    return metric === "bytes" && (data[c.p0DataIndex]?.over || data[c.p1DataIndex]?.over);
  };
  chart = new Chart(ctx, {
    type: "line",
    data: { datasets: [{ data: [], borderColor: C.navy, borderWidth: 2, pointRadius: 0, tension: 0, fill: true,
      backgroundColor: (c) => (c.chart.chartArea ? traceGradient(c.chart.ctx, c.chart.chartArea) : "transparent"),
      segment: {
        borderColor: (c) => (hot(c) ? C.red : undefined),
        backgroundColor: (c) => (hot(c) ? "rgba(179,22,63,0.28)" : undefined),
      } }] },
    options: {
      parsing: false, normalized: true, interaction: { mode: "nearest", axis: "x", intersect: false },
      animation: { duration: 900, easing: "easeOutQuart" },
      animations: { colors: false, x: false },   // the trace rises into place; points never slide sideways
      scales: { x: timeAxis(), y: valueAxis((v) => (metric === "bytes" ? `${+(v / 1e6).toFixed(2)} MB/s` : fmtNum(v))) },
      plugins: {
        tooltip: { callbacks: { title: (it) => fmtTime(it[0].parsed.x), label: (it) => (metric === "bytes" ? `${fmtBytes(it.parsed.y)}/s` : `${fmtNum(it.parsed.y)} packets/s`) } },
        markers: { items: [] },
        limit: { y: null, label: "", color: C.amber },
      },
    },
  });
}

let firstDraw = true;
function drawChart() {
  if (!chart) return;
  const bytes = metric === "bytes";
  const pts = [...secs.values()].sort((a, b) => a.sec - b.sec).map((s) => ({ x: s.sec, y: bytes ? s.bytes : s.pkts, over: isOver(s) }));
  chart.data.datasets[0].data = pts;
  const lo = pts.length ? pts[0].x : 0;
  chart.options.plugins.markers.items = alertsCache.filter((a) => a.detected_ts >= lo).map((a) => ({
    x: a.detected_ts, color: a.severity === "high" ? C.red : C.amber, label: a.detector === "rule" ? TYPE_NAMES[a.type] || a.title : "",
  }));
  const text = `${fmtBytes(volumeLimit, 0)}/s limit per computer`;
  chart.options.plugins.limit.y = bytes ? volumeLimit : null;
  chart.options.plugins.limit.label = text;
  chart.options.scales.y.suggestedMax = bytes ? volumeLimit * 1.4 : undefined;
  $("#limit-key").textContent = bytes ? `Dashed line: ${text}` : "";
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
  const total = ctx.alert_counts.total || 0;
  const mbit = last ? fmtBits(last.bytes * 8).split(" ") : ["–", ""];
  box.innerHTML = `
    <div class="readout"><div class="v">${last ? fmtNum(last.pkts) : "–"}<small>pkt/s</small></div><div class="k">${finished ? "Average packets" : "Packets"}</div></div>
    <div class="readout"><div class="v">${esc(mbit[0])}<small>${esc(mbit[1] || "")}</small></div><div class="k">${finished ? "Average throughput" : "Throughput"}</div></div>
    <div class="readout"><div class="v">${fmtNum(activeFlows ?? 0)}</div><div class="k">Active flows</div></div>
    <div class="readout is-failed"><div class="v">${fmtNum(ctx.flows.failed || 0)}</div><div class="k">Failed connections</div></div>
    <div class="readout${total ? " is-alarm" : ""}">${open
      ? `<div class="v">${fmtNum(open)}<small>of ${fmtNum(total)}</small></div><div class="k">Open alerts</div>`
      : `<div class="v">${fmtNum(total)}</div><div class="k">Alerts raised</div>`}</div>`;
}

let riskByHost = new Map();
function renderAlerts(d) {
  const list = d.recent_alerts.slice(0, 5);
  riskByHost = new Map(d.risk.map((r) => [r.host, r.score]));
  const total = d.alert_counts.total || 0;
  $("#alert-note").textContent = total ? `${d.alert_counts.rule || 0} rule, ${d.alert_counts.stat || 0} statistical` : "";
  $("#all-alerts").textContent = total > 1 ? `View all ${fmtNum(total)} alerts` : "View all alerts";
  $("#alist").innerHTML = list.length ? list.map((a) => `
    <li><a href="#/why/${esc(a.id)}">
      <span class="t">${esc(TYPE_NAMES[a.type] || a.title)} ${detectorBadge(a.detector)}</span>
      <span class="s">${esc(a.src)} · peak ${esc(fmtValue(a.peak, a.unit))}, limit ${esc(fmtValue(a.limit, a.unit))}</span>
      <span class="when">${riskByHost.has(a.src) ? `<b>Risk ${riskByHost.get(a.src).toFixed(0)}</b>` : ""}${a.active ? '<span class="on">active</span>' : `at ${fmtTime(a.detected_ts)}`}</span></a></li>`).join("")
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
