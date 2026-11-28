// Why this alert? The case file: the reason in plain words, the measurement crossing the limit,
// what really happened (ground truth, when known), and the packets that prove it.
/* global Chart */
import { api, on } from "../app.js";
import { $, $$, esc, fmtBytes, fmtDur, fmtTime, fmtValue, fmtNum, throttle, sevDot, detectorBadge, TYPE_NAMES, ATTACK_NAMES } from "../util.js";
import { C, timeAxis, valueAxis } from "../charts.js";

let chart, alert, order = [];

export async function mount(el, route) {
  el.innerHTML = `<div class="page"><div class="loading">Loading the alert</div></div>`;
  order = await api("/api/alerts");
  let id = route.arg;
  if (!id) {
    if (!order.length) {
      el.innerHTML = `<div class="page"><div><h1 class="title">Why this alert?</h1></div><div class="panel empty"><b>No alerts in this session</b>
        When a detector fires, this page explains the reason, shows the measurement crossing its limit and lists the packets that prove it.
        Replay the demo recording from Start a session to try it.</div></div>`;
      return;
    }
    id = order[0].id;
  }
  await load(el, id, !route.arg);
  on("batch", throttle((b) => { if (alert && b.alerts.some((a) => a.id === alert.id)) load(el, alert.id, false, true); }, 2000));
}

export function unmount() { if (chart) chart.destroy(); chart = null; }

async function load(el, id, implicit, live = false) {
  const a = await api(`/api/alerts/${encodeURIComponent(id)}`, { noRun: true });
  alert = a;
  if (live && chart) { refreshLive(a); return; }
  const idx = order.findIndex((x) => x.id === a.id);
  const prev = idx > 0 ? order[idx - 1] : null;      // newer
  const next = idx >= 0 && idx < order.length - 1 ? order[idx + 1] : null;
  const isStat = a.detector === "statistical";
  const delay = a.detected_ts - a.first_ts;
  const target = targetOf(a);

  el.innerHTML = `
  <div class="page">
    ${implicit ? `<p class="muted" style="margin:0">Showing the most recent alert. Pick any other from <a href="#/alerts">Alerts</a>.</p>` : ""}
    <section class="panel">
      <div class="case-head">
        <div>
          <div class="what">${sevDot(a.severity, a.active)} <span style="font-weight:600">${esc(TYPE_NAMES[a.type] || a.title)}</span> ${detectorBadge(a.detector)}
            <span class="${a.active ? "" : "muted"}" style="color:${a.active ? "var(--red)" : ""}">${a.active ? "still active" : "cleared"}</span></div>
          <div class="who"><span class="src">${esc(a.src)}</span>${target ? `<span class="muted" style="font-weight:400;font-size:0.6em"> toward ${esc(target)}</span>` : ""}</div>
        </div>
        <div class="toolbar" style="justify-content:flex-end">
          ${prev ? `<a class="btn ghost" href="#/why/${esc(prev.id)}" title="Newer alert">Newer</a>` : ""}
          ${next ? `<a class="btn ghost" href="#/why/${esc(next.id)}" title="Older alert">Older</a>` : ""}
          <a class="btn" href="/api/alerts/${esc(a.id)}/pcap" download><svg viewBox="0 0 24 24"><path d="M12 4v11M7 10l5 5 5-5M5 20h14"/></svg>Download evidence (.pcap)</a>
        </div>
      </div>
      <div class="because${isStat ? " stat" : ""}" id="because">${esc(a.explanation)}</div>
      <div class="timeline-facts" id="facts">${facts(a, delay)}</div>
    </section>

    <div class="grid g-why">
      <section class="panel">
        <div class="panel-head"><h2>${isStat ? "Value against its learned normal" : "Measurement against the limit"}</h2>
          <span class="note">${esc(metricName(a))}. Ticks along the bottom are the evidence packets.</span></div>
        <div class="trace"><canvas id="trace"></canvas></div>
      </section>
      <div class="side-stack">
        ${truthCard(a)}
        <section class="panel flat"><div class="panel-head"><h2>Second opinion</h2></div>${corroboration(a)}</section>
        <section class="panel flat"><div class="panel-head"><h2>Network health at the time</h2></div>${healthCard(a)}</section>
        <section class="panel flat"><div class="panel-head"><h2>Your verdict</h2><span class="note">feeds the false alarm tracker</span></div>
          <div class="toolbar" id="verdict">
            <button class="btn${a.feedback?.verdict === "confirmed" ? " primary" : ""}" data-v="confirmed">Confirm the alert</button>
            <button class="btn${a.feedback?.verdict === "false_alarm" ? " danger" : ""}" data-v="false_alarm">Mark as false alarm</button>
          </div></section>
      </div>
    </div>

    <section class="panel">
      <div class="panel-head"><h2>Evidence</h2><span class="note">${fmtNum(a.evidence.length)} packets kept as proof. Click one to decode it byte by byte.</span></div>
      <div class="table-wrap" style="max-height:520px"><table class="data"><thead><tr>
        <th>#</th><th>Time</th><th>From</th><th></th><th>To</th><th>Flags</th><th class="r">Length</th><th>Summary</th></tr></thead>
        <tbody id="ev"></tbody></table></div>
    </section>
  </div>`;

  renderEvidence(a);
  buildTrace(a);
  $$("#verdict button").forEach((b) => b.addEventListener("click", async () => {
    const v = a.feedback?.verdict === b.dataset.v ? null : b.dataset.v;
    await api(`/api/alerts/${encodeURIComponent(a.id)}/feedback`, { body: { verdict: v }, noRun: true });
    a.feedback = v ? { verdict: v } : null;
    $$("#verdict button").forEach((x) => {
      x.classList.toggle("primary", a.feedback?.verdict === "confirmed" && x.dataset.v === "confirmed");
      x.classList.toggle("danger", a.feedback?.verdict === "false_alarm" && x.dataset.v === "false_alarm");
    });
  }));
}

// where the behaviour was aimed: one host:port if it dominates, otherwise just the host
function targetOf(a) {
  const d = a.details || {};
  if (d.top_targets?.length) {
    const [t, n] = d.top_targets[0];
    return n >= 0.5 * (a.peak || a.observed || 1) ? t : t.split(":")[0];
  }
  if (d.targets?.length === 1) return d.targets[0];
  return d.top_destination || null;
}

function metricName(a) {
  return {
    connection_burst: `Connection attempts in the last ${a.details?.window_s ?? 10} s`,
    failed_connections: `Failed connections in the last ${a.details?.window_s ?? 60} s`,
    high_volume: "Bytes sent per second",
    stat_attempts: "Connection attempts in the last 5 s",
    stat_failures: "Failed connections in the last 5 s",
    stat_bytes: "Bytes sent in the last 5 s",
  }[a.type] || "Measured value";
}

function facts(a, delay) {
  return `
    <div><div class="k">First suspicious packet</div><div class="v">${fmtTime(a.first_ts, true)}</div></div>
    <div><div class="k">Alert fired</div><div class="v">${fmtTime(a.detected_ts)} <span class="muted" style="font-size:13px">${fmtDur(delay)} later</span></div></div>
    <div><div class="k">Peak</div><div class="v" style="color:var(--red)">${esc(fmtValue(a.peak, a.unit))}</div></div>
    <div><div class="k">${a.active ? "Status" : "Cleared"}</div><div class="v">${a.active ? '<span style="color:var(--red)">still active</span>' : `${fmtTime(a.cleared_ts)} <span class="muted" style="font-size:13px">after ${fmtDur(a.cleared_ts - a.detected_ts)}</span>`}</div></div>`;
}

function truthCard(a) {
  if (!a.ground_truth) return "";
  const t = a.ground_truth[0];
  if (!t) {
    return `<div class="truth miss"><div><b style="color:var(--amber)">No attack was running from this host.</b><br>
      This session is a labelled recording and nothing malicious came from ${esc(a.src)} at this time, so this alert counts as a false positive.</div></div>`;
  }
  return `<div class="truth"><div><b>Lab ground truth: a real attack.</b><br>
    ${esc(ATTACK_NAMES[t.type] || t.type)}${t.level ? ` (${esc(t.level)} intensity)` : ""} from ${esc(t.src)} to ${esc(t.target || "?")}, ${fmtTime(t.start)} to ${fmtTime(t.end)}.
    The alert fired ${fmtDur(a.detected_ts - t.start)} after the attack's first packet.</div></div>`;
}

function corroboration(a) {
  const other = a.detector === "rule" ? "statistical" : "rule-based";
  if (!a.corroborated_by.length) return `<p class="muted" style="margin:0;font-size:13.5px">The ${other} detector did not flag ${esc(a.src)} during this alert.</p>`;
  return `<p style="margin:0 0 8px;font-size:13.5px">The ${other} detector also flagged ${esc(a.src)}:</p>
    <ul class="alist">${a.corroborated_by.map((o) => `<li><a href="#/why/${esc(o.id)}" style="grid-template-columns:1fr auto"><span class="t">${esc(TYPE_NAMES[o.type] || o.type)}</span><span class="when">${fmtTime(o.detected_ts)}</span></a></li>`).join("")}</ul>`;
}

function healthCard(a) {
  const hs = a.health_context.filter((h) => h.measured);
  if (!hs.length) return `<p class="muted" style="margin:0;font-size:13.5px">No large transfer was running, so health could not be measured around this alert.</p>`;
  const h = hs.reduce((best, x) => (Math.abs(x.start - a.detected_ts) < Math.abs(best.start - a.detected_ts) ? x : best));
  return `<p style="margin:0 0 4px"><b>${esc(h.diagnosis)}</b> at ${fmtTime(h.start)}</p><p class="muted" style="margin:0 0 6px;font-size:13px">${esc(h.reason)}</p>
    <p class="muted" style="margin:0;font-size:12.5px">Shown for context only: it does not prove this alert caused it.</p>`;
}

// ---------------- the trace ----------------
function seriesPoints(a) {
  return (a.series || []).map(([sec, v]) => ({ x: sec + 1, y: v }));
}

function buildTrace(a) {
  const pts = seriesPoints(a);
  const ev = a.evidence.map((p) => ({ x: p.ts, y: 0, id: p.id, p }));
  const limit = a.limit;
  const fmt = (v) => fmtValue(v, a.unit);
  const markers = [{ x: a.detected_ts, color: C.red, label: "alert fired", dash: [] }];
  if (a.cleared_ts) markers.push({ x: a.cleared_ts, color: C.green, label: "cleared" });
  if (a.ground_truth?.[0]) {
    markers.push({ x: a.ground_truth[0].start, color: C.ink, label: "attack started" });
  }
  chart = new Chart($("#trace").getContext("2d"), {
    data: {
      datasets: [
        { type: "line", label: metricName(a), data: pts, borderColor: C.cyan, borderWidth: 2, pointRadius: 0, stepped: a.type === "high_volume" ? false : "before",
          glow: true, fill: { target: { value: limit }, above: "rgba(255,77,94,0.22)", below: "rgba(63,224,240,0.05)" } },
        { type: "scatter", label: "evidence", data: ev, pointStyle: "line", rotation: 90, radius: 6, hoverRadius: 10,
          borderColor: ev.length > 60 ? "rgba(255,181,71,0.35)" : "rgba(255,181,71,0.85)", borderWidth: 1, hoverBorderColor: C.amber, hoverBorderWidth: 2 },
      ],
    },
    options: {
      parsing: false,
      interaction: { mode: "nearest", intersect: false },
      scales: {
        x: timeAxis({ min: Math.min(pts[0]?.x ?? a.first_ts, a.first_ts) - 5, max: Math.max(pts.at(-1)?.x ?? a.last_ts, a.cleared_ts ?? a.last_ts) + 5 }),
        y: valueAxis(fmt, { suggestedMax: Math.max(limit * 1.3, a.peak * 1.08) }),
      },
      plugins: {
        limit: { y: limit, label: `limit ${fmt(limit)}`, color: C.amber },
        markers: { items: markers },
        tooltip: {
          callbacks: {
            title: (it) => fmtTime(it[0].parsed.x, true),
            label: (it) => (it.dataset.type === "scatter" || it.datasetIndex === 1
              ? `evidence #${it.raw.id}: ${it.raw.p.src} to ${it.raw.p.dst}:${it.raw.p.dport} [${it.raw.p.flags || it.raw.p.proto}]`
              : `${fmt(it.parsed.y)}`),
          },
        },
      },
      onHover: (_e, els) => {
        $$("#ev tr.hl").forEach((tr) => tr.classList.remove("hl"));
        const e = els.find((x) => x.datasetIndex === 1);
        if (e) {
          const id = ev[e.index].id;
          const tr = $(`#ev tr[data-id="${id}"]`);
          if (tr) { tr.classList.add("hl"); tr.scrollIntoView({ block: "nearest" }); }
        }
      },
    },
  });
}

function refreshLive(a) {
  $("#because").textContent = a.explanation;
  $("#facts").innerHTML = facts(a, a.detected_ts - a.first_ts);
  chart.data.datasets[0].data = seriesPoints(a);
  chart.data.datasets[1].data = a.evidence.map((p) => ({ x: p.ts, y: 0, id: p.id, p }));
  chart.options.scales.x.max = Math.max(chart.data.datasets[0].data.at(-1)?.x ?? 0, a.last_ts) + 5;
  chart.options.scales.y.suggestedMax = Math.max(a.limit * 1.3, a.peak * 1.08);
  chart.update("none");
  renderEvidence(a);
}

// ---------------- evidence table + byte decoder ----------------
function renderEvidence(a) {
  const body = $("#ev");
  if (!body) return;
  if (!a.evidence.length) { body.innerHTML = `<tr><td colspan="8" class="empty">The evidence packets are no longer in the sensor's memory.</td></tr>`; return; }
  const t0 = a.evidence[0].ts;
  body.innerHTML = a.evidence.map((p, i) => `
    <tr data-id="${p.id}"><td class="muted">${i + 1}</td><td class="muted num">+${((p.ts - t0) * 1000).toFixed(1)} ms</td>
      <td><span class="ep">${esc(p.src)}<span class="port">${p.sport ? ":" + p.sport : ""}</span></span></td><td class="arrow">to</td>
      <td><span class="ep">${esc(p.dst)}<span class="port">${p.dport ? ":" + p.dport : ""}</span></span></td>
      <td class="mono" style="color:${(p.flags || "").includes("R") ? "#ff8f9a" : "inherit"}">${esc(p.flags || p.proto)}</td>
      <td class="r num">${fmtNum(p.length)}</td><td class="mono muted" style="max-width:420px;overflow:hidden;text-overflow:ellipsis">${esc(p.info)}</td></tr>`).join("");
  $$("#ev tr[data-id]").forEach((tr) => tr.addEventListener("click", () => {
    const next = tr.nextElementSibling;
    if (next && next.classList.contains("expand")) { next.remove(); return; }
    $$("#ev tr.expand").forEach((x) => x.remove());
    const p = a.evidence.find((x) => String(x.id) === tr.dataset.id);
    const ex = document.createElement("tr");
    ex.className = "expand";
    ex.innerHTML = `<td colspan="8">${decode(p)}</td>`;
    tr.after(ex);
  }));
}

function bytesOf(hex) {
  const b = new Uint8Array(hex.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16);
  return b;
}

function decode(p) {
  if (!p.raw_hex) return `<p class="muted">Raw bytes were not kept for this packet.</p>`;
  const b = bytesOf(p.raw_hex);
  const v = b[0] >> 4;
  let ipLen, proto, fields = [];
  const u16 = (o) => (b[o] << 8) | b[o + 1];
  const u32 = (o) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
  if (v === 4) {
    ipLen = (b[0] & 15) * 4;
    proto = b[9];
    fields.push(["IP version", 4], ["Header length", `${ipLen} bytes`], ["Total length", u16(2)], ["TTL", b[8]],
      ["Protocol", { 1: "ICMP (1)", 6: "TCP (6)", 17: "UDP (17)" }[proto] || proto],
      ["Source", [...b.slice(12, 16)].join(".")], ["Destination", [...b.slice(16, 20)].join(".")]);
  } else {
    ipLen = 40;
    proto = b[6];
    fields.push(["IP version", 6], ["Next header", proto], ["Hop limit", b[7]]);
  }
  let l4Len = 0;
  const o = ipLen;
  if (proto === 6 && b.length >= o + 20) {
    l4Len = (b[o + 12] >> 4) * 4;
    const f = b[o + 13];
    const names = [[2, "SYN"], [16, "ACK"], [1, "FIN"], [4, "RST"], [8, "PSH"]].filter(([bit]) => f & bit).map(([, n]) => n);
    fields.push(["Source port", u16(o)], ["Destination port", u16(o + 2)], ["Sequence", u32(o + 4)], ["Acknowledgement", u32(o + 8)],
      ["TCP flags", names.join(" + ") || "none"], ["Window", u16(o + 14)], ["Payload", `${b.length - o - l4Len} bytes`]);
  } else if (proto === 17 && b.length >= o + 8) {
    l4Len = 8;
    fields.push(["Source port", u16(o)], ["Destination port", u16(o + 2)], ["UDP length", u16(o + 4)], ["Payload", `${b.length - o - 8} bytes`]);
  } else if (proto === 1 && b.length >= o + 8) {
    l4Len = 8;
    fields.push(["ICMP type", b[o]], ["ICMP code", b[o + 1]]);
  }
  const show = Math.min(b.length, 160);
  let lines = "";
  for (let i = 0; i < show; i += 16) {
    let hx = "", asc = "";
    for (let j = i; j < Math.min(i + 16, show); j++) {
      const cls = j < ipLen ? "ip" : j < ipLen + l4Len ? "l4" : "pl";
      hx += `<span class="${cls}">${b[j].toString(16).padStart(2, "0")}</span> `;
      asc += b[j] >= 32 && b[j] < 127 ? esc(String.fromCharCode(b[j])) : ".";
    }
    lines += `<div><span class="off">${i.toString(16).padStart(4, "0")}</span>${hx.padEnd(48)}<span class="asc">${asc}</span></div>`;
  }
  return `<div class="decoded">${fields.map(([k, val]) => `<div><span>${esc(k)}</span>${esc(val)}</div>`).join("")}</div>
    <div class="hex-legend"><span class="ip">IP header</span><span class="l4">${proto === 6 ? "TCP" : proto === 17 ? "UDP" : "ICMP"} header</span><span class="pl">Payload</span></div>
    <div class="hexdump">${lines}${b.length > show ? `<div class="muted">… ${b.length - show} more bytes in the .pcap download</div>` : ""}</div>`;
}
