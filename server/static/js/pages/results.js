// Results: how well both detectors did on the labelled lab, plus the threshold playground.
/* global Chart */
import { api } from "../app.js";
import { $, esc, fmtDur, fmtTime, pct, fmtNum, ATTACK_NAMES, TYPE_NAMES } from "../util.js";
import { C, valueAxis } from "../charts.js";

let charts = [];
const DETS = [["rule", "Rule-based", C.amber], ["statistical", "Statistical", C.cyan], ["combined", "Both together", C.ink]];
const TYPES = ["scan", "burst", "brute", "flood"];
const LEVELS = ["strong", "medium", "low"];

export function unmount() { charts.forEach((c) => c.destroy()); charts = []; }

export async function mount(el) {
  const d = await api("/api/results", { noRun: true });
  if (!d.available) {
    el.innerHTML = `<div class="page"><h1 class="title">Results</h1><div class="panel empty"><b>No evaluation has been run yet</b>
      Run <span class="mono">python -m evaluation.run_eval</span> in the project folder. It generates the labelled lab recordings, runs both detectors and saves the results shown here.</div></div>`;
    return;
  }
  const s = d.summary;
  const runs = d.runs;
  const nAttack = runs.filter((r) => r.kind === "attack").length;
  const nNormal = runs.filter((r) => r.kind === "normal").length;
  const pd = d.paired_delay || {};
  const ps = pd.scan;
  const speed = ps && ps.statistical_median > 0 ? ps.rule_median / ps.statistical_median : null;

  el.innerHTML = `
  <div class="page">
    <div><h1 class="title">Results</h1>
      <p class="lede">${nAttack + nNormal} labelled lab runs (${nAttack} with an attack, ${nNormal} with only normal office traffic), analysed by both detectors.
      Rules caught ${pct(s.rule.detection_rate.all)} of the attacks; the statistical detector caught ${pct(s.statistical.detection_rate.all)}
      ${speed ? `but, on the port scans both caught, raised its alert ${speed >= 1.5 ? `about ${speed.toFixed(speed < 10 ? 1 : 0)} times sooner` : "about as fast"} (median ${fmtDur(ps.statistical_median)} against ${fmtDur(ps.rule_median)})` : ""}. The statistical baseline was learned from separate clean runs, never from the test runs.</p></div>

    <div class="stat-tiles">
      ${tile("Detection rate", (det) => pct(s[det].detection_rate.all), "of attacks caught")}
      ${tile("False positive rate", (det) => pct(s[det].fpr, 2), "of normal host-windows")}
      ${tile("False alerts per hour", (det) => s[det].false_alerts_per_hour.toFixed(1), "on all test traffic")}
      ${tile("Alert delay, all attacks", (det) => fmtDur(pd.all ? pd.all[det + "_median"] : null), `median over the ${pd.all ? pd.all.n : 0} attacks both caught`)}
    </div>

    <div class="grid g-2">
      <section class="panel">
        <div class="panel-head"><h2>What each detector caught</h2><span class="note">attacks detected out of runs, by attack and intensity</span></div>
        ${matrix(s)}
        <p class="muted" style="font-size:13px;margin:10px 0 0">Low intensity runs were designed to sit just under the rule limits, to show where fixed limits stop working.</p>
      </section>
      <section class="panel">
        <div class="panel-head"><h2>Catching more costs false alarms</h2><span class="note">each point is one setting; the ringed point is the default</span></div>
        <div class="chart-box" style="height:300px"><canvas id="sweep"></canvas></div>
        <div class="legend-row" style="margin-top:8px"><span class="l-rule">Rule limits scaled ×0.25 to ×5</span><span class="l-stat">Statistical k = 1 to 20</span></div>
        <p class="muted" style="font-size:13px;margin:10px 0 0">Up and to the left is better. Lowering the rule limits, or k, moves a detector to the right: it catches more attacks but raises more false alarms.</p>
      </section>
    </div>

    <div class="grid g-2">
      <section class="panel"><div class="panel-head"><h2>How fast the alert fired</h2><span class="note">median time from the attack's first packet, attacks both detectors caught</span></div>
        <div class="chart-box"><canvas id="delay"></canvas></div></section>
      <section class="panel"><div class="panel-head"><h2>Network health diagnosis</h2><span class="note">${pct(d.health.confusion.accuracy)} correct over ${d.health.confusion.n} five-second windows</span></div>
        ${confusion(d.health.confusion)}
        <p class="muted" style="font-size:13px;margin:10px 0 0">Each row is the condition we created; each column what the analyzer concluded.</p></section>
    </div>

    ${d.live ? livePanel(d.live) : ""}

    <section class="panel">
      <div class="panel-head"><h2>Attack timelines</h2><span class="note">every test run, the real attack against the alerts each detector raised</span></div>
      <div class="legend-row" style="margin-bottom:8px"><span class="l-truth">Real attack</span><span class="l-benign">Large legitimate download</span><span class="l-rule">Rule alert</span><span class="l-stat">Statistical alert</span></div>
      <div id="swim"></div>
    </section>

    <div class="grid g-2">
      <section class="panel"><div class="panel-head"><h2>What normal looks like</h2><span class="note">learned from ${esc(d.baseline.source)}</span></div>${baselineTable(d)}</section>
      <section class="panel"><div class="panel-head"><h2>Rule limits used</h2><span class="note">from project_explained.md</span></div>
        <dl class="kv"><dt>Connection burst</dt><dd>more than ${d.config.rules.burst_limit} attempts in ${d.config.rules.burst_window} s</dd>
        <dt>Failed connections</dt><dd>more than ${d.config.rules.fail_limit} failures in ${d.config.rules.fail_window} s</dd>
        <dt>High volume</dt><dd>more than ${(d.config.rules.volume_limit / 1e6).toFixed(1)} MB/s for ${d.config.rules.volume_seconds} seconds in a row</dd>
        <dt>Statistical</dt><dd>more than ${d.config.stat.k} standard deviations above normal, on a log scale, per host</dd>
        <dt>Evaluated</dt><dd>${esc(d.generated)}. <a href="/api/results.csv" download>Download the summary as CSV</a></dd></dl></section>
    </div>

    <section class="panel" id="play">
      <div class="panel-head"><h2>Threshold playground</h2><span class="note">change the limits, re-analyse a labelled recording, compare with what really happened</span></div>
      <div class="toolbar" style="margin-bottom:16px"><label class="muted" for="pg-rec" style="font-size:13.5px">Recording</label><select class="select" id="pg-rec" style="min-width:280px"></select></div>
      <div class="sliders">
        ${slider("burst_limit", "Connection burst limit", d.config.rules.burst_limit, 5, 200, 1, "attempts in 10 s")}
        ${slider("fail_limit", "Failed connection limit", d.config.rules.fail_limit, 1, 60, 1, "failures in 60 s")}
        ${slider("volume_limit", "Volume limit", d.config.rules.volume_limit / 1e6, 0.1, 5, 0.1, "MB/s for 5 s")}
        ${slider("k", "Statistical k", d.config.stat.k, 1, 10, 0.5, "standard deviations")}
      </div>
      <div class="toolbar" style="margin-top:16px"><button class="btn primary" id="pg-run">Re-analyse</button><button class="btn ghost" id="pg-reset">Reset to defaults</button><span class="muted" id="pg-status" style="font-size:13.5px"></span></div>
      <div id="pg-out" style="margin-top:16px"></div>
    </section>
  </div>`;

  drawSweep(d);
  drawDelay(pd);
  $("#swim").innerHTML = swimlanes(runs);
  setupPlayground(d);
}

function livePanel(L) {
  const card = (det, name) => {
    const r = L.results[det];
    const k = r.incidents.filter((i) => i.detected).length;
    return `<div class="tile"><div class="k">${name}</div><div class="row"><div>${k} of ${r.incidents.length}<small>attacks caught</small></div>
      <div style="color:${r.false_alerts.length ? "var(--amber)" : "inherit"}">${r.false_alerts.length}<small>false alerts</small></div></div></div>`;
  };
  const run = { name: "live test", kind: "attack", start: L.start, duration: L.duration, incidents: L.incidents, alerts: L.alerts, benign: [] };
  return `<section class="panel">
    <div class="panel-head"><h2>Live loopback lab</h2><span class="note">real packets from the macOS kernel, captured on lo0, ${esc(L.generated)}</span></div>
    <div class="stat-tiles" style="grid-template-columns:repeat(3,minmax(0,1fr))">${card("rule", "Rule-based")}${card("statistical", "Statistical")}${card("combined", "Both together")}</div>
    <div style="margin-top:14px">${swimlanes([run])}</div>
    <p class="muted" style="font-size:13px;margin:8px 0 0">The statistical baseline here was learned from a separate clean live capture (${esc(L.baseline.source)}).</p>
  </section>`;
}

function tile(k, f, sub) {
  return `<div class="tile"><div class="k">${k}</div><div class="row">
    <div class="rule">${f("rule")}<small>rule-based</small></div><div class="stat">${f("statistical")}<small>statistical</small></div></div>
    <div class="muted" style="font-size:12.5px;margin-top:4px">${sub}</div></div>`;
}

function cellStyle(r) {
  if (r == null) return "";
  if (r === 0) return "";
  const a = 0.14 + 0.5 * r;
  return `background:rgba(63,224,240,${a.toFixed(2)});color:${r > 0.6 ? "#03222a" : "#d8e7ee"}`;
}

function matrix(s) {
  let rows = "";
  for (const t of TYPES) {
    rows += `<tr><td class="grp" colspan="4">${esc(ATTACK_NAMES[t])}</td></tr>`;
    for (const l of LEVELS) {
      const key = `${t}/${l}`;
      rows += `<tr><td class="lvl">${l[0].toUpperCase() + l.slice(1)}</td>${DETS.map(([det]) => {
        const n = s[det].incidents[key] || 0, k = s[det].detected[key] || 0;
        const r = n ? k / n : null;
        return `<td class="${r === 0 ? "cell-0" : ""}" style="${cellStyle(r)}" title="${det}: ${k} of ${n} runs detected">${k} of ${n}</td>`;
      }).join("")}</tr>`;
    }
  }
  return `<table class="matrix"><thead><tr><th></th>${DETS.map(([, n]) => `<th class="c">${n}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table>`;
}

function drawSweep(d) {
  if (!d.sweep) { $("#sweep").parentElement.innerHTML = `<p class="muted">Run the evaluation without --quick to compute the trade-off curve.</p>`; return; }
  const ds = [["rule", C.amber, 1], ["statistical", C.cyan, 3]].map(([det, col, def]) => ({
    label: det === "rule" ? "Rule-based" : "Statistical", borderColor: col, backgroundColor: col, showLine: true, borderWidth: 1.8, glow: true,
    pointRadius: d.sweep[det].map((p) => (p.param === def ? 7 : 3.5)),
    pointBorderWidth: d.sweep[det].map((p) => (p.param === def ? 3 : 1)),
    pointBackgroundColor: d.sweep[det].map((p) => (p.param === def ? "#07131c" : col)),
    data: d.sweep[det].map((p) => ({ x: Math.max(0.01, p.fpr * 100), y: p.detection * 100, label: p.label, fah: p.false_alerts_per_hour, fpr: p.fpr })),
  }));
  charts.push(new Chart($("#sweep").getContext("2d"), {
    type: "scatter", data: { datasets: ds },
    options: {
      parsing: false,
      scales: {
        x: { type: "logarithmic", min: 0.01, max: 100, title: { display: true, text: "False positive rate (log scale; points at 0.01% had none)" }, grid: { color: C.grid },
          ticks: { maxRotation: 0, autoSkip: false, callback: (v) => ([0.01, 0.1, 1, 10, 100].includes(+v) ? `${v}%` : "") } },
        y: valueAxis((v) => `${v}%`, { min: 0, max: 100, title: { display: true, text: "Attacks detected" } }),
      },
      plugins: { tooltip: { callbacks: { label: (it) => `${it.dataset.label}, ${it.raw.label}: ${it.raw.y.toFixed(0)}% detected, ${(it.raw.fpr * 100).toFixed(2)}% FPR, ${it.raw.fah.toFixed(1)} false alerts/h` } } },
    },
  }));
}

function drawDelay(pd) {
  const types = TYPES.filter((t) => pd[t]);
  const labels = types.map((t) => `${ATTACK_NAMES[t]} (${pd[t].n})`);
  charts.push(new Chart($("#delay").getContext("2d"), {
    type: "bar",
    data: { labels, datasets: [["rule", C.amber], ["statistical", C.cyan]].map(([det, col]) => ({
      label: det === "rule" ? "Rule-based" : "Statistical", backgroundColor: col + "cc", borderRadius: 4, barPercentage: 0.7,
      data: types.map((t) => pd[t][det + "_median"]) })) },
    options: {
      indexAxis: "y",
      scales: { x: { type: "logarithmic", grid: { color: C.grid }, title: { display: true, text: "seconds (log scale)" },
          ticks: { maxRotation: 0, autoSkip: false, callback: (v) => ([0.1, 1, 10, 100].includes(+v) ? `${v} s` : "") } }, y: { grid: { display: false } } },
      plugins: { legend: { display: true, labels: { boxWidth: 10, boxHeight: 10 } },
        tooltip: { callbacks: { label: (it) => `${it.dataset.label}: ${fmtDur(it.parsed.x)}` } } },
    },
  }));
}

function confusion(cm) {
  const labels = Object.keys(cm.matrix);
  const cols = labels;
  return `<div style="overflow-x:auto"><table class="cmx"><thead><tr><th></th>${cols.map((c) => `<th class="top">${esc(c)}</th>`).join("")}</tr></thead><tbody>
    ${labels.filter((r) => Object.values(cm.matrix[r]).some((v) => v)).map((r) => {
      const total = Object.values(cm.matrix[r]).reduce((a, b) => a + b, 0) || 1;
      return `<tr><th>${esc(r)}</th>${cols.map((c) => {
        const v = cm.matrix[r][c] || 0;
        const share = v / total;
        const bg = v ? (r === c ? `rgba(91,227,166,${0.2 + 0.6 * share})` : `rgba(255,181,71,${0.2 + 0.6 * share})`) : "rgba(124,151,166,0.07)";
        return `<td style="background:${bg};color:${v && share > 0.5 ? "#04150e" : "#d8e7ee"}">${v || ""}</td>`;
      }).join("")}</tr>`;
    }).join("")}</tbody></table></div>`;
}

function swimlanes(runs, opts = {}) {
  const W = 1000, labelW = 200, laneH = 18, gap = 5, top = 22;
  const order = { attack: 0, normal: 1 };
  const rs = runs.slice().sort((a, b) => (order[a.kind] - order[b.kind]) || a.name.localeCompare(b.name, undefined, { numeric: true }));
  const maxDur = Math.max(...rs.map((r) => r.duration || 120));
  const x = (t) => labelW + ((W - labelW - 10) * t) / maxDur;
  const H = top + rs.length * (laneH + gap) + 6;
  let s = `<svg class="swim" viewBox="0 0 ${W} ${H}" role="img" aria-label="Attacks and alerts over time, one row per run">`;
  s += `<g class="axis">`;
  for (let t = 0; t <= maxDur; t += 30) s += `<line x1="${x(t)}" x2="${x(t)}" y1="${top - 4}" y2="${H}"/><text x="${x(t)}" y="12" text-anchor="middle">${t} s</text>`;
  s += `</g>`;
  rs.forEach((r, i) => {
    const y = top + i * (laneH + gap);
    const nm = r.kind === "attack" && r.attack ? `${ATTACK_NAMES[r.attack]}, ${r.level} ${r.name.at(-1)}` : r.name.replaceAll("_", " ");
    s += `<text class="lane-label" x="${labelW - 10}" y="${y + 13}" text-anchor="end">${esc(nm)}</text>`;
    s += `<rect class="lane-bg" x="${labelW}" y="${y}" width="${W - labelW - 10}" height="${laneH}" rx="3"/>`;
    for (const inc of r.incidents) {
      const a = Math.max(0, inc.start - r.start), b = Math.max(a + 0.6, inc.end - r.start);
      s += `<rect class="truth-bar" x="${x(a)}" y="${y + 2}" width="${Math.max(2, x(b) - x(a))}" height="${laneH - 4}" rx="2"><title>${esc(ATTACK_NAMES[inc.type])} from ${esc(inc.src)}</title></rect>`;
    }
    for (const n of r.benign || []) {
      s += `<rect class="benign-bar" x="${x(n.start - r.start)}" y="${y + 2}" width="${x(n.end - r.start) - x(n.start - r.start)}" height="${laneH - 4}" rx="2"/>`;
    }
    for (const al of r.alerts) {
      const t = al.detected_ts - r.start;
      const cls = al.detector === "rule" ? "tick-rule" : "tick-stat";
      const yy = al.detector === "rule" ? [y + 1, y + laneH / 2] : [y + laneH / 2, y + laneH - 1];
      s += `<line class="${cls}" x1="${x(t)}" x2="${x(t)}" y1="${yy[0]}" y2="${yy[1]}"><title>${esc(TYPE_NAMES[al.type] || al.type)} at ${t.toFixed(1)} s: ${esc(al.explanation)}</title></line>`;
    }
  });
  return s + "</svg>";
}

function baselineTable(d) {
  const b = d.baseline, k = d.config.stat.k, floor = d.config.stat.std_floor_log;
  const log = b.transform === "log";
  const inv = (y) => (log ? Math.expm1(y) : y);
  const names = { attempts: "Connection attempts per 5 s", failures: "Failed connections per 5 s", bytes: "Bytes sent per 5 s" };
  const fmt = (f, v) => (f === "bytes" ? (v >= 1e6 ? `${(v / 1e6).toFixed(2)} MB` : `${(v / 1e3).toFixed(1)} kB`) : v.toFixed(1));
  const hosts = Object.keys(b.hosts || {}).length;
  return `<table class="data"><thead><tr><th>Feature</th><th class="r">Typical host</th><th class="r">Unusual above</th></tr></thead><tbody>
    ${Object.entries(b.stats).map(([f, st]) => `<tr style="cursor:default"><td>${names[f]}</td><td class="r num">${fmt(f, inv(st.mean))}</td>
      <td class="r num">${fmt(f, inv(st.mean + k * Math.max(st.std, log ? floor : 0)))}</td></tr>`).join("")}</tbody></table>
    <p class="muted" style="font-size:13px;margin:10px 0 0">Whole-network values, used for hosts never seen in training (such as a new attacker). ${hosts} known hosts also have their own baseline.</p>`;
}

// ---------------- playground ----------------
function slider(id, label, val, min, max, step, hint) {
  return `<div class="slider"><label for="pg-${id}">${label} <b id="pg-${id}-v">${val}</b></label>
    <input type="range" id="pg-${id}" min="${min}" max="${max}" step="${step}" value="${val}" data-default="${val}"><div class="hint">${hint}</div></div>`;
}

async function setupPlayground(d) {
  const recs = (await api("/api/recordings", { noRun: true })).filter((r) => r.labelled && (r.kind === "attack" || r.kind === "normal" || r.kind === "demo"));
  $("#pg-rec").innerHTML = recs.map((r) => `<option value="${esc(r.path)}"${r.name === "demo_mixed" ? " selected" : ""}>${esc(r.name.replaceAll("_", " "))}${r.incidents.length ? ` (${esc(r.incidents.join(", "))})` : ""}</option>`).join("");
  for (const id of ["burst_limit", "fail_limit", "volume_limit", "k"]) {
    const inp = $(`#pg-${id}`);
    inp.addEventListener("input", () => ($(`#pg-${id}-v`).textContent = inp.value));
  }
  $("#pg-reset").addEventListener("click", () => {
    for (const id of ["burst_limit", "fail_limit", "volume_limit", "k"]) { const i = $(`#pg-${id}`); i.value = i.dataset.default; $(`#pg-${id}-v`).textContent = i.value; }
  });
  $("#pg-run").addEventListener("click", runPlayground);
}

async function runPlayground() {
  const body = {
    recording: $("#pg-rec").value,
    rules: { burst_limit: +$("#pg-burst_limit").value, fail_limit: +$("#pg-fail_limit").value, volume_limit: +$("#pg-volume_limit").value * 1e6 },
    k: +$("#pg-k").value,
  };
  $("#pg-status").textContent = "Analysing";
  $("#pg-run").disabled = true;
  try {
    const t = performance.now();
    const r = await api("/api/playground", { body, noRun: true });
    $("#pg-status").textContent = `Done in ${((performance.now() - t) / 1000).toFixed(1)} s`;
    const run = { name: r.recording.split("/").pop().replace(".pcap", ""), kind: r.incidents.length ? "attack" : "normal", start: r.start,
      duration: r.end - r.start, incidents: r.incidents, alerts: r.alerts,
      benign: (r.benign_notes || []).map((n) => ({ start: n.start, end: n.end ?? n.start + 20 })) };
    const res = r.results;
    const card = (det, name) => {
      const x = res[det];
      if (!x) return "";
      const n = x.incidents.length, k = x.incidents.filter((i) => i.detected).length;
      return `<div class="tile"><div class="k">${name}</div><div class="row"><div>${n ? `${k} of ${n}` : "–"}<small>attacks caught</small></div>
        <div style="color:${x.false_alerts.length ? "var(--amber)" : "inherit"}">${x.false_alerts.length}<small>false alerts</small></div></div></div>`;
    };
    $("#pg-out").innerHTML = `<div class="stat-tiles" style="grid-template-columns:repeat(3,minmax(0,1fr))">${card("rule", "Rule-based")}${card("statistical", "Statistical")}${card("combined", "Both together")}</div>
      <div style="margin-top:14px">${swimlanesSingle(run)}</div>
      <table class="data" style="margin-top:12px"><thead><tr><th>Time</th><th>Detector</th><th>Alert</th><th>Why</th></tr></thead><tbody>
      ${r.alerts.map((a) => `<tr style="cursor:default"><td class="muted num">+${(a.detected_ts - r.start).toFixed(1)} s</td><td>${a.detector === "rule" ? "Rule-based" : "Statistical"}</td>
        <td>${esc(TYPE_NAMES[a.type] || a.type)} from ${esc(a.src)}</td><td class="muted" style="white-space:normal">${esc(a.explanation)}</td></tr>`).join("") ||
        `<tr><td colspan="4" class="empty">No alerts with these limits.</td></tr>`}</tbody></table>`;
  } catch (e) {
    $("#pg-status").textContent = `Could not analyse: ${e.message}`;
  } finally {
    $("#pg-run").disabled = false;
  }
}

function swimlanesSingle(run) {
  return swimlanes([run]);
}
