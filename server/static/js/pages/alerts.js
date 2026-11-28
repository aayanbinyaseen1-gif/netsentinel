// Alerts: everything the detectors raised, newest first.
import { api, on } from "../app.js";
import { $, $$, esc, fmtTime, fmtValue, throttle, sevDot, detectorBadge, TYPE_NAMES } from "../util.js";

let det = "", status = "", list = [];

export async function mount(el) {
  el.innerHTML = `
  <div class="page">
    <div><h1 class="title">Alerts</h1>
      <p class="lede">One incident gives one alert. While the behaviour continues the same alert keeps updating; it clears when the measured value drops back to the limit.</p></div>
    <div class="toolbar">
      <div class="chips" id="det">${[["", "All detectors"], ["rule", "Rule-based"], ["statistical", "Statistical"]].map(([v, l]) => `<button class="chip${det === v ? " is-on" : ""}" data-v="${v}">${l}</button>`).join("")}</div>
      <div class="chips" id="status">${[["", "Open and cleared"], ["open", "Open only"], ["cleared", "Cleared only"]].map(([v, l]) => `<button class="chip${status === v ? " is-on" : ""}" data-v="${v}">${l}</button>`).join("")}</div>
    </div>
    <div class="alert-rows" id="rows"><div class="loading">Loading alerts</div></div>
    <section class="panel flat" id="fb-panel"><div class="panel-head"><h2>False alarm tracker</h2><span class="note">which rule gets marked wrong most often</span></div><div id="fb"></div></section>
  </div>`;
  $$("#det .chip").forEach((c) => c.addEventListener("click", () => { det = c.dataset.v; $$("#det .chip").forEach((x) => x.classList.toggle("is-on", x === c)); render(); }));
  $$("#status .chip").forEach((c) => c.addEventListener("click", () => { status = c.dataset.v; $$("#status .chip").forEach((x) => x.classList.toggle("is-on", x === c)); render(); }));
  await load();
  on("batch", throttle((b) => { if (b.alerts.length) load(); }, 1500));
}

async function load() {
  const [a, fb] = await Promise.all([api("/api/alerts"), api("/api/feedback/summary", { noRun: true })]);
  list = a;
  render();
  renderFeedback(fb);
}

function meter(a) {
  const max = Math.max(a.peak, a.limit) * 1.08 || 1;
  const over = a.peak > a.limit;
  return `<div class="meterbox"><div class="meter-lab"><span>peak ${esc(fmtValue(a.peak, a.unit))}</span><span>limit ${esc(fmtValue(a.limit, a.unit))}</span></div>
    <div class="meter" aria-label="Peak compared with limit"><span class="fill${over ? " over" : ""}" style="width:${(100 * a.peak) / max}%"></span>
    <span class="limit" style="left:${(100 * a.limit) / max}%"></span></div></div>`;
}

function render() {
  const rows = list.filter((a) => (!det || a.detector === det) && (!status || (status === "open" ? a.active : !a.active)));
  const box = $("#rows");
  if (!box) return;
  if (!rows.length) {
    box.innerHTML = `<div class="panel flat empty"><b>${list.length ? "No alerts match these filters" : "No alerts in this session"}</b>${list.length ? "Choose another detector or status." : "Replay the demo recording from Start a session to see the detectors at work."}</div>`;
    return;
  }
  box.innerHTML = rows.map((a) => `
    <a class="arow${a.active ? "" : " is-cleared"}" href="#/why/${esc(a.id)}">
      ${sevDot(a.severity, a.active)}
      <div><div class="t">${esc(TYPE_NAMES[a.type] || a.title)} <span class="src">${esc(a.src)}</span> ${detectorBadge(a.detector)}
        ${a.feedback === "false_alarm" ? `<span class="fb">marked as false alarm</span>` : a.feedback === "confirmed" ? `<span class="fb" style="color:#5be3a6">confirmed</span>` : ""}</div>
        <div class="x">${esc(a.explanation)}</div></div>
      ${meter(a)}
      <div class="status${a.active ? " live" : ""}">${a.active ? "Still active" : `Cleared ${fmtTime(a.cleared_ts)}`}<div class="muted" style="font-size:12.5px">${a.evidence_count} evidence packets</div></div>
      <div class="when">${fmtTime(a.detected_ts)}</div>
    </a>`).join("");
}

function renderFeedback(rows) {
  const box = $("#fb");
  if (!box) return;
  if (!rows.length) { box.innerHTML = `<p class="muted" style="margin:0">Nobody has reviewed an alert yet. Open an alert and choose Mark as false alarm or Confirm to start the tally.</p>`; return; }
  box.innerHTML = `<table class="data"><thead><tr><th>Alert type</th><th>Detector</th><th class="r">Reviewed as false alarm</th><th class="r">Confirmed</th><th class="r">Raised in total</th></tr></thead><tbody>
    ${rows.map((r) => `<tr style="cursor:default"><td>${esc(TYPE_NAMES[r.type] || r.type)}</td><td>${r.detector === "rule" ? "Rule-based" : "Statistical"}</td>
      <td class="r num" style="color:${r.false_alarms ? "#ffb547" : "inherit"}">${r.false_alarms}</td><td class="r num">${r.confirmed}</td><td class="r num">${r.alerts}</td></tr>`).join("")}</tbody></table>`;
}
