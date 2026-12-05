// App shell: routing, live stream (SSE), session picker, sensor launcher, toasts.
import { $, $$, esc, fmtTime, TYPE_NAMES } from "./util.js";
import * as overview from "./pages/overview.js";
import * as flows from "./pages/flows.js";
import * as alerts from "./pages/alerts.js";
import * as why from "./pages/why.js";
import * as results from "./pages/results.js";

const PAGES = { overview, flows, alerts, why, results };

export const state = {
  runId: null,        // session being shown
  follow: true,       // jump to the newest session automatically
  runs: [],
  lastBatch: 0,
  backlog: 0,
};

// ---------------- tiny event bus ----------------
const bus = new EventTarget();
let pageSubs = [];
export function on(type, fn) {
  const h = (e) => fn(e.detail);
  bus.addEventListener(type, h);
  const off = () => bus.removeEventListener(type, h);
  pageSubs.push(off);
  return off;
}
const emit = (type, detail) => bus.dispatchEvent(new CustomEvent(type, { detail }));

export async function api(path, opts = {}) {
  const sep = path.includes("?") ? "&" : "?";
  const url = state.runId && !opts.noRun && !path.includes("run=") ? `${path}${sep}run=${encodeURIComponent(state.runId)}` : path;
  const r = await fetch(url, opts.body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(opts.body) } : {});
  if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
  return r.json();
}

// ---------------- router ----------------
let current = null;
function parseHash() {
  const h = location.hash.replace(/^#\/?/, "") || "overview";
  const [path, query = ""] = h.split("?");
  const [name, ...rest] = path.split("/");
  return { name: PAGES[name] ? name : "overview", arg: rest.join("/") || null, query: new URLSearchParams(query) };
}

async function route() {
  const r = parseHash();
  pageSubs.forEach((off) => off());
  pageSubs = [];
  if (current && current.unmount) current.unmount();
  closeDrawer();
  $$(".nav a").forEach((a) => a.classList.toggle("is-active", a.dataset.route === r.name));
  const el = $("#page");
  el.innerHTML = "";
  current = PAGES[r.name];
  document.title = `${{ overview: "Overview", flows: "Flows", alerts: "Alerts", why: "Why this alert?", results: "Results" }[r.name]} | NetSentinel`;
  try {
    await current.mount(el, r);
  } catch (e) {
    console.error(e);
    el.innerHTML = `<div class="page"><div class="panel"><p class="err">This page could not load: ${esc(e.message)}. Check that the server is running.</p></div></div>`;
  }
}
window.addEventListener("hashchange", route);
export function rerender() { route(); }

// ---------------- sessions (runs) ----------------
async function refreshRuns() {
  state.runs = await api("/api/runs", { noRun: true });
  if (!state.runId && state.runs.length) state.runId = state.runs[0].id;
  const sel = $("#run-select");
  if (!state.runs.length) {
    sel.innerHTML = `<option>No sessions yet</option>`;
    sel.disabled = true;
    return;
  }
  sel.disabled = false;
  sel.innerHTML =
    `<option value="__follow"${state.follow ? " selected" : ""}>Follow the newest session</option>` +
    state.runs.map((r) => `<option value="${esc(r.id)}"${!state.follow && r.id === state.runId ? " selected" : ""}>${esc(runLabel(r))}</option>`).join("");
}
export function runLabel(r) {
  const when = fmtTime(r.created).slice(0, 5);
  return `${r.source || r.id}, started ${when}${r.alerts ? `, ${r.alerts} alerts` : ""}`;
}
export function currentRun() { return state.runs.find((r) => r.id === state.runId); }

$("#run-select").addEventListener("change", (e) => {
  const v = e.target.value;
  if (v === "__follow") {
    state.follow = true;
    if (state.runs.length) state.runId = state.runs[0].id;
  } else {
    state.follow = false;
    state.runId = v;
  }
  route();
});

// ---------------- live stream ----------------
const seenAlerts = new Set();
function connectStream() {
  const es = new EventSource("/stream");
  es.onmessage = async (e) => {
    const b = JSON.parse(e.data);
    if (b.type !== "batch") return;
    state.lastBatch = Date.now();
    state.backlog = b.backlog || 0;
    updatePill();
    if (!state.runs.find((r) => r.id === b.run_id)) {
      await refreshRuns();
      if (state.follow && state.runId !== b.run_id) {
        state.runId = b.run_id;
        await refreshRuns();
        route();
        return;
      }
    }
    if (b.run_id !== state.runId) return;
    // one toast per attacker per batch, however many detectors fired
    const fresh = {};
    for (const a of b.alerts) {
      if (!seenAlerts.has(a.id)) {
        seenAlerts.add(a.id);
        if (a.active) (fresh[a.src] ||= []).push(a);
      }
    }
    Object.values(fresh).forEach(toast);
    updateBadge();
    emit("batch", b);
  };
}

function toast(group) {
  const a = group.find((x) => x.detector === "rule") || group[0];
  const box = $("#toasts");
  const t = document.createElement("a");
  t.className = "toast";
  t.href = `#/why/${a.id}`;
  const others = group.length - 1;
  t.innerHTML = `<span class="sev sev-${esc(a.severity)}">${esc(a.severity)}</span><div><div class="t">${esc(TYPE_NAMES[a.type] || a.title)} from ${esc(a.src)}</div>
    <div class="s">${others ? `Plus ${others} more alert${others > 1 ? "s" : ""} for this host. ` : ""}Open the evidence.</div></div>`;
  box.prepend(t);
  while (box.children.length > 4) box.lastChild.remove();
  setTimeout(() => { t.classList.add("leaving"); setTimeout(() => t.remove(), 320); }, 7000);
}

let badgeTimer;
function updateBadge() {
  clearTimeout(badgeTimer);
  badgeTimer = setTimeout(async () => {
    try {
      const list = await api("/api/alerts");
      const open = list.filter((a) => a.active).length;
      const b = $("#alert-badge");
      b.hidden = open === 0;
      b.textContent = open;
      list.forEach((a) => seenAlerts.add(a.id));
    } catch (_) { /* server restarting */ }
  }, 600);
}

// ---------------- sensor status + launcher ----------------
let sensorInfo = { running: false };
function updatePill() {
  const pill = $("#sensor-pill");
  const text = $("#sensor-text");
  const fresh = Date.now() - state.lastBatch < 3500;
  pill.classList.toggle("is-online", fresh && !state.backlog);
  pill.classList.toggle("is-buffering", state.backlog > 0);
  if (state.backlog > 0) text.textContent = `Sensor catching up: ${state.backlog} batches buffered`;
  else if (fresh) text.textContent = "Sensor online";
  else if (sensorInfo.running) text.textContent = "Sensor starting";
  else text.textContent = "No sensor connected";
  $("#session-btn span").textContent = sensorInfo.running ? "Sensor running" : "Start a session";
  $("#stop-btn").hidden = !sensorInfo.running;
}

async function pollSensor() {
  try {
    sensorInfo = await api("/api/sensor", { noRun: true });
    const log = $("#sensor-log");
    log.hidden = !sensorInfo.log || !sensorInfo.log.length;
    log.textContent = (sensorInfo.log || []).slice(-8).join("\n");
  } catch (_) { sensorInfo = { running: false }; }
  updatePill();
}

let mode = "replay";
let labInfo = { iface: "", bpf: "", net: "" };
$("#learn-input").addEventListener("input", (e) => (e.target.dataset.edited = "1"));
async function fillLauncher() {
  const [recs, s] = await Promise.all([api("/api/recordings", { noRun: true }), api("/api/sensor", { noRun: true })]);
  const groups = { "Demos": [], "Attack runs": [], "Normal traffic": [], "Network health": [], "Other recordings": [] };
  for (const r of recs) {
    const g = r.name.startsWith("demo") ? "Demos" : r.kind === "attack" ? "Attack runs" : r.kind === "normal" ? "Normal traffic"
      : r.kind === "health" ? "Network health" : "Other recordings";
    groups[g].push(r);
  }
  groups["Demos"].sort((a, b) => (b.name === "demo_mixed") - (a.name === "demo_mixed"));   // the attack demo first
  const nice = { demo_mixed: "Office day with four attacks (3 min)", demo_health: "Speed test through five network conditions (2 min)" };
  $("#rec-select").innerHTML = Object.entries(groups).filter(([, v]) => v.length).map(([g, v]) =>
    `<optgroup label="${esc(g)}">${v.map((r) => `<option value="${esc(r.path)}">${esc(nice[r.name] || r.name.replaceAll("_", " "))}${r.incidents.length && !nice[r.name] ? ` (${esc(r.incidents.join(", "))})` : ""}</option>`).join("")}</optgroup>`).join("");
  labInfo = s.lab;
  $("#bpf-input").placeholder = labInfo.bpf;
  // with a saved "normal", nothing needs to be learned first (unless the user typed a value)
  if (labInfo.baseline_saved && !$("#learn-input").dataset.edited) $("#learn-input").value = 0;
  try {
    const lab = await api("/api/lab", { noRun: true });
    $("#lab-state").textContent = lab.ready ? `(stays inside this computer, ${labInfo.net})` : `(${lab.hint})`;
    $$("#lab-actions .chip").forEach((c) => (c.disabled = !lab.ready));
  } catch (_) { /* server without the lab endpoint */ }
  $("#iface-select").innerHTML = s.interfaces.map((i) =>
    `<option value="${esc(i)}"${i === labInfo.iface ? " selected" : ""}>${esc(i === labInfo.iface ? "Loopback (lab)" : i)}</option>`).join("");
}

function togglePop(open) {
  const pop = $("#session-pop");
  const isOpen = open ?? !pop.classList.contains("is-open");
  pop.classList.toggle("is-open", isOpen);
  $("#session-btn").setAttribute("aria-expanded", isOpen);
  if (isOpen) fillLauncher().catch(console.error);
}
$("#session-btn").addEventListener("click", (e) => { e.stopPropagation(); togglePop(); });
document.addEventListener("click", (e) => { if (!e.target.closest("#session-pop")) togglePop(false); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") { togglePop(false); closeDrawer(); } });
$$("#session-pop [data-mode]").forEach((b) => b.addEventListener("click", () => {
  mode = b.dataset.mode;
  $$("#session-pop [data-mode]").forEach((x) => x.classList.toggle("is-on", x === b));
  $$("#session-pop [data-pane]").forEach((p) => (p.hidden = p.dataset.pane !== mode));
}));
$("#start-btn").addEventListener("click", async () => {
  const body = mode === "live"
    ? { mode: "live", iface: $("#iface-select").value,
        bpf: $("#bpf-input").value.trim() || ($("#iface-select").value === labInfo.iface ? labInfo.bpf : ""),
        learn: +$("#learn-input").value || 0 }
    : { mode: "replay", recording: $("#rec-select").value, speed: +$("#speed-select").value };
  $("#start-btn").disabled = true;
  try {
    await api("/api/sensor/start", { body, noRun: true });
    state.follow = true;
    setTimeout(() => togglePop(false), 400);
  } catch (e) {
    $("#sensor-log").hidden = false;
    $("#sensor-log").textContent = `Could not start the sensor: ${e.message}`;
  } finally {
    $("#start-btn").disabled = false;
    pollSensor();
  }
});
$$("#lab-actions .chip").forEach((c) => c.addEventListener("click", async () => {
  const log = $("#sensor-log");
  log.hidden = false;
  try {
    await api("/api/lab/run", { body: { kind: c.dataset.kind }, noRun: true });
    log.textContent = `Started: ${c.textContent}. Watch the Overview.`;
  } catch (e) {
    log.textContent = `Could not start ${c.textContent}: ${e.message}`;
  }
}));
$("#stop-btn").addEventListener("click", async () => {
  await api("/api/sensor/stop", { body: {}, noRun: true });
  pollSensor();
});

// ---------------- drawer ----------------
export function openDrawer(htmlStr) {
  const d = $("#drawer");
  d.innerHTML = `<button class="btn ghost close" aria-label="Close">Close</button>` + htmlStr;
  d.classList.add("is-open");
  d.setAttribute("aria-hidden", "false");
  $("#drawer-backdrop").classList.add("is-open");
  $(".close", d).addEventListener("click", closeDrawer);
  return d;
}
export function closeDrawer() {
  $("#drawer").classList.remove("is-open");
  $("#drawer").setAttribute("aria-hidden", "true");
  $("#drawer-backdrop").classList.remove("is-open");
}
$("#drawer-backdrop").addEventListener("click", closeDrawer);

// ---------------- start ----------------
(async function start() {
  try { await refreshRuns(); } catch (e) { console.error(e); }
  connectStream();
  pollSensor();
  setInterval(pollSensor, 3000);
  setInterval(updatePill, 1000);
  updateBadge();
  route();
})();
