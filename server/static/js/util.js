// Small shared helpers: formatting, escaping, DOM.

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export function html(strings, ...vals) {
  // tagged template: values are escaped unless wrapped with raw()
  return strings.reduce((out, s, i) => {
    const v = vals[i - 1];
    const text = v && v.__raw ? v.value : Array.isArray(v) ? v.map((x) => (x && x.__raw ? x.value : esc(x))).join("") : esc(v);
    return out + text + s;
  });
}
export const raw = (value) => ({ __raw: true, value: value ?? "" });

export function fmtBytes(n, digits = 1) {
  if (n == null || isNaN(n)) return "–";
  const u = ["B", "kB", "MB", "GB", "TB"];
  let i = 0;
  while (Math.abs(n) >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return `${i === 0 ? Math.round(n) : n.toFixed(digits)} ${u[i]}`;
}

export function fmtBits(bitsPerSec) {
  if (bitsPerSec == null) return "–";
  if (bitsPerSec >= 1e9) return (bitsPerSec / 1e9).toFixed(2) + " Gbit/s";
  if (bitsPerSec >= 1e6) return (bitsPerSec / 1e6).toFixed(bitsPerSec >= 1e8 ? 0 : 1) + " Mbit/s";
  if (bitsPerSec >= 1e3) return (bitsPerSec / 1e3).toFixed(0) + " kbit/s";
  return Math.round(bitsPerSec) + " bit/s";
}

export function fmtNum(n) {
  if (n == null || isNaN(n)) return "–";
  return Math.round(n).toLocaleString("en-US");
}

export function fmtTime(ts, ms = false) {
  if (ts == null) return "–";
  const d = new Date(ts * 1000);
  const base = d.toLocaleTimeString("en-GB", { hour12: false });
  return ms ? `${base}.${String(d.getMilliseconds()).padStart(3, "0")}` : base;
}

export function fmtDur(s) {
  if (s == null || isNaN(s)) return "–";
  if (s < 0.001) return "<1 ms";
  if (s < 1) return `${Math.round(s * 1000)} ms`;
  if (s < 60) return `${s < 10 ? s.toFixed(1) : Math.round(s)} s`;
  const m = Math.floor(s / 60);
  return `${m} min ${Math.round(s % 60)} s`;
}

export function pct(x, d = 0) {
  return x == null ? "–" : `${(x * 100).toFixed(d)}%`;
}

export function shortSource(run) {
  if (!run) return "No session";
  return run.source || run.id;
}

// how an alert's measured value should be written
export function fmtValue(v, unit) {
  if (v == null) return "–";
  if (!unit) return fmtNum(v);
  if (unit.startsWith("bytes/s")) return fmtBytes(v) + "/s";
  if (unit.startsWith("bytes")) return fmtBytes(v);
  return `${Number.isInteger(v) ? fmtNum(v) : v.toFixed(1)} ${unit.split(" ")[0]}`;
}

export const TYPE_NAMES = {
  connection_burst: "Connection burst",
  failed_connections: "Repeated failed connections",
  high_volume: "High traffic volume",
  stat_attempts: "Unusual connection attempts",
  stat_failures: "Unusual failed connections",
  stat_bytes: "Unusual data volume",
};

export const ATTACK_NAMES = { scan: "Port scan", burst: "Connection flood", brute: "Failed logins", flood: "Volume flood" };

export function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

export function throttle(fn, ms) {
  let last = 0, timer = null;
  return (...a) => {
    const now = Date.now();
    const run = () => { last = Date.now(); timer = null; fn(...a); };
    if (now - last >= ms) run();
    else if (!timer) timer = setTimeout(run, ms - (now - last));
  };
}

export function detectorBadge(det) {
  return det === "rule"
    ? `<span class="det det-rule" title="Rule-based detector: fixed limit">Rule</span>`
    : `<span class="det det-stat" title="Statistical detector: far above learned normal">Statistical</span>`;
}

export function sevDot(sev, active) {
  return `<span class="sev sev-${esc(sev)}${active ? " is-live" : ""}" title="${esc(sev)} severity${active ? ", still active" : ""}"></span>`;
}
