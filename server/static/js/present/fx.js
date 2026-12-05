// Small animation helpers shared by the slides: crisp canvases, frame loops, easing.

export const W = 1600, H = 900;   // stage size in CSS pixels (scaled to the screen as a whole)

export const COLORS = {
  abyss: "#07131c", ink: "#e2eef3", ink2: "#a9c0cc", muted: "#7c97a6", faint: "#4d6676",
  cyan: "#3fe0f0", amber: "#ffb547", red: "#ff4d5e", green: "#5be3a6", edge: "rgba(120,214,240,0.16)",
};

export const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

let stageScale = 1;
export function setStageScale(s) { stageScale = s; }

// A canvas covering the whole slide, drawn in stage coordinates (1600 × 900).
export function stageCanvas(parent, cls = "fill") {
  const c = document.createElement("canvas");
  c.className = cls;
  parent.appendChild(c);
  const ctx = c.getContext("2d");
  const fit = () => {
    const r = Math.min(3, (window.devicePixelRatio || 1) * Math.max(1, stageScale));
    c.width = Math.round(W * r);
    c.height = Math.round(H * r);
    ctx.setTransform(r, 0, 0, r, 0, 0);
  };
  fit();
  return { c, ctx, fit };
}

// requestAnimationFrame loop that only runs while the slide is on screen.
export function loop(fn) {
  let id = null, last = 0;
  const tick = (t) => {
    const dt = last ? Math.min(0.05, (t - last) / 1000) : 0;
    last = t;
    fn(dt, t / 1000);
    id = requestAnimationFrame(tick);
  };
  return {
    start() { if (id == null) { last = 0; id = requestAnimationFrame(tick); } },
    stop() { if (id != null) cancelAnimationFrame(id); id = null; },
  };
}

export const ease = {
  out: (t) => 1 - Math.pow(1 - t, 3),
  inOut: (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2),
};
export const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
export const lerp = (a, b, t) => a + (b - a) * t;

export function gauss() {   // standard normal random number (Box–Muller)
  let u = 0, v = 0;
  while (!u) u = Math.random();
  while (!v) v = Math.random();
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
}

// Count a number up inside an element.
export function countUp(el, to, { dur = 1.2, fmt = (v) => Math.round(v), from = 0 } = {}) {
  if (reducedMotion) { el.textContent = fmt(to); return; }
  const t0 = performance.now();
  const step = (t) => {
    const k = clamp((t - t0) / (dur * 1000), 0, 1);
    el.textContent = fmt(lerp(from, to, ease.out(k)));
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

// A glowing dot with a short tail: the visual unit for "a packet".
export function drawPacket(ctx, x, y, color, r = 4, tail = null) {
  if (tail) {
    const g = ctx.createLinearGradient(tail[0], tail[1], x, y);
    g.addColorStop(0, "rgba(0,0,0,0)");
    g.addColorStop(1, color);
    ctx.strokeStyle = g;
    ctx.lineWidth = r * 0.9;
    ctx.lineCap = "round";
    ctx.beginPath();
    ctx.moveTo(tail[0], tail[1]);
    ctx.lineTo(x, y);
    ctx.stroke();
  }
  ctx.shadowColor = color;
  ctx.shadowBlur = r * 4;
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.arc(x, y, r, 0, Math.PI * 2);
  ctx.fill();
  ctx.shadowBlur = 0;
}

export function el(tag, cls, htmlStr) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (htmlStr != null) e.innerHTML = htmlStr;
  return e;
}

export function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export async function getJSON(url, opts) {
  const r = await fetch(url, opts);
  if (!r.ok) throw new Error(`${r.status} ${url}`);
  return r.json();
}

export function fmtBytes(n) {
  const u = ["B", "kB", "MB", "GB"];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return `${i ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
}
