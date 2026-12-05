// Presentation mode: a slide engine on a fixed 1600×900 stage.
// → / Space / PageDown: next step (or next slide), ← / PageUp: back, F: full screen,
// N: speaker notes, D: back to the dashboard. The URL hash remembers the slide (#3).
import { setStageScale, getJSON } from "./fx.js";
import { SLIDES } from "./slides.js";

const stage = document.getElementById("stage");
const ticks = document.getElementById("ticks");
const hudTitle = document.getElementById("hud-title");
const notes = document.getElementById("notes");
const notesBody = document.getElementById("notes-body");

// ---------------- scale the stage to the window ----------------
function fit() {
  const fs = !!document.fullscreenElement;
  document.body.classList.toggle("is-fullscreen", fs);
  const vw = window.innerWidth, vh = window.innerHeight - (fs ? 0 : 44);
  const s = Math.min(vw / 1600, vh / 900);
  stage.style.transform = `translate(-50%, -50%) scale(${s})`;
  setStageScale(s);
}
window.addEventListener("resize", fit);
document.addEventListener("fullscreenchange", () => { fit(); built.forEach((c) => c && c.resize && c.resize()); });
fit();

// ---------------- data shared by the slides ----------------
const data = { results: null, demoRun: null, alerts: [], packet: null };
async function loadData() {
  try { data.results = await getJSON("/api/results"); } catch { /* slides fall back to text */ }
  try {
    const runs = await getJSON("/api/runs");
    data.demoRun = runs.find((r) => (r.recording || "").includes("demo_mixed")) || runs[0] || null;
    if (data.demoRun) {
      const q = `run=${encodeURIComponent(data.demoRun.id)}`;
      data.alerts = await getJSON(`/api/alerts?${q}`);
      const flows = await getJSON(`/api/flows?${q}&q=HTTPS&sort=start`);
      const fl = (flows.flows || flows).find((f) => f.proto === "TCP");
      if (fl) {
        const pk = await getJSON(`/api/flows/${encodeURIComponent(fl.id)}/packets?${q}`);
        data.packet = pk.find((p) => p.payload_len > 0) || pk[0] || null;
      }
    }
  } catch { /* the packet slide has a built-in example */ }
}

// ---------------- slides ----------------
const built = [];      // slide controllers, built lazily
let cur = -1, step = 0;

SLIDES.forEach((s, i) => {
  const b = document.createElement("button");
  b.title = s.title;
  b.setAttribute("aria-label", `Slide ${i + 1}: ${s.title}`);
  b.addEventListener("click", () => go(i, 0));
  ticks.appendChild(b);
});

function controller(i) {
  if (!built[i]) {
    const sec = document.createElement("section");
    sec.className = `slide ${SLIDES[i].cls || ""}`;
    sec.setAttribute("aria-label", SLIDES[i].title);
    stage.appendChild(sec);
    built[i] = SLIDES[i].build(sec, data) || {};
    built[i].section = sec;
  }
  return built[i];
}

let dataReady = null;
async function go(i, s = 0) {
  i = Math.max(0, Math.min(SLIDES.length - 1, i));
  if (!built[i] && i > 0) await dataReady;
  if (i !== cur) {
    if (cur >= 0) {
      const old = built[cur];
      old.section.classList.remove("is-on");
      old.leave && old.leave();
    }
    cur = i;
    const c = controller(i);
    c.section.classList.add("is-on");
    c.enter && c.enter();
  }
  step = Math.max(0, Math.min(SLIDES[i].steps || 0, s));
  built[i].step && built[i].step(step);
  [...ticks.children].forEach((b, k) => { b.className = k === i ? "cur" : k < i ? "done" : ""; });
  hudTitle.textContent = `${i + 1} / ${SLIDES.length}  ${SLIDES[i].title}`;
  notesBody.innerHTML = SLIDES[i].notes || "";
  history.replaceState(null, "", `#${i + 1}`);
}

function next() {
  if (cur < 0) return;
  if (step < (SLIDES[cur].steps || 0)) go(cur, step + 1);
  else if (cur < SLIDES.length - 1) go(cur + 1, 0);
}
function prev() {
  if (cur < 0) return;
  if (step > 0) go(cur, step - 1);
  else if (cur > 0) go(cur - 1, SLIDES[cur - 1].steps || 0);
}

document.addEventListener("keydown", (e) => {
  if (e.target.closest && e.target.closest("input, select, textarea")) return;
  if (e.metaKey || e.ctrlKey || e.altKey) return;
  const k = e.key;
  if (k === "ArrowRight" || k === "PageDown" || k === " " || k === "Enter") { e.preventDefault(); next(); }
  else if (k === "ArrowLeft" || k === "PageUp" || k === "Backspace") { e.preventDefault(); prev(); }
  else if (k === "Home") go(0);
  else if (k === "End") go(SLIDES.length - 1);
  else if (k === "f" || k === "F") {
    if (document.fullscreenElement) document.exitFullscreen();
    else document.documentElement.requestFullscreen().catch(() => {});
  } else if (k === "n" || k === "N") notes.hidden = !notes.hidden;
  else if (k === "d" || k === "D") location.href = "/";
});

// a slide can jump to one of its own steps (e.g. clicking a chip)
stage.addEventListener("setstep", (e) => { step = e.detail; });

// clicking empty stage space advances, like a slide remote
stage.addEventListener("click", (e) => {
  if (e.target.closest("button, a, input, label, select, .no-advance")) return;
  next();
});

(async function start() {
  await document.fonts.ready.catch(() => {});
  dataReady = loadData();          // the title slide needs no data, so it shows at once
  const n = parseInt(location.hash.slice(1), 10);
  go(Number.isFinite(n) ? n - 1 : 0, 0);
})();
