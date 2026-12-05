// The live demo slide ("attack theater"): starts a real replay through the real sensor and
// draws what the server streams back. Every dot is a real packet from the sensor's ticker,
// every alert is a real alert with its real explanation.
import { W, H, COLORS as C, stageCanvas, loop, clamp, lerp, drawPacket, esc, getJSON, fmtBytes } from "./fx.js";

const DEMO = "demo_mixed";
const SPEED = 2;

const isLocal = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
const mmss = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;

export const theaterSlide = {
  title: "Live demo", cls: "s-theater", steps: 0,
  notes: `<p><b>Click "Start the live demo".</b> The real sensor replays a recorded office day at double speed and the dashboard server streams the results here.</p>
<p>"Every dot is a real packet the sensor just analysed. Blue is normal browsing; computers on the left are the office, on the right the internet."</p>
<p>About 12 s in: a <b>port scan</b>. The banner is a real alert, and the sentence is written by our analyzer. Then failed logins (~25 s), a volume flood (~55 s) and a connection flood (~70 s), each from a different attacker.</p>
<p>Click an alert on the right to open its full "Why this alert?" page with the evidence packets (opens the dashboard in a new tab).</p>`,
  build(sec) {
    sec.insertAdjacentHTML("beforeend", `
      <div class="theater-head">
        <p class="kicker">Live demo, real sensor</p>
        <h2 class="headline">An office network under attack</h2>
      </div>
      <div class="theater-cta no-advance">
        <button class="btn-big" id="th-start">Start the live demo</button>
        <span class="theater-status" id="th-status">Replays a recorded office day with four attacks, at ${SPEED}× speed.</span>
      </div>
      <div class="legend"><span><i style="background:var(--cyan)"></i>normal packet</span><span><i style="background:var(--amber)"></i>refused (RST)</span><span><i style="background:var(--red)"></i>from an attacker</span></div>
      <div class="theater-side">
        <div class="big-stats">
          <div class="big-stat glass"><div class="v" id="th-pk">0</div><div class="l">packets analysed</div></div>
          <div class="big-stat glass"><div class="v" id="th-by">0 B</div><div class="l">data analysed</div></div>
          <div class="big-stat glass"><div class="v" id="th-fl">0</div><div class="l">active conversations</div></div>
          <div class="big-stat glass" id="th-al-box"><div class="v" id="th-al">0</div><div class="l">open alerts</div></div>
        </div>
        <div class="feed no-advance" id="th-feed"></div>
      </div>
      <div class="banner" id="th-banner"><div class="bt" id="th-bt"></div><div class="bh" id="th-bh"></div><div class="bb" id="th-bb"></div></div>`);
    const { ctx } = stageCanvas(sec);
    const $ = (id) => sec.querySelector(id);

    // ---------------- state ----------------
    let runId = null, known = new Set(), started = false;
    let nodes = new Map(), edges = new Map(), parts = [], seenPk = new Set();
    let secs = [], alerts = new Map(), attackers = new Map(), banners = [], bannerT = 0, t = 0;
    let firstTs = null, lastTs = null;

    function reset() {
      nodes = new Map(); edges = new Map(); parts = []; seenPk = new Set(); secs = [];
      alerts = new Map(); attackers = new Map(); banners = []; firstTs = lastTs = null;
      $("#th-feed").innerHTML = "";
      ["#th-pk", "#th-fl", "#th-al"].forEach((i) => ($(i).textContent = "0"));
      $("#th-by").textContent = "0 B";
    }

    // Layout: office computers evenly around an ellipse, internet hosts on an arc to the right.
    // Positions are recomputed when a host appears, and nodes glide to their new place.
    const CX = 380, CY = 530;
    function relayout() {
      const ip2n = (ip) => ip.split(".").reduce((a, b) => a * 256 + (+b || 0), 0);
      const local = [...nodes.values()].filter((n) => n.local).sort((a, b) => ip2n(a.ip) - ip2n(b.ip));
      const ext = [...nodes.values()].filter((n) => !n.local).sort((a, b) => ip2n(a.ip) - ip2n(b.ip));
      local.forEach((n, i) => {
        const a = -Math.PI / 2 + (i / Math.max(1, local.length)) * Math.PI * 2;
        n.tx = CX + Math.cos(a) * 230; n.ty = CY + Math.sin(a) * 190;
      });
      ext.forEach((n, i) => {
        const k = ext.length === 1 ? 0.5 : i / (ext.length - 1);
        const a = lerp(-0.62, 0.62, k);
        n.tx = CX + 120 + Math.cos(a) * 560; n.ty = CY + Math.sin(a) * 300;
      });
    }
    function node(ip) {
      let n = nodes.get(ip);
      if (!n) {
        n = { ip, x: CX, y: CY, tx: CX, ty: CY, bytes: 0, local: isLocal(ip), born: t, hot: 0 };
        if (!n.local) { n.x = CX + 680; }
        nodes.set(ip, n);
        relayout();
      }
      return n;
    }

    // ---------------- stream ----------------
    const es = new EventSource("/stream");
    es.onmessage = (e) => {
      const b = JSON.parse(e.data);
      if (b.type !== "batch") return;
      if (!runId) { if (known.has(b.run_id) && started) return; runId = b.run_id; }
      if (b.run_id !== runId) return;
      const st = b.stats || {};
      $("#th-pk").textContent = (st.total_packets || 0).toLocaleString("en-US");
      $("#th-by").textContent = fmtBytes(st.total_bytes || 0);
      $("#th-fl").textContent = (st.active_flows || 0).toLocaleString("en-US");
      if (st.first_ts) firstTs = st.first_ts;
      if (st.last_ts) lastTs = st.last_ts;
      for (const s of b.seconds || []) secs.push({ sec: s.sec, bytes: s.bytes });
      secs = secs.slice(-120);
      (b.ticker || []).forEach((p, i) => {
        if (seenPk.has(p.id)) return;
        seenPk.add(p.id);
        const a = node(p.src), d = node(p.dst);
        a.bytes += p.length || 0;
        const bad = attackers.has(p.src);
        const rst = (p.flags || "").includes("R");
        parts.push({ a, d, k: -Math.random() * 0.5 - i * 0.012, dur: 0.65, col: bad ? C.red : rst ? C.amber : C.cyan, r: 2 + Math.min(3, Math.log10((p.length || 60) + 1) - 1.4) });
        const key = a.ip < d.ip ? a.ip + "|" + d.ip : d.ip + "|" + a.ip;
        edges.set(key, Math.min(1, (edges.get(key) || 0) + 0.25));
      });
      if (seenPk.size > 5000) seenPk = new Set([...seenPk].slice(-2000));
      const fresh = [];
      for (const a of b.alerts || []) {
        const was = alerts.get(a.id);
        alerts.set(a.id, a);
        if (a.active) attackers.set(a.src, (attackers.get(a.src) || 0) + 1);
        if (!was && a.active) fresh.push(a);
      }
      const open = [...alerts.values()].filter((a) => a.active).length;
      $("#th-al").textContent = open;
      $("#th-al-box").classList.toggle("alarm", open > 0);
      fresh.forEach((a) => {
        node(a.src).hot = 1;
        feed(a);
        if (!banners.some((x) => x.src === a.src) || a.detector === "rule") banners.push(a);
      });
      if (fresh.length) $("#th-status").textContent = `Alert at ${mmss((fresh[0].detected_ts || lastTs || 0) - (firstTs || 0))} into the recording.`;
    };

    function feed(a) {
      const f = document.createElement("a");
      f.className = `feed-item ${a.detector === "statistical" ? "stat" : ""}`;
      f.href = `/#/why/${encodeURIComponent(a.id)}`;
      f.target = "_blank";
      f.style.textDecoration = "none"; f.style.color = "inherit"; f.style.display = "block";
      f.innerHTML = `<div class="ft">${esc(a.title)}</div><div class="fs">${esc(a.explanation).slice(0, 150)}${a.explanation.length > 150 ? "…" : ""}</div>
        <div class="fm">${esc(a.src)}, ${a.detector === "rule" ? "rule-based" : "statistical"} detector, open the evidence</div>`;
      const fd = $("#th-feed");
      fd.prepend(f);
      while (fd.children.length > 6) fd.lastChild.remove();
    }

    // ---------------- start / stop ----------------
    const btn = $("#th-start");
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (started) {
        await fetch("/api/sensor/stop", { method: "POST" }).catch(() => {});
        started = false; btn.textContent = "Start the live demo";
        $("#th-status").textContent = "Stopped.";
        return;
      }
      btn.disabled = true;
      $("#th-status").textContent = "Starting the sensor…";
      try {
        const recs = await getJSON("/api/recordings");
        const rec = recs.find((r) => r.name === DEMO);
        if (!rec) throw new Error("The demo recording is missing: run ./run.sh once to generate it.");
        known = new Set((await getJSON("/api/runs")).map((r) => r.id));
        reset(); runId = null; started = true;
        const r = await fetch("/api/sensor/start", { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode: "replay", recording: rec.path, speed: SPEED }) });
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `server said ${r.status}`);
        $("#th-status").textContent = `Replaying at ${SPEED}× speed. First attack in about 12 s.`;
        btn.textContent = "Stop";
      } catch (err) {
        started = false;
        $("#th-status").textContent = err.message;
      } finally { btn.disabled = false; }
    });

    // if a replay is already running (started from the dashboard, or before a reload), offer Stop
    getJSON("/api/sensor").then((st) => {
      if (st.running) { started = true; btn.textContent = "Stop"; $("#th-status").textContent = "The sensor is running."; }
    }).catch(() => {});

    // ---------------- drawing ----------------
    const lp = loop((dt) => {
      t += dt;
      ctx.clearRect(0, 0, W, H);
      // map backdrop rings
      ctx.strokeStyle = "rgba(120,214,240,0.07)"; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.ellipse(CX, CY, 230, 190, 0, 0, Math.PI * 2); ctx.stroke();
      ctx.fillStyle = C.faint; ctx.font = "500 19px Saira"; ctx.textAlign = "center";
      if (nodes.size) { ctx.fillText("office network", CX, CY + 6); ctx.fillText("internet", CX + 690, CY + 6); }
      for (const n of nodes.values()) { n.x = lerp(n.x, n.tx, Math.min(1, dt * 3)); n.y = lerp(n.y, n.ty, Math.min(1, dt * 3)); }
      // edges, with extra dots along busy conversations (the ticker only carries a sample of packets)
      for (const [k, v] of edges) {
        if (Math.random() < v * 5 * dt) {
          const [a, b] = k.split("|").map((ip) => nodes.get(ip));
          const bad = attackers.has(a.ip) || attackers.has(b.ip);
          const fwd = Math.random() < 0.5;
          parts.push({ a: fwd ? a : b, d: fwd ? b : a, k: 0, dur: 0.7, col: bad ? C.red : C.cyan, r: 2.2 });
        }
        const [a, b] = k.split("|").map((ip) => nodes.get(ip));
        const bad = attackers.has(a.ip) || attackers.has(b.ip);
        ctx.strokeStyle = bad ? `rgba(255,77,94,${0.08 + v * 0.35})` : `rgba(63,224,240,${0.04 + v * 0.18})`;
        ctx.lineWidth = 1 + v * 1.5;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
        const nv = v - dt * 0.25;
        nv <= 0 ? edges.delete(k) : edges.set(k, nv);
      }
      // packets
      parts = parts.filter((p) => p.k < 1);
      for (const p of parts) {
        p.k += dt / p.dur;
        if (p.k < 0) continue;
        const e = clamp(p.k, 0, 1), e0 = Math.max(0, e - 0.12);
        drawPacket(ctx, lerp(p.a.x, p.d.x, e), lerp(p.a.y, p.d.y, e), p.col, p.r, [lerp(p.a.x, p.d.x, e0), lerp(p.a.y, p.d.y, e0)]);
      }
      if (parts.length > 900) parts.splice(0, parts.length - 900);
      // nodes
      const top = [...nodes.values()].sort((a, b) => b.bytes - a.bytes).slice(0, 3).map((n) => n.ip);
      for (const n of nodes.values()) {
        const bad = attackers.has(n.ip);
        const grow = clamp((t - n.born) * 3, 0, 1);
        const r = (4 + Math.min(14, Math.log10(n.bytes + 10) * 2.4)) * grow * (bad ? 1.5 : 1);
        n.hot = Math.max(0, n.hot - dt * 0.4);
        if (bad) {
          const pr = r + 6 + ((t * 26) % 34);
          ctx.strokeStyle = `rgba(255,77,94,${1 - (pr - r - 6) / 34})`; ctx.lineWidth = 2.5;
          ctx.beginPath(); ctx.arc(n.x, n.y, pr, 0, Math.PI * 2); ctx.stroke();
        }
        ctx.fillStyle = bad ? C.red : n.local ? "#123247" : "#0f2635";
        ctx.strokeStyle = bad ? C.red : C.cyan; ctx.lineWidth = 2;
        ctx.shadowColor = bad ? C.red : C.cyan; ctx.shadowBlur = bad ? 24 : 8;
        ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2); ctx.fill(); ctx.stroke(); ctx.shadowBlur = 0;
        if (bad || top.includes(n.ip)) {
          ctx.font = bad ? "600 19px 'JetBrains Mono'" : "15px 'JetBrains Mono'";
          ctx.fillStyle = bad ? C.red : C.ink2; ctx.textAlign = "center";
          ctx.fillText(bad ? `${n.ip}  attacker` : n.ip, n.x, n.y - r - 12);
        }
      }
      // throughput trace with alert markers
      const X0 = 56, X1 = 1100, Y0 = 860, Y1 = 770;
      if (secs.length > 1) {
        const mx = Math.max(2000, ...secs.map((s) => s.bytes));
        const s0 = secs[0].sec, span = Math.max(60, secs[secs.length - 1].sec - s0);
        const xOf = (sec) => X0 + ((sec - s0) / span) * (X1 - X0);
        ctx.strokeStyle = C.cyan; ctx.lineWidth = 2; ctx.shadowColor = C.cyan; ctx.shadowBlur = 10;
        ctx.beginPath();
        secs.forEach((s, i) => { const x = xOf(s.sec), y = Y0 - (s.bytes / mx) * (Y0 - Y1); i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
        ctx.stroke(); ctx.shadowBlur = 0;
        for (const a of alerts.values()) {
          if (a.detector !== "rule" || !a.detected_ts) continue;
          const x = xOf(Math.floor(a.detected_ts));
          if (x < X0 || x > X1) continue;
          ctx.strokeStyle = "rgba(255,77,94,0.8)"; ctx.setLineDash([4, 4]);
          ctx.beginPath(); ctx.moveTo(x, Y1 - 6); ctx.lineTo(x, Y0); ctx.stroke(); ctx.setLineDash([]);
        }
        ctx.fillStyle = C.muted; ctx.font = "15px Saira"; ctx.textAlign = "left";
        ctx.fillText("traffic per second, red lines = alerts", X0, Y1 - 12);
        if (firstTs && lastTs) { ctx.textAlign = "right"; ctx.fillText(`${mmss(lastTs - firstTs)} into the recording`, X1, Y1 - 12); }
      }
      // banners
      const bn = $("#th-banner");
      if (bannerT > 0) { bannerT -= dt; if (bannerT <= 0) bn.classList.remove("is-in"); }
      else if (banners.length) {
        const a = banners.shift();
        $("#th-bt").textContent = `ALERT  ${a.detector === "rule" ? "rule-based" : "statistical"} detector`;
        $("#th-bh").textContent = `${a.title}: ${a.src}`;
        $("#th-bb").textContent = a.explanation;
        bn.classList.add("is-in");
        bannerT = 4.2;
      }
    });
    return {
      enter: () => lp.start(),
      leave: () => lp.stop(),
    };
  },
};
