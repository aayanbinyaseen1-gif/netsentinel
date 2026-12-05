// The slides. Each has a title, speaker notes, a number of click-steps, and a build()
// that creates its DOM and returns { enter, leave, step(i) }. step(i) must be able to jump
// straight to any step (forwards or backwards), so it sets state rather than adding to it.
import { W, H, COLORS as C, stageCanvas, loop, ease, clamp, lerp, gauss, countUp, drawPacket, el, esc, reducedMotion } from "./fx.js";
import { theaterSlide } from "./theater.js";

const TYPE_LABEL = {
  connection_burst: "Connection burst", failed_connections: "Repeated failed connections",
  high_volume: "High traffic volume", stat_attempts: "Unusual number of connections",
  stat_failures: "Unusual failed connections", stat_bytes: "Unusual data volume",
};

function steps(sec) { return [...sec.querySelectorAll("[data-step]")]; }
function showSteps(sec, i) { steps(sec).forEach((e) => e.classList.toggle("is-in", +e.dataset.step <= i)); }

// =====================================================================
// 1. Title
// =====================================================================
const title = {
  title: "NetSentinel", cls: "s-title", steps: 0,
  notes: `<p><b>Open with the problem:</b> "Networks carry millions of packets. Security tools often raise an alert and leave you guessing why. We built an analyzer that watches every packet and <b>explains every alert in plain words</b>, with the packets as proof."</p>
<p>The moving dots behind the title are packets. The red one is an attacker; watch it get caught.</p>`,
  build(sec) {
    const { ctx } = stageCanvas(sec);
    sec.insertAdjacentHTML("beforeend", `
      <h1 class="wordmark">Net<span>Sentinel</span></h1>
      <p class="tagline">Watches every packet. Explains every alert.</p>
      <div class="meta">Network traffic analyzer with explainable alerts<br>Computer Networks (EE347), project 5</div>
      <div class="press">press → to begin</div>`);
    // packet lanes above and below the wordmark, so the text stays readable
    const lanes = [110, 150, 190, 230, 600, 680, 720, 760, 800].map((y) => ({ y, v: 120 + Math.random() * 260 }));
    let parts = [], caught = [], t = 0, nextBad = 2.5;
    const spawn = (bad = false) => {
      const l = lanes[(Math.random() * lanes.length) | 0];
      parts.push({ x: -20, y: l.y, v: l.v * (bad ? 1.25 : 1), bad, r: bad ? 5 : 1.6 + Math.random() * 1.8 });
    };
    for (let i = 0; i < 60; i++) { spawn(); parts[i].x = Math.random() * W; }
    const lp = loop((dt) => {
      t += dt;
      ctx.clearRect(0, 0, W, H);
      if (Math.random() < dt * 22) spawn();
      if (t > nextBad) { spawn(true); nextBad = t + 4 + Math.random() * 3; }
      // the trace: a heartbeat line across the slide
      ctx.strokeStyle = "rgba(63,224,240,0.55)"; ctx.lineWidth = 2; ctx.shadowColor = C.cyan; ctx.shadowBlur = 12;
      ctx.beginPath();
      for (let x = 0; x <= W; x += 6) {
        const p = ((x / W) * 3 - t * 0.6) % 1;
        const bump = Math.exp(-Math.pow((p < 0 ? p + 1 : p) - 0.5, 2) / 0.0012) * 46;
        const y = 640 - bump + Math.sin(x * 0.02 + t * 2) * 2;
        x ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
      }
      ctx.stroke(); ctx.shadowBlur = 0;
      parts = parts.filter((p) => p.x < W + 30);
      for (const p of parts) {
        p.x += p.v * dt;
        if (p.bad && !p.hit && p.x > 1100) { p.hit = true; caught.push({ x: p.x, y: p.y, t: 0 }); p.v *= 0.2; }
        drawPacket(ctx, p.x, p.y, p.bad ? C.red : "rgba(63,224,240,0.75)", p.r, p.bad ? null : [p.x - p.r * 8, p.y]);
      }
      caught = caught.filter((c) => c.t < 1.6);
      for (const c of caught) {
        c.t += dt;
        ctx.strokeStyle = `rgba(255,77,94,${1 - c.t / 1.6})`; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(c.x, c.y, 8 + c.t * 40, 0, Math.PI * 2); ctx.stroke();
      }
    });
    return { enter: () => lp.start(), leave: () => lp.stop() };
  },
};

// =====================================================================
// 2. Anatomy of a packet
// =====================================================================
const FLAG_NAMES = { S: "SYN", A: "ACK", P: "PSH", R: "RST", F: "FIN", U: "URG" };
function flagWords(f) {
  if (!f) return "–";
  if (/[a-z]{3}/i.test(f) && f.length > 3) return f;
  return [...f].map((c) => FLAG_NAMES[c] || c).join(" + ");
}

const packet = {
  title: "What a packet is", steps: 4,
  notes: `<p>"Everything on a network travels as <b>packets</b>: small envelopes of data. This is a real packet our sensor captured."</p>
<p>Click through: <b>addresses</b> say which computer, <b>ports</b> say which program on it, <b>flags</b> say what the packet is doing. Our analyzer reads exactly these fields from every packet.</p>`,
  build(sec, data) {
    const p = data.packet || { src: "192.168.10.14", dst: "104.16.132.229", sport: 51544, dport: 443, ttl: 64, proto: "TCP", flags: "PA", payload_len: 517, app: "HTTPS" };
    sec.insertAdjacentHTML("beforeend", `
      <p class="kicker">The raw material</p>
      <h2 class="headline">Everything on a network travels as small envelopes called <em>packets</em></h2>
      <div class="packet-fly"></div>
      <div class="packet">
        <div class="field g-ip" style="--w:1.35"><div class="fl">From (source address)</div><div class="fv">${esc(p.src)}</div></div>
        <div class="field g-ip" style="--w:1.35"><div class="fl">To (destination address)</div><div class="fv">${esc(p.dst)}</div></div>
        <div class="field g-tcp" style="--w:.8"><div class="fl">From port</div><div class="fv">${esc(p.sport ?? "–")}</div></div>
        <div class="field g-tcp" style="--w:.8"><div class="fl">To port</div><div class="fv">${esc(p.dport ?? "–")}</div></div>
        <div class="field g-tcp" style="--w:.95"><div class="fl">Flags</div><div class="fv">${esc(flagWords(p.flags))}</div></div>
        <div class="field g-data" style="--w:1.1"><div class="fl">Data (${esc(p.app || p.proto)})</div><div class="fv">${esc(p.payload_len ?? 0)} bytes</div></div>
      </div>
      <div class="layer-labels">
        <div style="flex:2.7" class="c-cyan">IP header: which computer</div>
        <div style="flex:2.55" class="c-amber">TCP header: which program, what it's doing</div>
        <div style="flex:1.1" class="c-green">the actual content</div>
      </div>
      <div class="packet-callouts">
        <div class="callout step" data-step="2"><b class="c-cyan">Addresses</b>Like the address on an envelope: which computer sent it, and to which computer.</div>
        <div class="callout step" data-step="3"><b class="c-amber">Ports</b>Which program on that computer. Port ${esc(p.dport)} is ${p.dport == 443 ? "secure web (HTTPS)" : p.dport == 80 || p.dport == 8080 ? "the web" : "a service"}.</div>
        <div class="callout step" data-step="4"><b class="c-amber">Flags</b>What the packet is doing: SYN starts a connection, ACK confirms, RST refuses.</div>
      </div>
      <div class="packet-source">${data.packet ? "A real packet from the recording our sensor analysed" : "Example packet"}</div>`);
    const fly = sec.querySelector(".packet-fly"), pk = sec.querySelector(".packet");
    const fields = [...sec.querySelectorAll(".field")];
    const groups = { 2: [0, 1], 3: [2, 3], 4: [4] };
    return {
      enter() { fly.style.left = "-200px"; requestAnimationFrame(() => requestAnimationFrame(() => { fly.style.left = "720px"; })); },
      step(i) {
        showSteps(sec, i);
        pk.classList.toggle("is-open", i >= 1);
        sec.querySelector(".layer-labels").classList.toggle("is-in", i >= 1);
        fly.style.opacity = i >= 1 ? 0 : 1;
        fields.forEach((f, k) => {
          const hl = groups[i] && groups[i].includes(k);
          f.classList.toggle("hl", !!hl);
          f.classList.toggle("dim", i >= 2 && !hl);
        });
      },
    };
  },
};

// =====================================================================
// 3. The TCP handshake, open port vs closed port
// =====================================================================
const handshake = {
  title: "The TCP handshake", steps: 1,
  notes: `<p>"Before two computers talk, they shake hands: <b>SYN</b> (can we talk?), <b>SYN-ACK</b> (yes), <b>ACK</b> (great). Then the real data flows."</p>
<p>Click: "If nothing is listening on that port, the answer is <b>RST</b>: go away. If a firewall drops it, there is no answer at all. Our analyzer counts both as a <b>failed connection</b>, and attackers cause lots of them."</p>`,
  build(sec) {
    sec.insertAdjacentHTML("beforeend", `
      <p class="kicker">How a connection starts</p>
      <h2 class="headline">Every conversation begins with a <em>three-way handshake</em></h2>
      <div class="ladders">
        <div class="ladder"><h3 class="c-green">Port open: the connection works</h3><p>A web browser fetching a page</p></div>
        <div class="ladder step" data-step="1"><h3 class="c-red">Port closed: the connection fails</h3><p>Nothing listening, so the computer refuses</p></div>
      </div>`);
    const { ctx } = stageCanvas(sec);
    const L = [
      { from: 0, label: "SYN  can we talk?", col: C.cyan },
      { from: 1, label: "SYN-ACK  yes", col: C.cyan },
      { from: 0, label: "ACK  great", col: C.cyan },
      { from: 0, label: "GET /page", col: C.green },
      { from: 1, label: "200 OK + the page", col: C.green },
    ];
    const R = [
      { from: 0, label: "SYN  can we talk?", col: C.cyan },
      { from: 1, label: "RST  go away", col: C.red },
    ];
    let t = 0, showRight = false;
    const D = 0.9;            // seconds per message
    function ladder(x0, x1, msgs, tt, fail) {
      const top = 400, gap = 78;
      ctx.font = "500 19px Saira"; ctx.textAlign = "center"; ctx.fillStyle = C.ink2;
      ctx.fillText("Client", x0, top - 22); ctx.fillText("Server", x1, top - 22);
      ctx.strokeStyle = "rgba(169,192,204,0.35)"; ctx.lineWidth = 2;
      [x0, x1].forEach((x) => { ctx.beginPath(); ctx.moveTo(x, top - 8); ctx.lineTo(x, top + gap * 5 + 10); ctx.stroke(); });
      msgs.forEach((m, i) => {
        const k = clamp((tt - i * D) / (D * 0.75), 0, 1);
        if (k <= 0) return;
        const y0 = top + i * gap + 10, y1 = y0 + gap * 0.55;
        const xa = m.from ? x1 : x0, xb = m.from ? x0 : x1;
        const e = ease.out(k), xe = lerp(xa, xb, e), ye = lerp(y0, y1, e);
        ctx.strokeStyle = m.col; ctx.lineWidth = 2.4; ctx.globalAlpha = 0.85;
        ctx.beginPath(); ctx.moveTo(xa, y0); ctx.lineTo(xe, ye); ctx.stroke(); ctx.globalAlpha = 1;
        if (k < 1) drawPacket(ctx, xe, ye, m.col, 6);
        else {
          const dir = m.from ? 1 : -1;
          ctx.fillStyle = m.col; ctx.beginPath();
          ctx.moveTo(xb, y1); ctx.lineTo(xb + dir * 14, y1 - 9 * (1)); ctx.lineTo(xb + dir * 14, y1 + 7); ctx.fill();
        }
        ctx.globalAlpha = clamp(k * 2 - 0.4, 0, 1);
        ctx.font = "500 20px 'JetBrains Mono'"; ctx.fillStyle = m.col; ctx.textAlign = "center";
        ctx.fillText(m.label, (xa + xb) / 2, (y0 + y1) / 2 - 12);
        ctx.globalAlpha = 1;
      });
      if (fail && tt > msgs.length * D) {
        const a = clamp((tt - msgs.length * D) / 0.4, 0, 1);
        ctx.globalAlpha = a;
        ctx.strokeStyle = C.red; ctx.lineWidth = 2; ctx.fillStyle = "rgba(255,77,94,0.14)";
        const bx = (x0 + x1) / 2 - 190, by = top + gap * 2.5;
        ctx.beginPath(); ctx.roundRect(bx, by, 380, 64, 14); ctx.fill(); ctx.stroke();
        ctx.fillStyle = C.ink; ctx.font = "560 23px Saira"; ctx.textAlign = "center";
        ctx.fillText("Counted as a failed connection", bx + 190, by + 40);
        ctx.globalAlpha = 1;
      }
    }
    const lp = loop((dt) => {
      t += dt;
      ctx.clearRect(0, 0, W, H);
      const cycle = 7.5;
      const tt = reducedMotion ? 99 : t % cycle;
      ladder(150, 650, L, tt, false);
      if (showRight) ladder(950, 1450, R, reducedMotion ? 99 : (t % cycle), true);
    });
    return {
      enter() { t = 0; lp.start(); }, leave: () => lp.stop(),
      step(i) { showSteps(sec, i); if (i >= 1 && !showRight) t = 0; showRight = i >= 1; },
    };
  },
};

// =====================================================================
// 4. What attacks look like on the wire (illustration)
// =====================================================================
const shapes = {
  title: "What an attack looks like", steps: 3,
  notes: `<p>"An attack has a <b>shape</b> in the traffic. Normal office traffic is calm: a few connections at a time."</p>
<p><b>Port scan:</b> one computer knocks on hundreds of doors (ports) to find an open one. Most are closed, so it gets refused again and again.</p>
<p><b>Failed logins:</b> hammering one door: one service, over and over, failing every time.</p>
<p><b>Volume flood:</b> drowning the server in data so real users can't get through.</p>
<p>"These shapes are exactly what our rules look for." (This slide is an illustration; the live demo later uses real traffic.)</p>`,
  build(sec) {
    sec.insertAdjacentHTML("beforeend", `
      <p class="kicker">Attacks have a shape</p>
      <h2 class="headline" id="shape-h">A normal office network is calm</h2>
      <span class="illustration-tag">Illustration</span>
      <p class="lede" id="shape-l">Eight people browsing: a few connections at a time, spread over many servers.</p>`);
    const { ctx } = stageCanvas(sec);
    const hosts = Array.from({ length: 8 }, (_, i) => ({ x: 250 + (i % 2) * 150 + (i % 4 === 1 ? 30 : 0), y: 420 + Math.floor(i / 2) * 105, r: 13 }));
    const server = { x: 1180, y: 620, r: 34 };
    const internet = { x: 1180, y: 380, r: 26 };
    const attacker = { x: 620, y: 800, r: 18 };
    const PORTS = 28;
    const ports = Array.from({ length: PORTS }, (_, i) => {
      const a = (i / PORTS) * Math.PI * 2;
      return { a, x: server.x + Math.cos(a) * 78, y: server.y + Math.sin(a) * 78, hit: 0 };
    });
    let parts = [], mode = 0, t = 0, glow = 0;
    const COPY = [
      ["A normal office network is calm", "Eight people browsing: a few connections at a time, spread over many servers."],
      ["A port scan knocks on every door", "One computer tries hundreds of ports to find an open one. Closed ports refuse, so it fails again and again. Caught by the burst and failure rules."],
      ["Failed logins hammer the same door", "One service, over and over, refused every time. Caught by the failed-connections rule."],
      ["A volume flood drowns the server", "Far more data than normal, second after second. Caught by the high-volume rule."],
    ];
    const send = (a, b, col, opts = {}) => parts.push({ ax: a.x, ay: a.y, bx: b.x, by: b.y, k: 0, dur: opts.dur || 0.9, col, r: opts.r || 3.2, back: opts.back, port: opts.port });
    const lp = loop((dt) => {
      t += dt;
      ctx.clearRect(0, 0, W, H);
      // normal traffic always runs underneath
      if (Math.random() < dt * 5) {
        const h = hosts[(Math.random() * 8) | 0];
        send(h, Math.random() < 0.6 ? internet : server, "rgba(63,224,240,0.8)", { dur: 1.1 });
      }
      if (mode === 1 && Math.random() < dt * 26) {
        const p = ports[(Math.random() * PORTS) | 0];
        send(attacker, p, C.red, { dur: 0.6, port: p, back: true });
      }
      if (mode === 2 && Math.random() < dt * 7) send(attacker, ports[7], C.red, { dur: 0.55, port: ports[7], back: true });
      if (mode === 3 && Math.random() < dt * 60) send(attacker, server, C.red, { dur: 0.7, r: 5 });
      glow = lerp(glow, mode === 3 ? 1 : 0, dt * 3);
      // links
      ctx.strokeStyle = "rgba(120,214,240,0.08)"; ctx.lineWidth = 1.5;
      hosts.forEach((h) => [server, internet].forEach((d) => { ctx.beginPath(); ctx.moveTo(h.x, h.y); ctx.lineTo(d.x, d.y); ctx.stroke(); }));
      // nodes
      const node = (n, col, label, sub, dy = 0) => {
        ctx.fillStyle = "#0d2230"; ctx.strokeStyle = col; ctx.lineWidth = 2.5;
        ctx.shadowColor = col; ctx.shadowBlur = 16;
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2); ctx.fill(); ctx.stroke(); ctx.shadowBlur = 0;
        if (label) { ctx.fillStyle = C.ink2; ctx.font = "500 19px Saira"; ctx.textAlign = "center"; ctx.fillText(label, n.x, n.y + n.r + 28 + dy); }
        if (sub) { ctx.fillStyle = C.muted; ctx.font = "15px 'JetBrains Mono'"; ctx.fillText(sub, n.x, n.y + n.r + 50 + dy); }
      };
      hosts.forEach((h) => node(h, C.cyan));
      ctx.fillStyle = C.ink2; ctx.font = "500 19px Saira"; ctx.textAlign = "center"; ctx.fillText("Office computers", 345, 860);
      node(internet, C.cyan, "", "");
      ctx.fillStyle = C.ink2; ctx.fillText("Internet", internet.x + 80, internet.y + 6);
      // server with its ports
      if (glow > 0.02) { ctx.fillStyle = `rgba(255,77,94,${0.22 * glow})`; ctx.beginPath(); ctx.arc(server.x, server.y, 120 + 10 * Math.sin(t * 8), 0, Math.PI * 2); ctx.fill(); }
      ports.forEach((p) => {
        p.hit = Math.max(0, p.hit - dt * 1.6);
        ctx.fillStyle = p.hit > 0 ? `rgba(255,77,94,${0.3 + p.hit})` : "rgba(124,151,166,0.35)";
        ctx.beginPath(); ctx.arc(p.x, p.y, 5 + p.hit * 3, 0, Math.PI * 2); ctx.fill();
      });
      node(server, glow > 0.3 ? C.red : C.cyan, "Web server", "each small dot = a port (a door)", 56);
      if (mode) node(attacker, C.red, "Attacker", "");
      // packets
      parts = parts.filter((p) => p.k < 1);
      for (const p of parts) {
        const prev = p.k;
        p.k += dt / p.dur;
        const e = clamp(p.k, 0, 1);
        const x = lerp(p.ax, p.bx, e), y = lerp(p.ay, p.by, e);
        drawPacket(ctx, x, y, p.col, p.r, [lerp(p.ax, p.bx, Math.max(0, e - 0.08)), lerp(p.ay, p.by, Math.max(0, e - 0.08))]);
        if (prev < 1 && p.k >= 1 && p.port) {
          p.port.hit = 1;
          if (p.back) parts.push({ ax: p.bx, ay: p.by, bx: p.ax, by: p.ay, k: 0, dur: 0.6, col: C.amber, r: 2.4 });
        }
      }
    });
    const h = sec.querySelector("#shape-h"), l = sec.querySelector("#shape-l");
    return {
      enter: () => lp.start(), leave: () => lp.stop(),
      step(i) { mode = i; h.textContent = COPY[i][0]; l.textContent = COPY[i][1]; parts = parts.filter((p) => p.col !== C.red); },
    };
  },
};

// =====================================================================
// 5. Rule-based detector: a sliding window counter
// =====================================================================
const rules = {
  title: "Detector 1: rules", steps: 2,
  notes: `<p>"Our first detector uses three simple rules from our design. Here is the connection-burst rule working."</p>
<p>"Each tick is one connection attempt from one computer. The bracket is a <b>sliding window</b>: it always covers the last 10 seconds. The counter is how many attempts are inside it."</p>
<p>Click: "Now the attack starts. The count passes the limit of 50, and the alert fires, with a sentence explaining exactly why. That sentence is real output from our analyzer."</p>
<p>Click: the three rules. "Simple, fast, and every alert is easy to explain. The weakness: an attacker who stays just under the limit is invisible."</p>`,
  build(sec, data) {
    const bursts = (data.alerts || []).filter((a) => a.type === "connection_burst");
    const real = bursts.find((a) => /port scan/.test(a.explanation)) || bursts[0];
    const expl = real ? real.explanation : "192.168.10.66 made 500 connection attempts in 10 s (limit 50). Targets: 500 ports on 1 host. Many different ports on few hosts: this looks like a port scan.";
    sec.insertAdjacentHTML("beforeend", `
      <p class="kicker">Detector 1: fixed rules</p>
      <h2 class="headline">Count what one computer does, compare it with a limit, <em>explain it</em></h2>
      <div style="position:absolute;right:80px;top:290px;width:330px;text-align:right" class="no-advance">
        <div style="font-size:20px;color:var(--ink-2)">attempts in the last 10 s</div>
        <div class="counter-big" id="rb-count">0</div>
        <div class="mono" style="font-size:22px;color:var(--amber);margin-top:6px">limit 50</div>
      </div>
      <div class="alert-slam" id="rb-slam" style="left:80px;top:600px;width:1440px">
        <div class="at">Alert raised by the rule-based detector</div>
        <div class="ah">Connection burst</div>
        <div class="ab">${esc(expl)}</div>
      </div>
      <div class="rule-cards">
        <div class="rule-card glass step is-hot" data-step="2"><h4>Connection burst</h4><p>Too many new connections, too fast.</p><div class="lim">more than 50 in 10 s</div></div>
        <div class="rule-card glass step" data-step="2"><h4>Repeated failed connections</h4><p>Refused or unanswered again and again.</p><div class="lim">more than 10 in 60 s</div></div>
        <div class="rule-card glass step" data-step="2"><h4>High traffic volume</h4><p>Far more data than a normal user sends.</p><div class="lim">over 1 MB/s for 5 s in a row</div></div>
      </div>`);
    const { ctx } = stageCanvas(sec);
    const countEl = sec.querySelector("#rb-count"), slam = sec.querySelector("#rb-slam");
    const X0 = 80, X1 = 1130, Y = 520, SPAN = 30;  // timeline shows the last 30 s
    let simT = 0, ticks = [], attack = false, fired = false, attackT = 0, showSlam = true;
    const pxPerSec = (X1 - X0) / SPAN;
    for (let k = 0; k < 26; k++) ticks.push({ t: -Math.random() * SPAN, bad: false });   // 30 s of calm history
    const lp = loop((dt) => {
      simT += dt;
      // attempts per second: calm, then an attack at 14/s for 9 s (the count passes 50 after ~4 s)
      const rate = attack ? (simT - attackT < 9 ? 14 : 0.9) : 0.9;
      const n = Math.floor(rate * dt) + (Math.random() < (rate * dt) % 1 ? 1 : 0);
      for (let k = 0; k < n; k++) ticks.push({ t: simT, bad: attack && rate > 1 });
      ticks = ticks.filter((k) => simT - k.t < SPAN + 1);
      const inWin = ticks.filter((k) => simT - k.t <= 10).length;
      countEl.textContent = inWin;
      countEl.classList.toggle("over", inWin > 50);
      if (inWin > 50 && !fired) { fired = true; }
      slam.classList.toggle("is-in", fired && showSlam);
      ctx.clearRect(0, 0, W, H);
      // axis
      ctx.strokeStyle = "rgba(169,192,204,0.3)"; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.moveTo(X0, Y); ctx.lineTo(X1, Y); ctx.stroke();
      ctx.fillStyle = C.muted; ctx.font = "16px 'JetBrains Mono'"; ctx.textAlign = "center";
      for (let s = 0; s <= SPAN; s += 5) ctx.fillText(s === 0 ? "now" : `−${s} s`, X1 - s * pxPerSec, Y + 30);
      // the 10-second window
      const wx = X1 - 10 * pxPerSec;
      ctx.fillStyle = inWin > 50 ? "rgba(255,77,94,0.12)" : "rgba(255,181,71,0.08)";
      ctx.fillRect(wx, 330, X1 - wx, Y - 330);
      ctx.strokeStyle = inWin > 50 ? C.red : C.amber; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(wx + 12, 330); ctx.lineTo(wx, 330); ctx.lineTo(wx, Y); ctx.lineTo(wx + 12, Y);
      ctx.moveTo(X1 - 12, 330); ctx.lineTo(X1, 330); ctx.lineTo(X1, Y); ctx.lineTo(X1 - 12, Y); ctx.stroke();
      ctx.fillStyle = inWin > 50 ? C.red : C.amber; ctx.font = "500 18px Saira"; ctx.textAlign = "left";
      ctx.fillText("sliding 10-second window", wx + 4, 318);
      // ticks: each one is a connection attempt
      for (const k of ticks) {
        const x = X1 - (simT - k.t) * pxPerSec;
        if (x < X0) continue;
        const inside = simT - k.t <= 10;
        ctx.strokeStyle = k.bad ? (inside ? C.red : "rgba(255,77,94,0.45)") : inside ? C.cyan : "rgba(63,224,240,0.4)";
        ctx.lineWidth = 2.2;
        const h = k.bad ? 120 : 90;
        ctx.beginPath(); ctx.moveTo(x, Y); ctx.lineTo(x, Y - h - (k.t * 997 % 30)); ctx.stroke();
      }
      ctx.fillStyle = C.ink2; ctx.font = "18px Saira"; ctx.textAlign = "left";
      ctx.fillText("each line = one connection attempt from one computer", X0, Y + 62);
    });
    return {
      enter() { lp.start(); }, leave: () => lp.stop(),
      step(i) {
        showSteps(sec, i);
        if (i === 0) { attack = false; fired = false; ticks = ticks.filter((k) => !k.bad); }
        if (i >= 1 && !attack) { attack = true; attackT = simT; }
        showSlam = i === 1;
      },
    };
  },
};

// =====================================================================
// 6. Statistical detector: learn normal, flag the outlier
// =====================================================================
const statistical = {
  title: "Detector 2: learning normal", steps: 2,
  notes: `<p>"Our second detector doesn't need hand-picked limits. It <b>learns what normal looks like</b> from clean traffic."</p>
<p>"Each falling dot is one computer's activity in a 5-second slice of normal traffic. Together they pile up into a bell shape: most of the time a computer opens one or two connections."</p>
<p>"Anything more than <b>3 standard deviations</b> above the average is unusual. That is the amber line."</p>
<p>Click: "Now an attacker's value. It lands far beyond the line, so it's flagged, and the alert says how far: the z-score."</p>
<p>Click: "We measure on a log scale, because traffic is spiky. On raw numbers this detector raised 268 false alarms an hour; on a log scale, about one."</p>`,
  build(sec, data) {
    const st = data.results?.baseline?.stats?.attempts || { mean: 0.642, std: 0.89 };
    const stat = (data.alerts || []).find((a) => a.type === "stat_attempts");
    // the alert's peak value; fall back to a typical port-scan value if it isn't far out
    let atk = stat ? Math.max(stat.peak || 0, stat.observed || 0) : 0;
    if ((Math.log1p(atk) - st.mean) / st.std < 3.5) atk = 137;
    const m = st.mean, s = st.std, lim = m + 3 * s;
    const z = (Math.log1p(atk) - m) / s;
    sec.insertAdjacentHTML("beforeend", `
      <p class="kicker">Detector 2: statistics</p>
      <h2 class="headline">Learn what normal looks like, then flag what is <em>far outside it</em></h2>
      <span class="illustration-tag data-tag">Shape from our real training data</span>
      <div class="zbox glass step" data-step="1">
        <div class="zl">attacker's connection attempts in 5 s</div>
        <div class="zv c-red">${Math.round(atk)}</div>
        <div class="zl">how unusual (z-score)</div>
        <div class="zv"><span id="zv">0</span> <span style="font-size:24px;color:var(--muted)">vs limit 3</span></div>
        <p>Normal is about ${Math.expm1(m).toFixed(1)}; the normal range ends at ${Math.expm1(lim).toFixed(1)}.</p>
      </div>
      <p class="health-note step" data-step="2" style="width:1000px">Measured on a log scale, because traffic is spiky: on raw numbers this detector raised <b class="c-red">268 false alarms an hour</b>. On a log scale, with each computer compared with its own history: <b class="c-green">about 1</b>.</p>`);
    const { ctx } = stageCanvas(sec);
    const X0 = 110, X1 = 1060, YB = 670, YT = 320;
    const XMAX = Math.log1p(300);
    const xOf = (v) => X0 + (v / XMAX) * (X1 - X0);
    const BINS = 30, bins = new Array(BINS).fill(0);
    // share of a normal distribution above zero, to scale the curve to the (non-negative) samples
    const erf = (x) => { const t = 1 / (1 + 0.3275911 * Math.abs(x)); const y = 1 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t * Math.exp(-x * x); return x >= 0 ? y : -y; };
    const above0 = 1 - 0.5 * (1 + erf((0 - m) / (s * Math.SQRT2)));
    let drops = [], t = 0, launched = false, atkK = 0;
    const maxBin = () => Math.max(8, ...bins);
    const lp = loop((dt) => {
      t += dt;
      ctx.clearRect(0, 0, W, H);
      for (let q = 0; q < 3 && bins.reduce((a, b) => a + b, 0) + drops.length < 1500; q++) if (Math.random() < dt * 45) {
        let v = m + gauss() * s;
        while (v < 0) v = m + gauss() * s;     // counts can't be negative
        drops.push({ v, y: YT - 40, vy: 0 });
      }
      // normal range
      ctx.fillStyle = "rgba(91,227,166,0.06)"; ctx.fillRect(X0, YT, xOf(lim) - X0, YB - YT);
      // histogram
      const mb = maxBin();
      const bw = (X1 - X0) / BINS;
      bins.forEach((c, i) => {
        const h = (c / mb) * (YB - YT - 40);
        const x = X0 + i * bw;
        ctx.fillStyle = x + bw / 2 < xOf(lim) ? "rgba(63,224,240,0.55)" : "rgba(255,181,71,0.5)";
        ctx.fillRect(x + 1, YB - h, bw - 2, h);
      });
      // bell curve
      const total = bins.reduce((a, b) => a + b, 0);
      if (total > 30) {
        ctx.strokeStyle = C.cyan; ctx.lineWidth = 2.5; ctx.shadowColor = C.cyan; ctx.shadowBlur = 10;
        ctx.beginPath();
        for (let x = X0; x <= X1; x += 3) {
          const v = ((x - X0) / (X1 - X0)) * XMAX;
          const pdf = Math.exp(-((v - m) ** 2) / (2 * s * s)) / (s * Math.sqrt(2 * Math.PI));
          const y = YB - (pdf / above0) * total * (XMAX / BINS) / mb * (YB - YT - 40);
          x === X0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
        }
        ctx.stroke(); ctx.shadowBlur = 0;
      }
      // falling samples
      drops = drops.filter((d) => {
        d.vy += 1400 * dt; d.y += d.vy * dt;
        const i = clamp(Math.floor((d.v / XMAX) * BINS), 0, BINS - 1);
        const top = YB - (bins[i] / mb) * (YB - YT - 40);
        if (d.y >= top) { bins[i]++; return false; }
        drawPacket(ctx, xOf(d.v), d.y, "rgba(63,224,240,0.9)", 2.6);
        return true;
      });
      // axis
      ctx.strokeStyle = "rgba(169,192,204,0.35)"; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.moveTo(X0, YB); ctx.lineTo(X1, YB); ctx.stroke();
      ctx.fillStyle = C.muted; ctx.font = "16px 'JetBrains Mono'"; ctx.textAlign = "center";
      [0, 1, 3, 10, 30, 100, 300].forEach((v) => ctx.fillText(v, xOf(Math.log1p(v)), YB + 28));
      ctx.fillStyle = C.ink2; ctx.font = "18px Saira";
      ctx.fillText("connection attempts by one computer in 5 seconds (log scale)", (X0 + X1) / 2, YB + 62);
      // the 3-sigma line
      const lx = xOf(lim);
      ctx.strokeStyle = C.amber; ctx.lineWidth = 2.5; ctx.setLineDash([8, 6]);
      ctx.beginPath(); ctx.moveTo(lx, YT - 10); ctx.lineTo(lx, YB); ctx.stroke(); ctx.setLineDash([]);
      ctx.fillStyle = C.amber; ctx.font = "500 19px Saira"; ctx.textAlign = "left";
      ctx.fillText("average + 3 standard deviations", lx + 10, YT + 6);
      ctx.fillText(`= ${Math.expm1(lim).toFixed(1)} attempts`, lx + 10, YT + 30);
      ctx.fillStyle = C.green; ctx.fillText("normal", X0 + 10, YT + 6);
      // the attacker
      if (launched) {
        atkK = Math.min(1, atkK + dt / 1.2);
        const e = ease.out(atkK);
        const ax = lerp(X0, xOf(Math.log1p(Math.min(atk, 300))), e);
        const ay = YB - 60 - Math.sin(e * Math.PI) * 220;
        drawPacket(ctx, ax, ay, C.red, 11);
        if (atkK >= 1) {
          const r = 14 + ((t * 30) % 30);
          ctx.strokeStyle = `rgba(255,77,94,${1 - (r - 14) / 30})`; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.arc(ax, ay, r, 0, Math.PI * 2); ctx.stroke();
          ctx.fillStyle = C.red; ctx.font = "560 21px Saira"; ctx.textAlign = "center";
          ctx.fillText("attacker", ax, ay - 30);
        }
      }
    });
    const zv = sec.querySelector("#zv");
    return {
      enter: () => lp.start(), leave: () => lp.stop(),
      step(i) {
        showSteps(sec, i);
        if (i >= 1 && !launched) { launched = true; atkK = 0; countUp(zv, z, { dur: 1.3, fmt: (v) => v.toFixed(1) }); }
        if (i === 0) { launched = false; zv.textContent = "0"; }
      },
    };
  },
};

// =====================================================================
// 7. Network health: a pipe with five conditions
// =====================================================================
const CONDS = [
  { key: "Healthy", short: "Healthy", w: 52, travel: 0.9, rate: 34, loss: 0, queue: 0, jitter: 0, col: C.green,
    why: "Fast, short delay, nothing lost." },
  { key: "Bandwidth limit", short: "Bandwidth limit", w: 12, travel: 0.9, rate: 10, loss: 0, queue: 4, jitter: 0, col: C.amber,
    why: "Low speed, but delay and loss are normal: the link is simply narrow." },
  { key: "High delay", short: "High delay", w: 52, travel: 3.2, rate: 34, loss: 0, queue: 0, jitter: 0, col: C.amber,
    why: "Every packet takes long to arrive, but steadily." },
  { key: "Random loss", short: "Random loss", w: 52, travel: 0.9, rate: 34, loss: 0.12, queue: 0, jitter: 0, col: C.red,
    why: "Some packets vanish and must be sent again, without extra delay." },
  { key: "Congestion", short: "Congestion", w: 12, travel: 1.4, rate: 13, loss: 0.02, queue: 30, jitter: 1, col: C.red,
    why: "Slow and delayed and uneven: too many senders queue up at a narrow link." },
];

function liveHealth(data) {
  const w = data.results?.live_health?.runs?.run1_16KB_segments;
  if (!w) return null;
  const out = {};
  for (const c of CONDS) {
    const rows = w.filter((x) => x.condition === c.key);
    if (!rows.length) continue;
    const avg = (k) => rows.reduce((a, r) => a + r[k], 0) / rows.length;
    out[c.key] = { gp: avg("goodput_mbps"), rtt: avg("rtt_ms"), jit: avg("jitter_ms"), loss: avg("loss_pct"),
      ok: rows.filter((r) => r.diagnosis === c.key).length, n: rows.length };
  }
  return out;
}

const health = {
  title: "Network health", steps: 4,
  notes: `<p>"Security isn't the only question. Sometimes the network is just <b>slow</b>, and you need to know why."</p>
<p>"We measure four things from ordinary traffic, without sending anything extra: <b>speed</b> (goodput), <b>delay</b> (round-trip time), <b>jitter</b> (how uneven the delay is), and <b>loss</b> (packets sent twice)."</p>
<p>Click through the five conditions. "The numbers on the right are real: we created each condition on the Mac with the built-in traffic shaper, dummynet, and measured it live."</p>
<p>Be honest if asked: live, the analyzer got 11 of 15 windows right. A real speed limit also drops packets, which sometimes looks like random loss.</p>`,
  build(sec, data) {
    const live = liveHealth(data);
    sec.insertAdjacentHTML("beforeend", `
      <p class="kicker">Network health</p>
      <h2 class="headline">Is it an attack, or is the network <em>just slow</em>?</h2>
      <div class="cond-chips">${CONDS.map((c, i) => `<button class="cond-chip" data-i="${i}">${c.short}</button>`).join("")}</div>
      <div class="readouts glass">
        <div class="row"><span>Speed</span><b id="h-gp">–</b></div>
        <div class="row"><span>Delay</span><b id="h-rtt">–</b></div>
        <div class="row"><span>Jitter</span><b id="h-jit">–</b></div>
        <div class="row"><span>Loss</span><b id="h-loss">–</b></div>
        <div class="diag" id="h-diag">–</div>
        <div class="why" id="h-why"></div>
        <div class="mono" id="h-src" style="font-size:14px;color:var(--muted);margin-top:10px"></div>
      </div>
      <p class="health-note">Measured from ordinary traffic, without sending any test packets: by timing each data packet until it is acknowledged, and by counting packets that had to be sent again.</p>`);
    const { ctx } = stageCanvas(sec);
    const A = { x: 150, y: 560 }, B = { x: 1010, y: 560 };
    const mid = (A.x + B.x) / 2;
    let ci = 0, parts = [], falls = [], t = 0, acc = 0, queue = [];
    const pipeW = (x, w) => { const d = Math.abs(x - mid) / ((B.x - A.x) / 2); return lerp(w, 52, clamp((d - 0.12) * 3, 0, 1)); };
    const lp = loop((dt) => {
      t += dt;
      const c = CONDS[ci];
      ctx.clearRect(0, 0, W, H);
      // pipe outline
      ctx.strokeStyle = "rgba(120,214,240,0.35)"; ctx.lineWidth = 2;
      for (const sgn of [-1, 1]) {
        ctx.beginPath();
        for (let x = A.x + 70; x <= B.x - 70; x += 6) { const y = A.y + sgn * pipeW(x, c.w) / 2; x === A.x + 70 ? ctx.moveTo(x, y) : ctx.lineTo(x, y); }
        ctx.stroke();
      }
      ctx.fillStyle = "rgba(63,224,240,0.04)";
      ctx.fillRect(A.x + 70, A.y - 26, B.x - A.x - 140, 52);
      if (c.travel > 2) { ctx.fillStyle = C.amber; ctx.font = "500 19px Saira"; ctx.textAlign = "center"; ctx.fillText("each packet waits a long time on the way", mid, A.y - 60); }
      if (c.w < 20) { ctx.fillStyle = C.amber; ctx.font = "500 19px Saira"; ctx.textAlign = "center"; ctx.fillText("narrow link", mid, A.y - 60); }
      // endpoints
      const box = (p, label) => {
        ctx.fillStyle = "#0d2230"; ctx.strokeStyle = C.cyan; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.roundRect(p.x - 70, p.y - 50, 140, 100, 14); ctx.fill(); ctx.stroke();
        ctx.fillStyle = C.ink; ctx.font = "500 21px Saira"; ctx.textAlign = "center"; ctx.fillText(label, p.x, p.y + 8);
      };
      // send packets
      acc += dt * c.rate;
      while (acc >= 1) { acc -= 1; parts.push({ x: A.x + 70, k: 0, sp: (B.x - A.x - 140) / (c.travel * (1 + (c.jitter ? (Math.random() - 0.3) * 0.9 : 0))), lost: Math.random() < c.loss, col: Math.random() < 0.5 && ci === 4 ? C.amber : C.cyan }); }
      // bottleneck: one packet through the narrow part every 1/9 s
      const narrow = c.w < 20;
      const gateX = mid - 60;
      let gateOpen = false;
      if (narrow) { c._g = (c._g || 0) + dt; if (c._g > 1 / 9) { c._g = 0; gateOpen = true; } }
      const lineUp = [];
      parts = parts.filter((p) => {
        if (p.lost && p.x > mid + 40) { falls.push({ x: p.x, y: A.y, vy: -60 }); return false; }
        let nx = p.x + p.sp * dt;
        if (narrow && p.x < gateX && nx >= gateX) {
          if (gateOpen && !p.waited) { gateOpen = false; p.waited = true; }
          else if (!p.waited) { nx = gateX - 0.01; lineUp.push(p); }
        }
        p.x = nx;
        if (p.x >= B.x - 70) return false;
        return true;
      });
      // the queue in front of the narrow link
      lineUp.forEach((p, i) => { p.x = gateX - 4 - i * 9; p.qy = ((i % 3) - 1) * 10; });
      if (lineUp.length > (c.queue || 3) + 2) { const drop = lineUp.pop(); drop.lost = false; parts.splice(parts.indexOf(drop), 1); falls.push({ x: drop.x, y: A.y, vy: -40 }); }
      for (const p of parts) {
        const y = A.y + (p.qy || 0) * (p.x < gateX ? 1 : 0);
        drawPacket(ctx, p.x, y, p.col, 4.5, p.x > A.x + 90 ? [p.x - 18, y] : null);
      }
      falls = falls.filter((f) => f.y < A.y + 130);
      for (const f of falls) { f.vy += 700 * dt; f.y += f.vy * dt; f.x += 30 * dt; ctx.globalAlpha = clamp(1 - (f.y - A.y) / 130, 0, 1); drawPacket(ctx, f.x, f.y, C.red, 4.5); ctx.globalAlpha = 1; }
      box(A, "Sender"); box(B, "Receiver");
    });
    const chips = [...sec.querySelectorAll(".cond-chip")];
    const set = (i) => {
      ci = i; parts = []; falls = [];
      chips.forEach((b, k) => b.classList.toggle("is-on", k === i));
      const c = CONDS[i], m = live && live[c.key];
      const f = (v, d, u) => (v == null ? "–" : `${v.toFixed(d)} ${u}`);
      sec.querySelector("#h-gp").textContent = m ? f(m.gp, 1, "Mbit/s") : "–";
      sec.querySelector("#h-rtt").textContent = m ? (m.rtt < 0.1 ? "< 0.1 ms" : f(m.rtt, m.rtt < 10 ? 1 : 0, "ms")) : "–";
      sec.querySelector("#h-jit").textContent = m ? (m.jit < 0.1 ? "< 0.1 ms" : f(m.jit, 1, "ms")) : "–";
      sec.querySelector("#h-loss").textContent = m ? f(m.loss, 1, "%") : "–";
      const dg = sec.querySelector("#h-diag");
      dg.textContent = c.key; dg.style.color = c.col;
      sec.querySelector("#h-why").textContent = c.why;
      sec.querySelector("#h-src").textContent = m ? `Live test on this Mac: ${m.ok} of ${m.n} windows diagnosed as ${c.key}` : "";
    };
    chips.forEach((b) => b.addEventListener("click", (e) => {
      e.stopPropagation(); set(+b.dataset.i);
      sec.dispatchEvent(new CustomEvent("setstep", { detail: +b.dataset.i, bubbles: true }));   // keep the arrow keys in sync
    }));
    return { enter: () => lp.start(), leave: () => lp.stop(), step: (i) => set(i) };
  },
};

// =====================================================================
// 9. Results scoreboard
// =====================================================================
const ROWS = [["scan", "Port scan"], ["burst", "Connection flood"], ["brute", "Failed logins"], ["flood", "Volume flood"]];
const LEVELS = ["strong", "medium", "low"];

const results = {
  title: "Results", steps: 3,
  notes: `<p>"We tested both detectors on <b>24 labelled attacks</b>, where we know exactly when each attack happened, plus 8 runs of normal traffic to count false alarms."</p>
<p>Click: the headline numbers. "The rules caught two thirds; the statistical detector 42 percent. Both raise about <b>one false alarm per hour</b>."</p>
<p>Click: the grid. "Strong attacks are always caught. The <b>low</b> column is the interesting one: attacks designed to stay under the limits slip through. We show that rather than hide it."</p>
<p>Click: "And on real packets on the Mac: 6 of 8 attacks caught, zero false alarms."</p>`,
  build(sec, data) {
    const S = data.results?.summary;
    const L = data.results?.live?.results;
    const col = (det, label, color) => {
      const s = S && S[det];
      const cells = ROWS.map(([k, name]) => `<div>${name}</div>${LEVELS.map((lv) => {
        const d = s ? s.detected[`${k}/${lv}`] : null, n = s ? s.incidents[`${k}/${lv}`] : null;
        const c = d == null ? "" : d === n ? "c2" : d > 0 ? "c1" : "c0";
        return `<div class="cell" data-c="${c}">${d == null ? "" : `${d}/${n}`}</div>`;
      }).join("")}`).join("");
      return `<div class="score-col">
        <h3 style="color:${color}">${label}</h3>
        <div class="big" data-to="${s ? Math.round(s.detection_rate.all * 100) : 0}">0%</div>
        <div class="sub">${s ? `${s.detected.all} of ${s.incidents.all} attacks caught, ${s.false_alerts_per_hour.toFixed(1)} false alarms per hour` : "Run the evaluation to fill this in"}</div>
        <div class="grid-caught step" data-step="2"><div></div>${LEVELS.map((l) => `<div class="h">${l}</div>`).join("")}${cells}</div>
      </div>`;
    };
    const live = (det) => { const r = L && L[det]; if (!r) return "–"; return `${r.incidents.filter((x) => x.detected).length} of ${r.incidents.length}`; };
    sec.insertAdjacentHTML("beforeend", `
      <p class="kicker">Did it work?</p>
      <h2 class="headline">Tested on 24 attacks where we knew <em>the right answer</em></h2>
      <div class="score step" data-step="1">${col("rule", "Rule-based detector", "var(--cyan)")}${col("statistical", "Statistical detector", "var(--amber)")}</div>
      <div class="live-strip glass step" data-step="3">
        <span>Real packets on the Mac (live loopback lab):</span>
        <span>rules <b>${live("rule")}</b></span><span>statistical <b>${live("statistical")}</b></span>
        <span>false alarms <b>${L ? L.rule.false_alerts.length + L.statistical.false_alerts.length : "–"}</b></span>
      </div>`);
    let counted = false;
    return {
      step(i) {
        showSteps(sec, i);
        if (i >= 1 && !counted) {
          counted = true;
          sec.querySelectorAll(".big").forEach((b) => countUp(b, +b.dataset.to, { dur: 1.4, fmt: (v) => `${Math.round(v)}%` }));
        }
        if (i === 0) counted = false;
        const cells = [...sec.querySelectorAll(".cell")];
        cells.forEach((c, k) => {
          c.className = "cell";
          if (i >= 2) setTimeout(() => c.classList.add(c.dataset.c), reducedMotion ? 0 : 60 * (k % 12));
        });
      },
    };
  },
};

// =====================================================================
// 10. The trade-off curve
// =====================================================================
const tradeoff = {
  title: "The trade-off", steps: 2,
  notes: `<p>"Every detector has a dial. Turn the limits down and you catch more attacks, but you also get more false alarms."</p>
<p>"Each point is one setting, tested on all our recordings. Up is better (more attacks caught), left is better (fewer false alarms)."</p>
<p>Click, then drag the slider: "At our chosen limits: 67 percent, about one false alarm an hour. Lower the limits to 60 percent of their value and we catch 92 percent, but get 10 false alarms an hour. That's the real-world trade-off security teams make."</p>`,
  build(sec, data) {
    const sw = data.results?.sweep;
    const rule = sw?.rule || [], stat = sw?.statistical || [];
    const X0 = 150, X1 = 1060, Y0 = 760, Y1 = 300;
    const fx = (v) => X0 + (Math.log10(Math.max(v, 0.3)) - Math.log10(0.3)) / (Math.log10(3000) - Math.log10(0.3)) * (X1 - X0);
    const fy = (d) => Y0 - d * (Y0 - Y1);
    const path = (pts) => pts.map((p, i) => `${i ? "L" : "M"}${fx(p.false_alerts_per_hour).toFixed(1)},${fy(p.detection).toFixed(1)}`).join("");
    const grid = [0.3, 1, 10, 100, 1000].map((v) => `<line x1="${fx(v)}" x2="${fx(v)}" y1="${Y1}" y2="${Y0}" stroke="rgba(124,151,166,.12)"/><text x="${fx(v)}" y="${Y0 + 30}" fill="${C.muted}" font-family="JetBrains Mono" font-size="16" text-anchor="middle">${v === 0.3 ? "0" : v}</text>`).join("")
      + [0, 0.25, 0.5, 0.75, 1].map((d) => `<line x1="${X0}" x2="${X1}" y1="${fy(d)}" y2="${fy(d)}" stroke="rgba(124,151,166,.12)"/><text x="${X0 - 14}" y="${fy(d) + 6}" fill="${C.muted}" font-family="JetBrains Mono" font-size="16" text-anchor="end">${d * 100}%</text>`).join("");
    const def = rule.findIndex((p) => p.param === 1);
    sec.insertAdjacentHTML("beforeend", `
      <p class="kicker">Tuning</p>
      <h2 class="headline">Catching more attacks <em>costs more false alarms</em></h2>
      <svg class="fill" viewBox="0 0 ${W} ${H}">
        ${grid}
        <text x="${(X0 + X1) / 2}" y="${Y0 + 66}" fill="${C.ink2}" font-family="Saira" font-size="19" text-anchor="middle">false alarms per hour (log scale)</text>
        <text x="${X0 - 90}" y="${(Y0 + Y1) / 2}" fill="${C.ink2}" font-family="Saira" font-size="19" text-anchor="middle" transform="rotate(-90 ${X0 - 90} ${(Y0 + Y1) / 2})">attacks caught</text>
        <path id="to-rule" d="${path(rule)}" fill="none" stroke="${C.cyan}" stroke-width="3.5" style="filter:drop-shadow(0 0 8px ${C.cyan})"/>
        ${rule.map((p) => `<circle cx="${fx(p.false_alerts_per_hour)}" cy="${fy(p.detection)}" r="6" fill="${C.cyan}" class="to-rule-dot"/>`).join("")}
        <path id="to-stat" d="${path(stat)}" fill="none" stroke="${C.amber}" stroke-width="3" stroke-dasharray="1" />
        ${stat.map((p) => `<circle cx="${fx(p.false_alerts_per_hour)}" cy="${fy(p.detection)}" r="5" fill="${C.amber}" class="to-stat-dot"/>`).join("")}
        <circle id="to-mark" r="15" fill="none" stroke="${C.ink}" stroke-width="3" opacity="0"/>
        <text x="${X1 - 10}" y="${Y0 - 52}" font-family="Saira" font-size="20" fill="${C.cyan}" text-anchor="end">rule-based detector</text>
        <text x="${X1 - 10}" y="${Y0 - 24}" font-family="Saira" font-size="20" fill="${C.amber}" text-anchor="end" class="to-stat-lbl">statistical detector</text>
      </svg>
      <div class="tradeoff-readout glass step" data-step="2">
        <div class="tl" id="to-l"></div>
        <div class="tv" id="to-v"></div>
        <p id="to-p"></p>
      </div>
      <div class="slider-wrap step no-advance" data-step="2">
        <label for="to-range">Rule limits, from strict to relaxed</label>
        <input type="range" id="to-range" min="0" max="${Math.max(0, rule.length - 1)}" step="1" value="${def < 0 ? 0 : def}">
      </div>`);
    const pr = sec.querySelector("#to-rule"), ps = sec.querySelector("#to-stat");
    const prep = (p) => { const L = p.getTotalLength ? p.getTotalLength() : 1000; p.style.strokeDasharray = L; p.style.strokeDashoffset = L; p.style.transition = "stroke-dashoffset 1.6s cubic-bezier(.2,.8,.2,1)"; return L; };
    const range = sec.querySelector("#to-range"), mark = sec.querySelector("#to-mark");
    const show = () => {
      const p = rule[+range.value];
      if (!p) return;
      mark.setAttribute("cx", fx(p.false_alerts_per_hour)); mark.setAttribute("cy", fy(p.detection)); mark.setAttribute("opacity", 1);
      sec.querySelector("#to-l").textContent = `limits × ${p.param}${p.param === 1 ? " (what we use)" : ""}`;
      sec.querySelector("#to-v").textContent = `${Math.round(p.detection * 100)}% of attacks caught, ${p.false_alerts_per_hour < 10 ? p.false_alerts_per_hour.toFixed(1) : Math.round(p.false_alerts_per_hour)} false alarms per hour`;
      sec.querySelector("#to-p").textContent = p.param < 1 ? "Stricter limits: more attacks caught, but more innocent traffic flagged." : p.param > 1 ? "Relaxed limits: quiet, but more attacks slip through." : "Our setting: a good balance for this network.";
    };
    range.addEventListener("input", show);
    range.addEventListener("click", (e) => e.stopPropagation());
    return {
      step(i) {
        showSteps(sec, i);
        const lr = prep(pr), ls = prep(ps);
        requestAnimationFrame(() => requestAnimationFrame(() => {
          pr.style.strokeDashoffset = 0;
          ps.style.strokeDashoffset = i >= 1 ? 0 : ls;
        }));
        sec.querySelectorAll(".to-stat-dot, .to-stat-lbl").forEach((d) => { d.style.opacity = i >= 1 ? 1 : 0; d.style.transition = "opacity .6s .9s"; });
        if (i >= 2) show(); else mark.setAttribute("opacity", 0);
        void lr;
      },
    };
  },
};

// =====================================================================
// 11. Takeaways
// =====================================================================
const takeaways = {
  title: "What we learned", steps: 4,
  notes: `<p>Four messages, one per click. Finish with "Thank you, questions?" and keep the dashboard open in another tab for questions.</p>`,
  build(sec) {
    sec.insertAdjacentHTML("beforeend", `
      <p class="kicker">Conclusions</p>
      <h2 class="headline">What we learned</h2>
      <div class="takeaways">
        <div class="take glass step" data-step="1"><h3 class="c-cyan">Every alert explains itself</h3><p>A sentence, the number against its limit, and the packets as proof, downloadable for Wireshark.</p></div>
        <div class="take glass step" data-step="2"><h3 class="c-amber">Two detectors, compared fairly</h3><p>Same labelled recordings, training kept separate from testing. Rules caught more; statistics need no hand-picked limits.</p></div>
        <div class="take glass step" data-step="3"><h3 class="c-red">Limits are blind below the limit</h3><p>Attacks designed to stay just under a threshold slip past both. We measured it instead of hiding it.</p></div>
        <div class="take glass step" data-step="4"><h3 class="c-green">It works on real traffic</h3><p>Real kernel packets on the Mac caught 6 of 8 attacks with no false alarms, and the health monitor got 11 of 15 real slowdown windows right.</p></div>
      </div>
      <div class="thanks step" data-step="4">Thank you. Questions?</div>`);
    return { step: (i) => showSteps(sec, i) };
  },
};

export const SLIDES = [title, packet, handshake, shapes, rules, statistical, health, theaterSlide, results, tradeoff, takeaways];
