// Flows: every conversation, searchable; click one to see its packet ladder.
import { api, on, openDrawer } from "../app.js";
import { $, $$, esc, fmtBytes, fmtDur, fmtNum, fmtTime, throttle, debounce } from "../util.js";

let filter = { q: "", state: "", sort: "bytes" };
let selected = null;

export async function mount(el, route) {
  filter = { q: route.query.get("q") || "", state: route.query.get("state") || "", sort: "bytes" };
  el.innerHTML = `
  <div class="page">
    <div><h1 class="title">Flows</h1>
      <p class="lede">A flow is one conversation: every packet with the same two addresses, two ports and protocol, in both directions. The state shows how far the TCP handshake got.</p></div>
    <section class="panel">
      <div class="toolbar" style="margin-bottom:14px">
        <input class="input" id="q" type="search" placeholder="Search address, port, protocol or state" value="${esc(filter.q)}" aria-label="Search flows">
        <div class="chips" id="states">
          ${[["", "All"], ["ESTABLISHED", "Established"], ["failed", "Failed"], ["RESET", "Reset"], ["CLOSED", "Closed"]]
            .map(([v, l]) => `<button class="chip${filter.state === v ? " is-on" : ""}${v === "failed" ? " red" : ""}" data-v="${v}">${l}</button>`).join("")}
        </div>
        <span class="spacer" style="flex:1"></span>
        <label class="muted" for="sort" style="font-size:13.5px">Sort by</label>
        <select class="select" id="sort">
          <option value="bytes">Most bytes</option><option value="pkts">Most packets</option><option value="last">Most recent</option><option value="duration">Longest</option>
        </select>
      </div>
      <div class="muted" id="count" style="font-size:13.5px;margin-bottom:8px"></div>
      <div class="table-wrap" style="max-height:calc(100vh - 290px)">
        <table class="data"><thead><tr>
          <th>Protocol</th><th>From</th><th></th><th>To</th><th>State</th><th class="r">Packets</th><th class="r">Bytes</th><th class="r">Duration</th><th class="r">Handshake</th><th>Started</th>
        </tr></thead><tbody id="rows"><tr><td colspan="10" class="loading">Loading flows</td></tr></tbody></table>
      </div>
    </section>
  </div>`;

  $("#q").addEventListener("input", debounce((e) => { filter.q = e.target.value.trim(); load(); }, 250));
  $$("#states .chip").forEach((c) => c.addEventListener("click", () => {
    filter.state = c.dataset.v;
    $$("#states .chip").forEach((x) => x.classList.toggle("is-on", x === c));
    load();
  }));
  $("#sort").addEventListener("change", (e) => { filter.sort = e.target.value; load(); });
  await load();
  on("batch", throttle((b) => { if (b.flows_changed) load(); }, 3000));
}

async function load() {
  const p = new URLSearchParams({ q: filter.q, sort: filter.sort, limit: 400 });
  if (filter.state) p.set("state", filter.state);
  const d = await api(`/api/flows?${p}`);
  const body = $("#rows");
  if (!body) return;
  $("#count").textContent = d.total ? `Showing ${fmtNum(d.flows.length)} of ${fmtNum(d.total)} flows` : "";
  if (!d.flows.length) {
    body.innerHTML = `<tr><td colspan="10" class="empty"><b>No flows match</b>${filter.q || filter.state ? "Clear the search or pick another state." : "Start a session to see conversations here."}</td></tr>`;
    return;
  }
  body.innerHTML = d.flows.map((f) => `
    <tr data-id="${esc(f.id)}"${f.id === selected ? ' class="is-selected"' : ""}>
      <td><span class="app app-${esc(f.app)}">${esc(f.app)}</span></td>
      <td><span class="ep">${esc(f.src)}<span class="port">${f.sport ? ":" + f.sport : ""}</span></span></td>
      <td class="arrow">to</td>
      <td><span class="ep">${esc(f.dst)}<span class="port">${f.dport ? ":" + f.dport : ""}</span></span></td>
      <td><span class="state state-${esc(f.state)}" title="${esc(f.fail_reason || "")}">${esc(stateName(f))}</span></td>
      <td class="r num">${fmtNum(f.pkts)}</td><td class="r num">${fmtBytes(f.bytes)}</td>
      <td class="r num">${fmtDur(f.duration)}</td><td class="r num">${f.handshake_rtt_ms != null ? f.handshake_rtt_ms.toFixed(1) + " ms" : "–"}</td>
      <td class="muted">${fmtTime(f.start)}</td></tr>`).join("");
  $$("#rows tr[data-id]").forEach((tr) => tr.addEventListener("click", () => openFlow(d.flows.find((f) => f.id === tr.dataset.id))));
}

const STATE_NAMES = { ESTABLISHED: "Established", SYN_SENT: "Waiting for reply", SYN_ACKED: "Handshake half done", CLOSING: "Closing",
  CLOSED: "Closed", RESET: "Reset", REFUSED: "Refused", TIMEOUT: "No reply", UNREACHABLE: "Port unreachable", ACTIVE: "Active" };
function stateName(f) { return STATE_NAMES[f.state] || f.state; }

async function openFlow(f) {
  selected = f.id;
  $$("#rows tr").forEach((tr) => tr.classList.toggle("is-selected", tr.dataset.id === f.id));
  const d = openDrawer(`
    <h2 style="margin:0 90px 4px 0;font-size:22px;font-weight:700">${esc(f.src)}:${f.sport} to ${esc(f.dst)}:${f.dport}</h2>
    <p class="muted" style="margin:0 0 16px">${esc(f.app)} over ${esc(f.proto)}, ${esc(stateName(f))}${f.fail_reason ? ` (${esc(f.fail_reason)})` : ""}</p>
    <dl class="kv" style="margin-bottom:18px">
      <dt>Sent by ${esc(f.src)}</dt><dd>${fmtNum(f.pkts_out)} packets, ${fmtBytes(f.bytes_out)}</dd>
      <dt>Sent by ${esc(f.dst)}</dt><dd>${fmtNum(f.pkts_in)} packets, ${fmtBytes(f.bytes_in)}</dd>
      <dt>Duration</dt><dd>${fmtDur(f.duration)}, from ${fmtTime(f.start, true)}</dd>
      ${f.handshake_rtt_ms != null ? `<dt>Handshake RTT</dt><dd>${f.handshake_rtt_ms.toFixed(2)} ms (SYN to SYN-ACK)</dd>` : ""}
    </dl>
    <h3 style="font-size:15px;margin:0 0 8px">Packet ladder</h3>
    <div id="ladder" class="loading">Loading packets</div>`);
  const pk = await api(`/api/flows/${encodeURIComponent(f.id)}/packets`);
  $("#ladder", d).outerHTML = ladder(f, pk);
}

function ladder(f, pk) {
  if (!pk.length) return `<p class="muted">No packet headers were kept for this flow.</p>`;
  const show = pk.slice(0, 40);
  const W = 680, L = 150, R = 560, top = 46, step = 30;
  const H = top + show.length * step + 20;
  const t0 = show[0].ts;
  const rows = show.map((p, i) => {
    const y = top + i * step + 12;
    const fwd = p.src === f.src && p.sport === f.sport;
    const x1 = fwd ? L : R, x2 = fwd ? R : L;
    const cls = (fwd ? "fwd" : "rev") + (p.flags.includes("R") ? " rst" : "") + (p.flags.includes("S") ? " syn" : "");
    const head = fwd ? x2 - 8 : x2 + 8;
    const label = `${p.flags ? "[" + p.flags + "] " : ""}${p.payload_len ? p.payload_len + " B" : ""}`.trim() || p.proto;
    return `<g class="msg ${cls}">
      <line x1="${x1}" y1="${y - 8}" x2="${x2}" y2="${y + 8}"/>
      <path d="M${x2} ${y + 8} L${head} ${y + 2} L${head} ${y + 12} Z" fill="currentColor" style="color:${p.flags.includes("R") ? "#b3163f" : fwd ? "#2a1670" : "#8171b5"}"/>
      <text class="flags" x="${(L + R) / 2}" y="${y - 2}" text-anchor="middle">${esc(label)}</text>
      <text class="time" x="${L - 14}" y="${y + 4}" text-anchor="end">+${((p.ts - t0) * 1000).toFixed(1)} ms</text>
      ${p.evidence ? `<text x="${R + 12}" y="${y + 4}" fill="#a23808" font-weight="700" font-size="11">evidence</text>` : ""}</g>`;
  }).join("");
  return `<svg class="ladder" viewBox="0 0 ${W} ${H}" role="img" aria-label="Packets exchanged in this flow">
    <text class="host" x="${L}" y="20" text-anchor="middle">${esc(f.src)}</text>
    <text class="host" x="${R}" y="20" text-anchor="middle">${esc(f.dst)}</text>
    <line class="life" x1="${L}" y1="30" x2="${L}" y2="${H - 6}"/><line class="life" x1="${R}" y1="30" x2="${R}" y2="${H - 6}"/>
    ${rows}</svg>
    ${pk.length > show.length ? `<p class="muted">Showing the first ${show.length} of ${pk.length} stored packets.</p>` : ""}`;
}
