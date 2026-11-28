// Network map: hosts as nodes, conversations as links (D3 force layout).
/* global d3 */
import { fmtBytes, esc } from "./util.js";

export function createMap(el) {
  const svg = d3.select(el).append("svg").attr("role", "img").attr("aria-label", "Network map of hosts and conversations");
  const root = svg.append("g");
  const gLinks = root.append("g");
  const gNodes = root.append("g");
  // zoom only with Ctrl/Cmd + scroll, so normal scrolling still moves the page
  svg.call(d3.zoom().scaleExtent([0.4, 4]).filter((e) => e.type !== "wheel" || e.ctrlKey || e.metaKey)
    .on("zoom", (e) => root.attr("transform", e.transform)));
  let bounds = { w: 600, h: 380 };
  const legend = document.createElement("div");
  legend.className = "legend";
  legend.innerHTML = `<span><i style="border-color:#3fe0f0"></i>Inside the network</span><span><i style="border-color:#7c97a6"></i>Outside</span>
    <span><i style="border-color:#ff4d5e;background:rgba(255,77,94,.25)"></i>Raised an alert</span><span>Dashed red: failed connections</span>`;
  el.appendChild(legend);
  const tip = document.createElement("div");
  tip.style.cssText = "position:absolute;pointer-events:none;padding:7px 10px;border-radius:8px;background:rgba(9,23,33,.96);border:1px solid rgba(120,214,240,.25);font-size:12.5px;opacity:0;transition:opacity .12s";
  el.appendChild(tip);

  let nodes = [], links = [];
  const sim = d3.forceSimulation()
    .force("charge", d3.forceManyBody().strength(-260))
    .force("link", d3.forceLink().id((d) => d.id).distance((l) => 70 + 40 * Math.random()).strength(0.25))
    .force("collide", d3.forceCollide().radius((d) => d.r + 16))
    .force("x", d3.forceX().strength(0.05))
    .force("y", d3.forceY().strength(0.07))
    .on("tick", () => {
      // keep every host inside the panel (labels sit to the right of the node)
      for (const n of nodes) {
        n.x = Math.max(-bounds.w / 2 + n.r + 6, Math.min(bounds.w / 2 - n.r - 104, n.x));
        n.y = Math.max(-bounds.h / 2 + n.r + 8, Math.min(bounds.h / 2 - n.r - 34, n.y));
      }
      gLinks.selectAll("line").attr("x1", (d) => d.source.x).attr("y1", (d) => d.source.y).attr("x2", (d) => d.target.x).attr("y2", (d) => d.target.y);
      gNodes.selectAll("g.node").attr("transform", (d) => `translate(${d.x},${d.y})`);
    });

  function resize() {
    const { width, height } = el.getBoundingClientRect();
    if (!width || !height) return;
    bounds = { w: width, h: height };
    svg.attr("viewBox", [-width / 2, -height / 2, width, height]);
  }
  resize();
  const ro = new ResizeObserver(resize);
  ro.observe(el);

  function update(data, onPick) {
    const maxB = d3.max(data.nodes, (d) => d.bytes) || 1;
    const rScale = d3.scaleSqrt().domain([0, maxB]).range([5, 22]);
    const old = new Map(nodes.map((n) => [n.id, n]));
    nodes = data.nodes.map((n) => Object.assign(old.get(n.id) || { x: (Math.random() - 0.5) * 200, y: (Math.random() - 0.5) * 200 }, n, { r: rScale(n.bytes) }));
    const ids = new Set(nodes.map((n) => n.id));
    const maxE = d3.max(data.edges, (e) => e.bytes) || 1;
    const wScale = d3.scaleLog().domain([1, maxE]).range([0.6, 4]).clamp(true);
    links = data.edges.filter((e) => ids.has(e.src) && ids.has(e.dst)).map((e) => ({ source: e.src, target: e.dst, ...e }));

    gLinks.selectAll("line").data(links, (d) => `${d.src}>${d.dst}`).join("line")
      .attr("class", (d) => "link" + (d.failed > d.flows / 2 ? " failed" : ""))
      .attr("stroke-width", (d) => wScale(Math.max(1, d.bytes)));

    const g = gNodes.selectAll("g.node").data(nodes, (d) => d.id).join((enter) => {
      const n = enter.append("g").attr("class", "node");
      n.append("circle").attr("class", "ring").attr("r", 8);
      n.append("circle").attr("class", "core");
      n.append("text").attr("dy", 4);
      n.call(d3.drag()
        .on("start", (e, d) => { if (!e.active) sim.alphaTarget(0.2).restart(); d.fx = d.x; d.fy = d.y; })
        .on("drag", (e, d) => { d.fx = e.x; d.fy = e.y; })
        .on("end", (e, d) => { if (!e.active) sim.alphaTarget(0); d.fx = null; d.fy = null; }));
      return n;
    });
    g.attr("class", (d) => `node${d.internal ? "" : " external"}${d.alerts ? " attacker" : ""}${d.active ? " active" : ""}`);
    g.select("circle.core").attr("r", (d) => d.r);
    g.select("text").attr("x", (d) => d.r + 5).text((d) => d.id);
    g.on("click", (_e, d) => onPick && onPick(d))
      .on("mousemove", (e, d) => {
        const box = el.getBoundingClientRect();
        tip.style.left = `${e.clientX - box.left + 14}px`;
        tip.style.top = `${e.clientY - box.top + 10}px`;
        tip.style.opacity = 1;
        tip.innerHTML = `<b>${esc(d.id)}</b><br>${fmtBytes(d.bytes)} in ${d.flows} flows${d.alerts ? `<br><span style="color:#ff4d5e">${d.alerts} alerts</span>` : ""}<br><span style="color:#7c97a6">Click to see its flows</span>`;
      })
      .on("mouseleave", () => (tip.style.opacity = 0));

    sim.nodes(nodes);
    sim.force("link").links(links);
    const changed = nodes.length !== old.size || nodes.some((n) => !old.has(n.id));
    sim.alpha(changed ? 0.8 : 0.05).restart();
  }

  return { update, destroy() { sim.stop(); ro.disconnect(); } };
}
