// Chart.js theme for the instrument look + small plugins (glow, alert markers, limit line).
/* global Chart */
import { fmtTime } from "./util.js";

export const C = {
  cyan: "#3fe0f0", amber: "#ffb547", red: "#ff4d5e", green: "#5be3a6",
  ink: "#d8e7ee", muted: "#7c97a6", faint: "#4d6676", grid: "rgba(124,151,166,0.10)",
};

const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

Chart.defaults.font.family = '"Saira", system-ui, sans-serif';
Chart.defaults.font.size = 12;
Chart.defaults.color = C.muted;
Chart.defaults.borderColor = C.grid;
if (reduce) Chart.defaults.animation = false;
else { Chart.defaults.animation.duration = 500; Chart.defaults.animation.easing = "easeOutCubic"; }
// gradients cannot be interpolated between frames, so never animate colours
Chart.defaults.animations.colors = false;
Chart.defaults.plugins.legend.display = false;
Chart.defaults.plugins.tooltip.backgroundColor = "rgba(9,23,33,0.96)";
Chart.defaults.plugins.tooltip.borderColor = "rgba(120,214,240,0.25)";
Chart.defaults.plugins.tooltip.borderWidth = 1;
Chart.defaults.plugins.tooltip.padding = 10;
Chart.defaults.plugins.tooltip.titleColor = C.ink;
Chart.defaults.plugins.tooltip.bodyColor = C.ink;
Chart.defaults.plugins.tooltip.titleFont = { weight: "600" };
Chart.defaults.maintainAspectRatio = false;

// a soft phosphor glow on datasets that ask for it (dataset.glow = true)
Chart.register({
  id: "glow",
  beforeDatasetDraw(chart, args) {
    const ds = chart.data.datasets[args.index];
    if (!ds.glow) return;
    const ctx = chart.ctx;
    ctx.save();
    ctx.shadowColor = typeof ds.borderColor === "string" ? ds.borderColor : C.cyan;
    ctx.shadowBlur = 10;
  },
  afterDatasetDraw(chart, args) {
    if (chart.data.datasets[args.index].glow) chart.ctx.restore();
  },
});

// vertical alert markers: options.plugins.markers = { items: [{x, color, label}] }
Chart.register({
  id: "markers",
  afterDatasetsDraw(chart, _args, opts) {
    const items = opts && opts.items;
    if (!items || !items.length) return;
    const { ctx, chartArea: a, scales: { x } } = chart;
    ctx.save();
    ctx.font = '600 11px "Saira", sans-serif';
    const rowEnds = [-1e9, -1e9, -1e9, -1e9];   // right edge of the last label in each row
    for (const m of items.slice().sort((p, q) => p.x - q.x)) {
      const px = x.getPixelForValue(m.x);
      if (px < a.left || px > a.right) continue;
      ctx.strokeStyle = m.color;
      ctx.globalAlpha = 0.85;
      ctx.setLineDash(m.dash || [4, 4]);
      ctx.lineWidth = 1.2;
      ctx.beginPath(); ctx.moveTo(px, a.top + 14); ctx.lineTo(px, a.bottom); ctx.stroke();
      ctx.setLineDash([]);
      ctx.globalAlpha = 1;
      ctx.fillStyle = m.color;
      ctx.beginPath(); ctx.arc(px, a.top + 8, 4, 0, Math.PI * 2); ctx.fill();
      if (m.label) {
        // put the label in the first row where it does not overlap; skip it if every row is taken
        const tw = ctx.measureText(m.label).width;
        const lx = Math.min(px + 7, a.right - tw - 2);
        const row = rowEnds.findIndex((end) => lx > end + 8);
        if (row >= 0) {
          rowEnds[row] = lx + tw;
          ctx.fillText(m.label, lx, a.top + 12 + row * 13);
        }
      }
    }
    ctx.restore();
  },
});

// a horizontal limit line with a label: options.plugins.limit = { y, label, color }
Chart.register({
  id: "limit",
  afterDatasetsDraw(chart, _args, opts) {
    if (!opts || opts.y == null) return;
    const { ctx, chartArea: a, scales } = chart;
    const y = scales[opts.axis || "y"].getPixelForValue(opts.y);
    if (y < a.top || y > a.bottom) return;
    ctx.save();
    ctx.strokeStyle = opts.color || C.amber;
    ctx.lineWidth = 1.5;
    ctx.setLineDash([6, 4]);
    ctx.beginPath(); ctx.moveTo(a.left, y); ctx.lineTo(a.right, y); ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = opts.color || C.amber;
    ctx.font = '600 11.5px "Saira", sans-serif';
    const tw = ctx.measureText(opts.label).width;
    ctx.fillText(opts.label, a.right - tw - 4, y - 6);
    ctx.restore();
  },
});

export function timeAxis(extra = {}) {
  return {
    type: "linear",
    grid: { color: C.grid, drawTicks: false },
    border: { display: false },
    ticks: { maxTicksLimit: 7, padding: 8, callback: (v) => fmtTime(v) },
    ...extra,
  };
}

export function valueAxis(fmt, extra = {}) {
  return {
    beginAtZero: true,
    grid: { color: C.grid, drawTicks: false },
    border: { display: false },
    ticks: { maxTicksLimit: 5, padding: 8, callback: fmt },
    ...extra,
  };
}

export function traceGradient(ctx, area, color = "63,224,240") {
  const g = ctx.createLinearGradient(0, area.top, 0, area.bottom);
  g.addColorStop(0, `rgba(${color},0.28)`);
  g.addColorStop(1, `rgba(${color},0)`);
  return g;
}

export function destroy(chart) {
  if (chart) chart.destroy();
}
