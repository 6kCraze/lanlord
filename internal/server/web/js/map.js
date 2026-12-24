// The topology map: the gateway in the center, everything else on rings.
import { h, s, replace } from "./dom.js";
import { glyph, STATUS, statusIcon } from "./components.js";
import { truncate } from "./format.js";

const MOVE_MS = 350;
const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");

// Ring sizes as fractions of the outermost ring. Names need room; when they do
// not fit, the compact layouts show only the last part of the address.
const LAYOUTS = [
  { rings: [1], spacing: 108, compact: false },
  { rings: [0.56, 1], spacing: 108, compact: false },
  { rings: [0.5, 1], spacing: 44, compact: true },
  { rings: [0.46, 0.73, 1], spacing: 42, compact: true },
  { rings: [0.4, 0.6, 0.8, 1], spacing: 38, compact: true },
];

// Points along an ellipse with their cumulative arc length. Equal angles would
// crowd the devices at the left and right ends of a wide ellipse.
function ellipse(rx, ry) {
  const points = [{ x: 0, y: -ry, at: 0 }];
  for (let i = 1; i <= 360; i++) {
    const angle = (i / 180) * Math.PI - Math.PI / 2;
    const point = { x: rx * Math.cos(angle), y: ry * Math.sin(angle) };
    const last = points.at(-1);
    point.at = last.at + Math.hypot(point.x - last.x, point.y - last.y);
    points.push(point);
  }
  return { points, length: points.at(-1).at };
}

const pointAt = (ring, distance) => ring.points.find((p) => p.at >= distance) ?? ring.points.at(-1);

export function layout(count, width, height) {
  const rx = Math.max(90, width / 2 - 62);
  const ry = Math.max(90, height / 2 - 48);
  for (const [index, option] of LAYOUTS.entries()) {
    const rings = option.rings.map((f) => ellipse(rx * f, ry * f));
    const capacities = rings.map((ring) => Math.floor(ring.length / option.spacing));
    const capacity = capacities.reduce((a, b) => a + b, 0);
    if (capacity < count && index < LAYOUTS.length - 1) continue;

    const shown = Math.min(count, capacity);
    const positions = [];
    let left = shown;
    rings.forEach((ring, i) => {
      // Fill rings in proportion, so the outer one is never left nearly bare.
      const share = i === rings.length - 1 ? left : Math.floor((shown * capacities[i]) / capacity);
      left -= share;
      const offset = i % 2 ? 0.5 : 0; // stagger neighbours between rings
      for (let n = 0; n < share; n++) {
        positions.push(pointAt(ring, ((n + offset) / share) * ring.length));
      }
    });
    return { positions, compact: option.compact, shown };
  }
}

const shortAddress = (ip) => (ip.includes(".") ? `.${ip.split(".").at(-1)}` : `:${ip.split(":").at(-1)}`);

const PRIORITY = ["risk", "attention", "checking", "checked", "ok", "waiting", "offline"];

// createMap returns { el, update(nodes, centerLabel), destroy }. A node is
// { key, name, ip, href, status, gateway, detail }.
export function createMap() {
  const edges = s("g", { class: "edges" });
  const dots = s("g", { class: "nodes" });
  const svg = s("svg", { class: "map", role: "group",
    "aria-label": "Network map. Use the arrow keys to move between devices and Enter to open one." }, edges, dots);
  const readout = h("p", { class: "map-readout" });
  const legend = h("ul", { class: "legend", "aria-label": "Legend" });
  const el = h("div", { class: "map-wrap" }, svg, h("div", { class: "map-foot" }, readout, legend));

  const drawn = new Map(); // key -> { group, edge, x, y, tx, ty, node, signature }
  let current = { nodes: [], label: "" };
  let order = [];
  let activeKey = null;
  let hint = "";
  let frame = 0;
  let size = { width: 0, height: 0 };

  function describe(node) {
    if (!node) return replace(readout, hint);
    replace(readout, h("strong", {}, node.name), node.ip !== node.name && h("code", {}, node.ip), h("span", {}, node.detail));
  }

  // One tab stop for the whole map; 60 of them would trap keyboard users.
  function setActive(key, focus) {
    activeKey = key;
    for (const [k, item] of drawn) {
      if (item.node.href) item.group.setAttribute("tabindex", k === key ? "0" : "-1");
    }
    if (focus) drawn.get(key)?.group.focus();
  }

  svg.addEventListener("keydown", (event) => {
    if (!order.length) return;
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[event.key];
    let next;
    if (step) next = order[(order.indexOf(activeKey) + step + order.length) % order.length];
    else if (event.key === "Home") next = order[0];
    else if (event.key === "End") next = order.at(-1);
    else return;
    event.preventDefault();
    setActive(next, true);
  });

  function create(node) {
    // An SVG link gives focus, Enter and "open in new tab" for free. The
    // stand-in for an unidentified gateway leads nowhere, so it is not one.
    const group = s(node.href ? "a" : "g", { class: "node" });
    const show = () => describe(drawn.get(node.key)?.node);
    group.addEventListener("pointerenter", show);
    group.addEventListener("pointerleave", () => describe(null));
    group.addEventListener("focus", () => { setActive(node.key, false); show(); });
    group.addEventListener("blur", () => describe(null));
    const edge = s("line");
    edges.append(edge);
    dots.append(group);
    return { group, edge };
  }

  function paint(item, node, compact) {
    // Redrawing only on change keeps the pulse animation from restarting.
    const signature = JSON.stringify([node, compact]);
    if (item.signature === signature) return;
    item.signature = signature;
    item.node = node;

    const { group, edge } = item;
    const look = STATUS[node.status];
    const r = node.gateway ? 24 : compact ? 7 : 10;
    group.setAttribute("class", `node status-${node.status}${node.gateway ? " gateway" : ""}`);
    if (node.href) {
      group.setAttribute("href", node.href);
      group.setAttribute("aria-label", `${node.name}, ${node.ip}. ${node.detail}`);
    }
    edge.setAttribute("class", `edge status-${node.status}`);

    const mark = glyph(node.gateway ? "hexagon" : look.shape, r);
    mark.classList.add("mark");
    const text = (y, cls, value) => s("text", { y, class: cls }, value);
    replace(group,
      s("circle", { class: "hit", r: Math.max(18, r + 6) }),
      s("circle", { class: "focus-ring", r: r + 7 }),
      mark,
      node.gateway && s("path", { class: "gateway-icon", d: "M-9 1H9V8H-9ZM-5 1V-8M5 1V-8M-5.5 4.5H-4M0 4.5H5" }),
      node.gateway || !compact
        ? [text(r + 17, "name", truncate(node.name, 15)), node.ip !== node.name && text(r + 31, "address", node.ip)]
        : text(r + 13, "address", shortAddress(node.ip)));
  }

  function place(item) {
    const cx = size.width / 2;
    const cy = size.height / 2 - 10; // labels hang below, so center optically
    item.group.setAttribute("transform", `translate(${cx + item.x} ${cy + item.y})`);
    for (const [name, value] of Object.entries({ x1: cx, y1: cy, x2: cx + item.x, y2: cy + item.y })) {
      item.edge.setAttribute(name, value);
    }
  }

  // Nodes glide to new places, so a device joining does not make the map jump.
  function animate() {
    cancelAnimationFrame(frame);
    const items = [...drawn.values()];
    const from = items.map((item) => [item.x, item.y]);
    const settle = (t) => items.forEach((item, i) => {
      item.x = from[i][0] + (item.tx - from[i][0]) * t;
      item.y = from[i][1] + (item.ty - from[i][1]) * t;
      place(item);
    });
    const still = items.every((item) => item.x === item.tx && item.y === item.ty);
    if (still || reducedMotion.matches || document.hidden) return settle(1);
    settle(0);
    const begin = performance.now();
    const tick = (now) => {
      const t = Math.min(1, Math.max(0, (now - begin) / MOVE_MS));
      settle(1 - (1 - t) ** 3);
      if (t < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
  }

  function draw() {
    if (!size.width) return;
    const { nodes, label } = current;
    const center = nodes.find((n) => n.gateway)
      ?? { key: "center", name: "Your network", ip: label, status: "waiting", gateway: true, detail: "Gateway not identified" };
    let others = nodes.filter((n) => n !== center);
    const plan = layout(others.length, size.width, size.height);
    const hidden = others.length - plan.shown;
    if (hidden > 0) {
      const kept = new Set(others
        .toSorted((a, b) => PRIORITY.indexOf(a.status) - PRIORITY.indexOf(b.status)).slice(0, plan.shown));
      others = others.filter((n) => kept.has(n));
    }

    const placed = [[center, { x: 0, y: 0 }], ...others.map((n, i) => [n, plan.positions[i]])];
    const keys = new Set(placed.map(([n]) => n.key));
    for (const [key, item] of drawn) {
      if (keys.has(key)) continue;
      item.group.remove();
      item.edge.remove();
      drawn.delete(key);
    }
    for (const [node, spot] of placed) {
      let item = drawn.get(node.key);
      if (!item) {
        item = { ...create(node), x: spot.x, y: spot.y };
        drawn.set(node.key, item);
      }
      item.tx = spot.x;
      item.ty = spot.y;
      paint(item, node, plan.compact);
    }

    order = placed.filter(([n]) => n.href).map(([n]) => n.key);
    setActive(order.includes(activeKey) ? activeKey : order[0], false);
    hint = hidden > 0
      ? `Showing ${plan.shown} devices, most urgent first. ${hidden} more are in the Devices list.`
      : "Select a device to open it.";
    if (!svg.contains(document.activeElement) && !svg.matches(":hover")) describe(null);
    const present = new Set(placed.filter(([n]) => n.href).map(([n]) => n.status));
    replace(legend, PRIORITY.filter((status) => present.has(status))
      .map((status) => h("li", {}, statusIcon(status), STATUS[status].label)));
    animate();
  }

  // The drawing uses real pixels, so text keeps its size on a phone.
  const observer = new ResizeObserver(([entry]) => {
    const { width, height } = entry.contentRect;
    if (width === size.width && height === size.height) return;
    size = { width, height };
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    draw();
  });
  observer.observe(svg);

  return {
    el,
    update(nodes, label) {
      current = { nodes, label };
      draw();
    },
    destroy() {
      observer.disconnect();
      cancelAnimationFrame(frame);
    },
  };
}
