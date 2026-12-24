// Element builders. Text always goes in as text nodes and nothing here parses
// HTML, so a hostname like "<img onerror=...>" is only ever displayed.

const SVG = "http://www.w3.org/2000/svg";

function fill(el, props, children) {
  for (const [name, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) el.addEventListener(name.slice(2), value);
    else el.setAttribute(name, value === true ? "" : String(value));
  }
  append(el, children);
  return el;
}

export function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export const h = (tag, props, ...children) =>
  fill(document.createElement(tag), props, children);

export const s = (tag, props, ...children) =>
  fill(document.createElementNS(SVG, tag), props, children);

export function replace(el, ...children) {
  el.replaceChildren();
  append(el, children);
}

const ICONS = {
  overview: "M3 3h6v7H3zM11 3h6v4h-6zM11 9h6v8h-6zM3 12h6v5H3z",
  devices: "M3 4h14v9H3zM7 17h6M10 13v4",
  findings: "M10 2.5l6 2.3v4.7c0 3.8-2.5 6.4-6 8-3.5-1.6-6-4.2-6-8V4.8zM10 6.5v4M10 13v.6",
  timeline: "M10 3a7 7 0 100 14 7 7 0 000-14M10 6v4.3l2.8 1.7",
  scans: "M4 5h12M4 10h12M4 15h7",
  download: "M10 3v9M6.5 8.8L10 12.3l3.5-3.5M4 16.5h12",
  back: "M12 4.5L6.5 10l5.5 5.5",
};

export const icon = (name) =>
  s("svg", { class: "icon", viewBox: "0 0 20 20", "aria-hidden": "true", focusable: "false" },
    s("path", { d: ICONS[name] }));
