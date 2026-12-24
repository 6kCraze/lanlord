// Pieces shared by several views.
import { h, s, icon } from "./dom.js";
import { ago, clock, deviceLink, fullTime, SEVERITIES } from "./format.js";

// Status is always shape plus colour plus a word, never colour alone.
export const STATUS = {
  risk: { label: "At risk", shape: "triangle" },
  attention: { label: "Needs attention", shape: "square" },
  ok: { label: "No major findings", shape: "circle" },
  offline: { label: "Offline", shape: "ring" },
  checking: { label: "Checking", shape: "dashed" },
  checked: { label: "Checked", shape: "circle" },
  waiting: { label: "Not seen yet", shape: "ring" },
};

export function statusOf(device, findings) {
  if (!device.online) return "offline";
  if (findings.some((f) => f.severity === "critical" || f.severity === "high")) return "risk";
  if (findings.some((f) => f.severity === "medium")) return "attention";
  return "ok";
}

export function glyph(shape, r) {
  switch (shape) {
    case "triangle":
      return s("path", { d: `M0 ${-r * 1.2}L${r * 1.15} ${r * 0.8}H${-r * 1.15}Z` });
    case "square":
      return s("rect", { x: -r * 0.88, y: -r * 0.88, width: r * 1.76, height: r * 1.76, rx: 2 });
    case "hexagon":
      return s("path", { d: `M0 ${-r}L${r * 0.87} ${-r / 2}V${r / 2}L0 ${r}L${-r * 0.87} ${r / 2}V${-r / 2}Z` });
    default:
      return s("circle", { r });
  }
}

export const statusIcon = (status) =>
  s("svg", { class: `status-icon status-${status}`, viewBox: "-8 -8 16 16", "aria-hidden": "true" },
    glyph(STATUS[status].shape, 5.5));

export const statusTag = (status) =>
  h("span", { class: "status-tag" }, statusIcon(status), STATUS[status].label);

export const severityTag = (severity) =>
  h("span", { class: `sev sev-${SEVERITIES.includes(severity) ? severity : "info"}` }, severity);

export const time = (iso, text = ago(iso)) =>
  h("time", { datetime: iso, title: fullTime(iso) }, text);

export function panel(title, { action, cls = "" } = {}, ...children) {
  const id = `h-${title.toLowerCase().replaceAll(" ", "-")}`;
  return h("section", { class: `panel ${cls}`, "aria-labelledby": id },
    h("div", { class: "panel-head" }, h("h2", { id }, title), action),
    children);
}

export const empty = (title, text, action) =>
  h("div", { class: "empty" }, h("p", { class: "empty-title" }, title), h("p", {}, text), action);

export const loading = () =>
  h("div", { class: "loading", role: "status" },
    h("span", { class: "visually-hidden" }, "Loading"),
    ["skeleton skeleton-title", "skeleton", "skeleton skeleton-tall"].map((cls) => h("div", { class: cls })));

export const failure = (error, retry) =>
  h("div", { class: "empty failure", role: "alert" },
    h("p", { class: "empty-title" }, "This page could not load"),
    h("p", {}, error.message),
    h("button", { type: "button", class: "button", onclick: retry }, "Try again"));

// Only https links are made clickable, so a javascript: URL can never be one.
const reference = (ref) => {
  const text = `${ref.framework} ${ref.id}: ${ref.title}`;
  return h("li", {}, ref.url?.startsWith("https://")
    ? h("a", { href: ref.url, target: "_blank", rel: "noopener noreferrer" }, text)
    : text);
};

export function findingItem(finding, name, open = false) {
  return h("li", {},
    h("details", { class: "finding", open },
      h("summary", {},
        severityTag(finding.severity),
        h("span", { class: "finding-title" }, finding.title),
        h("span", { class: "finding-where" },
          name && name !== finding.ip && h("span", {}, name),
          h("code", {}, finding.port ? `${finding.ip}:${finding.port}` : finding.ip))),
      h("div", { class: "finding-body" },
        h("dl", {},
          h("dt", {}, "Evidence"), h("dd", {}, h("code", { class: "evidence" }, finding.evidence)),
          h("dt", {}, "Why it matters"), h("dd", {}, finding.why),
          h("dt", {}, "How to fix it"), h("dd", {}, finding.fix),
          finding.note && [h("dt", {}, "Policy"), h("dd", {}, finding.note)],
          finding.references?.length > 0 && [
            h("dt", {}, "References"),
            h("dd", {}, h("ul", { class: "references" }, finding.references.map(reference))),
          ]),
        h("p", { class: "finding-foot" },
          h("span", {}, `Rule ${finding.rule_id}`),
          name && h("a", { href: deviceLink(finding.device_id) }, "Open device")))));
}

const CHANGES = {
  device_joined: ["+", "New device", "new"],
  device_returned: ["↩", "Returned", "neutral"],
  device_left: ["−", "Left", "quiet"],
  port_opened: ["+", "Port opened", "warn"],
  port_closed: ["−", "Port closed", "quiet"],
  service_changed: ["~", "Service changed", "neutral"],
  ip_changed: ["~", "Address changed", "neutral"],
};

export function changeItem(change, { link = true, exact = false } = {}) {
  const [mark, label, tone] = CHANGES[change.kind] ?? ["·", change.kind, "neutral"];
  return h("li", { class: "change" },
    h("span", { class: `change-mark tone-${tone}`, "aria-hidden": "true" }, mark),
    h("div", { class: "change-text" },
      h("p", {}, link ? h("a", { href: deviceLink(change.device_id) }, change.summary) : change.summary),
      h("p", { class: "meta" }, label, change.before && change.after &&
        h("span", { class: "change-diff" }, h("code", {}, change.before), " to ", h("code", {}, change.after)))),
    time(change.at, exact ? clock(change.at) : undefined));
}

const DOWNLOADS = [
  ["report.html", "HTML", "HTML report"],
  ["report.json", "JSON", "JSON report"],
  ["devices.csv", "Devices CSV", "device list as CSV"],
  ["findings.csv", "Findings CSV", "findings as CSV"],
];

export const reportLinks = (id, url) =>
  h("span", { class: "report-links" }, DOWNLOADS.map(([file, label, title]) =>
    h("a", { class: "button button-small", href: url(id, file), download: "",
      "aria-label": `Download ${title}` }, icon("download"), label)));
