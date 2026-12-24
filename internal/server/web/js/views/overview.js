import { api } from "../api.js";
import { h, replace } from "../dom.js";
import { changeItem, empty, findingItem, panel, severityTag, statusOf, STATUS, time } from "../components.js";
import { compareIP, deviceId, deviceLink, deviceName, hostName, inTarget, plural, rank, SEVERITIES } from "../format.js";
import { live } from "../live.js";
import { createMap } from "../map.js";

const GRADE_TONE = { A: "ok", B: "ok", C: "medium", D: "high", F: "critical" };

// Nodes are keyed by address. A device's ID can change from "ip:..." to
// "mac:..." while it is being scanned, and an ID as key would make its node
// vanish and reappear.
function mapNodes(data) {
  const byDevice = Map.groupBy(data.grade.findings, (f) => f.device_id);
  const nodes = new Map();
  const add = (node) => {
    const key = nodes.has(node.ip) ? node.id : node.ip; // two devices can have used one address
    nodes.set(key, { key, href: deviceLink(node.id), ...node });
  };

  const known = data.devices
    .filter((d) => inTarget(d.host.ip, data.scan?.target)) // the store remembers every network
    .toSorted((a, b) => b.online - a.online);
  for (const device of known) {
    const findings = byDevice.get(device.id) ?? [];
    const status = live.active ? "waiting" : statusOf(device, findings);
    const facts = [STATUS[status].label];
    if (!live.active) facts.push(plural(device.host.services.length, "open port"), plural(findings.length, "finding"));
    add({ id: device.id, name: deviceName(device), ip: device.host.ip, status, gateway: device.host.gateway, detail: facts.join(" · ") });
  }

  for (const { host, complete } of live.active ? live.hosts.values() : []) {
    const atAddress = nodes.get(host.ip);
    let match = [...nodes.values()].find((n) => n.id === deviceId(host));
    // Without a MAC address, assume the device last seen at this address.
    if (!match && atAddress && (!host.mac || atAddress.id.startsWith("ip:"))) match = atAddress;
    if (match) nodes.delete(match.key);
    if (atAddress && atAddress !== match) { // someone else had this address before
      nodes.delete(atAddress.key);
      nodes.set(atAddress.id, { ...atAddress, key: atAddress.id });
    }
    add({
      id: match?.id ?? deviceId(host), name: match?.name ?? hostName(host), ip: host.ip,
      status: complete ? "checked" : "checking", gateway: host.gateway || Boolean(match?.gateway),
      detail: complete ? `${STATUS.checked.label} · ${plural(host.services.length, "open port")}` : STATUS.checking.label,
    });
  }
  return [...nodes.values()].sort((a, b) => compareIP(a.ip, b.ip));
}

function gradePanel({ grade, scan }) {
  return panel("Security grade", { cls: "grade-panel" },
    h("div", { class: "grade" },
      h("span", { class: `grade-letter tone-${GRADE_TONE[grade.letter] ?? "none"}` },
        h("span", { class: "visually-hidden" }, "Grade "), grade.letter),
      h("div", { class: "grade-score" },
        h("p", {}, h("strong", {}, grade.score), " out of 100"),
        h("progress", { class: `tone-${GRADE_TONE[grade.letter] ?? "none"}`, max: 100, value: grade.score, "aria-label": "Security score" }),
        h("p", { class: "meta" }, "Scanned ", time(scan.finished_at)))),
    h("h3", {}, "Why this grade"),
    grade.reasons?.length
      ? h("ul", { class: "reasons" }, grade.reasons.map((reason) => h("li", {}, reason)))
      : h("p", { class: "meta" }, "No findings lowered the score."),
    h("ul", { class: "sev-counts", "aria-label": "Findings by severity" }, SEVERITIES.map((severity) =>
      h("li", {}, h("a", { href: `#/findings?severity=${severity}` },
        h("strong", {}, grade.counts?.[severity] ?? 0), severityTag(severity))))));
}

function figures({ devices, scan, grade }) {
  const local = devices.filter((d) => inTarget(d.host.ip, scan.target));
  const online = local.filter((d) => d.online);
  const unreviewed = online.filter((d) => !d.trusted).length;
  const services = online.reduce((sum, d) => sum + d.host.services.length, 0);
  const urgent = grade.findings.filter((f) => rank(f.severity) <= 1).length;
  const items = [
    [online.length, "Devices online", `${local.length} known on this network`, "#/devices?show=online"],
    [unreviewed, "Not yet trusted", unreviewed ? "Confirm you recognize them" : "Every device is confirmed", "#/devices?show=untrusted"],
    [services, "Open ports", `Across ${plural(online.length, "device")}`, "#/devices?show=online"],
    [urgent, "Urgent findings", "High or critical severity", "#/findings"],
  ];
  return h("ul", { class: "figures" }, items.map(([value, label, note, href]) =>
    h("li", {}, h("a", { href },
      h("strong", {}, value), h("span", { class: "figure-label" }, label), h("span", { class: "meta" }, note)))));
}

export function overview() {
  const map = createMap();
  const head = h("p", { class: "lede" });
  const top = h("div");
  const side = h("div", { class: "overview-side" });
  const lists = h("div", { class: "columns" });
  const grid = h("div", { class: "overview-main" }, side, panel("Network map", { cls: "map-panel" }, map.el));
  const body = h("div", {}, top, grid, lists);
  const blank = h("div");
  const el = h("div", {}, h("div", { class: "page-head" }, h("h1", {}, "Overview"), head), blank, body);
  let data;

  const drawMap = () => map.update(mapNodes(data), data.scan?.target ?? "");

  function draw() {
    const { scan, grade, devices, changes } = data;
    const names = new Map(devices.map((d) => [d.id, deviceName(d)]));
    // The first scan shows the map alone, filling up as devices answer.
    body.hidden = !scan && !live.active;
    side.hidden = !scan;
    grid.classList.toggle("map-only", !scan);
    replace(blank, body.hidden && empty("Nothing scanned yet",
      "Start a scan to see what is on your network. Lanlord only looks at private addresses, and the results stay on this computer.",
      h("button", { type: "button", class: "button button-primary",
        onclick: () => document.getElementById("scan-button")?.click() }, "Scan my network")));
    replace(head, scan && [h("code", {}, scan.target), " · ", plural(scan.hosts?.length ?? 0, "device"), " answered the last scan"]);
    replace(top, scan && figures(data));
    replace(side, scan && gradePanel(data));
    replace(lists, scan && [
      panel("Top findings", { action: h("a", { href: "#/findings" }, "All findings") },
        grade.findings.length
          ? h("ul", { class: "finding-list" }, grade.findings.slice(0, 5).map((f) => findingItem(f, names.get(f.device_id) ?? f.ip)))
          : empty("No findings", "Nothing on this network broke a rule in the last scan.")),
      panel("Recent changes", { action: h("a", { href: "#/timeline" }, "Full timeline") },
        changes.length
          ? h("ul", { class: "change-list" }, changes.slice(0, 6).map((c) => changeItem(c)))
          : empty("No changes yet", "The first scan is the baseline. Changes appear from the second scan on.")),
    ]);
    drawMap();
  }

  return {
    title: "Overview",
    el,
    async refresh() {
      data = await api.overview();
      draw();
    },
    live() {
      if (!data) return;
      if (data.scan) drawMap();
      else draw();
    },
    destroy: map.destroy,
  };
}
