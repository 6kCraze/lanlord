import { api } from "../api.js";
import { h, replace } from "../dom.js";
import { empty, STATUS, statusOf, statusTag, time } from "../components.js";
import { compareIP, deviceLink, deviceName, plural, serviceName } from "../format.js";

const SHOW = {
  all: ["All devices", () => true],
  online: ["Online", (row) => row.device.online],
  offline: ["Offline", (row) => !row.device.online],
  untrusted: ["Not trusted", (row) => !row.device.trusted],
  findings: ["With findings", (row) => row.findings.length > 0],
};

const RISK = ["risk", "attention", "ok", "offline"];

const COLUMNS = [
  ["name", "Device", (a, b) => deviceName(a.device).localeCompare(deviceName(b.device))],
  ["ip", "Address", (a, b) => compareIP(a.device.host.ip, b.device.host.ip)],
  ["status", "Status", (a, b) => RISK.indexOf(a.status) - RISK.indexOf(b.status)],
  ["ports", "Open ports", (a, b) => a.device.host.services.length - b.device.host.services.length],
  ["trust", "Trust", (a, b) => a.device.trusted - b.device.trusted],
  ["seen", "Last seen", (a, b) => new Date(a.device.last_seen) - new Date(b.device.last_seen)],
];

// Kept outside the view, so opening a device and going back keeps the filters.
const filter = { text: "", show: "all", sort: "ip", down: false };

const searchable = ({ device, status }) => [
  device.label, device.host.hostname, device.host.vendor, device.host.ip, device.host.mac, STATUS[status].label,
  ...device.host.services.flatMap((svc) => [svc.name, svc.product, String(svc.port)]),
].filter(Boolean).join(" ").toLowerCase();

export function devices({ query }) {
  if (SHOW[query.get("show")]) filter.show = query.get("show");
  let rows = null;

  const count = h("p", { class: "lede", role: "status" });
  const search = h("input", { type: "search", id: "device-search", placeholder: "Name, address, vendor or port", autocomplete: "off",
    oninput: () => { filter.text = search.value; draw(); } });
  search.value = filter.text;
  const show = h("select", { id: "device-show", onchange: () => { filter.show = show.value; draw(); } },
    Object.entries(SHOW).map(([value, [label]]) => h("option", { value }, label)));
  show.value = filter.show;

  const headers = COLUMNS.map(([key, label]) => h("th", { scope: "col" },
    h("button", { type: "button", class: "sort", onclick: () => {
      filter.down = filter.sort === key && !filter.down;
      filter.sort = key;
      draw();
    } }, label)));
  const body = h("tbody");
  const table = h("div", { class: "table-wrap" }, h("table", { class: "stack" },
    h("caption", { class: "visually-hidden" }, "Devices"), h("thead", {}, h("tr", {}, headers)), body));
  const none = h("div");

  const row = ({ device, findings, status }) => {
    const { host } = device;
    const about = [host.gateway && "Gateway", host.vendor || (host.random_mac && "Private Wi-Fi address")];
    return h("tr", {},
      h("th", { scope: "row" },
        h("a", { href: deviceLink(device.id) }, deviceName(device)),
        h("span", { class: "meta" }, about.filter(Boolean).join(" · "))),
      h("td", { "data-label": "Address" }, h("code", {}, host.ip)),
      h("td", { "data-label": "Status" }, statusTag(status),
        findings.length > 0 && h("span", { class: "meta" }, plural(findings.length, "finding"))),
      h("td", { "data-label": "Open ports" }, host.services.length
        ? h("span", { class: "ports" }, host.services.slice(0, 5).map((svc) => h("code", { title: serviceName(svc) }, svc.port)),
          host.services.length > 5 && h("span", { class: "meta inline" }, `+${host.services.length - 5}`))
        : h("span", { class: "meta" }, "None")),
      h("td", { "data-label": "Trust" }, device.trusted ? "Trusted" : h("span", { class: "meta" }, "Not trusted")),
      h("td", { "data-label": "Last seen" }, time(device.last_seen)));
  };

  function clear() {
    filter.text = search.value = "";
    filter.show = show.value = "all";
    draw();
    search.focus();
  }

  function draw() {
    if (!rows) return;
    const words = filter.text.toLowerCase().split(/\s+/).filter(Boolean);
    const compare = COLUMNS.find(([key]) => key === filter.sort)[2];
    const visible = rows
      .filter(SHOW[filter.show][1])
      .filter((r) => words.every((word) => r.text.includes(word)))
      .sort((a, b) => (filter.down ? -1 : 1) * compare(a, b));
    headers.forEach((th, i) => {
      if (COLUMNS[i][0] === filter.sort) th.setAttribute("aria-sort", filter.down ? "descending" : "ascending");
      else th.removeAttribute("aria-sort");
    });
    replace(count, visible.length === rows.length ? plural(rows.length, "device") : `${visible.length} of ${plural(rows.length, "device")}`);
    replace(body, visible.map(row));
    table.hidden = visible.length === 0;
    replace(none, table.hidden && (rows.length
      ? empty("No matching devices", "Try a different search or filter.",
        h("button", { type: "button", class: "button", onclick: clear }, "Clear filters"))
      : empty("No devices yet", "Devices appear here after the first scan.")));
  }

  return {
    title: "Devices",
    el: h("div", {},
      h("div", { class: "page-head" }, h("h1", {}, "Devices"), count),
      h("div", { class: "filters" },
        h("div", { class: "field grow" }, h("label", { for: "device-search" }, "Search"), search),
        h("div", { class: "field" }, h("label", { for: "device-show" }, "Show"), show)),
      table, none),
    async refresh() {
      const data = await api.overview();
      const byDevice = Map.groupBy(data.grade.findings, (f) => f.device_id);
      rows = data.devices.map((device) => {
        const findings = byDevice.get(device.id) ?? [];
        const status = statusOf(device, findings);
        return { device, findings, status, text: searchable({ device, status }) };
      });
      draw();
    },
  };
}
