import { api } from "../api.js";
import { h, icon, replace } from "../dom.js";
import { changeItem, empty, findingItem, panel, statusOf, statusTag, time } from "../components.js";
import { deviceName, hostName, plural, serviceName, software } from "../format.js";
import { live } from "../live.js";
import { toast } from "../toast.js";

export function device({ id }) {
  const el = h("div");
  let data;
  let editing = false;

  const focus = (selector) => el.querySelector(selector)?.focus();

  async function save(patch, done) {
    try {
      data = await api.updateDevice(id, patch);
    } catch (error) {
      toast(error.message, "error");
      return false;
    }
    editing = false;
    draw();
    toast(done);
    return true;
  }

  function title(current) {
    if (!editing) {
      return h("div", { class: "title-row" },
        h("h1", {}, deviceName(current)),
        h("button", { type: "button", class: "button button-small", id: "rename",
          onclick: () => { editing = true; draw(); focus("#label"); } }, "Rename"));
    }
    const input = h("input", { id: "label", type: "text", maxlength: 64, autocomplete: "off", placeholder: hostName(current.host) });
    input.value = current.label ?? "";
    const stop = () => { editing = false; draw(); focus("#rename"); };
    return h("form", { class: "rename",
      onsubmit: async (event) => {
        event.preventDefault();
        if (await save({ label: input.value }, "Name saved")) focus("#rename");
      },
      onkeydown: (event) => { if (event.key === "Escape") stop(); } },
    h("h1", { class: "visually-hidden" }, deviceName(current)),
    h("div", { class: "field" }, h("label", { for: "label" }, "Name"), input),
    h("button", { type: "submit", class: "button button-primary" }, "Save"),
    h("button", { type: "button", class: "button", onclick: stop }, "Cancel"));
  }

  const trustSwitch = (current) => h("div", { class: "trust" },
    h("button", { type: "button", id: "trust", class: "switch", role: "switch", disabled: editing,
      "aria-checked": String(current.trusted), "aria-labelledby": "trust-label", "aria-describedby": "trust-help",
      onclick: async () => {
        await save({ trusted: !current.trusted }, current.trusted ? "Trust removed" : "Marked as trusted");
        focus("#trust");
      } }),
    h("div", {}, h("p", { id: "trust-label" }, "Trusted device"),
      h("p", { class: "meta", id: "trust-help" }, "Turn on once you recognize it")));

  const servicesTable = (services) => h("div", { class: "table-wrap" }, h("table", { class: "stack" },
    h("caption", { class: "visually-hidden" }, "Open ports"),
    h("thead", {}, h("tr", {}, ["Port", "Service", "Software", "Encryption", "Banner"].map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, services.map((svc) => h("tr", {},
      h("th", { scope: "row" }, h("code", {}, `${svc.port}/${svc.protocol}`)),
      h("td", { "data-label": "Service" }, svc.guessed
        ? h("span", { class: "guessed", title: "Based on the port number only; the service did not identify itself" }, serviceName(svc))
        : svc.name),
      h("td", { "data-label": "Software" }, software(svc) || h("span", { class: "meta" }, "Not identified")),
      h("td", { "data-label": "Encryption" }, svc.tls ? "TLS" : h("span", { class: "meta" }, "None seen")),
      h("td", { "data-label": "Banner" }, svc.banner ? h("code", { class: "banner" }, svc.banner) : h("span", { class: "meta" }, "None")))))));

  function draw() {
    const { device: current, findings, changes } = data;
    const { host } = current;
    const facts = [
      ["Address", h("code", {}, host.ip)],
      ["MAC address", host.mac ? h("code", {}, host.mac) : "Unknown"],
      ["Vendor", host.vendor || (host.random_mac ? "Hidden by a private Wi-Fi address" : "Unknown")],
      ["Hostname", host.hostname || "Unknown"],
      ["Role", host.gateway ? "Gateway" : "Device"],
      ["Response time", host.latency_ms > 0 ? `${host.latency_ms.toFixed(1)} ms` : "Not measured"],
      ["First seen", time(current.first_seen)],
      ["Last seen", time(current.last_seen)],
    ];
    replace(el,
      h("a", { class: "back", href: "#/devices" }, icon("back"), "Devices"),
      h("div", { class: "page-head device-head" },
        h("div", {}, title(current), h("p", { class: "lede" }, statusTag(statusOf(current, findings)))),
        trustSwitch(current)),
      h("dl", { class: "facts" }, facts.map(([name, value]) => h("div", {}, h("dt", {}, name), h("dd", {}, value)))),
      panel("Services", { action: host.silent && h("span", { class: "meta" }, "Did not answer the last scan") }, host.services.length
        ? servicesTable(host.services)
        : host.silent ? empty("Ports unknown", "This device is asleep or behind a firewall, so Lanlord could not check its ports.")
        : empty("No open ports", "None of the ports Lanlord checked were open.")),
      h("div", { class: "columns" },
        panel("Findings", { action: h("span", { class: "meta" }, plural(findings.length, "finding")) }, findings.length
          ? h("ul", { class: "finding-list" }, findings.map((f, i) => findingItem(f, "", i === 0)))
          : empty("No findings", "This device broke no rules when it was last seen.")),
        panel("History", {}, changes.length
          ? h("ul", { class: "change-list" }, changes.map((c) => changeItem(c, { link: false })))
          : empty("No changes recorded", "Lanlord has seen nothing change on this device."))));
  }

  return {
    get title() { return data ? deviceName(data.device) : "Device not found"; },
    el,
    async refresh() {
      let fresh;
      try {
        fresh = await api.device(id);
      } catch (error) {
        if (error.status !== 404) throw error;
        // Learning a MAC address replaces the record that was filed by IP.
        data = undefined;
        replace(el, h("h1", { class: "visually-hidden" }, "Device not found"), empty("Device not found",
          live.active
            ? "A device found by the running scan can be opened once the scan has finished."
            : "This link may be out of date. When Lanlord learns a device's MAC address, the device moves to a new link.",
          h("a", { class: "button button-primary", href: "#/devices" }, "See all devices")));
        return;
      }
      data = fresh;
      if (!editing) draw(); // never wipe a half-typed name
    },
  };
}
