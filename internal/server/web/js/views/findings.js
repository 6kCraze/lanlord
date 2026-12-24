import { api } from "../api.js";
import { h, replace } from "../dom.js";
import { empty, findingItem } from "../components.js";
import { deviceName, plural, SEVERITIES } from "../format.js";

export function findings({ query }) {
  let severity = SEVERITIES.includes(query.get("severity")) ? query.get("severity") : "all";
  let all = null;
  let names = new Map();

  const values = ["all", ...SEVERITIES];
  const count = h("p", { class: "lede", role: "status" });
  const list = h("div");
  const accepted = h("div");
  const chips = values.map((value) => h("button", { type: "button", class: "chip",
    onclick: () => { severity = value; draw(); } }));

  function draw() {
    if (!all) return;
    values.forEach((value, i) => {
      const n = value === "all" ? all.length : all.filter((f) => f.severity === value).length;
      chips[i].setAttribute("aria-pressed", String(value === severity));
      replace(chips[i], h("span", { class: "chip-name" }, value), " ", h("span", { class: "chip-count" }, n));
    });
    const visible = all.filter((f) => severity === "all" || f.severity === severity);
    replace(count, `${plural(visible.length, "finding")} in the latest scan`);
    if (visible.length) {
      replace(list, h("ul", { class: "finding-list panel flush" }, visible.map((f) => findingItem(f, names.get(f.device_id) ?? f.ip))));
    } else if (all.length) {
      replace(list, empty(`No ${severity} findings`, "Choose another severity to see the rest."));
    } else {
      replace(list, empty("No findings", "Findings appear here when a scan breaks one of Lanlord's rules."));
    }
  }

  return {
    title: "Findings",
    el: h("div", {},
      h("div", { class: "page-head" }, h("h1", {}, "Findings"), count),
      h("div", { class: "chips", role: "group", "aria-label": "Filter by severity" }, chips), list, accepted),
    async refresh() {
      const data = await api.overview();
      all = data.grade.findings;
      names = new Map(data.devices.map((d) => [d.id, deviceName(d)]));
      draw();
      const risks = data.grade.accepted ?? [];
      replace(accepted, risks.length > 0 && [
        h("h2", { class: "section-title" }, "Accepted by your policy"),
        h("ul", { class: "finding-list panel flush" }, risks.map((f) => findingItem(f, names.get(f.device_id) ?? f.ip))),
      ]);
    },
  };
}
