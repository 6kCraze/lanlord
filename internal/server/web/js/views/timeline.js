import { api } from "../api.js";
import { h, replace } from "../dom.js";
import { changeItem, empty } from "../components.js";
import { dayLabel, plural } from "../format.js";

const FILTERS = {
  all: ["All", () => true],
  devices: ["Devices", (c) => c.kind.startsWith("device_") || c.kind === "ip_changed"],
  services: ["Services", (c) => c.kind.startsWith("port_") || c.kind === "service_changed"],
};

export function timeline() {
  let changes = null;
  let selected = "all";
  const count = h("p", { class: "lede", role: "status" });
  const list = h("div");
  const chips = Object.entries(FILTERS).map(([key, [label]]) => h("button", { type: "button", class: "chip",
    onclick: () => { selected = key; draw(); } }, label));

  const day = ([label, items]) => h("section", { class: "day" }, h("h2", {}, label),
    h("ul", { class: "change-list panel flush" }, items.map((c) => changeItem(c, { exact: true }))));

  function draw() {
    if (!changes) return;
    Object.keys(FILTERS).forEach((key, i) => chips[i].setAttribute("aria-pressed", String(key === selected)));
    const visible = changes.filter(FILTERS[selected][1]);
    replace(count, plural(visible.length, "change"));
    replace(list, visible.length
      ? [...Map.groupBy(visible, (c) => dayLabel(c.at))].map(day)
      : empty("Nothing to show", changes.length
        ? "No changes of this kind. Choose another filter."
        : "The first scan is the baseline. Changes appear from the second scan on."));
  }

  return {
    title: "Timeline",
    el: h("div", {},
      h("div", { class: "page-head" }, h("h1", {}, "Timeline"), count),
      h("div", { class: "chips", role: "group", "aria-label": "Filter changes" }, chips), list),
    async refresh() {
      ({ changes } = await api.changes());
      draw();
    },
  };
}
