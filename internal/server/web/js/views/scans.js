import { api } from "../api.js";
import { h, replace } from "../dom.js";
import { empty, reportLinks } from "../components.js";
import { duration, fullTime, plural } from "../format.js";

const HEADERS = ["Started", "Target", "Grade", "Devices", "Findings", "Duration", "Report"];

export function scans() {
  const count = h("p", { class: "lede" });
  const list = h("div");

  const row = ({ scan, grade }) => h("tr", {},
    h("th", { scope: "row" }, h("time", { datetime: scan.started_at }, fullTime(scan.started_at))),
    h("td", { "data-label": "Target" }, h("code", {}, scan.target)),
    h("td", { "data-label": "Grade" }, h("strong", {}, grade.letter), " ", h("span", { class: "meta inline" }, `${grade.score} / 100`)),
    h("td", { "data-label": "Devices" }, scan.hosts?.length ?? 0),
    h("td", { "data-label": "Findings" }, grade.findings.length),
    h("td", { "data-label": "Duration" }, duration(scan.started_at, scan.finished_at)),
    h("td", { "data-label": "Report" }, reportLinks(scan.id, api.reportURL)));

  return {
    title: "Scan history",
    el: h("div", {}, h("div", { class: "page-head" }, h("h1", {}, "Scan history"), count), list),
    async refresh() {
      const data = await api.scans();
      replace(count, data.scans.length > 0 && `Latest ${plural(data.scans.length, "scan")}`);
      replace(list, data.scans.length
        ? h("div", { class: "table-wrap" }, h("table", { class: "stack" },
          h("caption", { class: "visually-hidden" }, "Finished scans, newest first"),
          h("thead", {}, h("tr", {}, HEADERS.map((t) => h("th", { scope: "col" }, t)))),
          h("tbody", {}, data.scans.map(row))))
        : empty("No scans yet", "Finished scans are listed here with a report you can download."));
    },
  };
}
