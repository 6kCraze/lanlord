import { api } from "./api.js";
import { failure, loading } from "./components.js";
import { h, icon, replace } from "./dom.js";
import { plural } from "./format.js";
import { connect, live, onLive } from "./live.js";
import { createScanBar } from "./scanbar.js";
import { toast } from "./toast.js";
import { device } from "./views/device.js";
import { devices } from "./views/devices.js";
import { findings } from "./views/findings.js";
import { overview } from "./views/overview.js";
import { scans } from "./views/scans.js";
import { timeline } from "./views/timeline.js";

const ROUTES = new Map(Object.entries({ "": overview, devices, findings, timeline, scans }));
const NAV = [["", "Overview", "overview"], ["devices", "Devices", "devices"], ["findings", "Findings", "findings"],
  ["timeline", "Timeline", "timeline"], ["scans", "Scan history", "scans"]];

const main = document.getElementById("main");
const links = NAV.map(([path, label, name]) => h("a", { href: `#/${path}` }, icon(name), h("span", {}, label)));
document.getElementById("nav").append(...links);

let view = null;
let visit = 0; // a slow response for a page already left must not be drawn

function parse() {
  const [path, search = ""] = location.hash.replace(/^#\/?/, "").split("?");
  const [section, ...rest] = path.split("/");
  let id = "";
  try {
    id = decodeURIComponent(rest.join("/"));
  } catch { /* malformed link: treated as the list */ }
  return { section, id, query: new URLSearchParams(search) };
}

function setTitle() {
  document.title = `${live.active ? "Scanning · " : ""}${view?.title ?? "Unavailable"} · Lanlord`;
}

async function navigate(moveFocus) {
  const route = parse();
  if (!ROUTES.has(route.section)) {
    location.replace("#/");
    return;
  }
  const mine = ++visit;
  view?.destroy?.();
  const shown = route.section === "devices" && route.id ? device(route) : ROUTES.get(route.section)(route);
  view = shown;
  links.forEach((link, i) => {
    if (NAV[i][0] === route.section) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  replace(main, loading());
  try {
    await shown.refresh();
    if (mine !== visit) return;
    replace(main, shown.el);
  } catch (error) {
    if (mine !== visit) return;
    view = null;
    replace(main, failure(error, () => navigate(true)));
  }
  setTitle();
  if (moveFocus) {
    scrollTo(0, 0);
    main.focus({ preventScroll: true });
  }
}

async function refresh() {
  if (!view) return navigate(false);
  const shown = view;
  try {
    await shown.refresh();
  } catch (error) {
    if (shown === view) toast(error.message, "error");
  }
}

const CONNECTION = { online: "Connected", offline: "Disconnected", connecting: "Connecting" };

function showConnection() {
  const el = document.getElementById("connection");
  el.dataset.state = live.connection;
  replace(el, CONNECTION[live.connection]);
  const notice = document.getElementById("notice");
  notice.hidden = live.connection !== "offline";
  replace(notice, !notice.hidden && "Lost the connection to Lanlord, so this data may be out of date. Reconnecting automatically. Check that Lanlord is still running in your terminal.");
}

let scanBar = null;
let shellReady = false;

async function loadShell() {
  let status = null;
  try {
    status = await api.status();
  } catch { /* the page itself shows the error */ }
  scanBar = createScanBar(status);
  replace(document.getElementById("topbar"), scanBar.el);
  replace(document.getElementById("version"), status?.version && `Version ${status.version}`);
  shellReady = status !== null;
}

onLive(async (kind, event) => {
  if (kind === "connection") showConnection();
  if (kind === "resync" && !shellReady) await loadShell();
  scanBar?.update();
  view?.live?.();
  setTitle();
  if (kind === "finished") toast(`Scan finished: ${plural(event.done, "device")} found`);
  if (kind === "failed") {
    const cancelled = event.error === "scan cancelled";
    toast(cancelled ? "Scan cancelled. Nothing was saved." : `Scan failed: ${event.error}`, cancelled ? "info" : "error");
  }
  if (["finished", "failed", "resync"].includes(kind)) await refresh();
});

addEventListener("hashchange", () => navigate(true));
// Followed normally, the skip link would change the hash and trigger the router.
document.getElementById("skip-link").addEventListener("click", (event) => {
  event.preventDefault();
  main.focus();
});

await loadShell();
showConnection();
connect();
await navigate(false);
