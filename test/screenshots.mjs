// Captures README images from `lanlord demo` and fails on any console error.
// Usage: node test/screenshots.mjs http://127.0.0.1:7788
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const base = process.argv[2] ?? "http://127.0.0.1:7788";
const chrome = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const proc = spawn(chrome, ["--headless=new", "--remote-debugging-port=9333", "--hide-scrollbars",
  `--user-data-dir=${mkdtempSync(join(tmpdir(), "lanlord-"))}`, "about:blank"], { stdio: "ignore" });
const problems = [];
try {
  let page;
  for (let i = 0; i < 50 && !page; i++) {
    await sleep(200);
    page = await fetch("http://127.0.0.1:9333/json").then((r) => r.json()).then((l) => l.find((t) => t.type === "page")).catch(() => null);
  }
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let id = 0;
  const waiting = new Map();
  ws.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    if (m.id) waiting.get(m.id)?.(m.result ?? m);
    if (m.method === "Runtime.exceptionThrown") problems.push(m.params.exceptionDetails.exception?.description);
    if (m.method === "Log.entryAdded" && m.params.entry.level === "error") problems.push(`${m.params.entry.text} ${m.params.entry.url ?? ""}`);
  };
  const cdp = (method, params = {}) => new Promise((r) => { waiting.set(++id, r); ws.send(JSON.stringify({ id, method, params })); });
  const js = async (expression) => (await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result?.value;
  await cdp("Runtime.enable"); await cdp("Log.enable"); await cdp("Page.enable");
  const size = (width, height, mobile = false) => cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: mobile ? 2 : 1.5, mobile });
  const shot = async (name) => writeFileSync(`docs/images/${name}.png`, Buffer.from((await cdp("Page.captureScreenshot")).data, "base64"));
  const go = async (hash) => { await js(`location.hash=${JSON.stringify(hash)}`); await sleep(700); };

  await size(1440, 960);
  await cdp("Page.navigate", { url: base });
  await sleep(1500);
  // Run one demo scan and keep the frames for the README animation.
  const frames = mkdtempSync(join(tmpdir(), "lanlord-frames-"));
  await size(1200, 800);
  await js(`[...document.querySelectorAll("button")].find(b=>/scan network/i.test(b.textContent)).click()`);
  for (let i = 0, t0 = Date.now(); i < 44; i++) {
    await sleep(Math.max(0, t0 + i * 250 - Date.now()));
    writeFileSync(join(frames, `f${String(i).padStart(3, "0")}.png`), Buffer.from((await cdp("Page.captureScreenshot")).data, "base64"));
  }
  await size(1440, 960); await sleep(500); await shot("overview");
  await go("#/devices"); await shot("devices");
  const href = await js(`[...document.querySelectorAll('a[href*="#/devices/"]')].map(a=>a.getAttribute('href'))[0]`);
  await go(href); await shot("device");
  await go("#/findings"); await js(`document.querySelector('main details, main [aria-expanded=false]')?.click()`); await sleep(300); await shot("findings");
  await go("#/timeline"); await shot("timeline");
  await go("#/scans"); await shot("scans");
  await size(390, 844, true); await go("#/"); await shot("mobile");
  console.log(JSON.stringify({ frames, device: href, overflow: await js("document.documentElement.scrollWidth - innerWidth"), problems }));
} finally {
  proc.kill();
}
process.exitCode = problems.length ? 1 : 0;
