// Live scan state, fed by Server-Sent Events. Every event is safe to apply
// twice, because the server replays the running scan to each new connection.
import { api } from "./api.js";

const RETRY_MS = 3000;

export const live = {
  connection: "connecting", // "online" | "offline"
  active: false,
  scanId: "",
  phase: "",
  done: 0,
  total: 0,
  hosts: new Map(), // IP -> { host, complete }
};

const listeners = new Set();

// Listeners get "connection", "scan", "finished", "failed" or "resync".
export function onLive(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
const notify = (kind, detail) => listeners.forEach((fn) => fn(kind, detail));

function reset(active, scanId = "") {
  Object.assign(live, { active, scanId, phase: "", done: 0, total: 0, hosts: new Map() });
}

let starts = 0; // tells a stale status reply from a scan that began meanwhile

function apply(event) {
  switch (event.type) {
    case "scan_started":
      starts++;
      reset(true, event.scan_id);
      notify("scan");
      break;
    case "progress":
      Object.assign(live, { active: true, phase: event.phase ?? live.phase, done: event.done, total: event.total });
      notify("scan");
      break;
    case "host_found":
    case "host_done":
      if (!event.host) return;
      live.active = true;
      live.hosts.set(event.host.ip, { host: event.host, complete: event.type === "host_done" });
      notify("scan");
      break;
    case "scan_finished":
    case "scan_failed":
      reset(false);
      notify(event.type === "scan_finished" ? "finished" : "failed", event);
      break;
  }
}

function setConnection(state) {
  if (live.connection === state) return;
  live.connection = state;
  notify("connection");
}

let openedBefore = false;

export function connect() {
  const source = new EventSource("/api/events");
  source.onmessage = (message) => apply(JSON.parse(message.data));
  source.onopen = async () => {
    setConnection("online");
    if (!openedBefore) {
      openedBefore = true;
      return;
    }
    // The end of a scan may have been missed while disconnected.
    const seen = starts;
    try {
      const status = await api.status();
      if (!status.scanning && starts === seen) reset(false);
    } catch { /* onerror will follow */ }
    notify("resync");
  };
  source.onerror = () => {
    setConnection("offline");
    // The browser retries dropped streams itself but gives up on an HTTP error.
    if (source.readyState === EventSource.CLOSED) {
      setTimeout(connect, RETRY_MS);
    }
  };
}
