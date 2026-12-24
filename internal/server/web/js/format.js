export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const rank = (severity) => SEVERITIES.indexOf(severity);

export const deviceId = (host) => (host.mac ? `mac:${host.mac}` : `ip:${host.ip}`);
export const hostName = (host) => host.hostname || host.vendor || host.ip;
export const deviceName = (device) => device.label || hostName(device.host);
export const deviceLink = (id) => `#/devices/${encodeURIComponent(id)}`;

export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const truncate = (text, max) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const dayFormat = new Intl.DateTimeFormat(undefined, { weekday: "long", month: "long", day: "numeric" });
const timeFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

// Go encodes an unset time as year 1.
const valid = (iso) => iso && !iso.startsWith("0001-");

export const fullTime = (iso) => (valid(iso) ? dateTime.format(new Date(iso)) : "Unknown");
export const clock = (iso) => (valid(iso) ? timeFormat.format(new Date(iso)) : "");

export function ago(iso) {
  if (!valid(iso)) return "never";
  const seconds = Math.round((new Date(iso) - Date.now()) / 1000);
  if (Math.abs(seconds) < 45) return "just now";
  for (const [unit, size] of [["day", 86400], ["hour", 3600], ["minute", 60]]) {
    if (Math.abs(seconds) >= size) return relative.format(Math.round(seconds / size), unit);
  }
  return relative.format(-1, "minute");
}

export function dayLabel(iso) {
  if (!valid(iso)) return "Unknown date";
  const date = new Date(iso);
  const today = new Date();
  if (date.toDateString() === today.toDateString()) return "Today";
  today.setDate(today.getDate() - 1);
  if (date.toDateString() === today.toDateString()) return "Yesterday";
  return dayFormat.format(date);
}

export function duration(from, to) {
  const seconds = Math.max(0, (new Date(to) - new Date(from)) / 1000);
  if (seconds < 1) return "under 1 s";
  if (seconds < 90) return `${Math.round(seconds)} s`;
  return `${Math.floor(seconds / 60)} min ${Math.round(seconds % 60)} s`;
}

// IPv4 as a number, or null for anything else.
export function ipv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts.reduce((sum, n) => sum * 256 + n, 0);
}

export function compareIP(a, b) {
  const [x, y] = [ipv4(a), ipv4(b)];
  if (x !== null && y !== null) return x - y;
  return a.localeCompare(b);
}

export function inTarget(ip, target) {
  const [base, bits = "32"] = (target ?? "").split("/");
  const [x, y] = [ipv4(ip), ipv4(base)];
  if (x === null || y === null) return ip === base;
  const size = 2 ** (32 - Number(bits));
  return Math.floor(x / size) === Math.floor(y / size);
}

export const software = (svc) => [svc.product, svc.version].filter(Boolean).join(" ");
// "guessed" means nothing answered with a name; the port number suggests it.
export const serviceName = (svc) => (svc.guessed ? `${svc.name} (assumed)` : svc.name);
