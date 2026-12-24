// The scan control in the top bar: target, start, progress and cancel.
import { api } from "./api.js";
import { h, replace } from "./dom.js";
import { plural } from "./format.js";
import { live } from "./live.js";
import { toast } from "./toast.js";

const PHASES = { discovery: "Step 1 of 2: finding devices", services: "Step 2 of 2: checking services" };

export function createScanBar(status) {
  let busy = false; // a start request is in flight
  const target = h("input", { id: "target", type: "text", spellcheck: "false", autocomplete: "off", autocapitalize: "off",
    placeholder: "192.168.1.0/24", "aria-describedby": "target-error" });
  target.value = status?.default_target ?? "";
  const error = h("p", { id: "target-error", class: "field-error", role: "alert" });
  const start = h("button", { type: "submit", class: "button button-primary", id: "scan-button" }, "Scan network");

  async function submit(event) {
    event.preventDefault();
    if (busy || live.active) return;
    busy = true;
    replace(error);
    target.removeAttribute("aria-invalid");
    update();
    try {
      await api.startScan(target.value.trim());
    } catch (err) {
      replace(error, err.message);
      if (err.status === 400) {
        target.setAttribute("aria-invalid", "true");
        target.focus();
      }
    } finally {
      busy = false;
      update();
    }
  }
  const form = h("form", { class: "scan-form", onsubmit: submit }, h("label", { for: "target" }, "Network"), target, start, error);

  const phase = h("p", { class: "progress-phase" });
  const detail = h("p", { class: "meta" });
  const bar = h("progress", { "aria-label": "Scan progress" });
  const cancel = h("button", { type: "button", class: "button", onclick: async () => {
    cancel.disabled = true;
    replace(cancel, "Cancelling");
    try {
      await api.cancelScan();
    } catch (err) {
      if (err.status !== 404) toast(err.message, "error"); // 404: it just finished
      resetCancel();
    }
  } }, "Cancel scan");
  function resetCancel() {
    cancel.disabled = false;
    replace(cancel, "Cancel scan");
  }
  const progress = h("div", { class: "scan-progress" }, h("div", { class: "progress-text" }, phase, detail), bar, cancel);

  const el = h("div", { class: "scanbar" }, form, progress,
    status?.demo && h("span", { class: "demo-badge", title: "Every device shown is fictional. No network is scanned." }, "Demo data"));

  let wasActive = live.active;
  function update() {
    const hadFocus = el.contains(document.activeElement);
    form.hidden = live.active;
    progress.hidden = !live.active;
    start.disabled = busy || live.connection === "offline";
    replace(start, busy ? "Starting" : "Scan network");
    if (live.active) {
      replace(phase, PHASES[live.phase] ?? "Starting scan");
      replace(detail, [live.total > 0 && `${live.done} of ${live.total}`, `${plural(live.hosts.size, "device")} found`].filter(Boolean).join(" · "));
      if (live.total > 0) {
        bar.max = live.total;
        bar.value = live.done;
      } else {
        bar.removeAttribute("value"); // indeterminate
      }
    }
    if (live.active !== wasActive) {
      wasActive = live.active;
      resetCancel();
      // The focused control was just hidden; do not drop keyboard users.
      if (hadFocus) (live.active ? cancel : start).focus({ preventScroll: true });
    }
  }
  update();
  return { el, update };
}
