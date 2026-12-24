import { h } from "./dom.js";

const SHOWN_MS = 6000;

export function toast(message, tone = "info") {
  const item = h("div", { class: `toast toast-${tone}` }, h("p", {}, message),
    h("button", { type: "button", "aria-label": "Dismiss", onclick: () => item.remove() }, "×"));
  document.getElementById("toasts").append(item);
  setTimeout(() => item.remove(), SHOWN_MS);
}
