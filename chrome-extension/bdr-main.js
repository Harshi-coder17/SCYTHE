// SCYTHE MAIN-world runtime observer (no privileged chrome.runtime access).
"use strict";
(() => {
  const reported = new Set();

  function looksOverridden(fn) {
    if (typeof fn !== "function") return false;
    try {
      return !/\{\s*\[native code\]\s*\}/.test(Function.prototype.toString.call(fn));
    } catch {
      return true;
    }
  }

  function emit(eventType) {
    if (reported.has(eventType)) return;
    if (!window.location.origin || window.location.origin === "null") return;
    reported.add(eventType);
    window.postMessage(
      {
        source: "scythe-bdr-main",
        eventType,
        details: { page: window.location.href },
      },
      window.location.origin
    );
  }

  const baselineFetch = window.fetch;
  const baselineXhrOpen = typeof XMLHttpRequest !== "undefined" ? XMLHttpRequest.prototype.open : null;
  const baselineClipboardWrite = navigator.clipboard?.writeText;

  function auditMainWorldHooks() {
    try {
      if ((baselineFetch && window.fetch !== baselineFetch) || looksOverridden(window.fetch)) {
        emit("fetch_overridden");
      }
      if (
        typeof XMLHttpRequest !== "undefined" &&
        ((baselineXhrOpen && XMLHttpRequest.prototype.open !== baselineXhrOpen) ||
          looksOverridden(XMLHttpRequest.prototype.open))
      ) {
        emit("xhr_overridden");
      }
      if (
        (baselineClipboardWrite && navigator.clipboard?.writeText !== baselineClipboardWrite) ||
        (navigator.clipboard?.writeText && looksOverridden(navigator.clipboard.writeText))
      ) {
        emit("clipboard_write");
      }
    } catch {
      // Restricted frame or API unavailable; ignore.
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", auditMainWorldHooks, { once: true });
  } else {
    auditMainWorldHooks();
  }
  setTimeout(auditMainWorldHooks, 3000);
})();
