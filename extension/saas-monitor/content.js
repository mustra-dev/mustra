// Runs only on the pages of apps in the library (background.js registers
// it for their domains). It reads the page load's own Navigation Timing
// entry, counts uncaught script errors and times changes of view inside the
// page; it reads nothing of the page's content or address, and sends only
// numbers. It runs at document_start so it is
// listening before the page's first script can throw.
(function () {
  "use strict";
  if (chrome.extension.inIncognitoContext || window.top !== window) return;

  let errors = 0, timer = 0;
  const flushErrors = () => {
    timer = 0;
    if (!errors) return;
    const count = errors;
    errors = 0;
    try { chrome.runtime.sendMessage({ type: "js", count }); } catch (e) { /* extension reloaded */ }
  };
  const countError = () => {
    errors++;
    if (!timer) timer = setTimeout(flushErrors, 5000);
  };
  // content-main.js, in the page's world, turns each uncaught error into
  // this event; this world never sees the errors themselves.
  document.addEventListener("mustra-saas-script-error", countError);
  window.addEventListener("pagehide", flushErrors);

  const report = () => {
    const nav = performance.getEntriesByType("navigation")[0];
    if (!nav) return;
    const ms = v => (typeof v === "number" && v > 0 ? Math.round(v - (nav.activationStart || 0)) : -1);
    try {
      chrome.runtime.sendMessage({ type: "nav", ttfb: ms(nav.responseStart), dcl: ms(nav.domContentLoadedEventStart), load: ms(nav.loadEventStart) });
    } catch (e) { /* extension reloaded */ }
  };
  // The load event's own timing is only final once the event has run.
  if (document.readyState === "complete") setTimeout(report, 0);
  else window.addEventListener("load", () => setTimeout(report, 0), { once: true });

  // --- changes of view inside the page ---
  //
  // A single-page app loads once and then swaps its content. One such change
  // runs from the click or key press that led to a new history entry (or from
  // the browser's back button) to the last element the page added for it: when
  // none has been added for a second and no request begun since is open. A
  // change that adds nothing (an anchor, a filter's address), that another one
  // follows first, that nobody watched, or that never comes to rest is left out.
  if (!window.navigation) return;
  const REST_MS = 1000, GIVE_UP_MS = 20000, INPUT_MS = 10000;
  let input = -Infinity, change = null;
  for (const type of ["click", "keydown"]) {
    window.addEventListener(type, e => { if (e.isTrusted) input = e.timeStamp; }, { capture: true, passive: true });
  }
  const drop = () => {
    if (!change) return;
    clearTimeout(change.timer);
    observer.disconnect();
    change = null;
  };
  const observer = new MutationObserver(records => {
    if (change && records.some(r => [...r.addedNodes].some(n => n.nodeType === Node.ELEMENT_NODE))) change.last = performance.now();
  });
  const look = async () => {
    const c = change, now = performance.now();
    if (now - c.start > GIVE_UP_MS) { drop(); return; }
    const quiet = c.last || c.seen;
    if (now - quiet >= REST_MS) {
      let busy;
      try {
        busy = (await chrome.runtime.sendMessage({ type: "busy", since: Date.now() - (now - c.start) })).busy;
      } catch (e) { if (change === c) drop(); return; } // extension reloaded
      if (change !== c) return;
      if (!busy && (c.last || c.seen) === quiet) {
        const ms = Math.round(c.last - c.start);
        // What came before the change belongs to it, not to the next one.
        if (input <= c.seen) input = -Infinity;
        drop();
        if (c.last) chrome.runtime.sendMessage({ type: "route", ms }).catch(() => {});
        return;
      }
    }
    c.timer = setTimeout(look, 300);
  };
  window.navigation.addEventListener("currententrychange", e => {
    if (e.navigationType !== "push" && e.navigationType !== "traverse") return;
    const now = performance.now(), back = e.navigationType === "traverse";
    // The back button is outside the page: only a click just now led to it.
    const led = now - input <= (back ? REST_MS : INPUT_MS);
    drop();
    if (!led && !back || document.visibilityState !== "visible") return;
    change = { start: led ? input : now, seen: now, last: 0, timer: setTimeout(look, 300) };
    observer.observe(document, { childList: true, subtree: true });
  });
  document.addEventListener("visibilitychange", drop);
  window.addEventListener("pagehide", drop);
})();
