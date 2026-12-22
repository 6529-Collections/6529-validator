// The page's watchdog: a plain script, not a module, so it runs where the
// page's modules cannot. app.js marks the page started (data-started on
// <html>) once every module has loaded. When that has not happened 20
// seconds after this script ran, a script failed to load or to parse in
// this web view, and the page says so instead of staying at "Reading this
// validator's state…" (rc.7 on an Intel Mac with macOS 12: its WebKit could
// not parse a regular expression, tools/webkit.test.mjs). In the 6529
// Validator app's window it also tells the app, for app.log.
(function () {
  var first = null;
  window.addEventListener("error", function (e) {
    if (first) return;
    var src = e && e.target && e.target.src;
    first = (e && e.message) || (src ? "could not load " + src.replace(/^.*\/assets\//, "") : "a script failed");
  }, true);
  window.setTimeout(function () {
    if (document.documentElement.getAttribute("data-started")) return;
    var why = String(first || "its script did not start").slice(0, 300);
    var app = document.getElementById("app");
    if (app) {
      app.textContent = "";
      var p = document.createElement("p");
      p.className = "loading";
      p.textContent = "This page could not start here (" + why + "). On a Mac, install the Safari update in Software Update, then open this window again. In a terminal, validator status says how the validator is.";
      app.appendChild(p);
    }
    try {
      if (window.ipc && typeof window.ipc.postMessage === "function") window.ipc.postMessage("page-failed\n" + why);
    } catch (_) { /* the window is closing */ }
  }, 20000);
})();
