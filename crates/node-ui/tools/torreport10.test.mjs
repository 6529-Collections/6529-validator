// rc.10: "automatic diagnostics" for Tor, with Copy on the page.
// The node adds tor.report to the status once Tor hasn't connected for 10
// minutes; one press makes one any time (GET /api/v1/diagnose/tor). The
// page shows the text as it is, with Copy, in a fold on the Tor screens
// (in the problem line's place) and in Settings › Privacy.
//
//   node --test crates/node-ui/tools/torreport10.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, status, state, actions } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const src = (f) => readFileSync(join(HERE, "..", "assets", f), "utf8");
const T = V.MAINNET_FIRST_DAY + 6;
const TEXT = "Tor report, 6529 Validator 0.1.0-rc.10, 2026-11-06 20:20 UTC\nComputer: Windows 10.0.26100 (x86_64); at home\nWays this round:\n  Tor's relays: failed 20:08:20-20:09:52 UTC (1 min 32 s): no relay reached\n  Snowflake: failed: 0 of 3 bridges answered\n";

function scene(report) {
  const st = status({ today: T, grantedFor: ACCOUNT });
  st.tor = { ...st.tor, enabled: true, state: "BLOCKED", ...(report ? { report } : {}) };
  return state(st);
}

test("once Tor hasn't connected for 10 minutes: the node's report, said so, with Copy, as it is", () => {
  const S = scene({ made_unix: T * 86400, automatic: true, text: TEXT });
  const fold = V.torReportFold(S, actions());
  assert.equal(textOf(all(fold, "summary")[0]), "To report a problem, copy the Tor report.");
  const t = textOf(fold);
  assert.match(t, /Tor hasn't connected for 10 minutes, so the validator made this report\. Copy it and paste it where you ask for help, such as Send feedback on 6529\.io\/validator\. It has no addresses\./);
  assert.ok(all(fold, "button").some((b) => textOf(b) === "Copy the report"), "Copy");
  const pre = all(fold, "pre.torreport")[0];
  assert.equal(pre.textContent, TEXT, "never reflowed or trimmed");
  assert.equal(pre.getAttribute("data-words"), "data", "a helper's data, not the page's words");
  assert.ok(!all(fold, "button").some((b) => /Make/.test(textOf(b))), "nothing to make: the node made it");
});

test("before that, one press makes one; an older validator says it can't", () => {
  const S = scene(null);
  const A = actions();
  const fold = V.torReportFold(S, A);
  assert.equal(textOf(all(fold, "summary")[0]), "To report a problem, make a Tor report.");
  assert.match(textOf(fold), /It lists each way into Tor tried this round, the Ethereum servers asked and the clock, without addresses\. Make the report/);
  // made on demand
  S.torReport = { text: TEXT, made_unix: T * 86400 };
  const made = V.torReportBody(S, A);
  assert.match(textOf(made), /^Copy it and paste it where you ask for help/);
  assert.ok(textOf(made).includes("Tor report, 6529 Validator 0.1.0-rc.10"), "the text shown");
  assert.match(textOf(made), /Make it again/);
  // a release or server without it (404)
  S.torReport = { failed: "none" };
  assert.match(textOf(V.torReportBody(S, A)), /This validator can't make one\. Its release is older than 0\.1\.0-rc\.10\./);
  S.torReport = { failed: "error" };
  assert.match(textOf(V.torReportBody(S, A)), /It didn't answer\. Try again in a minute\./);
});

test("where it shows: the Tor screens' options in a browser (the app's own report carries it), and Settings › Privacy", () => {
  const views = src("views.js");
  assert.match(views, /appTalks\(S\) \? h\("p\.reportline", reportProblem\(S\)\) : h\("div\.reportline", torReportFold\(S, A\)\)\);/);
  assert.match(views, /getJson\("\/api\/v1\/diagnose\/tor"\)/);
  const pages = src("pages.js");
  assert.match(pages, /row\(tr\("Tor report"\), tr\("What Tor tried on this network\. Paste it when you ask for help\."\), S\.torReport && S\.torReport\.text && S\.torReport\.made_unix \? h\("span\.cap", tr`Made at \$\{here\(S\.torReport\.made_unix\)\}`\) : act\(/);
  // one primary button on the Tor screens: theirs (Add bridges)
  assert.match(src("views.js"), /const copy = h\("button\.btn\.btn-sm\.btn-ghost"/);
  const css = src("app.css");
  assert.match(css, /pre\.torreport \{[^}]*white-space: pre;[^}]*overflow: auto;|pre\.torreport \{[^}]*overflow: auto;[^}]*white-space: pre;/);
});
