// The Transactions page's new addresses (routes.rs PAGES): the server
// serves the page at each, and until its screen is built each draws the
// page's "not found" view, never another page. That means none of the
// address tests app.js route() asks before its last line claims it, but
// /identity/devices, which isIdentityPath would draw as the identity page
// and which route() sends to notFound first (devices.js DEVICES_PATH).
// Built so far: Send at /transactions/send (SEND_PATH), All your
// transactions (HISTORY_PATH) and Waiting for you (WAITING_PATH).
//
//   node --test crates/node-ui/tools/txroutes312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom.mjs";

installDom();
const { isChainPath } = await import("../assets/chainpage.js");
const { isExplorerPath } = await import("../assets/explorer.js");
const { isPage: isNetPage } = await import("../assets/netawards.js");
const { isSignPath } = await import("../assets/cosign.js");
const { isRulesPath } = await import("../assets/rules.js");
const { isIdentityPath } = await import("../assets/identity.js");
const { isProviderPath } = await import("../assets/providers.js");
const { isWalletPath } = await import("../assets/wallet.js");
const { DEVICES_PATH } = await import("../assets/devices.js");
const { HISTORY_PATH } = await import("../assets/txhistory.js");
const { WAITING_PATH } = await import("../assets/waiting.js");
const { AWARDS_PATH } = await import("../assets/txawards.js");
const { NOTES_PATH, CORRECT_PATH } = await import("../assets/provenance.js");
const { SEND_PATH } = await import("../assets/transactions.js");

const APP = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const ROUTES = readFileSync(new URL("../src/routes.rs", import.meta.url), "utf8");
const ROUTE = APP.slice(APP.indexOf("function route("), APP.indexOf("// The page for an address the validator doesn't know."));

const NEW = ["/transactions/send", HISTORY_PATH, WAITING_PATH, AWARDS_PATH, "/transactions/cancel", DEVICES_PATH, NOTES_PATH, CORRECT_PATH];

test("each new address is served as the page (routes.rs PAGES)", () => {
  assert.deepEqual(NEW, ["/transactions/send", "/transactions/history", "/transactions/waiting", "/transactions/awards", "/transactions/cancel", "/identity/devices", "/notes", "/notes/correct"]);
  for (const p of NEW) assert.ok(ROUTES.includes(`    "${p}",\n`), `${p} in PAGES`);
});

test("route() draws Send and the two lists at their addresses; no screen claims another new address yet, so it falls to notFound", () => {
  const claims = { isChainPath, isExplorerPath, isNetPage, isSignPath, isRulesPath, isIdentityPath, isProviderPath, isWalletPath };
  for (const p of NEW) {
    const by = Object.entries(claims).filter(([, f]) => f(p)).map(([n]) => n);
    assert.deepEqual(by, p === DEVICES_PATH ? ["isIdentityPath"] : [], p);
    // route() names none of them itself, but Send's
    assert.ok(!ROUTE.includes(`p === "${p}"`), `route() names ${p}`);
  }
  assert.equal(SEND_PATH, "/transactions/send");
  assert.ok(ROUTE.includes('if (p === SEND_PATH || p === "/awards/send") return sendPage(S, A, null);'));
  assert.equal(ROUTE.split("p === SEND_PATH").length - 1, 1, "drawn in one place");
  assert.ok(ROUTE.includes("if (p === HISTORY_PATH) return yourTransactionsPage(S, A);"));
  assert.ok(ROUTE.includes("if (p === WAITING_PATH) return waitingPage(S, A);"));
  // and, since 4 Dec, Cancel waiting transactions (txcancel.js)
  assert.ok(ROUTE.includes("if (p === CANCEL_PATH) return cancelPage(S, A);"));
  // the rest still fall to notFound: route() names none of them, but
  // DEVICES_PATH, which it sends to notFound (below)
  for (const name of ["AWARDS_PATH", "NOTES_PATH", "CORRECT_PATH"]) assert.ok(!ROUTE.includes(`p === ${name}`), name);
  assert.equal(ROUTE.split("p === DEVICES_PATH").length - 1, 1);
  assert.match(ROUTE, /if \(p !== "\/" && p !== "\/setup\/done" && p !== "\/setup"\) return notFound\("home"\);/);
});

test("/identity/devices draws notFound before isIdentityPath can draw the identity page", () => {
  const guard = ROUTE.indexOf("if (p === DEVICES_PATH) return notFound(\"home\");");
  const identity = ROUTE.indexOf("if (isIdentityPath(p)) return identityPage(S, A);");
  assert.ok(guard > 0, "route() sends DEVICES_PATH to notFound");
  assert.ok(identity > 0 && guard < identity, "the guard comes before isIdentityPath");
  assert.match(APP, /import \{ DEVICES_PATH \} from "\.\/devices\.js";/);
});
