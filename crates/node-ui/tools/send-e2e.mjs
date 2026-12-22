// Send, end to end, against a running node: the page in headless Chrome,
// a stand-in wallet that signs with a devnet key, and the transfer
// followed from the draft to final, with both balances checked from the
// node's own totals. Nothing opens a window.
//
//   cargo build -p node-ui --example sign_digest
//   node crates/node-ui/tools/send-e2e.mjs --login <login-url> --key <0x secret> --to <0x address> --amount 1.5 \
//     [--to-login <the recipient node's login-url>] [--claim <0x address>] [--out DIR] [--minutes 20] [--signer PATH]
//
// --login is the sender's node's one-time link (fake_node prints it as
// READY's fourth field). --to-login, when given, is the recipient's node,
// whose received total must grow by the amount. --claim makes the stand-in
// wallet answer with an address other than its key's: only for the fake
// node, which checks no signature and has one fixed account.
//
// The wallet's name is "Test wallet", so the page's button reads "Sign in
// Test wallet". The key never leaves this process and the signer it starts
// (examples/sign_digest.rs); a devnet key only, never a real wallet's.
//
// Checks, each a line in the report:
//   - the draft the page shows was signed as its own EIP-712 digest (the
//     page's check: tx_id is that digest);
//   - the transfer reached waiting_for_block (or later), in_block and final,
//     with the time each was first seen and a shot of each screen;
//   - the sender's totals.sent grew by the amount and totals.fees_paid by
//     the transfer's fee, and its spendable by what the ledger says
//     (released + fees_earned + received - sent - fees_paid moved together);
//   - with --to-login, the recipient's totals.received grew by the amount.
// Exit 0 when every check holds, 1 when one fails, 2 when it couldn't run.

import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createInterface } from "node:readline";

const HERE = dirname(fileURLToPath(import.meta.url));
const C = await import(pathToFileURL(join(HERE, "..", "assets", "chain.js")).href);
const args = process.argv.slice(2);
const arg = (k, d = null) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
const LOGIN = arg("--login"), KEY = arg("--key"), TO = arg("--to"), AMOUNT = arg("--amount");
const TO_LOGIN = arg("--to-login"), CLAIM = arg("--claim");
const OUT = arg("--out", join(tmpdir(), "send-e2e"));
const MINUTES = Number(arg("--minutes", "20"));
const target = process.env.CARGO_TARGET_DIR || join(HERE, "..", "..", "..", "target");
const SIGNER = arg("--signer", join(target, "debug", "examples", process.platform === "win32" ? "sign_digest.exe" : "sign_digest"));
const CHROME = process.env.CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe";
if (!LOGIN || !KEY || !TO || !AMOUNT) { console.error("usage: send-e2e.mjs --login URL --key 0xSECRET --to 0xADDRESS --amount N [--to-login URL] [--claim 0xADDRESS] [--out DIR] [--minutes M]"); process.exit(2); }
if (!existsSync(SIGNER)) { console.error(`no signer at ${SIGNER}: cargo build -p node-ui --example sign_digest`); process.exit(2); }
mkdirSync(OUT, { recursive: true });
const parsed = C.parseAmount(AMOUNT);
if (!parsed || parsed.problem) { console.error(`--amount ${AMOUNT}: ${parsed ? parsed.problem : "not an amount"}`); process.exit(2); }
const AMOUNT_UNITS = parsed.units;

// ---------------------------------------------------------------- the signer
const addr = spawnSync(SIGNER, ["address", KEY], { encoding: "utf8", windowsHide: true });
if (addr.status !== 0) { console.error(addr.stderr.trim()); process.exit(2); }
const KEY_ADDRESS = addr.stdout.trim().toLowerCase();
const WALLET_ADDRESS = (CLAIM || KEY_ADDRESS).toLowerCase();
const signer = spawn(SIGNER, ["serve", KEY], { windowsHide: true, stdio: ["pipe", "pipe", "inherit"] });
const lines = createInterface({ input: signer.stdout });
const waitingLines = [];
lines.on("line", (l) => { const w = waitingLines.shift(); if (w) w(l); });
const signDigest = (digest) => new Promise((res) => { waitingLines.push(res); signer.stdin.write(digest + "\n"); });

// ---------------------------------------------------------------- Chrome
const report = { started: new Date().toISOString(), login: LOGIN.replace(/([?&]t=)[^&]+/, "$1…"), wallet: WALLET_ADDRESS, key_address: KEY_ADDRESS, to: TO.toLowerCase(), amount: AMOUNT, checks: [], states: [], shots: [] };
const check = (name, ok, detail = "") => { report.checks.push({ name, ok: !!ok, detail }); console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? `  ${detail}` : ""}`); };
const profile = mkdtempSync(join(tmpdir(), "send-e2e-"));
const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--hide-scrollbars", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--disable-extensions", "about:blank"], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
let finished = false;
function done(code) {
  if (finished) return; finished = true;
  report.finished = new Date().toISOString();
  writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1));
  try { chrome.kill(); } catch (_) {}
  try { signer.stdin.end(); signer.kill(); } catch (_) {}
  setTimeout(() => { try { rmSync(profile, { recursive: true, force: true }); } catch (_) {} process.exit(code); }, 500);
}
const hard = setTimeout(() => { check("finished within the time limit", false, `${MINUTES + 5} min`); done(1); }, (MINUTES + 5) * 60000);
const wsUrl = await new Promise((res, rej) => { let b = ""; const t = setTimeout(() => rej(new Error("Chrome did not start")), 30000); chrome.stderr.on("data", (d) => { b += d; const m = b.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { clearTimeout(t); res(m[1]); } }); }).catch((e) => { console.error(e.message); done(2); });
const ws = new WebSocket(wsUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let seq = 0; const waiting = new Map(); const listeners = [];
ws.addEventListener("message", (ev) => { const m = JSON.parse(ev.data); if (m.id && waiting.has(m.id)) { const { res, rej } = waiting.get(m.id); waiting.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); } else if (m.method) for (const l of listeners) l(m); });
const send = (method, params = {}, sessionId, ms = 30000) => { const id = ++seq; ws.send(JSON.stringify({ id, method, params, sessionId })); return new Promise((res, rej) => { waiting.set(id, { res, rej }); setTimeout(() => { if (waiting.has(id)) { waiting.delete(id); rej(new Error(`${method} timed out`)); } }, ms); }); };
const evalIn = async (sessionId, expression) => { const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId); if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + " " + JSON.stringify(r.exceptionDetails.exception && r.exceptionDetails.exception.description)); return r.result.value; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function page(url, wallet) {
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Page.enable", {}, sessionId); await send("Runtime.enable", {}, sessionId);
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false }, sessionId);
  if (wallet) {
    await send("Runtime.addBinding", { name: "__wallet" }, sessionId);
    await send("Page.addScriptToEvaluateOnNewDocument", { source: WALLET }, sessionId);
  }
  await go(sessionId, url);
  return { targetId, sessionId };
}
async function go(sessionId, url) {
  await send("Page.navigate", { url }, sessionId);
  await evalIn(sessionId, "new Promise(r => { const go = () => setTimeout(r, 800); if (document.readyState === 'complete') go(); else addEventListener('load', go); })");
}
const api = async (sessionId, path) => evalIn(sessionId, `fetch(${JSON.stringify(path)}, { credentials: "same-origin" }).then(async (r) => ({ status: r.status, body: r.ok ? await r.json() : null }))`);
async function shot(sessionId, name) {
  const h = await evalIn(sessionId, "Math.ceil(document.documentElement.scrollHeight)");
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: Math.max(900, h), deviceScaleFactor: 1, mobile: false }, sessionId);
  await sleep(150);
  const s = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true }, sessionId, 60000);
  const file = join(OUT, `${String(report.shots.length + 1).padStart(2, "0")}-${name}.png`);
  writeFileSync(file, Buffer.from(s.data, "base64"));
  report.shots.push(file);
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false }, sessionId);
}
const WALLET = `(() => {
  const ADDR = ${JSON.stringify(WALLET_ADDRESS)};
  const pending = new Map(); let n = 0;
  window.__walletDone = (id, sig, err) => { const p = pending.get(id); if (!p) return; pending.delete(id); if (err) p.rej(Object.assign(new Error(err), { code: -32603 })); else p.res(sig); };
  const provider = { request: async ({ method, params }) => {
    if (method === "eth_requestAccounts" || method === "eth_accounts") return [ADDR];
    if (method === "eth_signTypedData_v4") { const id = ++n; return new Promise((res, rej) => { pending.set(id, { res, rej }); window.__wallet(JSON.stringify({ id, from: params[0], typed: params[1] })); }); }
    throw Object.assign(new Error("not here: " + method), { code: 4200 });
  } };
  const info = { uuid: "send-e2e", name: "Test wallet", icon: "data:image/svg+xml;base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#2b6"/></svg>').toString("base64")}", rdns: "test.send-e2e" };
  const announce = () => window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: Object.freeze({ info, provider }) }));
  window.addEventListener("eip6963:requestProvider", announce); announce();
})();`;

// The stand-in wallet signs what the page asks, as a wallet does: the
// EIP-712 digest of the typed data it is given, by the key's address.
let signedDigest = null, signedTyped = null;
listeners.push(async (m) => {
  if (m.method !== "Runtime.bindingCalled" || m.params.name !== "__wallet") return;
  const sessionId = m.sessionId;
  const { id, from, typed } = JSON.parse(m.params.payload);
  let sig = null, err = null;
  try {
    if (String(from).toLowerCase() !== WALLET_ADDRESS) throw new Error(`asked to sign as ${from}`);
    const t = JSON.parse(typed);
    const digest = C.eip712Digest(t);
    if (!digest) throw new Error("typed data this wallet can't hash");
    const line = await signDigest(digest);
    if (!/^0x[0-9a-f]{130}$/i.test(line)) throw new Error(line);
    sig = line; signedDigest = digest.toLowerCase(); signedTyped = t;
  } catch (e) { err = e.message; }
  await send("Runtime.evaluate", { expression: `window.__walletDone(${id}, ${JSON.stringify(sig)}, ${JSON.stringify(err)})` }, sessionId).catch(() => {});
});

const units = (x) => (x == null ? null : BigInt(x));
// a change, which can be below zero
const delta = (v) => (v < 0n ? `-${C.amount((-v).toString())}` : C.amount(v.toString()));
const totalsOf = (a) => Object.fromEntries(["earned", "released", "fees_earned", "received", "sent", "fees_paid", "forfeited"].map((k) => [k, units(a.totals[k])]));

try {
  // ------------------------------------------------------------ before
  const base = new URL(LOGIN).origin;
  const S = await page(LOGIN, true);
  // a one-time link works once: a second use gives a session that can only read
  const session = await api(S.sessionId, "/api/v1/session");
  check("the login link gave a session that can send", session.status === 200 && session.body && session.body.admin === true, session.body && session.body.admin === false ? "it was used already: get a new one" : `${session.status}`);
  if (!(session.body && session.body.admin)) done(2);
  const chain0 = await api(S.sessionId, "/api/v1/chain");
  const aw0 = await api(S.sessionId, "/api/v1/awards");
  if (chain0.status !== 200 || aw0.status !== 200) { check("the sender's node answers /chain and /awards", false, `${chain0.status} ${aw0.status}`); done(2); }
  report.network = chain0.body.network_id; report.currency = chain0.body.currency && chain0.body.currency.symbol;
  check("the wallet is the sender's account", String(aw0.body.account).toLowerCase() === WALLET_ADDRESS, `${aw0.body.account}`);
  const before = { spendable: units(aw0.body.spendable), ...totalsOf(aw0.body) };
  check("something to send", before.spendable > AMOUNT_UNITS, `${C.amount(before.spendable.toString())} to spend`);
  let R = null, rBefore = null;
  if (TO_LOGIN) {
    R = await page(TO_LOGIN, false);
    const r0 = await api(R.sessionId, "/api/v1/awards");
    rBefore = r0.status === 200 ? { account: String(r0.body.account).toLowerCase(), ...totalsOf(r0.body) } : null;
    check("the recipient's node is the --to account", rBefore && rBefore.account === TO.toLowerCase(), rBefore ? rBefore.account : `${r0.status}`);
  }

  // ------------------------------------------------------------ the form, the wallet, the draft
  await go(S.sessionId, `${base}/awards/send`);
  await evalIn(S.sessionId, "(async () => { for (let i = 0; i < 40 && !document.querySelector('button.wallet'); i++) await new Promise(r => setTimeout(r, 250)); const b = document.querySelector('button.wallet'); if (b) b.click(); await new Promise(r => setTimeout(r, 1200)); })()");
  await evalIn(S.sessionId, `(async () => { for (const [id, v] of [["sendto", ${JSON.stringify(TO)}], ["sendamount", ${JSON.stringify(AMOUNT)}]]) { const i = document.getElementById(id); if (!i) continue; i.value = v; i.dispatchEvent(new Event("input", { bubbles: true })); await new Promise(r => setTimeout(r, 500)); } document.activeElement && document.activeElement.blur(); await new Promise(r => setTimeout(r, 1500)); })()`);
  await shot(S.sessionId, "form");
  const pressed = await evalIn(S.sessionId, `(() => { const b = [...document.querySelectorAll("button")].find((x) => /^Sign in /.test(x.textContent.trim()) && !x.disabled); if (b) { b.click(); return true; } return false; })()`);
  check("Sign was there to press", pressed);
  if (!pressed) { await shot(S.sessionId, "no-sign"); done(1); }
  // the page drafts, checks, asks the wallet, sends, and opens the transfer's own screen
  let txId = null;
  for (let i = 0; i < 120 && !txId; i++) {
    await sleep(500);
    const path = await evalIn(S.sessionId, "location.pathname");
    const m = /^\/awards\/send\/(0x[0-9a-f]{64})$/i.exec(path);
    if (m) txId = m[1].toLowerCase();
  }
  if (!txId) { await shot(S.sessionId, "not-sent"); check("the page sent it and opened its screen", false, await evalIn(S.sessionId, "document.querySelector('main') ? document.querySelector('main').innerText.slice(0, 400) : ''")); done(1); }
  report.tx_id = txId;
  check("the page sent it and opened its screen", true, txId);
  check("the wallet signed the transfer's own digest (tx_id)", signedDigest === txId, `${signedDigest}`);
  const body = signedTyped && signedTyped.message && signedTyped.message.body;
  check("the signed body is the recipient and the amount", !!body && String(body.amount) === AMOUNT_UNITS.toString() && String(body.recipient).toLowerCase().endsWith(TO.toLowerCase().slice(2)), body ? `${body.amount} to ${body.recipient}` : "no body");

  // ------------------------------------------------------------ followed to final
  const t0 = Date.now(); let last = null, tx = null;
  while (Date.now() - t0 < MINUTES * 60000) {
    const r = await api(S.sessionId, `/api/v1/transfers/${txId}`);
    if (r.status === 200) {
      tx = r.body;
      if (tx.state !== last) { last = tx.state; report.states.push({ state: tx.state, at: new Date().toISOString(), after_s: Math.round((Date.now() - t0) / 1000), height: tx.height ?? null }); console.log(`     ${tx.state} after ${Math.round((Date.now() - t0) / 1000)} s`); await sleep(1200); await shot(S.sessionId, tx.state); }
      if (["final", "failed", "refused", "expired"].includes(tx.state)) break;
    }
    await sleep(2000);
  }
  const seen = report.states.map((s) => s.state);
  check("seen in a block", seen.includes("in_block") || seen.includes("final"), seen.join(" → "));
  check("final", last === "final", last || "never listed");
  if (last !== "final") done(1);

  // ------------------------------------------------------------ both balances, from the node's totals
  await sleep(3000);
  const aw1 = await api(S.sessionId, "/api/v1/awards");
  const after = { spendable: units(aw1.body.spendable), ...totalsOf(aw1.body) };
  const fee = units(tx.fee);
  check("the transfer's fee is known", fee != null, tx.fee);
  check("the sender's sent grew by the amount", after.sent - before.sent === AMOUNT_UNITS, delta(after.sent - before.sent));
  check("the sender's fees paid grew by the fee", fee != null && after.fees_paid - before.fees_paid === fee, delta(after.fees_paid - before.fees_paid));
  const flows = (x) => x.released + x.fees_earned + x.received - x.sent - x.fees_paid;
  check("the sender's spendable moved as its ledger did", after.spendable - before.spendable === flows(after) - flows(before), delta(after.spendable - before.spendable));
  if (R && rBefore) {
    const r1 = await api(R.sessionId, "/api/v1/awards");
    const rAfter = totalsOf(r1.body);
    check("the recipient's received grew by the amount", rAfter.received - rBefore.received === AMOUNT_UNITS, delta(rAfter.received - rBefore.received));
  }
  await go(S.sessionId, `${base}/awards`);
  await shot(S.sessionId, "awards-after");
  clearTimeout(hard);
  done(report.checks.every((c) => c.ok) ? 0 : 1);
} catch (e) {
  check("ran to the end", false, e.message);
  clearTimeout(hard);
  done(2);
}
