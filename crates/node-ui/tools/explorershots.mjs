// The block explorer's pages (rc.19), rendered in headless Chrome against
// the fake node (examples/fake_node.rs, its "awards" chain story, which
// serves the explorer's routes live): Chain with a search typed, search's
// own page, and every kind of block, transaction and account the story
// holds (tools/fakechain.json's stories.awards.explorer names them).
//
//   cargo build -p node-ui --example fake_node
//   node crates/node-ui/tools/explorershots.mjs --bin PATH --out DIR [--only a,b] [--widths 1440,390] [--themes dark,light] [--fold]
//
// Writes DIR/<scenario>.<theme>.<width>.png (the whole page; with --fold
// also .fold.png, the first screen) and DIR/report.json with each render's
// checks: no request off the page's origin, no console error, no
// horizontal scroll, no text under 12 px, no style attribute. No window
// opens; Chrome and the fake node are killed at the end or on any failure;
// nothing is fetched from the internet.

import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";

const HERE = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const arg = (k, d) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
const OUT = arg("--out", join(tmpdir(), "explorershots"));
const BIN = arg("--bin", null);
const ONLY = arg("--only", null);
const WIDTHS = arg("--widths", "1440,390").split(",").map(Number);
const THEMES = arg("--themes", "dark,light").split(",");
const FOLD = args.includes("--fold");
const CHROME = process.env.CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe";
if (!BIN) { console.error("explorershots: --bin PATH, the fake_node example"); process.exit(2); }
mkdirSync(OUT, { recursive: true });

// ---------------------------------------------------------------- the scenarios
const E = JSON.parse(readFileSync(join(HERE, "fakechain.json"), "utf8")).stories.awards.explorer;
const S = {
  // Chain with a search typed: what the node finds, under the box (the
  // first screen is drawn before the typing; the whole page after it)
  "chain-search": { path: "/chain", type: E.find.several.q, expect: ".exdrop", ready: ".na-list" },
  "find-several": { path: `/chain/find?q=${E.find.several.q}`, expect: ".exfound" },
  // every kind of match at once: the fake's chain shares no prefix across
  // kinds, so this one composes the list from its real answers for an
  // account, a block, a transaction and a key under one text: the list's
  // look, not a search's result
  "find-kinds": { path: "/chain/find?q=0x7a3f", expect: ".exfound", composed: true },
  "find-one": { path: `/chain/find?q=${E.find.height.q}`, expect: ".exfound" },
  "find-none": { path: `/chain/find?q=${E.find.nothing.q}`, expect: "[data-answer] h1" },
  block: { path: "/chain/block/57693", expect: ".exgrid" },
  "block-head": { path: "/chain/block/HEAD", expect: ".exgrid" },
  "block-old": { path: "/chain/block/13", expect: ".exgrid" },
  "block-off": { path: `/chain/block/${E.off_chain.root}`, expect: ".exgrid" },
  "block-none": { path: "/chain/block/99999999", expect: "[data-answer] h1" },
  tx: { path: `/chain/tx/${E.tx.own.id}`, expect: ".exdl" },
  "tx-other": { path: `/chain/tx/${E.tx.done.id}`, expect: ".exdl" },
  "tx-failed": { path: `/chain/tx/${E.tx.failed.id}`, expect: ".exdl" },
  "tx-old": { path: `/chain/tx/${E.tx.not_recorded.id}`, expect: ".exdl" },
  "tx-open": { path: "/chain/tx/OPEN", expect: ".exdl" },
  // only a block off the chain holds it
  "tx-lost": { path: `/chain/tx/${E.off_chain.transactions[0].id}`, expect: ".exdl" },
  account: { path: `/chain/account/${E.account.validator.account}`, expect: ".extable" },
  "account-you": { path: `/chain/account/${E.account.own.account}`, expect: ".extable" },
  "account-holder": { path: `/chain/account/${E.account.holder.account}`, expect: ".exsec" },
  // one account's blocks of a day, from "blocks made" on its page
  "chain-by": { path: `/chain?proposer=${E.account.validator.account}`, expect: ".na-list, .chblocks .card" },
};

// ---------------------------------------------------------------- the fake node
const kids = [];
const fake = spawn(BIN, ["--port", "0", "final+awards"], { stdio: ["pipe", "pipe", "inherit"], windowsHide: true });
kids.push(fake);
const ready = await new Promise((res, rej) => {
  const t = setTimeout(() => rej(new Error("the fake node did not start")), 60000);
  createInterface({ input: fake.stdout }).on("line", (line) => { const m = line.match(/^READY (\S+) (\S+) (\S+) (\S+)$/); if (m) { clearTimeout(t); res({ origin: m[2], token: m[4] }); } });
}).catch((e) => { console.error(e.message); stop(2); });
const ORIGIN = ready.origin;
// the fake's live state: its head, a prefix several IDs share, a transfer in a block not final yet
const api = (p) => fetch(`${ORIGIN}/api/v1/${p}`, { headers: { Authorization: `Bearer ${ready.token}` } }).then((r) => r.json());
const live = { HEAD: String((await api("chain")).head.height) };
const parts = await Promise.all([E.account.own.account, E.find.height.q, E.tx.own.id, E.account.own.keys[0].key_code, E.find.date.q].map((q) => api(`chain/find?q=${encodeURIComponent(q)}`).catch(() => ({ matches: [] }))));
const COMPOSED = { q: "0x7a3f", matches: parts.flatMap((f) => (f.matches || []).slice(0, 1)), as_of: parts[0].as_of };
const recent = await api(`chain/account/${E.account.validator.account}/transfers?limit=100`).catch(() => ({ transfers: [] }));
live.OPEN = ((recent.transfers || []).find((t) => t.state === "in_block") || recent.transfers[0] || E.tx.own).id;
for (const sc of Object.values(S)) sc.path = sc.path.replace(/HEAD|OPEN/, (k) => live[k]);
console.log(`live: head ${live.HEAD}, open ${live.OPEN}, composed ${COMPOSED.matches.map((m) => m.kind).join(", ")}`);

// ---------------------------------------------------------------- Chrome
const profile = mkdtempSync(join(tmpdir(), "explorer-shots-"));
const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--hide-scrollbars", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--disable-extensions", "about:blank"], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
kids.push(chrome);
let finished = false;
function kill(c) { try { if (process.platform === "win32") spawn("taskkill", ["/T", "/F", "/PID", String(c.pid)], { stdio: "ignore", windowsHide: true }); else c.kill("SIGKILL"); } catch (_) { /* gone */ } }
function stop(code) { if (finished) return; finished = true; for (const c of kids) kill(c); setTimeout(() => { try { rmSync(profile, { recursive: true, force: true }); } catch (_) {} process.exit(code); }, 800); }
const hard = setTimeout(() => { console.error("explorershots: hard limit"); stop(2); }, 15 * 60 * 1000);
const wsUrl = await new Promise((res, rej) => { let b = ""; const t = setTimeout(() => rej(new Error("Chrome did not start")), 30000); chrome.stderr.on("data", (d) => { b += d; const m = b.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { clearTimeout(t); res(m[1]); } }); }).catch((e) => { console.error(e.message); stop(2); });
const ws = new WebSocket(wsUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let seq = 0; const waiting = new Map(); const events = [];
ws.addEventListener("message", (ev) => {
  const m = JSON.parse(ev.data);
  if (m.id && waiting.has(m.id)) { const { res, rej } = waiting.get(m.id); waiting.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); return; }
  if (m.method === "Fetch.requestPaused") {
    const body = Buffer.from(JSON.stringify(COMPOSED)).toString("base64");
    ws.send(JSON.stringify({ id: ++seq, method: "Fetch.fulfillRequest", params: { requestId: m.params.requestId, responseCode: 200, responseHeaders: [{ name: "Content-Type", value: "application/json" }], body }, sessionId: m.sessionId }));
    return;
  }
  if (m.method) events.push(m);
});
const send = (method, params = {}, sessionId, ms = 30000) => { const id = ++seq; ws.send(JSON.stringify({ id, method, params, sessionId })); return new Promise((res, rej) => { waiting.set(id, { res, rej }); setTimeout(() => { if (waiting.has(id)) { waiting.delete(id); rej(new Error(`${method} timed out`)); } }, ms); }); };
const evalIn = async (sessionId, expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;
const settle = (sessionId) => evalIn(sessionId, "new Promise(r => { const go = () => document.fonts.ready.then(() => setTimeout(r, 1200)); if (document.readyState === 'complete') go(); else addEventListener('load', go); })");

const report = [];
try {
  for (const [name, sc] of Object.entries(S)) {
    if (ONLY && !ONLY.split(",").includes(name)) continue;
    for (const theme of THEMES) for (const w of WIDTHS) {
      const mobile = w < 761, dpr = mobile ? 2 : 1, hgt = mobile ? 844 : 900;
      const { browserContextId } = await send("Target.createBrowserContext", {});
      const { targetId } = await send("Target.createTarget", { url: "about:blank", browserContextId });
      const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
      await send("Page.enable", {}, sessionId); await send("Runtime.enable", {}, sessionId); await send("Network.enable", {}, sessionId);
      await send("Emulation.setDeviceMetricsOverride", { width: w, height: hgt, deviceScaleFactor: dpr, mobile }, sessionId);
      await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] }, sessionId);
      await send("Emulation.setTimezoneOverride", { timezoneId: "UTC" }, sessionId);
      if (sc.composed) await send("Fetch.enable", { patterns: [{ urlPattern: "*/api/v1/chain/find?*" }] }, sessionId);
      // a fresh one-time link signs this context in
      const minted = await fetch(`${ORIGIN}/api/v1/session/login-url`, { method: "POST", headers: { Authorization: `Bearer ${ready.token}` } }).then((r) => r.json());
      await send("Page.navigate", { url: minted.url }, sessionId);
      await settle(sessionId);
      const start = events.length;
      await send("Page.navigate", { url: ORIGIN + sc.path }, sessionId);
      await settle(sessionId);
      // the first screen once what it waits for is drawn
      if (sc.ready) await evalIn(sessionId, `new Promise(r => { const t0 = Date.now(); const go = () => document.querySelector(${JSON.stringify(sc.ready)}) || Date.now() - t0 > 8000 ? setTimeout(r, 600) : setTimeout(go, 100); go(); })`);
      if (FOLD && sc.type) {
        const first = await send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: w, height: hgt, scale: 1 } }, sessionId, 60000);
        writeFileSync(join(OUT, `${name}.${theme}.${w}.fold.png`), Buffer.from(first.data, "base64"));
      }
      if (sc.type) await evalIn(sessionId, `(async () => { const i = document.getElementById("exq"); if (!i) return; i.focus(); i.value = ${JSON.stringify(sc.type)}; i.dispatchEvent(new Event("input", { bubbles: true })); await new Promise(r => setTimeout(r, 1200)); })()`);
      await evalIn(sessionId, `new Promise(r => { const t0 = Date.now(); const go = () => document.querySelector(${JSON.stringify(sc.expect)}) || Date.now() - t0 > 8000 ? setTimeout(r, 1200) : setTimeout(go, 100); go(); })`);
      const has = await evalIn(sessionId, `!!document.querySelector(${JSON.stringify(sc.expect)})`);
      const checks = JSON.parse(await evalIn(sessionId, `JSON.stringify({ sw: document.documentElement.scrollWidth, styled: document.querySelectorAll('[style]').length,
        wide: [...document.querySelectorAll("body *")].filter(e => e.getClientRects().length && e.getBoundingClientRect().right > ${w} + 1 && ![...e.children].some(c => c.getBoundingClientRect().right > ${w} + 1)).slice(0, 4).map(e => Math.round(e.getBoundingClientRect().right) + " " + e.tagName.toLowerCase() + "." + String(e.className && e.className.baseVal !== undefined ? e.className.baseVal : e.className).replace(/ /g, ".") + " " + (e.textContent || "").slice(0, 24)),
        small: [...document.querySelectorAll('body *')].filter(e => e.childElementCount === 0 && e.textContent.trim() && e.getClientRects().length && parseFloat(getComputedStyle(e).fontSize) < 12).map(e => e.textContent.trim().slice(0, 30)).slice(0, 5) })`));
      const offOrigin = events.slice(start).filter((e) => e.method === "Network.requestWillBeSent" && !e.params.request.url.startsWith(ORIGIN) && !e.params.request.url.startsWith("data:")).map((e) => e.params.request.url);
      const errors = events.slice(start).filter((e) => (e.method === "Runtime.exceptionThrown") || (e.method === "Runtime.consoleAPICalled" && e.params.type === "error")).map((e) => JSON.stringify(e.params).slice(0, 300));
      if (FOLD && !sc.type) {
        await evalIn(sessionId, "window.scrollTo(0, 0); new Promise(r => setTimeout(r, 200))");
        const first = await send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: w, height: hgt, scale: 1 } }, sessionId, 60000);
        writeFileSync(join(OUT, `${name}.${theme}.${w}.fold.png`), Buffer.from(first.data, "base64"));
      }
      await send("Runtime.evaluate", { expression: "document.head.insertAdjacentHTML('beforeend', '<style>.tabbar{position:static!important}</style>'); 0" }, sessionId);
      const height = Math.max(hgt, await evalIn(sessionId, "Math.ceil(document.documentElement.scrollHeight)"));
      await send("Emulation.setDeviceMetricsOverride", { width: w, height, deviceScaleFactor: dpr, mobile }, sessionId);
      await new Promise((r) => setTimeout(r, 250));
      const shot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: w, height, scale: 1 } }, sessionId, 60000);
      const file = join(OUT, `${name}.${theme}.${w}.png`);
      writeFileSync(file, Buffer.from(shot.data, "base64"));
      const problems = [...(!has ? [`never showed ${sc.expect}`] : []), ...(checks.sw > w ? [`${checks.sw} px wide (${checks.wide.join(", ")})`] : []), ...(checks.small.length ? [`under 12 px: ${checks.small.join(" | ")}`] : []), ...(checks.styled ? [`${checks.styled} style attributes`] : []), ...offOrigin.map((x) => `off origin: ${x}`), ...errors.map((x) => `error: ${x}`)];
      report.push({ name, theme, width: w, file, problems });
      console.log(`${problems.length ? "FAIL" : "ok  "} ${file}${problems.length ? "  " + problems.join("; ") : ""}`);
      await send("Target.closeTarget", { targetId });
      await send("Target.disposeBrowserContext", { browserContextId });
    }
  }
} catch (e) { console.error("explorershots failed:", e.message); writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1)); clearTimeout(hard); stop(1); }
writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1));
clearTimeout(hard);
stop(report.some((r) => r.problems.length) ? 1 : 0);
