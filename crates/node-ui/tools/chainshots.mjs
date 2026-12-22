// rc.16's chain pages (Awards, Send, the chain authorization) rendered from
// the real assets, in headless Chrome: a small server serves assets/ and
// answers /api/v1 from tools/fixtures.mjs for the rest of the page and from
// the fake node's chain stories for the chain (tools/fakechain.json, which
// the Rust fake writes; see the scenarios below).
//
//   node crates/node-ui/tools/chainshots.mjs --out DIR [--only a,b] [--widths 1440,390]
//
// Writes DIR/<scenario>.<theme>.<width>.png, the whole page, and
// DIR/report.json with each render's checks: no request off the page's
// origin, no console error, no horizontal scroll, no text under 12 px, no
// style attribute. No window opens; Chrome is killed at the end or on any
// failure; nothing is fetched from the internet. Wallets are a stand-in
// announced through EIP-6963 inside the page: no extension, no network.

import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, extname } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom } from "./dom.mjs";

installDom();
const F = await import("./fixtures.mjs");
// rc.18's network awards: its own made-up network (tools/netawards.json)
const NET = await import("./netawards-stories.mjs");
const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(HERE, "..", "assets");
const args = process.argv.slice(2);
const arg = (k, d) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
const OUT = arg("--out", join(tmpdir(), "chainshots"));
const ONLY = arg("--only", null);
const WIDTHS = arg("--widths", "1440,390").split(",").map(Number);
// --fold: also the first screen alone, <scenario>.<theme>.<width>.fold.png
const FOLD = args.includes("--fold");
const CHROME = process.env.CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe";
mkdirSync(OUT, { recursive: true });

// ---------------------------------------------------------------- the scenarios
// Every chain answer comes from the fake node (src/fake/chain.rs) as
// tools/fakechain.json holds it. tests/fake_chain.rs keeps that file equal
// to what the Rust fake answers, through node-api's types, so the shots
// show the shapes a node serves, each story at its own moment, on the live
// chain's NETWORK_ID, as the main network's session here needs.
const FAKE = JSON.parse(readFileSync(join(HERE, "fakechain.json"), "utf8"));
const DAYMS = 86400000;
const ME = FAKE.account;
function fromStory(name, o = {}) {
  const s = FAKE.stories[name];
  const byId = { ...s.transfer, ...Object.fromEntries(Object.values(s.examples).map((t) => [t.id, t])) };
  return { today: Math.floor(s.now / DAYMS), now: s.now, chain: s.chain, awards: s.awards, days: s.days, transfers: s.transfers, byId, address: s.address.paid, auth: s.auth.holder, me: s.me, draft: s.draft, ...o };
}

function scenarios() {
  const S = {};
  const live = FAKE.stories.awards;
  S.awards = fromStory("awards", { path: "/awards" });
  S["awards-6529"] = fromStory("awards6529", { path: "/awards" });
  S["awards-first-day"] = fromStory("awardsfirst", { path: "/awards" });
  S["awards-not-authorized"] = fromStory("awardssoon", { path: "/awards" });
  S["awards-catching-up"] = fromStory("awardscatch", { path: "/awards" });
  // payouts that hold several days (P61 7.4 and 7.5, vector offRosterLog):
  // off the roster, the walk's estimate; back on it, the pending week
  S["awards-off-roster"] = fromStory("awardsaway", { path: "/awards" });
  S["awards-rejoined"] = fromStory("awardsback", { path: "/awards" });
  // the morning after: that week paid together
  S["awards-paid-together"] = fromStory("awardspaid", { path: "/awards" });
  S.send = fromStory("awards", { path: "/awards/send", wallet: true, fill: { to: FAKE.paid, amt: "10000" } });
  // Send off, should rc.16 ship so: Awards with no way to the form, and the
  // form's own address saying when it opens
  // from a story with no transfers: with sending closed on every validator
  // in rc.16, none can exist
  S["awards-send-off"] = fromStory("awardsnosends", { path: "/awards", sendOff: true });
  S["send-off"] = fromStory("awards", { path: "/awards/send", sendOff: true, expect: { has: "[data-answer] h1" } });
  // the chain's first day: nothing to spend until the first release
  S["send-nothing-yet"] = fromStory("awardsfirst", { path: "/awards/send", expect: { has: "[data-answer] h1" } });
  // the same, for a holder in New York who shows their own time
  S["send-nothing-yet-local"] = fromStory("awardsfirst", { path: "/awards/send", localTime: true, tz: "America/New_York", expect: { has: "[data-answer] h1" } });
  // the holder's latest send, as each state shows it
  const latest = (state, o = {}) => fromStory("awards", { path: `/awards/send/${live.examples[state].id}`, ...o });
  S["send-sending"] = latest("in_block");
  S["send-final"] = latest("final");
  // The failed screen's balance as it stood right after the failure: what
  // the other transfer left, less this one's fee. The one value here that
  // isn't the fake's: its story's balance is today's.
  S["send-failed"] = latest("failed", { awards: { ...live.awards, spendable: "6620370000000000000000" } });
  // signed, then the node didn't answer: followed from the tab's
  // sessionStorage (send.js), with the node answering 404 until 15:30, then
  // not answering at all after the transfer expired at 14:20
  const followed = (untilMs, o = {}) => {
    const id = "0x" + "5e".repeat(32);
    return fromStory("awards", { path: `/awards/send/${id}`, follow: { [id]: { at: live.now - 120000, until: live.now + untilMs } }, ...o });
  };
  S["send-unseen"] = followed(3480000);
  S["send-unasked"] = followed(-720000, { txDown: true });
  // the draft back and the wallet open: the fee line and the check card
  // show the signed limit (the fake's draft is 1,000 to its PAID address)
  S["send-signing"] = fromStory("awards", { path: "/awards/send", wallet: true, fill: { to: FAKE.paid, amt: "1000" }, press: "Sign in" });
  // the draft takes the place of an earlier payment the queue let go
  // (C2's `replaces`): the notice before the wallet opens
  const earlier = { tx_id: "0x" + "e1".repeat(32), to: "0x51aa00000000000000000000000000000000e2c0", amount: "5000000000000000000000" };
  S["send-replaces"] = fromStory("awards", { path: "/awards/send", wallet: true, fill: { to: FAKE.paid, amt: "1000" }, press: "Sign in", draft: { ...live.draft, replaces: earlier }, expect: { has: ".replacecard" } });
  // the same transfer still waiting on another nonce (C2's `duplicate_of`):
  // both can go through
  S["send-duplicate"] = fromStory("awards", { path: "/awards/send", wallet: true, fill: { to: FAKE.paid, amt: "1000" }, press: "Sign in", draft: { ...live.draft, replaces: null, duplicate_of: { tx_id: "0x" + "e4".repeat(32), to: FAKE.paid, amount: "1000000000000000000000" } }, expect: { has: ".replacecard" } });
  // both: the same transfer waiting, and a dropped one it takes the place of
  S["send-duplicate-replaces"] = fromStory("awards", { path: "/awards/send", wallet: true, fill: { to: FAKE.paid, amt: "1000" }, press: "Sign in", draft: { ...live.draft, duplicate_of: { tx_id: "0x" + "e4".repeat(32), to: FAKE.paid, amount: "1000000000000000000000" }, replaces: earlier }, expect: { has: ".replacecard" } });
  // another payment went through with this one's place in line
  const gone = { ...live.examples.final, id: "0x" + "e1".repeat(32), state: "replaced", fee: null, height: null, final_time: null, final_eta: null, error: null };
  S["send-replaced"] = fromStory("awards", { path: `/awards/send/${gone.id}`, byId: { ...fromStory("awards").byId, [gone.id]: gone }, expect: { has: "[data-answer] h1" } });
  // a final transfer this computer rebuilt from stored blocks: its result
  // and fee weren't kept (C2's L1, result_recorded false)
  const kept = { ...live.examples.final, id: "0x" + "e3".repeat(32), fee: null, result_recorded: false };
  S["send-unrecorded"] = fromStory("awards", { path: `/awards/send/${kept.id}`, byId: { ...fromStory("awards").byId, [kept.id]: kept }, expect: { has: "[data-answer] h1" } });
  // the holder authorizing this computer's key, on the live chain's day
  S["chain-auth"] = fromStory("awards", { path: "/keys/chain", wallet: true, signing: true, auth: { ...live.auth.holder, state: "none" } });
  // the first roster, before the cut, then collected; no genesis set,
  // then kept; and the node's view after a reload, in each state
  const states = (story) => Object.fromEntries(FAKE.stories[story].auth.states.map((v) => [v.state, v]));
  S["chain-auth-genesis"] = fromStory("awardsgenesis", { path: "/keys/chain", wallet: true, signing: true });
  S["chain-auth-collected"] = fromStory("awardsgenesis", { path: "/keys/chain", auth: states("awardsgenesis").collected });
  S["chain-auth-no-genesis"] = fromStory("awardsnogenesis", { path: "/keys/chain", wallet: true });
  // announced before entry 0: the first roster open, its first day not set
  S["chain-auth-announced"] = fromStory("awardsannounced", { path: "/keys/chain", wallet: true, signing: true });
  S["chain-auth-announced-collected"] = fromStory("awardsannounced", { path: "/keys/chain", auth: states("awardsannounced").collected, expect: { has: "[data-answer] .tag", not: "button.wallet, .wallets" } });
  // kept until the chain starts: signed after the cut, before the start
  S["chain-auth-kept"] = fromStory("awardssoon", { path: "/keys/chain", auth: states("awardssoon").sent });
  // a status shot waits for its tag, and fails on the first signature's screen
  const shows = { has: "[data-answer] .tag", not: "button.wallet, .wallets" };
  S["chain-auth-collected"].expect = shows;
  // signed before the cut: kept, and added to the first roster at it
  S["chain-auth-first-kept"] = fromStory("awardsgenesis", { path: "/keys/chain", auth: states("awardsgenesis").sent, expect: shows });
  S["chain-auth-kept"].expect = shows;
  for (const st of ["sent", "in_block", "in_roster", "left_roster", "superseded"]) S[`chain-auth-${st.replace("_", "-")}`] = fromStory("awards", { path: "/keys/chain", auth: states("awards")[st], expect: shows });
  S["awards-no-genesis"] = fromStory("awardsnogenesis", { path: "/awards" });
  // Keys with its TDH side authorized and signing, so only the chain card is new
  const tdhOn = (o) => ({ path: "/keys", grants: [F.grant({ state: "FINAL", from: Math.floor(live.now / DAYMS) - 20 })], lastSigned: Math.floor(live.now / DAYMS) - 1, expect: { has: ".chaincard" }, ...o });
  S["keys-chain"] = fromStory("awards", tdhOn({}));
  S["keys-chain-off"] = fromStory("awards", tdhOn({ auth: states("awards").left_roster }));
  // a wallet with no TDH connected
  // under identity weight the node gives no count before the chain seats a
  // wallet (C2), so a wallet whose account has no TDH learns it from the
  // node's 0x2C16 words once it presses Sign
  S["chain-auth-no-tdh"] = fromStory("awards", { path: "/keys/chain", wallet: true, signing: true, walletAccount: live.auth.no_tdh.wallet, auth: live.auth.no_tdh, authDraftRefused: { code: "0x2C16", detail: 2, words: "This wallet's account holds no TDH on the day the chain reads, so it can't authorize. Nothing changed. Switch to a wallet of an account with TDH." }, press: "Sign in", expect: { has: ".bad-card" } });
  // rc.16 offers no chain signature: a validator registered after the
  // chain's start, with no seat yet, joins with the next update. The
  // holder's view as the node answers before any authorization, and the
  // awards of a watcher; registered for the daily network or not.
  const unseated = (o) => fromStory("awards", { auth: { ...live.auth.holder, state: "none", keys: [] }, awards: { ...live.awards, role: "watcher" }, ...o });
  S["chain-auth-join-later"] = unseated({ path: "/keys/chain", expect: { has: "[data-answer] h1" } });
  S["chain-auth-unregistered"] = unseated({ path: "/keys/chain", grantedFor: null, expect: { has: "[data-answer] h1" } });
  S["awards-join-later"] = unseated({ path: "/awards" });
  // left out of the first roster by the genesis, for each kind of reason
  // (AuthorizationView.left_out from the genesis files; the fake's genesis
  // leaves nobody out)
  const out = (reason, o = {}) => unseated({ auth: { ...live.auth.holder, state: "none", keys: [], auth_version: null, left_out: { reason, tdh_day: Math.floor(live.now / DAYMS) - 29 } }, ...o });
  S["chain-auth-left-out-tdh"] = out("zero_weight", { path: "/keys/chain", expect: { has: "[data-answer] h1" } });
  S["chain-auth-left-out-key"] = out("no_key", { path: "/keys/chain", grantedFor: null, expect: { has: "[data-answer] h1" } });
  S["chain-auth-left-out-pooled"] = out("pooled_key", { path: "/keys/chain", expect: { has: "[data-answer] h1" } });
  S["chain-auth-left-out-stale"] = out("stale", { path: "/keys/chain", expect: { has: "[data-answer] h1" } });
  S["chain-auth-left-out-tie"] = out("tie", { path: "/keys/chain", grantedFor: null, expect: { has: "[data-answer] h1" } });
  S["awards-left-out-tdh"] = out("zero_weight", { path: "/awards" });
  // no daily TDH signed in the week to the first roster's cycle: still none
  // (its last signature 20 days ago), and signing again (yesterday, on
  // today's roster with weight)
  S["chain-auth-left-out-voting"] = out("not_on_daily_roster", { path: "/keys/chain", lastSigned: Math.floor(live.now / DAYMS) - 20, expect: { has: "[data-answer] h1" } });
  S["chain-auth-left-out-voting-now"] = out("not_on_daily_roster", { path: "/keys/chain", lastSigned: Math.floor(live.now / DAYMS) - 1, keyWeight: 5000, expect: { has: "[data-answer] h1" } });
  S["awards-left-out-voting"] = out("not_on_daily_roster", { path: "/awards", lastSigned: Math.floor(live.now / DAYMS) - 20 });
  S["keys-chain-left-out"] = out("zero_weight", { path: "/keys", grants: [F.grant({ state: "FINAL", from: Math.floor(live.now / DAYMS) - 2 })], lastSigned: Math.floor(live.now / DAYMS) - 1, expect: { has: ".chaincard" } });
  S["send-join-later"] = unseated({ path: "/awards/send" });
  // the holder took the validator off the chain: its latest authorization
  // names no keys, unlike a lapse
  S["chain-auth-left-chain"] = fromStory("awards", { path: "/keys/chain", auth: states("awards").left, expect: { has: "[data-answer] .tag" } });
  S["keys-chain-join-later"] = unseated({ path: "/keys", grants: [F.grant({ state: "FINAL", from: Math.floor(live.now / DAYMS) - 2 })], lastSigned: Math.floor(live.now / DAYMS) - 1, expect: { has: ".chaincard" } });
  // rc.18: network awards, each kind of day (netawards-stories.mjs); the
  // "-open" shots open the calculation, an account and a block first
  const net = (story, o = {}) => ({ today: Math.floor(NET.F.now / DAYMS), now: NET.F.now, path: NET.STORIES[story].path, net: NET.STORIES[story].o || {}, expect: { has: ".na-chips, .na-solo" }, ...o });
  for (const story of Object.keys(NET.STORIES)) S[`net-${story}`] = net(story);
  S["net-settled-open"] = net("settled", { open: ["#calc", "details.na-acct.me", "details.na-blk"], expect: { has: ".na-blk" } });
  S["net-today-open"] = net("today", { open: ["details.na-acct.me", "details.na-blk"], expect: { has: ".na-blk" } });
  S["net-settled-picker"] = net("settled", { open: ["details.na-pick"] });
  S["net-lump-open"] = net("lump", { open: ["#calc", "details.na-acct.me"] });
  S["net-closing-open"] = net("closing", { open: ["#calc", "details.na-acct.me"] });
  // rc.25: the day's TDH on the chain (dayline.js), each story the fake
  // tells (fakechain.json's tdh), on Chain and on Today; Today's day signed
  // and final, as the daily network still signs it
  const today = Math.floor(live.now / DAYMS);
  const signedToday = [F.rec(today, "CERTIFIED", { computed: true, keys: [F.outcome({ outcome: "SIGNED", inCert: true, published: today * 86400 + 900 })], cert: F.cert(today, { final: true, acc: 5, signed: 5 }) })];
  for (const [t, v] of Object.entries(FAKE.tdh || {})) {
    const name = t.replace(/^tdh/, "");
    S[`tdh-chain-${name}`] = fromStory("awards", { path: "/chain", chain: v.chain, chainDays: v.days });
    S[`tdh-home-${name}`] = fromStory("awards", { path: "/", chain: v.chain, chainDays: v.days, cycles: signedToday, lastSigned: today, grants: [F.grant({ state: "FINAL", from: today - 20 })] });
  }
  return S;
}

// ---------------------------------------------------------------- the server
const TYPES = { ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".html": "text/html; charset=utf-8" };
let SC = null;
function answer(path, method) {
  const sc = SC;
  const st = F.status({ today: sc.today, now: Math.floor(sc.now / 1000), grantedFor: "grantedFor" in sc ? sc.grantedFor : ME, lastSigned: sc.lastSigned, cycles: sc.cycles });
  // this computer's key is the one the fake node names (GET /chain/me)
  if (sc.me && sc.me.keys && sc.me.keys[0] && st.keys[0]) st.keys[0].key.pubkey = sc.me.keys[0].pubkey;
  // this computer's key's weight on today's daily roster, where a scenario sets it
  if (sc.keyWeight !== undefined && st.keys[0]) st.keys[0].weight = sc.keyWeight;
  const json = (v, code = 200) => [code, JSON.stringify(v)];
  if (sc.net && (path.startsWith("/api/v1/awards") || path === "/api/v1/chain")) { const [code, body] = NET.answer(path, sc.net); return json(body, code); }
  if (path === "/api/v1/session") return json({ authenticated: true, csrf: "x", admin: true, reads: true, lan: false, app: false, mode: "node", bind: "127.0.0.1:27183", demo: false, network: "mainnet", chain_id: "6529-validator-2", seat_seed: null, moment_seen: sc.today, account: null, data_dir: null });
  if (path === "/api/v1/status") return json(st);
  if (path === "/api/v1/setup") return json({ detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: sc.localTime ? { local_time: true } : null });
  if (path === "/api/v1/network") return json({ cycle_day: sc.today, accounts: 29, keys: 31, w: 100, parties: 29, cap_inactive: false, recent: [], continents: [], next_keys: 31, next_accounts: 29 });
  if (path === "/api/v1/keys") return json({ keys: st.keys, grants: sc.grants || [] });
  if (path === "/api/v1/alerts") return json({ alerts: [] });
  if (path === "/api/v1/progress") return json(null);
  if (path === "/api/v1/chain") return json(sc.chain);
  if (path === "/api/v1/awards") return json(sc.awards);
  if (path.startsWith("/api/v1/awards/days")) return json(sc.days);
  if (path.startsWith("/api/v1/transfers?")) return json(sc.transfers);
  if (path === "/api/v1/transfers/draft" && method === "POST") return sc.draft ? json(sc.draft) : json({ error: "no draft here" }, 404);
  if (path.startsWith("/api/v1/transfers/0x")) {
    const t = sc.byId[path.slice("/api/v1/transfers/".length)];
    return sc.txDown ? json({}, 503) : t ? json(t) : json({}, 404);
  }
  if (path.startsWith("/api/v1/address/")) return json(sc.address || { own: false, last_sent: null, signed: true });
  // the authorization's draft: the node's refusal where a scenario gives one
  if (path === "/api/v1/chain/authorization/draft" && method === "POST") return sc.authDraftRefused ? json(sc.authDraftRefused, 409) : json({ error: "no draft here" }, 404);
  if (path.startsWith("/api/v1/chain/authorization")) return json(sc.auth);
  if (path === "/api/v1/chain/me") return json(sc.me);
  if (path === "/api/v1/chain/days") return sc.chainDays ? json(sc.chainDays) : json({ error: "not here" }, 404);
  if (path.startsWith("/api/v1/cycles")) return json([]);
  return json({ error: "not here" }, 404);
}
const server = createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  const path = url.pathname + (url.search || "");
  if (url.pathname.startsWith("/api/")) {
    const [code, body] = answer(path, req.method);
    res.writeHead(code, { "Content-Type": "application/json" });
    return res.end(body);
  }
  const file = url.pathname.startsWith("/assets/") ? join(ASSETS, url.pathname.slice(8)) : join(ASSETS, "index.html");
  if (!existsSync(file)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { "Content-Type": TYPES[extname(file)] || "application/octet-stream", "Cache-Control": "no-store" });
  res.end(readFileSync(file));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const ORIGIN = `http://127.0.0.1:${server.address().port}`;

// ---------------------------------------------------------------- Chrome
const profile = mkdtempSync(join(tmpdir(), "chainfe-shots-"));
const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--hide-scrollbars", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--disable-extensions", "about:blank"], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
let finished = false;
function done(code) { if (finished) return; finished = true; try { chrome.kill(); } catch (_) {} server.close(); setTimeout(() => { try { rmSync(profile, { recursive: true, force: true }); } catch (_) {} process.exit(code); }, 500); }
const hard = setTimeout(() => { console.error("chainshots: hard limit"); done(2); }, 15 * 60 * 1000);
const wsUrl = await new Promise((res, rej) => { let b = ""; const t = setTimeout(() => rej(new Error("Chrome did not start")), 30000); chrome.stderr.on("data", (d) => { b += d; const m = b.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { clearTimeout(t); res(m[1]); } }); }).catch((e) => { console.error(e.message); done(2); });
const ws = new WebSocket(wsUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let seq = 0; const waiting = new Map(); const events = [];
ws.addEventListener("message", (ev) => { const m = JSON.parse(ev.data); if (m.id && waiting.has(m.id)) { const { res, rej } = waiting.get(m.id); waiting.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); } else if (m.method) events.push(m); });
const send = (method, params = {}, sessionId, ms = 30000) => { const id = ++seq; ws.send(JSON.stringify({ id, method, params, sessionId })); return new Promise((res, rej) => { waiting.set(id, { res, rej }); setTimeout(() => { if (waiting.has(id)) { waiting.delete(id); rej(new Error(`${method} timed out`)); } }, ms); }); };
const evalIn = async (sessionId, expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;

// The stand-in wallet: MetaMask-named, a plain square for an icon, this account.
const WALLET = (account) => `(() => { const provider = { request: async ({ method }) => method === "eth_requestAccounts" ? [${JSON.stringify(account)}] : new Promise(() => {}) };
  const info = { uuid: "mm-stand-in", name: "MetaMask", icon: "data:image/svg+xml;base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#f6851b"/></svg>').toString("base64")}", rdns: "io.metamask" };
  const announce = () => window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: Object.freeze({ info, provider }) }));
  window.addEventListener("eip6963:requestProvider", announce); announce(); })();`;

const report = [];
const all = scenarios();
try {
  for (const [name, sc] of Object.entries(all)) {
    if (ONLY && !ONLY.split(",").includes(name)) continue;
    SC = sc;
    for (const theme of ["dark", "light"]) for (const w of WIDTHS) {
      const mobile = w < 761, dpr = mobile ? 2 : 1, hgt = mobile ? 844 : 900;
      const { targetId } = await send("Target.createTarget", { url: "about:blank" });
      const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
      await send("Page.enable", {}, sessionId); await send("Runtime.enable", {}, sessionId); await send("Network.enable", {}, sessionId);
      await send("Emulation.setDeviceMetricsOverride", { width: w, height: hgt, deviceScaleFactor: dpr, mobile }, sessionId);
      await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] }, sessionId);
      await send("Emulation.setTimezoneOverride", { timezoneId: sc.tz || "UTC" }, sessionId);
      // the page's clock follows the scenario's time
      await send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => { const off = ${sc.now} - Date.now(); const D = Date; class FD extends D { constructor(...a) { super(...(a.length ? a : [D.now() + off])); } static now() { return D.now() + off; } } window.Date = FD; })();` + (sc.wallet ? WALLET(sc.walletAccount || ME) : "")
        + (sc.signing ? "window.__chainSigning = true;" : "")
        + (sc.sendOff ? "window.__sendOff = true;" : "")
        + (sc.follow ? `try { sessionStorage.setItem("validator.send.follow", ${JSON.stringify(JSON.stringify(sc.follow))}); } catch (_) {}` : "") }, sessionId);
      const start = events.length;
      await send("Page.navigate", { url: ORIGIN + sc.path }, sessionId);
      await evalIn(sessionId, "new Promise(r => { const go = () => document.fonts.ready.then(() => setTimeout(r, 1200)); if (document.readyState === 'complete') go(); else addEventListener('load', go); })");
      if (sc.wallet) {
        await evalIn(sessionId, "(async () => { const b = [...document.querySelectorAll('button.wallet')][0]; if (b) b.click(); await new Promise(r => setTimeout(r, 900)); })()");
        if (sc.fill) await evalIn(sessionId, `(async () => { for (const [id, v] of [["sendto", ${JSON.stringify(sc.fill.to)}], ["sendamount", ${JSON.stringify(sc.fill.amt)}]]) { const i = document.getElementById(id); if (!i) continue; i.value = v; i.dispatchEvent(new Event("input", { bubbles: true })); await new Promise(r => setTimeout(r, 400)); } document.activeElement && document.activeElement.blur(); await new Promise(r => setTimeout(r, 800)); })()`);
        if (sc.press) await evalIn(sessionId, `(async () => { const b = [...document.querySelectorAll("button")].find((x) => x.textContent.includes(${JSON.stringify(sc.press)}) && !x.disabled); if (b) b.click(); await new Promise(r => setTimeout(r, 1500)); })()`);
      }
      // a scenario that names what its screen shows waits for it, up to 6 s
      if (sc.expect && sc.expect.has) await evalIn(sessionId, `new Promise(r => { const t0 = Date.now(); const go = () => document.querySelector(${JSON.stringify(sc.expect.has)}) || Date.now() - t0 > 6000 ? setTimeout(r, 300) : setTimeout(go, 100); go(); })`);
      // open the folds a scenario names, then let the page settle
      if (sc.open) await evalIn(sessionId, `(async () => { for (const q of ${JSON.stringify(sc.open)}) { const d = document.querySelector(q); if (d) d.open = true; } await new Promise(r => setTimeout(r, 400)); })()`);
      const wrong = sc.expect ? JSON.parse(await evalIn(sessionId, `JSON.stringify({ has: !!document.querySelector(${JSON.stringify(sc.expect.has || "body")}), not: ${sc.expect.not ? `!!document.querySelector(${JSON.stringify(sc.expect.not)})` : "false"} })`)) : { has: true, not: false };
      const checks = JSON.parse(await evalIn(sessionId, `JSON.stringify({ h: Math.ceil(document.documentElement.scrollHeight), sw: document.documentElement.scrollWidth, styled: document.querySelectorAll('[style]').length,
        wide: [...document.querySelectorAll("body *")].filter(e => e.getClientRects().length && e.getBoundingClientRect().right > ${w} + 1 && ![...e.children].some(c => c.getBoundingClientRect().right > ${w} + 1)).slice(0, 4).map(e => Math.round(e.getBoundingClientRect().right) + "<" + (e.closest("[class]") ? String(e.closest("[class]").className.baseVal ?? e.closest("[class]").className) : "") + ">" + (e.textContent || "").slice(0, 24) + e.tagName.toLowerCase() + '.' + String(e.className && e.className.baseVal !== undefined ? e.className.baseVal : e.className).replace(/ /g, '.')),
        small: [...document.querySelectorAll('body *')].filter(e => e.childElementCount === 0 && e.textContent.trim() && e.getClientRects().length && parseFloat(getComputedStyle(e).fontSize) < 12).map(e => e.textContent.trim().slice(0, 30)).slice(0, 5) })`));
      const offOrigin = events.slice(start).filter((e) => e.method === "Network.requestWillBeSent" && !e.params.request.url.startsWith(ORIGIN) && !e.params.request.url.startsWith("data:")).map((e) => e.params.request.url);
      const errors = events.slice(start).filter((e) => (e.method === "Runtime.exceptionThrown") || (e.method === "Runtime.consoleAPICalled" && e.params.type === "error")).map((e) => JSON.stringify(e.params).slice(0, 200));
      if (FOLD) {
        const first = await send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: w, height: hgt, scale: 1 } }, sessionId, 60000);
        writeFileSync(join(OUT, `${name}.${theme}.${w}.fold.png`), Buffer.from(first.data, "base64"));
      }
      await send("Runtime.evaluate", { expression: "document.head.insertAdjacentHTML('beforeend', '<style>.tabbar{position:static!important}</style>'); 0" }, sessionId);
      const height = Math.max(hgt, await evalIn(sessionId, "Math.ceil(document.documentElement.scrollHeight)"));
      await send("Emulation.setDeviceMetricsOverride", { width: w, height, deviceScaleFactor: dpr, mobile }, sessionId);
      await new Promise((r) => setTimeout(r, 150));
      const shot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: w, height, scale: 1 } }, sessionId, 60000);
      const file = join(OUT, `${name}.${theme}.${w}.png`);
      writeFileSync(file, Buffer.from(shot.data, "base64"));
      const problems = [...(!wrong.has ? [`never showed ${sc.expect.has}`] : []), ...(wrong.not ? [`shows ${sc.expect.not}`] : []), ...(checks.sw > w ? [`${checks.sw} px wide (${checks.wide.join(", ")})`] : []), ...(checks.small.length ? [`under 12 px: ${checks.small.join(" | ")}`] : []), ...(checks.styled ? [`${checks.styled} style attributes`] : []), ...offOrigin.map((x) => `off origin: ${x}`), ...errors.map((x) => `error: ${x}`)];
      report.push({ name, theme, width: w, file, problems });
      console.log(`${problems.length ? "FAIL" : "ok  "} ${file}${problems.length ? "  " + problems.join("; ") : ""}`);
      await send("Target.closeTarget", { targetId });
    }
  }
} catch (e) { console.error("chainshots failed:", e.message); writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1)); clearTimeout(hard); done(1); }
writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1));
clearTimeout(hard);
done(report.some((r) => r.problems.length) ? 1 : 0);
