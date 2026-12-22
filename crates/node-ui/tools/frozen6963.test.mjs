// A wallet announced as EIP-6963 says, frozen (MetaMask freezes its
// announcement: the detail, its info and its provider): every wallet step
// takes it as it is and never writes to it. A tester's MetaMask on the
// identity screen showed "This screen couldn't be shown (TypeError: Cannot add
// property __idListens, object is not extensible)". Every wallet and figure
// is made up.
//
//   node --test crates/node-ui/tools/frozen6963.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { installDom, textOf as rawText, all } from "./dom.mjs";
import { rec, status as nodeStatus, state as nodeState } from "./fixtures.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

const { win } = installDom();
// a window that delivers its events, as a browser's does
const handlers = {};
win.addEventListener = (type, f) => { (handlers[type] || (handlers[type] = [])).push(f); };
win.dispatchEvent = (ev) => { for (const f of handlers[ev.type] || []) f(ev); return true; };

const G = await import("../assets/grant.js");
const X = await import("../assets/identity.js");
const SD = await import("../assets/send.js");
const Q = await import("../assets/chainauth.js");
const V = await import("../assets/views.js");

const NET = "0x" + "4e".repeat(32);
const ASSET = "0x" + "80".repeat(32);
const SALT = "0x" + "ab".repeat(32);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const W3 = "0x3c9e0000000000000000000000000000000071d4";
const OUT = "0x2e7d000000000000000000000000000000004c19";
const P = "0x" + "a1c4".repeat(16);
const KEYPUB = "0x" + "9f".repeat(44) + "9f3a2c71";
const D0 = 20777;
const NOW = 1797000000000;
const E = 10n ** 18n;
const settle = async () => { for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r)); };
// The node's answers, by path; anything else is a 404.
const reply = {};
globalThis.fetch = async (path) => {
  const r = reply[String(path).split("?")[0]];
  const [status, body] = r ? r() : [404, {}];
  return { ok: status < 400, status, json: async () => body };
};

// ---------------------------------------------------------------- a frozen announcement
// The provider counts its listeners; everything the page is handed is frozen.
const events = {};
const provider = Object.freeze({
  request: async ({ method }) => (method === "eth_requestAccounts" ? [ME] : "0x" + "11".repeat(32) + "22".repeat(32) + "1b"),
  on: (name, f) => { (events[name] || (events[name] = [])).push(f); },
});
const info = Object.freeze({ uuid: "frozen-mm", name: "MetaMask", icon: null, rdns: "io.metamask" });
const detail = Object.freeze({ info, provider });
win.addEventListener("eip6963:requestProvider", () => win.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail })));
G.discover(() => {});
const untouched = () => {
  assert.deepEqual(Object.keys(detail).sort(), ["info", "provider"]);
  assert.deepEqual(Object.keys(info).sort(), ["icon", "name", "rdns", "uuid"]);
  assert.deepEqual(Object.keys(provider).sort(), ["on", "request"]);
};
const pickFrozen = (main) => all(main, "button.wallet").find((b) => textOf(b).includes("MetaMask"));

// ---------------------------------------------------------------- the identity's screens
const CHAIN = (rv) => ({ state: "live", rule_version: rv, network_id: NET, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true } });
const OPS = (rv) => ({ ruleVersion: rv, currencyAsset: ASSET, rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "RATING_SET"].map((name) => ({ name })) });
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const ID = (o = {}) => ({ principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: W2, primarySource: "delegation", wallets: [ME, W2, W3], rep: { total: "12400", raters: 18 }, nic: { total: "-20", raters: 1 }, level: { level: 42, raw: "362400", rep: "12400", tdh: "350000", tdhDay: 20777 }, ...o });
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
function state(o = {}) {
  return { idPreMs: 0, path: o.path || "/identity/handle", session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN(7), chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: { ops: OPS(7), membership: MB, mine: ID(), mineFor: ME, balance: { available: "3200000000000000000" }, tx: {} },
    idf: flowOf(o.flow || {}) };
}
const actions = () => { const A = { went: null, drawn: 0, rerender() { A.drawn++; }, go(p) { A.went = p; }, flash() {} }; return A; };

// ---------------------------------------------------------------- Send's screen
const sendChain = (rv) => ({ state: "live", rule_version: rv, network_id: NET, head: { height: 4710, slot: 4721, time: NOW }, currency: { symbol: "$fake6529", asset_id: ASSET, decimals: 18, test: true }, switch: null, rules: { vest_divisor: 91, vest_dust: E.toString() }, fees: { base: [], transfer_estimate: "284000000000000000", transfer_most: "568000000000000000", transfer_max_work: 185300 } });
function sendState(o = {}) {
  return { session: { admin: true, mode: "node", network: "devnet" }, chain: sendChain(7), awards: { account: ME, kind: "address", role: "signer", spendable: "21620810000000000000000", vesting: "0" },
    send: { wallet: o.wallet || null, account: o.account || null, phase: "idle", to: "", amt: "", addr: {}, msg: null, req: 0, mostSeen: null, checked: null, from: null, look: {} } };
}

test("the announcement is kept as the wallet gave it: frozen, the same object", () => {
  const found = G.foundWallets().find((w) => w.info.uuid === "frozen-mm");
  assert.equal(found, detail, "the announcement itself");
  assert.ok(Object.isFrozen(found) && Object.isFrozen(found.info) && Object.isFrozen(found.provider));
});

test("Identity's wallet steps take a frozen wallet: no throw, one accountsChanged listener however often the screen draws", async () => {
  // choosing it, connecting, and the change's screen drawn again and again
  const S = state();
  const A = actions();
  let v = X.identityPage(S, A);
  const pick = pickFrozen(v.main);
  assert.ok(pick, "the frozen wallet is offered");
  pick.click();
  await settle();
  assert.equal(S.idf.wallet, detail);
  assert.equal(S.idf.account, ME);
  for (let i = 0; i < 5; i++) {
    v = X.identityPage(S, A);
    assert.doesNotMatch(textOf(v.main), /couldn't be shown|not extensible/);
  }
  assert.equal((events.accountsChanged || []).length, 1, "one listener, however often the screen draws");
  // another of the change screens: still the one listener
  S.path = "/identity/delegations/add";
  X.identityPage(S, A);
  assert.equal(events.accountsChanged.length, 1);
  // the wallet switches account: the page follows it
  const before = A.drawn;
  events.accountsChanged[0]([W2]);
  assert.equal(S.idf.account, W2);
  assert.ok(A.drawn > before, "drawn again");
  // a switch while another wallet is connected changes nothing
  S.idf.wallet = { info: { uuid: "other", name: "Other" }, provider: { request: async () => [W3] } };
  events.accountsChanged[0]([W3]);
  assert.equal(S.idf.account, W2);
  untouched();
});

test("Identity's second signature offers each other wallet once: the connected one, met again as a new object, is not offered twice", () => {
  // the browser's own wallet comes back from each look as a new object over
  // the same provider; the hold is the first signature, kept for the second
  const again = { info: { uuid: "window.ethereum", name: "Browser wallet", icon: null }, provider };
  const hold = { principal: P, sig: "0x" + "5a".repeat(65), typedData: { message: { header: { maxFee: "1000000000000000000" } } }, until: NOW + 3600000, signer: ME, joining: OUT, next: W2, sigRole: 2 };
  const signs = () => all(X.identityPage(state({ path: "/identity/wallets/add", flow: { wallet: again, account: ME, hold } }), actions()).main, "button").map(textOf).filter((t) => /^Sign with/.test(t));
  const one = signs();
  assert.equal(one.length, 1, `one Sign button, not the same wallet twice: ${JSON.stringify(one)}`);
  assert.match(one[0], /^Sign with 0x5eed…a1b2 in Browser wallet/);
  // a wallet with a provider of its own, announced: offered as the other one
  const other = Object.freeze({ info: Object.freeze({ uuid: "frozen-other", name: "Other wallet", icon: null }), provider: Object.freeze({ request: async () => [W2] }) });
  win.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: other }));
  const two = signs();
  assert.equal(two.length, 2, JSON.stringify(two));
  assert.match(two[1], /^Sign with Other wallet/);
  untouched();
});

test("Send's wallet step takes a frozen wallet: chosen, connected, its form drawn, nothing written to it", async () => {
  const S = sendState();
  const A = actions();
  let v = SD.sendPage(S, A, null);
  const pick = pickFrozen(v.main);
  assert.ok(pick, "the frozen wallet is offered");
  pick.click();
  await settle();
  assert.equal(S.send.wallet, detail);
  assert.equal(S.send.account, ME);
  for (let i = 0; i < 3; i++) {
    v = SD.sendPage(S, A, null);
    assert.match(textOf(v.main), /Send \$fake6529\./);
  }
  untouched();
});

test("Keys › the 6529 chain takes a frozen wallet: chosen, connected, read and ready to sign, nothing written to it", async () => {
  Q.setChainSigning(true);
  reply["/api/v1/chain/authorization"] = () => [200, { wallet: ME, state: "none", auth_version: 0, tdh: { day: 20779, date: "2026-11-22", wallet_tdh: "1843211", counted: "1843211" }, other_wallets: [], keys: [], joins_day: D0 + 1, full_weight_day: D0 + 2, first_spendable_day: D0 + 3, cut_time: null }];
  const S = {
    session: { admin: true, mode: "node", network: "devnet" },
    status: { keys: [{ key: { pubkey: KEYPUB, label: "Mac mini" } }] },
    setup: { os: "macos", device: "Mac mini" },
    chain: { state: "live", start_day: D0, network_id: NET, registry_domain: SALT, currency: { symbol: "$fake6529" }, finalized: { tdh_day: D0 } },
    chainAuth: null,
  };
  const A = actions();
  let v = Q.chainAuthPage(S, A);
  const pick = pickFrozen(v.main);
  assert.ok(pick, "the frozen wallet is offered");
  pick.click();
  await settle();
  assert.equal(S.cauth.wallet, detail);
  assert.equal(S.cauth.account, ME);
  for (let i = 0; i < 3; i++) {
    v = Q.chainAuthPage(S, A);
    assert.match(textOf(v.main), /Authorize your key for the chain\./);
  }
  assert.ok(all(v.main, "button").some((b) => /MetaMask/.test(textOf(b))), "the wallet's own button to sign");
  untouched();
  delete reply["/api/v1/chain/authorization"];
});

test("Keys › authorize takes a frozen wallet: chosen and connected, nothing written to it", async () => {
  const T = V.MAINNET_FIRST_DAY + 5;
  const S = nodeState(nodeStatus({ today: T, cycles: [rec(T, "OPEN")] }), { setup: undefined });
  S.session.mode = "node";
  S.path = "/grant";
  const A = actions();
  let v = G.grantPage(S, A);
  const pick = pickFrozen(v.main);
  assert.ok(pick, "the frozen wallet is offered");
  pick.click();
  await settle();
  assert.equal(S.gf.wallet, detail);
  assert.equal(S.gf.account, ME);
  for (let i = 0; i < 3; i++) v = G.grantPage(S, A);
  assert.doesNotMatch(textOf(v.main), /not extensible/);
  untouched();
});

// ---------------------------------------------------------------- the page's scripts, read
// The code of a script with its comments, strings, template text and regular
// expressions blanked: what is left is what runs.
function codeOnly(src) {
  const out = [];
  const stack = []; // "`": in a template's text; "${" and "{": in its code
  const before = () => {
    let k = out.length - 1;
    while (k >= 0 && /\s/.test(out[k])) k--;
    return out.slice(Math.max(0, k - 9), k + 1).join("");
  };
  const regexAfter = /(?:^|[(,=:[!&|?{};+\-*%<>~^])$|\b(?:return|typeof|case|do|else|in|of|new|delete|void|throw|yield|await)$/;
  let i = 0;
  while (i < src.length) {
    const c = src[i], n = src[i + 1];
    if (stack[stack.length - 1] === "`") {
      if (c === "\\") { i += 2; continue; }
      if (c === "`") { stack.pop(); out.push("`"); i++; continue; }
      if (c === "$" && n === "{") { stack.push("${"); out.push("${"); i += 2; continue; }
      if (c === "\n") out.push("\n");
      i++;
      continue;
    }
    if (c === "/" && n === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (c === "/" && n === "*") { const e = src.indexOf("*/", i + 2); i = e < 0 ? src.length : e + 2; out.push(" "); continue; }
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
      out.push(c, c);
      i = j + 1;
      continue;
    }
    if (c === "`") { stack.push("`"); out.push("`"); i++; continue; }
    if (c === "{") { if (stack.length) stack.push("{"); out.push("{"); i++; continue; }
    if (c === "}") {
      if (stack.length && stack.pop() === "${") { out.push("}"); i++; continue; }
      out.push("}"); i++;
      continue;
    }
    if (c === "/" && regexAfter.test(before())) {
      let j = i + 1, cls = false;
      while (j < src.length && src[j] !== "\n") {
        const d = src[j];
        if (d === "\\") { j += 2; continue; }
        if (d === "[") cls = true;
        else if (d === "]") cls = false;
        else if (d === "/" && !cls) break;
        j++;
      }
      j++;
      while (j < src.length && /[a-z]/i.test(src[j])) j++;
      out.push("/r/");
      i = j;
      continue;
    }
    out.push(c);
    i++;
  }
  return out.join("");
}

// What holds a wallet: an announcement (ev.detail), a flow's wallet, a
// provider, the browser's own wallet, and every name set from one of them
// (const p = w.provider; const { provider } = w; wallets.map((x) => ...);
// wallets[0]). Names are per file, not per scope: a name that holds a wallet
// anywhere in a file counts as a wallet everywhere in it.
const WALLETISH = String.raw`(?:\b\w+(?:\.\w+)*\.(?:wallet|provider|detail)\b|\bwindow\.ethereum\b|\bethereum\b)`;
const MEMBER = String.raw`(?:\s*\??\.\s*\w+|\s*\[[^\]\n]*\])`;
const INDEX = String.raw`\s*\[[^\]\n]*\]`;
function walletNames(code) {
  const names = new Set(["w", "wallet"]);
  const lists = new Set(), fields = new Set();
  let list = "";
  for (let round = 0; round < 6; round++) {
    const size = names.size + lists.size + fields.size;
    // the lists of wallets: foundWallets(), a name set from it, a field
    // holding one ({ others: wallets })
    for (const m of code.matchAll(/(?<![\w.$])(\w+)\s*=\s*foundWallets\(\)/g)) lists.add(m[1]);
    if (lists.size) for (const m of code.matchAll(new RegExp(String.raw`(?<![\w.$])(\w+)\s*:\s*(?:${[...lists].join("|")})\b(?!\s*[.(\[])`, "g"))) fields.add(m[1]);
    list = `(?:foundWallets\\(\\)${lists.size ? `|(?<![\\w.$])(?:${[...lists].join("|")})\\b` : ""}${fields.size ? `|\\.\\s*(?:${[...fields].join("|")})\\b` : ""})`;
    const one = `(?:${WALLETISH}|(?<![\\w.$])(?:${[...names].join("|")})\\b(?:\\.(?:provider|info))?|${list}${INDEX})`;
    for (const m of code.matchAll(new RegExp(String.raw`(?<![\w.$])(\w+)\s*=\s*${one}(?:\s*(?:&&|\|\||\?\?)\s*${one})*\s*(?=[;,)}\n]|$)`, "g"))) names.add(m[1]);
    for (const m of code.matchAll(new RegExp(String.raw`\{([^{}]*)\}\s*=\s*${one}\s*(?=[;,)\n])`, "g"))) {
      for (const part of m[1].split(",")) { const nm = part.split(":").pop().split("=")[0].trim(); if (/^\w+$/.test(nm)) names.add(nm); }
    }
    for (const m of code.matchAll(new RegExp(String.raw`${list}\s*\.\s*(?:map|forEach|find|filter|some|every|findLast)\(\s*(?:async\s*)?\(?\s*(\w+)`, "g"))) names.add(m[1]);
    for (const m of code.matchAll(new RegExp(String.raw`for\s*\(\s*(?:const|let|var)\s+(\w+)\s+of\s+${list}`, "g"))) names.add(m[1]);
    if (names.size + lists.size + fields.size === size) break;
  }
  return { names, list };
}
// Every write to a wallet, its info or its provider in a script: a set
// (=, ||=, ??=, +=, ...), ++ and --, delete, Object.assign and its kin,
// Reflect.set and its kin, and setting the browser's own wallet.
function walletWrites(src) {
  const code = codeOnly(src);
  const { names, list } = walletNames(code);
  const T = `(?:${WALLETISH}|(?<![\\w.$])(?:${[...names].join("|")})\\b|${list}${INDEX})`;
  const pats = [
    new RegExp(String.raw`${T}${MEMBER}+\s*(?:\*\*|<<|>>>|>>|&&|\|\||\?\?|[-+*/%&|^])?=(?![=>])`, "g"),
    new RegExp(String.raw`${T}${MEMBER}+\s*(?:\+\+|--)`, "g"),
    new RegExp(String.raw`(?:\+\+|--)\s*${T}${MEMBER}+`, "g"),
    new RegExp(String.raw`\bdelete\s+${T}${MEMBER}+`, "g"),
    new RegExp(String.raw`\b(?:Object\s*\.\s*(?:assign|defineProperty|defineProperties|setPrototypeOf)|Reflect\s*\.\s*(?:set|defineProperty|deleteProperty|setPrototypeOf))\(\s*${T}${MEMBER}*\s*,`, "g"),
    /\bwindow\s*\.\s*ethereum\s*(?:\?\?|\|\||&&)?=(?![=>])/g,
  ];
  return pats.flatMap((p) => [...code.matchAll(p)].map((m) => m[0].replace(/\s+/g, " ").trim()));
}

test("the scan of the page's scripts finds every kind of write to a wallet, and none of the page's own reads", () => {
  const bad = [
    "w.__idListens = true;",
    "const pv = w.provider;\npv.x = 1;",
    "const provider = w && w.provider;\nprovider.seen = 1;",
    "const { provider: p } = w;\np.k = 1;",
    "const { provider } = F.wallet;\nprovider.k = 1;",
    "w.info.name ||= \"x\";", "w.k ??= 1;", "w.n += 1;", "w.n++;", "++w.n;", "w.k &&= 0;",
    "w[\"k\"] = 1;", "w[k] = 1;", "w.provider[k] = 1;",
    "Reflect.set(w, \"k\", 1);", "Reflect.defineProperty(w.info, \"k\", {});", "Object.assign(w.provider, { k: 1 });", "Object.defineProperty(w, \"k\", { value: 1 });",
    "delete w.k;", "delete G.wallet.info.name;",
    "ev.detail.k = 1;", "const d = ev.detail;\nd.k = 1;",
    "window.ethereum.k = 1;", "window.ethereum = null;", "window.ethereum ||= {};",
    "G.wallet.k = 1;", "S.idf.wallet.info.k = 1;",
    "const url = \"https://example.invalid/x\"; w.k = 1;",
    "const t = `${w.k = 1}`;",
    "const t = `a ${`b ${x}`} c`; w.k = 1;",
    "const re = /\\/\\/[a-z]+/; w.k = 1;",
    "const wallets = foundWallets();\nwallets.map((x) => { x.k = 1; });",
    "foundWallets().forEach((x) => { x.k = 1; });",
    "for (const x of foundWallets()) x.k = 1;",
    "const wallets = foundWallets(); const u = \"https://example.invalid/\"; wallets[0] && (wallets[0].info.seen ??= u);",
    "foundWallets()[0].info.k = 1;",
    "const list = foundWallets();\nconst first = list[0];\nfirst.k = 1;",
    "const wallets = foundWallets();\nconst form = { others: wallets };\nform.others.forEach((y) => { y.k = 1; });",
  ];
  for (const src of bad) assert.ok(walletWrites(src).length > 0, `not found: ${src}`);
  const good = [
    "F.wallet = w;", "S.idf.wallet = detail;",
    "Object.assign(G, { wallet: w, phase: \"connecting\" });",
    "d.open = true;",
    "const a = w.provider.request({});\na.k = 1;",
    "const accounts = await w.provider.request({ method: \"eth_requestAccounts\" });\naccounts.k = 1;",
    "if (w.k === 1 || w.k == 2 || w.k >= 3 || w.k <= 4 || w.k !== 5) {}",
    "const f = (w) => w.info.name;",
    "// w.k = 1", "/* w.k = 1 */", "const s = \"w.k = 1\";", "const s = 'w.k = 1';", "const t = `w.k = 1`;", "/w.k = 1/.test(s);",
    "const x = a / b; const y = c / d; x.k = 1;",
    "wallets.set(d.info.uuid, d);",
    "G.info = await getJson(\"/x\");", "offer.provider === \"x\";",
    "const shown = list.filter((a) => a.own);\nfor (const a of list) a.off = true;\nlist[0].k = 1;",
    "const wallets = foundWallets();\nwallets[0] = null;",
  ];
  for (const src of good) assert.deepEqual(walletWrites(src), [], `found in: ${src}`);
});

test("no page script writes to a wallet, its info or its provider", () => {
  const dir = new URL("../assets/", import.meta.url);
  const files = readdirSync(dir).filter((x) => x.endsWith(".js"));
  assert.ok(files.length > 20 && files.includes("identity.js") && files.includes("grant.js"));
  for (const f of files) assert.deepEqual(walletWrites(readFileSync(new URL(f, dir), "utf8")), [], `${f}: a write to a wallet`);
});
