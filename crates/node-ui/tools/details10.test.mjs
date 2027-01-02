// Rule version 10 (Fri 4 Dec 2026), details on an identity: its About
// text, links and accounts, as the chain's profile statements
// (PROFILE_STATEMENT_SET 0x0131 and PROFILE_STATEMENT_REMOVE 0x0132;
// assets/statements.js, identity.js). The client's table of types; the
// words checked before Sign; the document and its code as the chain and
// the node's document store compute them; the words stored with a fresh
// nonce before the wallet signs the checked draft; Identity showing a
// detail only when this computer's words make the chain's code; the
// removal; the words erased once they are no use; and the records. Every
// identity and figure is made up.
//
//   node --test crates/node-ui/tools/details10.test.mjs
//
// The made-up handles' at-signs are written \x40, and the made-up profile
// links and addresses built in code: the content check (scripts/scrub_check.py)
// takes no handle, profile link or e-mail address written out in the tree.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf as rawText, all, clearNonces } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");

installDom();
const X = await import("../assets/identity.js");
const C = await import("../assets/chain.js");
// The ID a sent change is followed by: the digest of the typed data the
// wallet signed (the page's own), whatever the node answers.
const signedId = (w) => C.eip712Digest(JSON.parse(w.calls.filter(([m]) => m === "eth_signTypedData_v4").at(-1)[1][1])).toLowerCase();
const D = await import("../assets/statements.js");
const R = await import("../assets/records.js");
const LIB = await import("../assets/lib.js");
const SRC = ["identity.js", "statements.js", "records.js", "transactions.js"].map((f) => readFileSync(new URL(`../assets/${f}`, import.meta.url), "utf8")).join("\n");

const NET = "0x" + "4e".repeat(32);
const X_OF = (name) => "https://x.com/" + name;
const X_HOLDER = X_OF("sample_holder");
const Z = "0x" + "0".repeat(64);
const ME = "0x7a3f00000000000000000000000000000000c91e";
const W2 = "0x5eed00000000000000000000000000000000a1b2";
const P = "0x" + "a1c4".repeat(16);
const NOW = 1797000000000;
// this computer's clock, the test's time (the whole draft check reads Date.now)
Date.now = () => NOW;
const TX = "0x" + "7e".repeat(32);
// real time too, not only turns: the page drafts a fee on a timer
const settle = async () => { for (let j = 0; j < 3; j++) { await new Promise((r) => setTimeout(r, 2)); for (let i = 0; i < 8; i++) await new Promise((r) => setImmediate(r)); } };

// ---------------------------------------------------------------- the node's answers
const SMALL = (t) => /^uint(8|16|32)$/.test(t);
function typedValue(type, v) {
  if (/^uint\d+$/.test(type)) return SMALL(type) ? Number(v) : String(v);
  if (type === "string") return String(v ?? "");
  return String(v ?? "").toLowerCase();
}
function draftOf(req, change = (x) => x) {
  const spec = X.OPS[req.opType];
  const header = { ruleVersion: 10, principal: req.principal || Z, keyType: 1, keyId: C.addressWord(req.signer), authRef: Z, nonceLane: 0, nonce: "4", notBefore: String(NOW - 60000), expiresAt: String(NOW + 3600000), ethRefNumber: "0", ethRefHash: Z, feeMode: 3, sponsorRef: Z, maxFee: "640000000000000000", maxWork: "220000", tipPerRU: "0" };
  const body = Object.fromEntries(spec.body.map(([n, t]) => [n, typedValue(t, (req.body || {})[n])]));
  const types = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "salt", type: "bytes32" }], [spec.primary]: [{ name: "header", type: "TxHeader" }, { name: "body", type: `${spec.primary}Body` }], TxHeader: C.TX_HEADER.map(([name, type]) => ({ name, type })), [`${spec.primary}Body`]: spec.body.map(([name, type]) => ({ name, type })) };
  const typedData = { domain: { name: "6529 Network", version: "1", salt: NET }, primaryType: spec.primary, types, message: { header, body } };
  change(typedData);
  return { txId: C.eip712Digest(typedData), opName: req.opType, typedData, unsigned: "0x01", fee: { maxWork: "220000", worst: "284000000000000000", maxFee: header.maxFee, sizeBytes: 299 }, feePayer: { kind: "identity", account: req.principal }, readAt: 57850 };
}

// ---------------------------------------------------------------- the screen's state
// GET /chain's base fees: every honest fee limit here well inside what they
// allow for its work and size (the whole draft check refuses a fee limit far
// above them, and fails closed without them)
const BASE_FEES = [{ resource: 0, kind: "ru", per_unit: "1000000000000" }, { resource: 1, kind: "bytes", per_unit: "100000000000" }];
const CHAIN = { state: "live", network_id: NET, rule_version: 10, currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true }, fees: { base: BASE_FEES } };
const OPS = (extra = ["PROFILE_STATEMENT_SET", "PROFILE_STATEMENT_REMOVE"]) => ({ ruleVersion: 10, currencyAsset: "0x" + "80".repeat(32), rejoinWaitMs: 86400000, ops: ["BALANCE_TRANSFER", "IDENTITY_CREATE", "HANDLE_CLAIM", "IDENTITY_JOIN", "IDENTITY_REMOVE", "DELEGATION_SET", "DELEGATION_REVOKE", "RATING_SET", ...extra].map((name) => ({ name })) });
const MB = { import: { fileHash: "0x" + "4f".repeat(32), count: 4096, next: 4096, startMs: NOW - 3600000, doneHeight: 900, completed: true } };
const ID = (o = {}) => ({ principalId: P, kind: "person", status: "active", handle: "sample_holder", anchor: ME, primary: ME, primarySource: "anchor", wallets: [ME, W2], rep: { total: "0", raters: 0 }, nic: { total: "0", raters: 0 }, level: { level: 4, raw: "400", rep: "0", tdh: "400", tdhDay: 20777 }, mergedInto: null, merge: null, ...o });
// a document as this computer's store keeps it, and the chain's row for it
const NONCE = (n) => "0x" + n.toString(16).padStart(2, "0").repeat(32);
function stored(slot, type, value, o = {}) {
  const nonce = o.nonce || NONCE(slot);
  const bytes = D.docBytes(type, value, o.label);
  const row = { slot, type, walletOnly: type >= 0x8000, version: o.version || 1, contentHash: D.commitment(nonce, bytes), setBy: o.setBy || "wallet" };
  return { row, doc: { kind: "statement", doc: D.toBase64(bytes), nonce } };
}
const ABOUT = stored(1, 0x0001, "I collect and I build.");
const XACCT = stored(2, 0x0101, X_HOLDER, { version: 3, setBy: "device" });
const MAIL = stored(5, 0x0205, "holder@example.com");
function idv(list = [ABOUT, XACCT], docs) {
  const d = docs || Object.fromEntries(list.map((s) => [s.row.contentHash, s.doc]));
  return { ops: OPS(), membership: MB, mine: ID(), mineFor: ME, balance: { available: "3200000000000000000" }, tx: {}, stmts: { principalId: P, slots: 64, statements: list.map((s) => s.row) }, docs: d };
}
const flowOf = (o) => ({ wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, target: null, hold: null, ask: {}, ...o });
function wallet(account, o = {}) {
  const w = { calls: [], account };
  w.provider = { request: async ({ method, params }) => { w.calls.push([method, params]); if (method === "eth_requestAccounts") return [w.account]; if (o.refuse) throw Object.assign(new Error("no"), { code: 4001 }); return "0x" + "11".repeat(32) + "22".repeat(32) + "1b"; } };
  w.info = { name: "MetaMask", uuid: "mm" };
  return w;
}
function state(o = {}) {
  const w = o.wallet || wallet(o.account || ME);
  return { idPreMs: 0, path: o.path || X.DETAIL_PATH, session: { admin: true, mode: "node", network: "devnet" }, chain: CHAIN, chainMe: { wallet: ME }, awards: { account: ME }, now: () => NOW / 1000,
    idv: o.idv || idv(), idf: flowOf({ wallet: w, account: o.account || ME, form: o.form || {}, target: o.target || null }) };
}
const actions = () => { const A = { went: null, rerender() {}, go(p) { A.went = p; }, flash() {} }; return A; };
const view = (S, A = actions()) => X.identityPage(S, A);
const words = (S) => textOf(view(S).main);
const press = (S, A, text) => { const b = all(view(S, A).main, "button").find((x) => textOf(x).includes(text) && !x.hasAttribute("disabled")); assert.ok(b, `a button ${text}`); b.click(); };
const signOff = (S) => { const b = all(view(S).main, "button").find((x) => textOf(x).includes("Sign with MetaMask")); return !b || b.hasAttribute("disabled"); };
let sent = [];
let reply = {};
function serve() {
  sent = [];
  reply = {};
  globalThis.fetch = async (path, o = {}) => {
    const body = o.body ? JSON.parse(o.body) : null;
    sent.push([path, body, o.method || "GET", o.headers || {}]);
    const r = reply[`${o.method || "GET"} ${path}`] || reply[path];
    const [status, out] = r ? r(body) : [404, {}];
    return { ok: status < 400, status, json: async () => out };
  };
}
serve();
const drafts = () => sent.filter(([p]) => p.endsWith("/draft")).map(([, b]) => b);
const kept = () => sent.filter(([p, , m]) => p === "/api/v1/chain/id/docs/statement" && m === "POST").map(([, b]) => b);
const erased = () => sent.filter(([, , m]) => m === "DELETE").map(([p]) => p.replace("/api/v1/chain/id/docs/", ""));
const signsOf = (w) => w.calls.filter(([m]) => m === "eth_signTypedData_v4");
// the node's store: answers the code of what it is given, as chain-api's docs route does
const STORE = (b) => [200, { data: { contentHash: D.commitment(b.nonce, D.fromBase64(b.doc)) } }];

// ---------------------------------------------------------------- the table
test("the types: profile content only, 6529.io's groups and types, one number and one import key each", () => {
  const codes = D.TYPES.map((t) => t.code);
  assert.equal(new Set(codes).size, codes.length, "one number each");
  assert.ok(codes.every((c) => c >= 0x0001 && c <= 0x7fff), "no claim-class type is offered");
  assert.ok(D.TYPES.every((t) => !D.isClaim(t.code)));
  assert.equal(D.isClaim(0x8000), true);
  assert.deepEqual(D.GROUPS.map((g) => g.key), ["about", "social", "contact", "nft"]);
  for (const g of D.GROUPS) assert.ok(D.TYPES.some((t) => t.group === g.key), g.key);
  // 6529.io's statement types (its helpers/Types.tsx groups), each with
  // the import's key statement.<group>.<type>; verification posts wait
  // for the claim class
  const from = D.TYPES.map((t) => t.from);
  assert.equal(new Set(from).size, from.length);
  const want = {
    GENERAL: ["BIO"],
    SOCIAL_MEDIA_ACCOUNT: ["X", "FACEBOOK", "LINKED_IN", "INSTAGRAM", "TIK_TOK", "GITHUB", "REDDIT", "WEIBO", "SUBSTACK", "MEDIUM", "MIRROR_XYZ", "YOUTUBE", "LINKTREE"],
    CONTACT: ["DISCORD", "TELEGRAM", "WECHAT", "PHONE", "EMAIL", "WEBSITE"],
    NFT_ACCOUNTS: ["SUPER_RARE", "FOUNDATION", "MAKERS_PLACE", "KNOWN_ORIGIN", "PEPE_WTF", "OPENSEA", "ART_BLOCKS", "DECA_ART", "ON_CYBER", "THE_LINE", "MANIFOLD", "TRANSIENT", "NINFA", "LINK"],
  };
  assert.deepEqual(from, Object.entries(want).flatMap(([g, ts]) => ts.map((t) => `${g}.${t}`)));
  assert.ok(!from.some((k) => k.startsWith("SOCIAL_MEDIA_VERIFICATION_POST")));
  // the number's high byte is the group: About 0x00, social 0x01, contact 0x02, NFT accounts 0x03
  const hi = { about: 0, social: 1, contact: 2, nft: 3 };
  for (const t of D.TYPES) assert.equal(t.code >> 8, hi[t.group], t.name);
  assert.equal(D.typeOf(0x0101).name, "X");
  assert.equal(D.typeOf(0x9999), null);
  assert.equal(D.SLOTS, 64);
});

test("a detail's words, checked before Sign: a link is https, a website http or https, an email, a phone, a label", () => {
  const v = (code, raw) => D.valueOf(D.typeOf(code), raw);
  assert.equal(v(0x0101, ""), null);
  assert.deepEqual(v(0x0101, `  ${X_HOLDER} `), { value: X_HOLDER });
  assert.match(v(0x0101, "http://x.com/a").problem, /^Use the secure address, the one that starts with https\.$/);
  // typed without its scheme: the secure one
  assert.deepEqual(v(0x0101, "x.com/a"), { value: "https://x.com/a" });
  assert.match(v(0x0101, "not a link").problem, /^A web address, such as x\.com\/username\.$/);
  assert.match(v(0x0101, "ftp://x.com/a").problem, /^A web address, such as x\.com\/username\.$/);
  assert.match(v(0x0101, "localhost/a").problem, /^A web address/);
  assert.match(v(0x0101, "https://name:secret" + "@x.com/a").problem, /^A web address can't hold a name or password\.$/);
  assert.deepEqual(v(0x0206, "http://example.com"), { value: "http://example.com/" });
  assert.match(v(0x030d, "https://example.com/artist").problem, /^A Ninfa address is on ninfa\.io\.$/);
  assert.deepEqual(v(0x030d, "https://www.ninfa.io/user/@artist"), { value: "https://www.ninfa.io/user/@artist" });
  assert.match(v(0x0205, "holder@").problem, /^An email address/);
  assert.deepEqual(v(0x0205, "holder@example.com"), { value: "holder@example.com" });
  assert.match(v(0x0204, "call me").problem, /^Digits/);
  assert.deepEqual(v(0x0204, "+1 555 0100"), { value: "+1 555 0100" });
  assert.match(v(0x0101, "https://x.com/" + "a".repeat(2050)).problem, /^At most 2,048 characters\.$/);
  assert.match(v(0x0001, "a".repeat(2001)).problem, /^At most 2,000 characters\.$/);
  assert.deepEqual(v(0x0001, "two\nlines"), { value: "two\nlines" }, "About keeps its lines");
  assert.match(v(0x0201, "one\ntwo").problem, /hidden or special characters/);
  assert.match(v(0x0201, "name‮").problem, /hidden or special characters/, "no text turned around");
  assert.match(D.valueOf(null, "x").problem, /^Choose what to add\.$/);
  assert.deepEqual(D.labelOf(" My shop "), { value: "My shop" });
  assert.match(D.labelOf("OpenSea").problem, /one of the choices above/);
  assert.match(D.labelOf("a".repeat(41)).problem, /^At most 40 characters\.$/);
  assert.match(D.labelOf("<b>").problem, /hidden or special/);
});

test("the document and its code are the chain's: the spec's vector, a fixed key order, and a fresh nonce each time", () => {
  // the network vectors-statements.json, ids.commitment
  const doc = Uint8Array.from("50363120727631302073746174656d656e7420646f63756d656e74206131".match(/../g).map((b) => parseInt(b, 16)));
  assert.equal(D.commitment("0x4c67b0be2ea3c728b8de2d897fdb9e1bcfd1895eea180429eb9dc496899e4067", doc), "0x1f2f2f2d68fdc3224e28ec2e585ae7438ded97d73ec1d0dd88e95e99a9c2483f");
  assert.equal(new TextDecoder().decode(D.docBytes(0x0101, "https://x.com/a")), '{"schema":"6529.StatementDoc.v1","type":257,"value":"https://x.com/a"}');
  assert.equal(new TextDecoder().decode(D.docBytes(0x030e, "https://shop.example/", "My shop")), '{"schema":"6529.StatementDoc.v1","type":782,"value":"https://shop.example/","label":"My shop"}');
  assert.deepEqual(D.readDoc(D.docBytes(0x030e, "https://shop.example/", "My shop")), { type: 0x030e, value: "https://shop.example/", label: "My shop" });
  assert.equal(D.readDoc(new TextEncoder().encode('{"type":1,"value":"x"}')), null, "no schema");
  assert.equal(D.readDoc(Uint8Array.from([0xff, 0xfe])), null, "not UTF-8");
  assert.deepEqual(D.fromBase64(D.toBase64(Uint8Array.from([0, 1, 254, 255]))), Uint8Array.from([0, 1, 254, 255]));
  // 32 random bytes, never all zero, a new one each time
  const a = D.freshNonce(), b = D.freshNonce();
  assert.match(a, /^0x[0-9a-f]{64}$/);
  assert.notEqual(a, b);
  let n = 0;
  assert.equal(D.freshNonce((x) => { n++; if (n === 1) return x; x[31] = 7; return x; }), "0x" + "00".repeat(31) + "07", "all zero is drawn again");
  // a slot: the lowest free one, none past 64
  assert.equal(D.freeSlot([]), 1);
  assert.equal(D.freeSlot([{ slot: 1 }, { slot: 2 }, { slot: 4 }]), 3);
  assert.equal(D.freeSlot(Array.from({ length: 64 }, (_, i) => ({ slot: i + 1 }))), null);
});

test("a stored detail is shown only when this computer's words make the chain's code, and are of its kind", () => {
  assert.deepEqual(D.checkStored(ABOUT.row, ABOUT.doc), { state: "ok", value: "I collect and I build.", label: null });
  assert.deepEqual(D.checkStored(ABOUT.row, null), { state: "missing" });
  // other words under the same code, another nonce, or a document of another kind
  const other = { ...ABOUT.doc, doc: D.toBase64(D.docBytes(1, "Something else")) };
  assert.deepEqual(D.checkStored(ABOUT.row, other), { state: "mismatch" });
  assert.deepEqual(D.checkStored(ABOUT.row, { ...ABOUT.doc, nonce: NONCE(9) }), { state: "mismatch" });
  const wrongKind = stored(1, 0x0101, "https://x.com/a");
  assert.deepEqual(D.checkStored({ ...wrongKind.row, type: 0x0001 }, wrongKind.doc), { state: "mismatch" });
  assert.deepEqual(D.checkStored(ABOUT.row, { ...ABOUT.doc, doc: "%%%" }), { state: "mismatch" });
});

// ---------------------------------------------------------------- Identity
test("Identity lists the details by group, each checked: its words, or why they aren't shown", () => {
  const forged = stored(3, 0x0106, "https://github.com/sample");
  const lost = stored(4, 0x0202, "sample_tg");
  const S = state({ path: "/identity", idv: idv([ABOUT, XACCT, forged, lost, MAIL], { [ABOUT.row.contentHash]: ABOUT.doc, [XACCT.row.contentHash]: XACCT.doc, [forged.row.contentHash]: { ...forged.doc, doc: D.toBase64(D.docBytes(0x0106, "https://github.com/someone-else")) }, [lost.row.contentHash]: null, [MAIL.row.contentHash]: MAIL.doc }) });
  const sec = all(view(S).main, "section.idstsec")[0];
  assert.ok(sec, "a Details section");
  const t = textOf(sec);
  assert.match(t, /^Details Add a detail About About Change Remove I collect and I build\. Social media X Set by a signed-in device Change Remove https:\/\/x\.com\/sample_holder GitHub Change Remove The words this computer has don't match what the chain holds, so they aren't shown\. Contact Telegram Change Remove This computer doesn't have the words for this one\. They may have been set on another computer\. Email Change Remove holder@example\.com The words stay on this computer\. The chain keeps only a code that shows they haven't changed\. Words a removed or changed detail used are deleted from this computer a day later\.$/);
  assert.doesNotMatch(t, /someone-else/, "words that don't match are never shown");
  // a link opens in a new tab, and gives the site nothing of this page
  const a = all(sec, "a.idstlink")[0];
  assert.equal(a.getAttribute("href"), X_HOLDER);
  assert.equal(a.getAttribute("rel"), "noopener noreferrer nofollow");
  assert.equal(a.getAttribute("target"), "_blank");
  // still reading a document: Checking…, never the words of another
  const S2 = state({ path: "/identity", idv: idv([ABOUT], {}) });
  assert.match(textOf(all(view(S2).main, "section.idstsec")[0]), /About Change Remove Checking…/);
  // before rule version 10, no section
  const S3 = state({ path: "/identity" });
  S3.idv.ops = OPS([]);
  assert.equal(all(view(S3).main, "section.idstsec").length, 0);
  // without the one-time link: no Add, no Change, no Remove
  const S4 = state({ path: "/identity" });
  S4.session.admin = false;
  assert.doesNotMatch(textOf(all(view(S4).main, "section.idstsec")[0]), /Add a detail|Change|Remove/);
});

test("Identity reads the details at the head and each one's words from this computer's store", async () => {
  serve();
  LIB.setCsrf("csrf-sample");
  reply[`GET /api/v1/chain/id/identities/${P}/statements?at=head`] = () => [200, { data: { principalId: P, slots: 64, statements: [ABOUT.row, XACCT.row] } }];
  reply[`GET /api/v1/chain/id/docs/${ABOUT.row.contentHash}`] = () => [200, { data: ABOUT.doc }];
  const S = state({ path: "/identity" });
  delete S.idv.stmts;
  delete S.idv.docs;
  const got = [];
  X.identityReads(S, (name, path, ms, apply) => { got.push(path); if (name === "id:stmts") return globalThis.fetch(path).then((r) => r.json()).then(apply); return null; });
  await settle();
  assert.ok(got.includes(`/api/v1/chain/id/identities/${P}/statements?at=head`));
  assert.deepEqual(S.idv.docs, { [ABOUT.row.contentHash]: ABOUT.doc, [XACCT.row.contentHash]: null });
  // each read of words with the page's own CSRF token: the node gives them to its own app alone
  const reads = sent.filter(([p]) => p.includes("/docs/"));
  assert.equal(reads.length, 2);
  for (const [, , m, hd] of reads) assert.deepEqual([m, hd["X-CSRF-Token"]], ["GET", "csrf-sample"]);
  // before rule version 10, neither is asked
  const S2 = state({ path: "/identity" });
  S2.idv.ops = OPS([]);
  const asked = [];
  X.identityReads(S2, (name, path) => { asked.push(path); return null; });
  assert.ok(!asked.some((p) => p.includes("/statements") || p.includes("/docs/")));
});

// ---------------------------------------------------------------- adding one
test("adding a detail: its kind and words, what it does and its fee before Sign; the words kept, then the checked draft signed", async () => {
  serve();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/docs/statement"] = STORE;
  reply["/api/v1/chain/id/submit"] = () => [200, { data: { txId: TX, accepted: true } }];
  const S = state({ wallet: w, idv: idv([ABOUT]), form: { type: "257", value: X_HOLDER } });
  const A = actions();
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /^Add a detail\. The words stay on this computer\. The chain keeps only a code that shows they haven't changed\./);
  // the kinds by group, then the words (an input's value is no text here)
  assert.match(t, /Kind Choose what to add About X Facebook LinkedIn .* Linktree Discord .* Website SuperRare .* Ninfa Another link Address Others can see which kind you added, such as Phone, but not what it says\./);
  assert.deepEqual(all(view(S).main, "optgroup").map((g) => g.getAttribute("label")), ["About", "Social media", "Contact", "NFT accounts"]);
  assert.equal(all(view(S).main, "input").find((i) => i.getAttribute("aria-label") === "X").getAttribute("placeholder"), "x.com/" + "username");
  assert.match(t, /Your X account goes on your identity\. Fee: up to 0\.64 \$fake6529\. Paid from what's left in your identity/);
  const hash = S.idf.form.nonce && D.commitment(S.idf.form.nonce, D.docBytes(0x0101, X_HOLDER));
  assert.match(t, new RegExp(`slot 2 its place on your identity, 1 to 64 expectedVersion 0 an empty place type 257 X contentHash ends …${hash.slice(-4)} the code for these words`));
  assert.equal(signOff(S), false);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  // the change the page computed and the wallet signed, whatever the node answered
  const id = signedId(w);
  // the draft: slot 2 (1 holds About), version 0, X's number, the words' code
  assert.deepEqual(drafts().at(-1), { opType: "PROFILE_STATEMENT_SET", principal: P, signer: ME, body: { slot: 2, expectedVersion: 0, type: 257, contentHash: hash } });
  // the words went to this computer's store, with the nonce the code was made with
  const k = kept();
  assert.equal(k.length, 1);
  assert.deepEqual({ ...k[0], doc: new TextDecoder().decode(D.fromBase64(k[0].doc)) }, { principal: P, slot: 2, nonce: S.idf.form.nonce || k[0].nonce, doc: `{"schema":"6529.StatementDoc.v1","type":257,"value":"${X_HOLDER}"}`, contentHash: hash });
  assert.equal(D.commitment(k[0].nonce, D.fromBase64(k[0].doc)), hash);
  // kept before the wallet saw anything; then signed once, and sent
  const order = sent.map(([p]) => p);
  assert.ok(order.indexOf("/api/v1/chain/id/docs/statement") > order.lastIndexOf("/api/v1/chain/id/draft"));
  assert.equal(signsOf(w).length, 1);
  assert.equal(A.went, `/identity/tx/${id}`);
  assert.deepEqual(erased(), []);
  // its page: saved, with what it was
  S.path = `/identity/tx/${id}`;
  S.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  assert.match(words(S), /^Detail saved\. Signed In a block Block 57,851 Final Detail X Change ID/);
  assert.deepEqual(erased(), [], "nothing replaced, nothing to erase");
});

test("each new document gets a fresh nonce: other words, another nonce", () => {
  const S = state({ idv: idv([]), form: { type: "257", value: "https://x.com/a" } });
  view(S);
  const first = S.idf.form.nonce;
  view(S);
  assert.equal(S.idf.form.nonce, first, "the same words keep theirs while the form is open");
  S.idf.form.value = "https://x.com/b";
  view(S);
  assert.notEqual(S.idf.form.nonce, first);
});

test("refused before Sign: no kind, words the chain wouldn't take, the same words, a full identity, before rule version 10", () => {
  const off = (S) => signOff(S);
  let S = state({ idv: idv([]), form: {} });
  assert.ok(off(S));
  assert.doesNotMatch(words(S), /Address|goes on your identity|Check this in/);
  S = state({ idv: idv([]), form: { type: "257", value: "http://x.com/a" } });
  assert.match(words(S), /Use the secure address, the one that starts with https\./);
  assert.ok(off(S));
  S = state({ idv: idv([]), form: { type: "782", value: "https://shop.example/" } });
  assert.match(words(S), /Label Up to 40 characters/);
  assert.ok(off(S), "another link needs its label");
  S.idf.form.label = "My shop";
  assert.equal(off(S), false);
  assert.match(words(S), /Your My shop link goes on your identity\./);
  // changing one to what it says now
  S = state({ idv: idv([ABOUT, XACCT]), target: XACCT.row, form: {} });
  assert.match(words(S), /^Change a detail\..* Kind X Address That's what it says now\./);
  assert.ok(off(S));
  // 64 of 64
  const full = Array.from({ length: 64 }, (_, i) => stored(i + 1, 0x0001 + (i % 1), `words ${i}`));
  S = state({ idv: idv(full), form: { type: "257", value: "https://x.com/a" } });
  assert.match(words(S), /An identity holds at most 64 details\. Remove one first\./);
  assert.ok(off(S));
  assert.match(textOf(all(view(state({ path: "/identity", idv: idv(full) })).main, "section.idstsec")[0]), /^Details 64 of 64, the most an identity holds\./);
  // the chain's rules don't run it yet
  S = state({ form: { type: "257", value: "https://x.com/a" } });
  S.idv.ops = OPS([]);
  assert.match(words(S), /Details open with a chain update\./);
  assert.ok(off(S));
  // a wallet outside the identity can't sign it
  S = state({ account: "0x1111111111111111111111111111111111111111", idv: idv([]), form: { type: "257", value: "https://x.com/a" } });
  assert.match(words(S), /It isn't in this identity\./);
  assert.ok(off(S));
});

test("changing a detail: its slot and version, its words to start from, and the words it replaced erased once final", async () => {
  serve();
  const w = wallet(W2);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/docs/statement"] = STORE;
  reply["/api/v1/chain/id/submit"] = () => [200, { data: { txId: TX, accepted: true } }];
  reply[`DELETE /api/v1/chain/id/docs/${XACCT.row.contentHash}`] = () => [200, { data: { deleted: XACCT.row.contentHash } }];
  const S = state({ wallet: w, account: W2, idv: idv([ABOUT, XACCT]), target: XACCT.row, form: {} });
  const A = actions();
  // it starts from its words, its kind fixed
  assert.match(words(S), /Kind X Address That's what it says now\./);
  assert.equal(S.idf.form.value, X_HOLDER);
  assert.equal(all(view(S).main, "select").length, 0);
  S.idf.form.value = X_OF("sample_two");
  view(S, A);
  await settle();
  assert.match(words(S), /Your X account changes on your identity\./);
  assert.match(words(S), /slot 2 .* expectedVersion 3 the version it replaces type 257 X/);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  // the change the page computed and the wallet signed, whatever the node answered
  const id = signedId(w);
  assert.deepEqual(drafts().at(-1).body.slot, 2);
  assert.deepEqual(drafts().at(-1).body.expectedVersion, 3);
  assert.equal(kept().length, 1);
  // in a block: the old words stay until the change is final
  S.path = `/identity/tx/${id}`;
  S.idv.tx[id] = { txId: id, status: "in_block", height: 57851 };
  words(S);
  assert.deepEqual(erased(), []);
  S.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  words(S);
  words(S);
  await settle();
  assert.deepEqual(erased(), [XACCT.row.contentHash], "once, when final");
});

test("a draft that differs from the request never reaches the wallet, and no words are kept", async () => {
  serve();
  // a fresh tab: an earlier test's detail, kept under the ID its wallet
  // signed, is still on its way in the last one
  window.sessionStorage.clear(); clearNonces();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf({ ...b, body: { ...b.body, contentHash: "0x" + "99".repeat(32) } }) }];
  reply["/api/v1/chain/id/docs/statement"] = STORE;
  const S = state({ wallet: w, idv: idv([]), form: { type: "257", value: "https://x.com/a" } });
  const A = actions();
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(signsOf(w).length, 0);
  assert.equal(kept().length, 0);
  // one sentence, the reason for Details
  assert.equal(S.idf.msg, "Your validator prepared something other than what you asked for. Nothing was signed.");
  assert.equal(S.idf.why, "one of its details isn't the one you asked for");
  // a store that answers another code: nothing is signed
  serve();
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/docs/statement"] = () => [200, { data: { contentHash: "0x" + "98".repeat(32) } }];
  S.idf.phase = "idle";
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(signsOf(w).length, 0);
  assert.match(S.idf.msg, /^This computer couldn't keep the words, so nothing was signed\. Try again in a moment\.$/);
});

test("cancelled in the wallet, or refused by the node: the kept words are erased", async () => {
  serve();
  // a fresh tab: an earlier test's detail, kept under the ID its wallet
  // signed, is still on its way in the last one
  window.sessionStorage.clear(); clearNonces();
  const w = wallet(ME, { refuse: true });
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/docs/statement"] = STORE;
  const S = state({ wallet: w, idv: idv([]), form: { type: "257", value: "https://x.com/a" } });
  const A = actions();
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.match(S.idf.msg, /^You cancelled in MetaMask\. Nothing was changed\.$/);
  assert.equal(erased().length, 1);
  assert.equal(erased()[0], kept()[0].contentHash);
  // the node refuses it before any block
  serve();
  const w2 = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/docs/statement"] = STORE;
  reply["/api/v1/chain/id/submit"] = () => [422, { error: { code: "inadmissible", message: "0x1001 STALE_VERSION field 2" } }];
  const S2 = state({ wallet: w2, idv: idv([]), form: { type: "257", value: "https://x.com/a" } });
  view(S2, A); await settle(); // its fee shows first: the draft is held to it
  press(S2, A, "Sign with MetaMask");
  await settle();
  assert.match(S2.idf.msg, /^Something changed meanwhile\. Reload and try again\.$/);
  assert.deepEqual(erased(), [kept()[0].contentHash]);
});

test("a change that fails in its block: its new words are erased, the old ones kept", async () => {
  serve();
  const S = state({ path: `/identity/tx/${TX}` });
  const NEW = "0x" + "ab".repeat(32);
  S.idSent = { [TX]: { op: "PROFILE_STATEMENT_SET", what: "X", payer: "identity", doc: NEW, old: XACCT.row.contentHash, at: NOW, until: NOW + 3600000 } };
  S.idv.tx[TX] = { txId: TX, status: "failed", height: 57851, result: { name: "STALE_VERSION", feePaid: "1000" } };
  assert.match(words(S), /^The detail wasn't saved\. Something changed meanwhile\. Reload and try again\./);
  await settle();
  assert.deepEqual(erased(), [NEW]);
});

// ---------------------------------------------------------------- removing one
test("removing a detail: chosen on Identity, its slot and stored version; its words erased once final", async () => {
  serve();
  // a fresh tab: an earlier test's detail, kept under the ID its wallet
  // signed, is still on its way in the last one
  window.sessionStorage.clear(); clearNonces();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/submit"] = () => [200, { data: { txId: TX, accepted: true } }];
  reply[`DELETE /api/v1/chain/id/docs/${XACCT.row.contentHash}`] = () => [200, { data: {} }];
  // opened with no choice: back to Identity
  assert.match(words(state({ path: X.DETAIL_REMOVE_PATH })), /^Remove a detail\. It comes off your identity once the chain has it\. Choose the detail on Identity\. Back to Identity$/);
  // Identity's Remove opens it with the row
  const I0 = state({ path: "/identity" });
  const A = actions();
  globalThis.history = { state: { from: "/identity" } };
  const rm = all(view(I0, A).main, "button").find((b) => b.getAttribute("aria-label") === "Remove X");
  rm.click();
  assert.equal(A.went, X.DETAIL_REMOVE_PATH);
  const S = state({ wallet: w, path: X.DETAIL_REMOVE_PATH, target: I0.idf.target });
  view(S, A);
  await settle();
  const t = words(S);
  assert.match(t, /^Remove a detail\. It comes off your identity once the chain has it\./);
  assert.match(t, /Detail X Says https:\/\/x\.com\/sample_holder Once the chain has it for good, this computer deletes its words\. X comes off your identity\. Fee: up to 0\.64 \$fake6529\. Paid from what's left in your identity \(3\.20\)\./);
  assert.match(t, /slot 2 its place on your identity expectedVersion 3 its version now/);
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  // the change the page computed and the wallet signed, whatever the node answered
  const id = signedId(w);
  assert.deepEqual(drafts().at(-1), { opType: "PROFILE_STATEMENT_REMOVE", principal: P, signer: ME, body: { slot: 2, expectedVersion: 3 } });
  assert.equal(kept().length, 0, "a removal keeps nothing");
  S.path = `/identity/tx/${id}`;
  S.idv.tx[id] = { txId: id, status: "in_block", height: 57851, result: { code: "0x0000", name: "OK", detail: 0, feePaid: "220000000000000000", ruUsed: 1000 } };
  assert.match(words(S), /^Detail removed\. Final in a few minutes\./);
  assert.deepEqual(erased(), []);
  S.idv.tx[id] = { txId: id, status: "final", height: 57851 };
  assert.match(words(S), /^Detail removed\./);
  await settle();
  assert.deepEqual(erased(), [XACCT.row.contentHash]);
  delete globalThis.history;
});

test("the draft check knows both operations' bodies, field by field", () => {
  const body = { slot: 2, expectedVersion: 3, type: 257, contentHash: "0x" + "c7".repeat(32) };
  const check = (o = {}, change) => {
    const d = draftOf({ opType: "PROFILE_STATEMENT_SET", principal: P, signer: ME, body: o.draftBody || body }, change);
    return X.checkIdentityDraft(d.typedData, { op: "PROFILE_STATEMENT_SET", body, principal: P, signer: ME, networkId: NET, txId: d.txId, maxFee: d.fee.maxFee, now: NOW });
  };
  assert.deepEqual(check(), []);
  for (const [f, v] of [["slot", 3], ["expectedVersion", 2], ["type", 258], ["contentHash", "0x" + "c8".repeat(32)]]) assert.match(check({ draftBody: { ...body, [f]: v } })[0], new RegExp(`its ${f} isn't the one you chose`));
  assert.match(check({}, (t) => { t.types.ProfileStatementSetBody[2].type = "uint32"; })[0], /ProfileStatementSetBody type isn't the chain's/);
  assert.deepEqual(X.OPS.PROFILE_STATEMENT_REMOVE, { op: 0x0132, primary: "ProfileStatementRemove", body: [["slot", "uint8"], ["expectedVersion", "uint32"]] });
});

// ---------------------------------------------------------------- the records
test("a detail's record: added or changed, which kind, and set by a signed-in device", () => {
  const IDX = "0x" + "ab".repeat(30) + "cd01";
  const ctx = { unit: "$fake6529", mine: (a, own) => own === true, name: (a) => (a === IDX ? { handle: "sample_holder", kind: "identity" } : null) };
  const t = (o) => ({ id: TX, kind: "0x0131", from: IDX, to: null, amount: null, asset: null, own: null, state: "final", block: { height: 9 }, result: { ok: true }, ...o });
  const said = (x) => R.sentence(R.txRecord(x, ctx), ctx);
  const op = (o) => ({ type: "profile_statement_set", statement: Z, slot: 2, version: 0, statement_type: 257, statement_class: "profile", content_hash: Z, set_by: "wallet", ...o });
  assert.equal(said(t({ op: op() })), "\x40sample_holder added its X account.");
  assert.equal(said(t({ op: op({ version: 3 }) })), "\x40sample_holder changed its X account.");
  assert.equal(said(t({ op: op({ set_by: "device" }) })), "\x40sample_holder added its X account, set by a signed-in device.");
  assert.equal(said(t({ own: "out", op: op({ statement_type: 1, version: 2, set_by: "device" }) })), "You changed your About text, set by a signed-in device.");
  assert.equal(said(t({ own: "out", op: op({ statement_type: 0x0205 }) })), "You added your email address.");
  // a kind this release doesn't know, a claim among them: a detail
  assert.equal(said(t({ op: op({ statement_type: 0x8001, statement_class: "wallet_only" }) })), "\x40sample_holder added a detail of type 32769.");
  // tried and asked
  assert.equal(said(t({ own: "out", state: "failed", result: { ok: false }, op: op({ version: 1 }) })), "You tried to change your X account.");
  assert.equal(said(t({ state: "waiting_for_block", block: null, result: null, op: op() })), "\x40sample_holder asked to add its X account.");
  // a block's row has no fields: a detail set; a removal
  assert.equal(said(t({})), "\x40sample_holder set a detail on its identity.");
  assert.equal(said(t({ kind: "0x0132", own: "out" })), "You removed a detail from your identity.");
  assert.equal(R.txRecord(t({}), ctx).label, "Detail");
  assert.equal(R.signerText(R.txRecord(t({ op: op({ set_by: "device" }) }), ctx), ctx), "For identity \x40sample_holder");
});

// ---------------------------------------------------------------- the words
test("the words: identity, never profile or principal; no codes, no filler, no exclamation marks", () => {
  const S = state({ idv: idv([ABOUT, XACCT]), form: { type: "257", value: "https://x.com/a" } });
  const shown = [words(S), words(state({ path: "/identity" })), words(state({ path: X.DETAIL_REMOVE_PATH, target: XACCT.row }))].join(" ");
  // the check table names the wallet's own fields; nothing else on screen is the chain's
  const outside = shown.replace(/Check this in MetaMask.*?(?=Sign with|$)/g, "");
  assert.doesNotMatch(outside, /\bprofile\b|\bprincipal\b|statement|0x01[0-9a-f]{2}\b|slot/i);
  assert.doesNotMatch(shown, /!|seamless|robust|leverage|unlock|journey/i);
  for (const t of D.TYPES) assert.doesNotMatch(`${t.name} ${t.noun} ${t.hint}`, /!/);
  // no asset names a web address (node-ui's assets test): the hints are typed without a scheme
  const own = readFileSync(new URL("../assets/statements.js", import.meta.url), "utf8");
  assert.doesNotMatch(own, /https?:\/\/|\/\/cdn/);
  assert.doesNotMatch(SRC.match(/"[^"\n]*"/g).join(" "), /seamless|robust|leverage|unlock|journey/i);
});

// ---------------------------------------------------------------- points from the review
test("a kind this page doesn't know shows by its number and its words; a stored label is checked again before it is shown", () => {
  const other = stored(6, 0x0999, "words of another app");
  const shop = stored(7, 0x030e, "https://shop.example/", { label: "My shop" });
  const builtIn = stored(8, 0x030e, "https://evil.example/", { label: "OpenSea" });
  const tricky = stored(9, 0x030e, "https://evil.example/", { label: "<b>Bank</b>" });
  const S = state({ path: "/identity", idv: idv([other, shop, builtIn, tricky]) });
  const t = textOf(all(view(S).main, "section.idstsec")[0]);
  assert.match(t, /NFT accounts My shop Change Remove https:\/\/shop\.example\/ Another link Change Remove https:\/\/evil\.example\/ Another link Change Remove https:\/\/evil\.example\/ Other Detail type 2457 Remove words of another app/);
  assert.doesNotMatch(t, /OpenSea|Bank/, "a label a new one couldn't have is never shown");
  assert.equal(D.detailName(null, null, 1234), "Detail type 1234");
  assert.equal(D.detailName(D.typeOf(0x030e), "My shop"), "My shop");
  assert.equal(D.detailName(D.typeOf(0x030e), "a".repeat(41)), "Another link");
});

test("a slot a tab has sent a new detail to isn't offered again, in any tab, while that change is on its way", async () => {
  serve();
  window.localStorage.clear();
  // a new tab: no change of an earlier test still on its way (pending.js)
  window.sessionStorage.clear(); clearNonces();
  const w = wallet(ME);
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/docs/statement"] = STORE;
  reply["/api/v1/chain/id/submit"] = () => [200, { data: { txId: TX, accepted: true } }];
  const S = state({ wallet: w, idv: idv([ABOUT]), form: { type: "257", value: "https://x.com/a" } });
  const A = actions();
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  // the change the page computed and the wallet signed, whatever the node answered
  const id = signedId(w);
  assert.equal(drafts().at(-1).body.slot, 2);
  assert.deepEqual(X.pendingSlots(S, P, NOW), [2]);
  // another tab of this browser, with its own memory and sessionStorage, sees it too
  window.sessionStorage.clear(); clearNonces();
  assert.deepEqual(X.pendingSlots({}, P, NOW), [2]);
  // the chain doesn't show it yet: the next detail goes to slot 3
  S.path = X.DETAIL_PATH;
  Object.assign(S.idf, { phase: "idle", form: { type: "258", value: "https://facebook.com/a" }, target: null });
  assert.match(words(S), /slot 3 its place on your identity/);
  // once that change can no longer go out, slot 2 is free again
  assert.deepEqual(X.pendingSlots(S, P, NOW + 3600000 + 181000), []);
  // a change that failed in its block frees its slot at once
  S.path = `/identity/tx/${id}`;
  S.idv.tx[id] = { txId: id, status: "failed", height: 57851, result: { name: "STALE_VERSION", feePaid: "1000" } };
  words(S);
  assert.deepEqual(X.pendingSlots(S, P, NOW), []);
});

test("a full store: the store's own reason, how many it keeps and what to remove, never try again in a moment", async () => {
  serve();
  // a new tab: no change of an earlier test still on its way (pending.js)
  window.sessionStorage.clear(); clearNonces();
  const w = wallet(ME);
  const reason = "This computer keeps 1,024 documents, the most it keeps. 1,020 of them hold words no detail uses now; it deletes those a day after they stop being used. Remove a detail you no longer need, or try again tomorrow.";
  reply["/api/v1/chain/id/draft"] = (b) => [200, { data: draftOf(b) }];
  reply["/api/v1/chain/id/docs/statement"] = () => [507, { error: { code: "store_full", message: reason } }];
  const S = state({ wallet: w, idv: idv([]), form: { type: "257", value: "https://x.com/a" } });
  const A = actions();
  view(S, A); await settle(); // its fee shows first: the draft is held to it
  press(S, A, "Sign with MetaMask");
  await settle();
  assert.equal(S.idf.msg, `This computer couldn't keep the words, so nothing was signed. ${reason}`);
  assert.equal(w.calls.filter(([m]) => m === "eth_signTypedData_v4").length, 0);
});
