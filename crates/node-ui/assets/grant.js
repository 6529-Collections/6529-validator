import { parts, tr } from "./language.js";
// The localhost grant-signing page (UI-SPEC §7, ARCHITECTURE.md §7.4): the
// node drafts the EIP-712 typed data, the browser's own wallet signs it
// (EIP-1193; wallets found by EIP-6963), and the page posts the signature
// back. One page serves four drafts: setup, add, replace, stop; and
// `validator grant sign-page`. Nothing goes through 6529 or any other
// server, and the page only ever calls eth_requestAccounts and
// eth_signTypedData_v4. The wallet on a phone (rc.10) gets the draft in a
// link's fragment to 6529.io's signing page and sends the signature back
// by paste (draftLink): that page loads from 6529.io, but no server sees
// the draft or the signature.

import { h, icon, rich, fmt, plural, short, hex, keyCode, dayDate, btn, cmdline, getJson, postJson, copyText, keyNameOf, howBox, qrCode, controlError, appSaysSaves, whenAppSaved, sendChecked, lostAnswer, CHECKING, walletCap } from "./lib.js";
import { keycode } from "./picture.js";
import { machine, saveWords, isFinal, latestGrant, isDeparted, listsKey, hasWeights, networkFirstDay, sentWords, isTest, fromWords, fromSentence, record, netFacts, agoWords, REPORT_WHERE, torCarries, torStuck, torIsTheWay } from "./views.js";
import { accountHere, accountViews, addHead, keepName, fivePlaces, addedLine, MAX_ACCOUNTS } from "./family.js";
import { validatorCover, coverWith } from "./chain.js";

// The grant's fixed parts (P53 §5.2; keys::provisional). The page checks
// the node's draft against them before any wallet sees it.
export const PURPOSE = "These keys may sign daily TDH roots for this account and nothing else. They cannot move NFTs or funds.";
export const DOMAIN_NAME = "6529 Validator";
export const DOMAIN_VERSION = "1";
// registryDomain of the 6529-validator network family, which every chain
// in it shares (node_api::network, P53 §5.2).
export const MAINNET_SALT = "0xa4d41ae1171d32737944fb118f91b8dba1d7084559658d457310a4bf12e52bf0";
const GRANT_TYPE = [["purpose", "string"], ["account", "address"], ["authVersion", "uint64"], ["refBlockNumber", "uint64"], ["refBlockHash", "bytes32"], ["keys", "ValidatorKey[]"]];
const KEY_TYPE = [["pubkey", "bytes"], ["share", "uint16"]];
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;

// Checks a draft before it goes to the wallet (security review, Low:
// "the grant page passes the node's typed data to the wallet without
// checking the domain, primaryType or purpose itself"). Returns a list of
// problems; empty means it is exactly a 6529 Validator authorization for
// `account` listing the keys whose codes are `codes` (in order, when given).
// `pubkeys`, the same keys' full public keys in the same order: each is
// matched whole, never by its code, the last 8 hex digits, which anyone can
// give a key of their own; and two keys with one code are refused, since
// the holder tells keys apart by their codes (as chain.js checkAuthDraft).
export function checkTypedData(typed, o) {
  const p = [];
  if (!typed || typeof typed !== "object") return ["it isn't EIP-712 typed data"];
  if (typed.primaryType !== "ValidatorGrant") p.push(`its primaryType is ${JSON.stringify(typed.primaryType)}, not ValidatorGrant`);
  const d = typed.domain || {};
  const dk = Object.keys(d).sort().join(",");
  if (dk !== "name,salt,version") p.push(tr`its domain has ${dk || "no fields"}; a grant's has only name, version and salt`);
  if (d.name !== DOMAIN_NAME) p.push(tr`its domain name is ${JSON.stringify(d.name)}`);
  if (d.version !== DOMAIN_VERSION) p.push(tr`its domain version is ${JSON.stringify(d.version)}`);
  if (!/^0x[0-9a-f]{64}$/i.test(String(d.salt || ""))) p.push("its domain salt isn't 32 bytes");
  else if (o.network === "mainnet" && String(d.salt).toLowerCase() !== MAINNET_SALT) p.push("its domain salt isn't the 6529-validator network family's");
  const t = typed.types || {};
  const same = (list, want) => Array.isArray(list) && list.length === want.length && want.every(([n, ty], i) => list[i] && list[i].name === n && list[i].type === ty);
  if (!same(t.ValidatorGrant, GRANT_TYPE)) p.push("its ValidatorGrant type isn't the grant's");
  if (!same(t.ValidatorKey, KEY_TYPE)) p.push("its ValidatorKey type isn't the grant's");
  if (!same(t.EIP712Domain, [["name", "string"], ["version", "string"], ["salt", "bytes32"]])) p.push("its EIP712Domain type isn't the grant's");
  const extra = Object.keys(t).filter((k) => !["EIP712Domain", "ValidatorGrant", "ValidatorKey"].includes(k));
  if (extra.length) p.push(tr`it defines other types: ${extra.join(", ")}`);
  const m = typed.message || {};
  if (m.purpose !== PURPOSE) p.push("its purpose isn't the grant's sentence, word for word");
  if (!o.account || String(m.account || "").toLowerCase() !== o.account.toLowerCase()) p.push(tr`it is for ${m.account ? short(m.account) : "no wallet"}, not ${o.account ? short(o.account) : "the connected wallet"}`);
  if (!Array.isArray(m.keys)) p.push("it lists no keys array");
  else {
    for (const k of m.keys) if (!/^0x[0-9a-f]{96}$/i.test(String(k.pubkey || ""))) p.push("a key in it isn't a 48-byte public key");
    if (o.codes || o.pubkeys) {
      const got = m.keys.map((k) => keyCode(k.pubkey));
      const codes = o.pubkeys ? o.pubkeys.map(keyCode) : o.codes;
      // a key is the one asked for by its whole public key when the page
      // knows it, else by its code
      const whole = m.keys.map((k) => hex(k.pubkey));
      const at = (c, i) => (o.pubkeys ? whole.indexOf(hex(o.pubkeys[i])) : got.indexOf(c));
      const missing = codes.filter((c, i) => at(c, i) < 0);
      if (missing.length) p.push(tr`it doesn't list ${missing.join(", ")}`);
      if (new Set(got).size !== got.length) p.push("two of its keys end in the same characters");
      if (o.exact && got.length !== codes.length) p.push(tr`it lists ${got.length} keys, not ${codes.length}`);
      if (o.shares && o.exact && got.length === codes.length) {
        codes.forEach((c, i) => {
          const k = m.keys[at(c, i)];
          if (k && o.shares[i] != null && String(k.share) !== String(o.shares[i])) p.push(tr`it gives ${c} a share of ${k.share}, not ${o.shares[i]}`);
        });
      }
    }
  }
  return p;
}

// ---------------------------------------------------------------- the draft as a link (rc.10)
// "Sign on your phone": the draft goes to 6529.io's signing page in the
// link's fragment, which no server sees (docs/install/grant.md, "On your
// phone"). Format 1, big-endian: format; network (0 mainnet, whose salt is
// MAINNET_SALT; 1 another, its 32-byte salt next); account (20); the auth
// version and the reference block number as unsigned LEB128; the block's
// hash (32); the number of keys; a u16 with bit i set for this computer's
// own keys; each key's public key (48) and share (u16). The page there
// rebuilds the typed data byte for byte, the wallet signs it, and the
// holder pastes the signature here: the node checks it against its own
// draft (submit_grant). Nothing goes through any server.
export const SIGN_AT = "https://6529.io/validator/authorize";
// The most keys whose link the page draws as a code; past it, a code too
// dense to scan off a screen, so the link alone (a four-key link is a
// version 15 code, 77 modules a side).
export const QR_MAX_KEYS = 4;
const hexBytes = (x) => { const t = String(x).replace(/^0x/i, ""); return Array.from({ length: t.length / 2 }, (_, i) => parseInt(t.slice(2 * i, 2 * i + 2), 16)); };
function leb(v) {
  let n = BigInt(v);
  const out = [];
  do { let b = Number(n & 0x7fn); n >>= 7n; if (n) b |= 0x80; out.push(b); } while (n);
  return out;
}
// The draft's bytes, or null for typed data that isn't a grant this page
// would hand to a wallet (checkTypedData's rules). mine: this computer's
// public keys.
const U64 = (x) => /^\d{1,20}$/.test(String(x)) && BigInt(x) < 2n ** 64n;
export function draftBytes(typed, mine = []) {
  if (!typed || !typed.message || !typed.domain || checkTypedData(typed, { account: typed.message.account }).length) return null;
  const m = typed.message;
  // Each field as format 1 carries it, or no link (never one that encodes
  // something other than the draft).
  if (!ADDRESS.test(String(m.account)) || !U64(m.authVersion) || !U64(m.refBlockNumber) || !/^0x[0-9a-f]{64}$/i.test(String(m.refBlockHash))) return null;
  if (m.keys.length > MAX_KEYS || m.keys.some((k) => !/^\d{1,5}$/.test(String(k.share)) || Number(k.share) < 1 || Number(k.share) > SHARE_TOTAL)) return null;
  const salt = String(typed.domain.salt).toLowerCase();
  const own = new Set(mine.map((p) => String(p).toLowerCase()));
  let mask = 0;
  m.keys.forEach((k, i) => { if (own.has(String(k.pubkey).toLowerCase())) mask |= 1 << i; });
  const out = [1, ...(salt === MAINNET_SALT ? [0] : [1, ...hexBytes(salt)]), ...hexBytes(m.account), ...leb(m.authVersion), ...leb(m.refBlockNumber),
    ...hexBytes(m.refBlockHash), m.keys.length, mask >> 8, mask & 0xff];
  for (const k of m.keys) out.push(...hexBytes(k.pubkey), (Number(k.share) >> 8) & 0xff, Number(k.share) & 0xff);
  return Uint8Array.from(out);
}
// The link to 6529.io's signing page for a draft, or null.
export function draftLink(typed, mine = []) {
  const b = draftBytes(typed, mine);
  if (!b) return null;
  const b64 = btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `${SIGN_AT}#${b64}`;
}
// A pasted signature in the form the node takes: 0x and 130 lowercase hex,
// v as 27 or 28 (a wallet that gives 0 or 1 means the same), or null.
export function pastedSignature(text) {
  const t = String(text || "").replace(/\s+/g, "").replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{130}$/.test(t)) return null;
  const v = t.slice(128);
  return `0x${t.slice(0, 128)}${v === "00" ? "1b" : v === "01" ? "1c" : v}`;
}
// A wallet address in what was pasted ("ethereum:0x…@1", a line with the
// address in it), lower case, or null.
export function pastedAddress(text) {
  const m = String(text || "").match(/0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/);
  return m ? m[0].toLowerCase() : null;
}

// ---------------------------------------------------------------- wallets (EIP-6963)
const wallets = new Map();
let listening = false;
let notify = () => {};
// Listens once and asks once; a wallet that announces later still shows.
// A redraw follows only a wallet not seen before (announcements can come
// back synchronously, inside the request).
export function discover(onChange) {
  notify = onChange;
  if (listening) return;
  listening = true;
  window.addEventListener("eip6963:announceProvider", (ev) => {
    const d = ev.detail;
    if (!d || !d.info || !d.provider || typeof d.provider.request !== "function" || !d.info.uuid) return;
    if (wallets.has(d.info.uuid)) return;
    wallets.set(d.info.uuid, d);
    window.setTimeout(() => notify(), 0);
  });
  window.dispatchEvent(new Event("eip6963:requestProvider"));
}
export function foundWallets() {
  const list = [...wallets.values()];
  if (!list.length && window.ethereum && typeof window.ethereum.request === "function") {
    list.push({ info: { uuid: "window.ethereum", name: "Browser wallet", icon: null }, provider: window.ethereum });
  }
  return list;
}
// A wallet's icon: a data: image URI only, drawn as <img>, never as markup.
const walletIcon = (w) => (w.info.icon && /^data:image\/(png|svg\+xml|webp|jpeg|gif);/i.test(w.info.icon) ? h("img", { src: w.info.icon, alt: "" }) : h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()));
const walletName = (G) => (G.wallet ? G.wallet.info.name : "your wallet");
const WalletName = (G) => (G.wallet ? (G.wallet.phone ? "Your phone's wallet" : G.wallet.info.name) : "Your wallet");
// The wallet on the holder's phone, for "Sign on your phone": the address
// is pasted here, the draft goes to the phone as a code, and the signature
// comes back by paste (draftLink). It makes no wallet calls.
const PHONE = { info: { uuid: "phone", name: "your phone's wallet", icon: null }, phone: true };
const onPhone = (G) => !!(G.wallet && G.wallet.phone);

// Whether this node has computed TDH yet: its account answers are only
// meaningful then (the node's AccountView is built from its own latest
// weights, UI-SPEC A4).
export const nodeHasWeights = (S) => hasWeights(S);

// What the connected wallet's account answer means for the grant
// (an address in no account passed as connected and signed a grant
// the network rejects):
//   contract  a smart contract (a Safe)
//   wrong     a delegate, zero TDH, or no account although this node has weights
//   unknown   this node can't check yet (no weights): say so before the button
//   ok        in an account with TDH
export function accountVerdict(S, acct) {
  if (acct && acct.is_contract) return "contract";
  if (acct && acct.delegate_only) return "wrong";
  // The node's own answer (AccountView.tdh_state), when it gives one.
  if (acct && acct.tdh_state === "UNKNOWN") return "unknown";
  if (acct && acct.tdh_state === "ZERO") return "wrong";
  if (acct && acct.tdh_state === "COUNTED") return "ok";
  if (acct && acct.tdh === 0) return "wrong";
  if (acct && acct.tdh != null && acct.tdh > 0) return "ok";
  // No TDH known for it: wrong once this node has weights (its account
  // answer then covers every account), unknown before.
  return nodeHasWeights(S) ? "wrong" : "unknown";
}

// A connected wallet with no TDH on the newest day this validator computed.
// One that joined the account after that day's cutoff counts once the next
// day's TDH is in: said so, never "isn't consolidated", which the page
// can't know (rc.26).
export function noTdhWords(S, G) {
  const w = short(G.account);
  const d = G.acct && G.acct.tdh_day != null ? G.acct.tdh_day : null;
  if (d == null) return tr`${w} holds no TDH that this validator has computed. If it joined your identity lately, it counts once today's TDH is in.`;
  const today = S.status ? S.status.today : null;
  const when = today != null && d + 1 === today ? "today's" : `${dayDate(d + 1)}'s`;
  // A wallet that left the account is said so (leftWarning): never a
  // "joined since" beside it.
  if (G.left) return tr`${w} held no TDH on ${dayDate(d)}.`;
  return tr`${w} held no TDH on ${dayDate(d)}. If it joined your identity since, it counts once ${when} TDH is in.`;
}

// The full command a terminal needs: whole addresses, the key's code, every
// required flag ("0xf39f…2266" in a command fails as pasted).
export function grantCommands(S, o = {}) {
  const st = S.status;
  const acct = o.account || (st && st.account && st.account.address) || null;
  const a = acct || "0xYOUR_WALLET";
  const keys = (o.codes || []).map((c) => ` --key ${c}`).join("");
  return {
    draft: o.revoke ? `validator grant draft --account ${a} --revoke --out grant.json` : `validator grant draft --account ${a}${keys} --out grant.json`,
    import: `validator grant import --account ${a} --signature-file sig.txt`,
    known: !!acct,
  };
}

// ---------------------------------------------------------------- the flow
// G: {phase: connect|checking|wait|wrongacct|contract|split|review|signing|rejected|unsupported|error|done, wallet, account, acct, draft, msg, reply}
// wait: the draft waits for Ethereum or for the account's keys (G.wait,
// B132, B135), and goes on by itself.
export function flow(S) {
  if (!S.gf) S.gf = { phase: "connect" };
  return S.gf;
}
export function resetFlow(S) {
  S.gf = { phase: "connect" };
}
// Each async step holds the flow it started in, and a wallet signature
// also the request it answers. Its answer applies only while both are
// current (inventory D10, LB11): after Cancel, Use another wallet, Start
// again or leaving the page, a late answer is dropped and logged, never
// applied to the new flow and never submitted. Pure, for the tests.
export function acceptReply(current, G, req, what, kind = "req") {
  if (current !== G) return { apply: false, log: `${what}: its flow was cancelled` };
  if (req != null && G[kind] !== req) return { apply: false, log: `${what}: a newer request replaced it` };
  return { apply: true, log: null };
}
function live(S, G, req, what, kind) {
  const r = acceptReply(S.gf, G, req, what, kind);
  if (!r.apply && typeof console !== "undefined") console.warn(`grant flow: ${r.log}; dropped`);
  return r.apply;
}
// The wallet's requests ("req") and the drafts ("draftReq") are counted
// apart: a second draft in one flow (the holder changed the shares) makes
// the first one's answer stale.
const nextReq = (G, kind = "req") => (G[kind] = (G[kind] || 0) + 1);

export function planOf(S) {
  if (S.grantPlan) return withSplit(S, S.grantPlan);
  const st = S.status;
  const ks = (st && st.keys) || (S.keys && S.keys.keys) || [];
  // A setup on a second computer keeps the account's other keys unless the
  // holder chooses to replace them (the setup grant listed
  // only the new key, so a second computer silently stopped the first).
  const keep = !!(S.gf && S.gf.keep);
  // Every authorization is signed out of 10,000, as Keys signs it, one key
  // as 10,000 (the wallet showed one key's share as 1
  // here and 5,000 of two on Keys).
  const cli = !!(S.session && S.session.mode === "sign_page");
  // Setup authorizes the one key its key step shows, as the CLI's grant
  // draft takes one --key (rc.10: a tester's PC held two keys, made by two
  // presses of Make my key, and its first authorization listed both at
  // 50%). The CLI's sign page lists what the CLI chose.
  const listed = cli ? ks : ks.slice(0, 1);
  const shares = apportion(listed.map(() => 1), SHARE_TOTAL);
  const base = { variant: cli ? "cli" : "setup", keys: listed.map((k, i) => [k.key.key_id, shares[i]]), keep_current: keep || undefined };
  return withSplit(S, base);
}
// The split the holder chose in the flow: every key, with its share,
// listed explicitly (the node keeps another computer's key by its keyId).
function withSplit(S, plan) {
  const sp = S.gf && S.gf.split;
  return sp ? { ...plan, keys: sp.keys, pubkeys: sp.pubkeys, keep_current: undefined } : plan;
}

// How many keys of the account's current authorization are not this
// machine's: the other computers a setup would replace.
export function otherKeys(S, acct) {
  const lg = acct && acct.latest_grant;
  if (!lg || lg.state === "DRAFT") return 0;
  const mine = new Set(((S.status && S.status.keys) || []).map((k) => String(k.key.key_id).toLowerCase()));
  return (lg.keys || []).filter(([id]) => !mine.has(String(id).toLowerCase())).length;
}
// The keyIds a plan lists that aren't this computer's: another computer's
// key, kept by its keyId (a join code carries its own proof).
export function foreignKeys(S, plan) {
  const mine = new Set(((S.status && S.status.keys) || []).map((k) => String(k.key.key_id).toLowerCase()));
  return ((plan && plan.keys) || []).map(([id]) => String(id)).filter((id) => /^0x[0-9a-f]{64}$/i.test(id) && !mine.has(id.toLowerCase()));
}
// Whether a wallet's newest authorization (its AccountView.latest_grant)
// lists keyId `id`: then the node keeps that key with this wallet's proof.
const listedBy = (acct, id) => !!(acct && acct.latest_grant && (acct.latest_grant.keys || []).some(([k]) => String(k).toLowerCase() === String(id).toLowerCase()));
// 0.31.7: the key this computer made for the account `acct` (an account
// view here) that no wallet has authorized yet: an add that stopped before
// its wallet signed. The add takes it up again instead of making another.
export function newKeyOf(S, acct) {
  const ws = [acct.address, ...(acct.wallets || [])].map((w) => String(w).toLowerCase());
  const of = (k) => ws.includes(String(k.account || "").toLowerCase()) || ws.includes(String((k.key && k.key.account) || "").toLowerCase());
  const keys = ((S.status && S.status.keys) || []).filter(of);
  return keys.length && keys.every((k) => !k.granted_for && !k.authorized_by) ? keys[0] : null;
}
// rc.26: whether the connected wallet (G.account, its answer G.acct) may
// sign the plan: null when it may, else the flow's phase and words.
// - A change to the account's keys keeps another computer's key only from
//   a wallet whose authorization lists it: its proof is made for that
//   wallet. This computer's own keys get a new proof for any wallet, so
//   any wallet still in the account can sign them (the wallet of the
//   authorization being changed was required before, even one that left).
export function walletCheck(S, G, plan) {
  // 0.31.7, the family pack: adding another account takes a wallet of an
  // account this computer doesn't sign for yet (one it made a key for and
  // whose wallet never signed counts as new), and room for it.
  if (plan.variant === "another") {
    const wallets = [G.account, ...((G.acct && G.acct.wallets) || [])];
    const here = wallets.map((w) => accountHere(S, w)).find(Boolean);
    if (here && !newKeyOf(S, here)) return { phase: "error", msg: tr("This identity already signs on this computer. To add a key for it on another computer, use Keys › Add a computer.") };
    if (!here && accountViews(S).length >= MAX_ACCOUNTS) return { phase: "error", msg: tr`This computer signs for ${MAX_ACCOUNTS} identities, the most for one computer. Remove one in Keys first.` };
    return null;
  }
  const unproven = foreignKeys(S, plan).filter((id) => !listedBy(G.acct, id));
  if (!["edit", "replace"].includes(plan.variant) || !plan.account || sameKey(plan.account, G.account) || !unproven.length) return null;
  const one = unproven.length === 1;
  return { phase: "error", msg: isDeparted(S, plan.account)
    ? tr`Your other ${one ? "computer's key was" : "computers' keys were"} authorized by ${short(plan.account)}, which left your identity. Add ${one ? "it" : "each"} again with ${one ? "its" : "their"} join code in Keys › Add a computer.`
    : `Connect ${short(plan.account)}, the wallet that signed authorization #${plan.version || ""}. Your other ${one ? "computer's key" : "computers' keys"} can stay only in an authorization from that wallet.` };
}

// The public keys the plan lists, where this page knows them.
function planPubkeys(S, plan) {
  const all = [...(((S.status && S.status.keys) || [])), ...(((S.keys && S.keys.keys) || []))];
  const byId = new Map(all.map((k) => [k.key.key_id, k.key.pubkey]));
  return plan.keys.map(([id], i) => byId.get(id) || (plan.pubkeys || [])[i]).filter(Boolean);
}
const planCodes = (S, plan) => planPubkeys(S, plan).map(keyCode);

async function connect(S, A, w) {
  const G = flow(S);
  const req = nextReq(G);
  Object.assign(G, { wallet: w, phase: "checking", msg: null });
  A.rerender();
  try {
    const accounts = await w.provider.request({ method: "eth_requestAccounts" });
    if (!live(S, G, req, "the wallet's account")) return;
    const a = accounts && accounts[0] ? String(accounts[0]) : "";
    if (!ADDRESS.test(a)) throw Object.assign(new Error("The wallet gave no address."), { code: -1 });
    G.account = a.toLowerCase();
    await lookUp(S, G);
    if (!live(S, G, null, "the account")) return;
    await proceed(S, A, G);
  } catch (e) {
    if (live(S, G, null, "an error")) mapError(S, A, e, G);
  }
}

// "Sign on your phone": the address pasted stands for the wallet's answer,
// and the flow goes on as from a connect, with the same checks (the
// account, its other computers, the shares) before any code is drawn.
async function phoneConnect(S, A, address) {
  const G = flow(S);
  Object.assign(G, { wallet: PHONE, account: address, phase: "checking", msg: null, psig: "", perr: null });
  A.rerender();
  try {
    await lookUp(S, G);
    if (!live(S, G, null, "the account")) return;
    await proceed(S, A, G);
  } catch (e) {
    if (live(S, G, null, "an error")) mapError(S, A, e, G);
  }
}

// The connected wallet's account, as this node and its peers know it.
async function lookUp(S, G = flow(S)) {
  let acct = G.acct || null;
  try { acct = await getJson(`/api/v1/account/${G.account}?missing=null`); } catch (_) { /* kept as it was */ }
  if (live(S, G, null, "the account")) G.acct = acct;
}

// From the account to the draft: the wallet checked, the account's other
// keys kept or not, then the draft.
async function proceed(S, A, G = flow(S)) {
  G.verdict = accountVerdict(S, G.acct);
  G.others = otherKeys(S, G.acct);
  if (G.others && G.keep === undefined && (!S.grantPlan || ["add", "move", "another"].includes(S.grantPlan.variant))) G.keep = true;
  const plan = planOf(S);
  const stop = walletCheck(S, G, plan);
  if (stop) return A.rerender(Object.assign(G, stop));
  // rc.26: a wallet that left the account is said, never refused: an
  // authorization it signs doesn't count for the account (leftWarning).
  G.left = !["move", "another"].includes(plan.variant) && isDeparted(S, G.account);
  // A revoke may come from any wallet of the account; a grant needs TDH.
  if (G.verdict === "contract") return A.rerender(Object.assign(G, { phase: "contract" }));
  if (G.verdict === "wrong" && plan.variant !== "revoke" && plan.variant !== "drop") return A.rerender(Object.assign(G, { phase: "wrongacct" }));
  // 0.31.7: another account's key, made now that its wallet is known, with
  // its proof for that wallet (the node refuses a sixth account), or the
  // one an earlier try made.
  if (plan.variant === "another" && !(plan.keys || []).length) {
    const k = await newAccountKey(S, G);
    if (!live(S, G, null, "the new key")) return;
    plan.keys = [[k.key_id, 1]];
    plan.pubkeys = [k.pubkey];
  }
  // Adding this computer next to the account's other keys: the split
  // first, then the preview, then the wallet (B24).
  if (G.others && G.keep && !G.split && ["setup", "add", "move", "another"].includes(plan.variant)) return toSplit(S, A, plan, G);
  await draft(S, A, G);
}

// 0.31.7: the key for the account the connected wallet is of: the one an
// earlier try made (newKeyOf), else a new one made for that wallet.
async function newAccountKey(S, G) {
  const wallets = [G.account, ...((G.acct && G.acct.wallets) || [])];
  const here = wallets.map((w) => accountHere(S, w)).find(Boolean);
  const old = here ? newKeyOf(S, here) : null;
  if (old) return old.key;
  const r = await sendChecked({ command: "generate_key", label: machine(S).device, account: G.account });
  if (!r || !r.key) throw new Error("The validator made no key.");
  return r.key;
}

// ---------------------------------------------------------------- waiting to draft (B132, B135)
// The node's words for a draft that has to wait (api.rs NO_FINAL_BLOCK and
// GRANTS_UNSEEN): the step waits on them instead of showing an error.
const WAIT_ETH = /no confirmed block this validator can name yet/i;
const WAIT_GRANTS = /can't see this account's existing authorizations yet/i;
// How often a waiting step looks again.
export const WAIT_MS = 4000;

// What a draft would wait for, as the status says it: "eth" before the
// node has Ethereum's newest final block, which the authorization names
// (B132: a tester's Authorize step failed with "Ethereum has no confirmed
// block this validator can name yet"); "grants" while it has reached no
// other validator, which serve the account's authorizations, so the keys
// the account already lists stay (B135). Null when nothing is missing, and
// on the sign page, which reads no status.
export function draftWait(S) {
  const st = S.status;
  if (!st || !st.data) return null;
  if (st.data.anchor_number == null) return "eth";
  if (st.net && st.net.peers === 0) return "grants";
  return null;
}

// The signing-tool form's line while a draft waits.
const WAIT_WORDS = {
  eth: "Waiting to reach Ethereum. Try again in a minute or two.",
  grants: "Looking up your identity's keys on the network. Try again in a minute.",
};

// What the step waits on, from the status (B132: one tester waited two
// hours with nothing said): Tor, how many of Ethereum's servers answered
// and for how long it has asked, and which of its two steps the validator
// is at; or the other validators, which say what keys the account has.
// After ten minutes it says so, and points to This computer.
export function waitWords(S, G) {
  const st = S.status;
  const O = machine(S);
  const now = S.now ? S.now() : Date.now() / 1000;
  const d = (st && st.data) || {};
  const c = d.connecting || null;
  const eth = G.wait === "eth";
  const since = Math.min(G.waitSince || now, c && c.since_unix ? c.since_unix : now);
  // The node's own word that its polls have failed for ten minutes
  // (driver.rs poll_warning).
  const stuck = eth && ((st && st.net && st.net.warnings) || []).some((w) => /data source does not answer/i.test(w));
  const long = now - since >= 600 || stuck;
  // Its Ethereum calls wait on Tor only where Tor is the way out here.
  const tor = st && torIsTheWay(st) ? st.tor : null;
  const torNot = !tor || torCarries(st) ? null : torStuck(st) ? "Tor can't get through on this network yet." : "Tor isn't connected yet.";
  const facts = [];
  let allRefused = false;
  if (eth) {
    if (tor && tor.ethereum) facts.push(torNot ? tr`${torNot} ${O.This} reads Ethereum through it.` : tr("Tor is connected."));
    const beacon = (d.servers || []).filter((x) => x.role === "beacon");
    const ok = beacon.filter((x) => x.healthy).length;
    const of = c && c.of ? c.of : beacon.length;
    // Each server's last answer, by kind (source.rs server_state).
    const count = (s) => beacon.filter((x) => x.state === s).length;
    const refused = count("TOR_REFUSED");
    const kinds = [[ok, "answered"], [count("SLOW"), "timed out"], [count("FAILING"), "failed"], [refused, "turned Tor away"], [count("NOT_ASKED"), "not asked yet"]].filter(([n]) => n);
    if (c && c.why === "CHECKPOINT") facts.push(tr("The starting point this release has for Ethereum no longer works. Update the validator."));
    else if (c) {
      // Every server asked turned Tor away: said plainly, with the way
      // that exists behind its How? (B132; [tor] ethereum, node-api config).
      allRefused = !!refused && !ok && refused === beacon.length - count("NOT_ASKED");
      if (allRefused) facts.push(tr("Step 1 of 2: Ethereum's servers turn away connections through Tor."));
      else if (beacon.length && kinds.length) facts.push(tr`Step 1 of 2, asking Ethereum's ${beacon.length} servers: ${kinds.map(([n, w]) => `${n} ${w}`).join(", ")}.`);
      else {
        facts.push(tr("Step 1 of 2: getting a starting point from Ethereum's servers."));
        if (of) facts.push(tr`${ok} of ${of} answered${c.since_unix ? ` in ${agoWords(Math.max(0, now - c.since_unix))}` : ""}.`);
      }
      if (c.next_try_unix != null && c.next_try_unix > now) facts.push(tr`Next try in ${agoWords(c.next_try_unix - now)}.`);
    } else if (!torNot && (ok || (stuck && /light-client|finality/i.test(st.net.warnings.join(" "))))) {
      // Started: a server answers since, or the node's warning names the
      // light client's updates (source.rs poll, after the start).
      facts.push(tr("Step 2 of 2: it has a starting point and checks the newest final block."));
      if (beacon.length) facts.push(tr`${ok} of ${beacon.length} Ethereum servers answer.`);
    }
  } else {
    if (st && st.net && st.net.peers === 0) facts.push(tr`It hasn't reached another validator yet.${torNot ? ` ${torNot}` : ""}`);
    else facts.push(tr("No validator has answered yet."));
  }
  // The words for a usual wait; past ten minutes, that it is long.
  return {
    title: eth ? tr("Waiting to reach Ethereum.") : tr("Looking up your identity's keys."),
    line: long || allRefused ? null : eth ? "This takes a minute or two after the validator starts." : tr("This validator asks other validators which keys your identity already has, so they stay."),
    facts: facts.join(" "),
    way: allRefused ? howBox(`To reach them without Tor, set ethereum = false under [tor] in config.toml and restart the validator service. Other validators still reach ${O.this} only through Tor.`, "privacy", "tor", tr("What to do")) : null,
    long: long ? ["Over 10 minutes now, longer than it should take. ", h("a", { href: "/this", "data-nav": "" }, O.This), " shows the details."] : null,
  };
}

function waitCard(S, G) {
  const w = waitWords(S, G);
  return h("div.card.tight.row.mb16.waitcard", { role: "status", "data-answer": "" }, icon("busy", "g you"), h("div.grow", h("b", w.title),
    w.line ? h("p.small.dim", w.line) : null, w.facts ? h("p.small.dim.mt4", w.facts) : null, w.way, w.long ? h("p.small.mt4", w.long) : null));
}

function waitFor(S, A, why, G = flow(S)) {
  if (G.phase !== "wait") G.waitSince = S.now ? S.now() : Date.now() / 1000;
  Object.assign(G, { phase: "wait", wait: why, draft: null });
  A.rerender();
  waitLoop(S, A);
}

// Looks again every few seconds, and goes on by itself once nothing is
// missing: the account looked up again (what the network holds of it may
// be known now), then as from a fresh connect. A new flow (Cancel, Use
// another wallet) ends it.
export function waitLoop(S, A) {
  const G = flow(S);
  if (G.phase !== "wait" || G.timer) return;
  G.timer = true;
  window.setTimeout(async () => {
    if (flow(S) !== G || G.phase !== "wait") return;
    const why = draftWait(S);
    if (why) {
      G.timer = false;
      G.wait = why;
      A.rerender();
      return waitLoop(S, A);
    }
    try {
      await lookUp(S, G);
      if (flow(S) === G && G.phase === "wait") await proceed(S, A, G);
    } catch (e) { if (live(S, G, null, "an error")) mapError(S, A, e, G); }
    G.timer = false;
    if (flow(S) === G && G.phase === "wait") waitLoop(S, A);
  }, WAIT_MS);
}

// To the split: the account's keys with their shares, and this computer's.
// Keeping the other keys always goes through it, so every key's share is
// chosen out of 10,000 (a kept key's share beside a fixed one for this
// key would split the account unevenly).
function toSplit(S, A, plan, G = flow(S)) {
  const add = planPubkeys(S, plan).map((pubkey, i) => ({ pubkey, id: (plan.keys[i] || [])[0], mine: true }));
  G.E = splitInit(S, G.acct.latest_grant, add);
  G.keep = true;
  G.split = null;
  G.draft = null;
  return A.rerender(Object.assign(G, { phase: "split" }));
}

// A setup keeps the account's keys unless the holder chose "Keep only this
// computer's key", also keys this page hasn't seen (B135): the node then
// lists them, and the page asks about them before the wallet opens.
function keepUnseen(S, plan) {
  const G = flow(S);
  return ["setup", "cli"].includes(plan.variant) && G.keep !== false && !plan.keep_current && !G.split;
}

// A plan made from the authorizations the page held (Uninstall's, and
// Keys › Stop on a computer the authorization leaves out: plan.after, the
// newest number it held) and the draft's number: the draft must follow
// it, or the page chose what to stop from an older picture (rc.20).
export const STALE_DRAFT = "Your authorization changed after this page showed it.";
export function staleDraft(plan, typed) {
  if (!plan || plan.after == null) return false;
  const v = typed && typed.message ? Number(typed.message.authVersion) : NaN;
  return v !== Number(plan.after) + 1;
}
// Its way back: to where the stop was chosen, read again, never the same
// plan (the error card, and the signing tool's form under its line).
function staleBack(S, A, plan, cls) {
  return h("div.btns.mt8", btn(plan.uninstall ? tr("Back to Uninstall") : tr("Back to Keys"), { cls, on: () => { const to = entryPath(plan.variant, plan); S.grantPlan = null; resetFlow(S); A.go(to); A.refresh(); } }));
}

async function draft(S, A, G = flow(S)) {
  const why = draftWait(S);
  if (why) return waitFor(S, A, why, G);
  const plan = planOf(S);
  const guard = keepUnseen(S, plan);
  const keep = !!plan.keep_current || guard;
  const dreq = nextReq(G, "draftReq");
  try {
    const r = await sendChecked({ command: "draft_grant", account: G.account, auth_version: null, keys: plan.keys, keep_current: keep || undefined });
    // A draft for a flow that is gone, or one a newer draft replaced,
    // never reaches the review: its keys and version are another's (LB11).
    if (!live(S, G, dreq, "the draft", "draftReq")) return;
    let typed = null;
    try { typed = JSON.parse(r.typed_data); } catch (_) { /* checked below */ }
    // Uninstall chose what to stop from the authorization this page held:
    // a draft on top of a newer one (another computer signed since) is
    // never signed, so a page behind the network can't stop a key it
    // didn't show (rc.20).
    if (staleDraft(plan, typed)) {
      G.phase = "error";
      G.msg = STALE_DRAFT;
      return A.rerender();
    }
    const codes = planCodes(S, plan), pubkeys = planPubkeys(S, plan).map(hex);
    const problems = checkTypedData(typed, { account: G.account, codes, pubkeys, exact: !keep, shares: keep ? null : plan.keys.map(([, s]) => s), network: S.status ? S.status.network.kind : S.session.network });
    // The account lists keys this page didn't know of: look it up again
    // and ask, as for any account with keys (once; after that the draft
    // keeps them as they are).
    const extra = !problems.length && guard && typed && Array.isArray(typed.message.keys) ? typed.message.keys.filter((k) => !pubkeys.includes(hex(k.pubkey))) : [];
    if (extra.length && !G.relooked) {
      G.relooked = true;
      await lookUp(S, G);
      if (!live(S, G, dreq, "the account", "draftReq")) return;
      G.others = otherKeys(S, G.acct);
      if (G.others) { G.keep = true; return toSplit(S, A, plan, G); }
    }
    G.draft = { typed, text: r.typed_data, digest: r.digest, problems };
    G.phase = problems.length ? "refused" : "review";
  } catch (e) {
    if (!live(S, G, dreq, "the draft's error", "draftReq")) return;
    const w = WAIT_ETH.test(e.message || "") ? "eth" : WAIT_GRANTS.test(e.message || "") ? "grants" : null;
    if (w) return waitFor(S, A, w, G);
    G.phase = "error";
    G.msg = e.message;
  }
  A.rerender();
}

async function sign(S, A) {
  const G = flow(S);
  if (!G.draft || G.draft.problems.length || G.phase === "signing") return;
  const req = nextReq(G);
  G.phase = "signing";
  A.rerender();
  // The status takes the button's place; bring it into view, so the first
  // screen changes the moment the holder presses
  // ("Waiting for MetaMask…" landed below the fold at 1440 x 900).
  showWaiting();
  try {
    const signature = await G.wallet.provider.request({ method: "eth_signTypedData_v4", params: [G.account, G.draft.text] });
    // Never submitted for a flow that was cancelled or a request another
    // replaced: that is how two different grants of one version would
    // reach the network (B33, LB11).
    if (!live(S, G, req, "the wallet's signature") || G.phase !== "signing") return;
    await submitSigned(S, A, signature, G);
  } catch (e) {
    if (!live(S, G, req, "the wallet's answer")) return;
    // Signed and refused, or still the wallet's step: said. Anything else
    // (the holder moved on to the shares meanwhile) is logged.
    if (G.signed || G.phase === "signing") mapError(S, A, e, G);
    else if (typeof console !== "undefined") console.warn("grant flow: the wallet's answer came after the step moved on; dropped");
  }
}

// The wallet's signature to the node, which checks it against its own
// draft and publishes the grant; then the receipt. The same end for a
// wallet here and a signature pasted from the phone.
async function submitSigned(S, A, signature, G = flow(S)) {
  const version = Number(G.draft.typed.message.authVersion);
  // The plan as it was when the holder signed: leaving the page meanwhile
  // clears the page's own (app.js), and a move still retires its key.
  const plan = planOf(S);
  // From here on a failure is after the wallet signed: the words say so
  // (LB12).
  G.signed = true;
  G.noAnswer = false;
  let reply;
  try {
    // An answer that didn't arrive: the node may have kept it, and answers
    // the same signature again with already_submitted (lib.js sendChecked).
    reply = await sendChecked({ command: "submit_grant", account: G.account, auth_version: version, signature }, { checking: () => { G.checking = true; A.rerender(); } });
  } catch (e) {
    G.noAnswer = !(e && e.status) || lostAnswer(e);
    throw e;
  } finally {
    G.checking = false;
  }
  // The node took it: the grant is on its way to the network whatever the
  // page did meanwhile, so it is recorded and a moved computer's old key is
  // retired even if the holder pressed Cancel during the send.
  G.reply = reply;
  // A computer moved to another account: its old key would go on signing
  // for the old account, whose authorization still lists it (B24).
  if (plan.variant === "move" && plan.retire) {
    try { await sendChecked({ command: "retire_key", key_id: plan.retire }); G.retired = true; } catch (_) { G.retired = false; }
  }
  // 0.31.7: another account added: the name typed for it, and the page
  // shows it from now.
  if (plan.variant === "another") await keepName(S, plan, G.account, postJson);
  G.phase = "done";
  S.lastGrant = { ...G.reply, account: G.account, version, keys: G.draft.typed.message.keys, at: S.now(), peers: S.status ? S.status.net.peers : null };
  if (!live(S, G, null, "the receipt")) {
    // Recorded; the new flow stays where the holder put it.
    return;
  }
  A.granted(S.lastGrant);
}

// The signature pasted from the phone: its form checked here, the rest by
// the node against its draft. A refusal stays on the step, under the box,
// with the code still there to sign again.
async function pasteSigned(S, A) {
  const G = flow(S);
  const sig = pastedSignature(G.psig);
  if (!sig) { G.perr = "A signature is 0x and 130 characters. Copy it again."; return A.rerender(); }
  if (!G.draft || G.draft.problems.length || G.sending) return;
  G.perr = null;
  G.sending = true;
  A.rerender();
  try {
    await submitSigned(S, A, sig, G);
    G.sending = false;
  } catch (e) {
    if (!live(S, G, null, "the validator's answer")) return;
    G.sending = false;
    G.signed = false;
    G.perr = pasteRefused(G, e);
    A.rerender();
  }
}
// Why the node didn't take a pasted signature, and what to do: another
// wallet's signature, one for another request, or a node that didn't
// answer (signing again helps only the first two).
function pasteRefused(G, e) {
  const m = String((e && e.message) || "");
  if (/does not recover to account/i.test(m)) return `That signature is from another wallet. Sign with ${short(G.account)} on your phone, then paste the new one.`;
  if (e && (e.status === 400 || e.status === 409)) return `This validator didn't take that signature: ${controlError(e).replace(/\.$/, "")}. Sign again on your phone and paste the new one.`;
  return controlError(e);
}

export function showWaiting() {
  const doc = typeof document !== "undefined" ? document : null;
  if (!doc || typeof doc.querySelector !== "function") return false;
  const el = doc.querySelector(".waitcard");
  if (!el || typeof el.scrollIntoView !== "function") return false;
  el.scrollIntoView({ block: "nearest", behavior: "smooth" });
  return true;
}

// Wallet errors (UI-SPEC §7 step 5).
function mapError(S, A, e, G = flow(S)) {
  const code = e && e.code;
  const msg = (e && e.message) || String(e);
  // After the wallet signed, the error is the validator's, never the
  // wallet's, and something was signed (LB12).
  G.afterSign = !!G.signed;
  if (G.afterSign) { G.phase = "error"; G.msg = G.noAnswer ? tr("Keys shows whether it took the authorization.") : msg; }
  else if (code === 4001) G.phase = "rejected";
  else if (code === 4100 || code === 4200 || code === -32601 || /salt|chainid|chain id|domain/i.test(msg)) G.phase = "unsupported";
  else if (e && e.status) { G.phase = "error"; G.msg = msg; }
  else { G.phase = "error"; G.msg = tr`${walletName(G)} returned an error: ${msg}. Nothing was signed.`; }
  A.rerender();
}

// ---------------------------------------------------------------- what the page draws
// The day a grant signed now counts from, in words: the network's first
// day by name on release night (it is the next day then).
export function countsWords(S) {
  const st = S.status;
  if (!st) return tr("the next day");
  const next = st.today + 1;
  const d1 = networkFirstDay(S);
  return d1 != null && next <= d1 ? `${dayDate(d1)}, the network's first day` : dayDate(next);
}

// The drawn wallet request: an inert, dashed, labelled preview, built from
// the typed data the node returned (never from local state).
// "salt", "authVersion" and "keys[0]" looked like robot
// labels that mattered, and a caption telling readers to pass over
// the grey names didn't help. The preview shows what to read and what to
// check: who asked, the purpose sentence, and each key's ending with its
// share; everything else, with the grey names, folds under "Everything
// MetaMask shows". The picture itself is a fold (356
// words on the first screen; so the preview folds), since
// the page shows the purpose sentence (promise) and the two checks
// (checkCard) beside the button.
export function preview(S, G, plan) {
  const t = G.draft && G.draft.typed;
  const m = (t && t.message) || {};
  // Before the draft: the keys this page will ask for, as far as it knows them.
  const known = planPubkeys(S, plan).map((p, i) => ({ pubkey: p, share: String((plan.keys[i] || [])[1] || SHARE_TOTAL) }));
  const keys = Array.isArray(m.keys) ? m.keys : known.length && !plan.keep_current ? known : null;
  const name = walletName(G);
  const W = WalletName(G);
  const n = m.authVersion ? Number(m.authVersion) : null;
  // From the draft; before it, mainnet's own (a test network has its own).
  const salt = (t && t.domain && t.domain.salt ? String(t.domain.salt) : null) || (isTest(S) ? null : MAINNET_SALT);
  // Each row says what it is in words; in the fold, the field's own name,
  // which the wallet shows, follows in small type.
  const lab = (words, field) => h("span", words, field ? h("code.fld", field) : null);
  // Each share as the wallet shows it, with its part in percent
  // (B30: "share 1" shown raw: "10,000 of what?", and
  // nobody saw why it wasn't 100%). Every authorization this page drafts is
  // out of 10,000; an older one, signed another way, in its own numbers.
  const sum = (all) => all.reduce((a, x) => a + Number(x.share), 0);
  const shareText = (p, i, all) => tr`Share · ${fmt(Number(p.share))} (${pctText(apportion(all.map((x) => Number(x.share)), SHARE_TOTAL)[i])})`;
  const k = (p, i, all) => h("div.wf", lab(all.length === 1 ? tr`Key ending ${keyCode(p.pubkey)}` : tr`Key ${i + 1}, ending ${keyCode(p.pubkey)}`), h("div.mono", `0x${hex(p.pubkey).slice(0, 6)}…${hex(p.pubkey).slice(-12, -8)}`, h("span.hl", keyCode(p.pubkey)),
    h("em", shareText(p, i, all))));
  // Back to the split, which the Keys page keeps (the flow's own split
  // has its link beside the button).
  const adjust = keys && keys.length > 1 && plan.variant === "edit" && !plan.leaving && G.phase !== "signing" && G.phase !== "done"
    ? h("p.cap.mt8", h("a", { href: "/keys", "data-nav": "" }, tr("Adjust shares"))) : null;
  const placeholder = (x) => h("div.ph", x);
  const purpose = h("div.wf", lab(tr("What it allows")), h("div", PURPOSE));
  // An empty list under the purpose sentence (to stop,
  // signing "these keys may sign" read as the opposite of the wish).
  const none = h("div.wf", lab(tr("Keys")), h("div", tr("None"), h("em", tr`${W} starts every authorization with “These keys may sign…”. Here no key follows, so none may.`)));
  // A picture of the request, said so above it (B34: "it is not
  // clear that to the right is like a sample image").
  return h("details.why.prevwrap", { "data-key": "preview" }, h("summary", tr("The whole request")), h("div.wwin.preview.mt8", { "aria-label": tr`Preview of the request ${name} will show` },
    h("div.wbar", onPhone(G) ? h("span.wl.none", icon("phone", "")) : G.wallet ? walletIcon(G.wallet) : h("span.wl.none", icon("wallet", "")), tr`${W} · Signature request`, h("span.tag.push", tr("Preview"))),
    h("div.wbody",
      // From the phone, the request comes from 6529.io's signing page.
      onPhone(G) ? h("div.wf", lab(tr("Request from")), h("div", "6529.io", h("em", tr("the page your phone opens")))) : h("div.wf", lab(tr("Request from")), h("div", location.host, h("em", machine(S).this))),
      purpose,
      keys ? (keys.length ? keys.map(k) : none) : h("div.wf", lab(tr("Key")), placeholder(tr`${machine(S).this}'s key, once you connect`)),
      adjust,
      h("details.why.wfold", { "data-key": "prevfold" }, h("summary", tr`Everything ${name} shows`),
        h("p.cap.mt8", tr`${W} also shows a technical name in grey beside each line. You don't need to check them.${keys && keys.length ? tr` ${W} counts shares out of ${fmt(sum(keys))}.` : ""}`),
        h("div.wf", lab(tr("Message")), h("div", tr`${DOMAIN_NAME} · version ${DOMAIN_VERSION}`)),
        // The domain's salt, which the wallet shows beside the name: it
        // names the validator network, so the grant counts nowhere else
        // (docs/install/grant.md).
        h("div.wf", lab(tr("Network"), "salt"), salt ? h("div.mono", `${salt.slice(0, 10)}…${salt.slice(-8)}`, h("em", isTest(S) ? tr("this test network only") : tr("the 6529 validator network"))) : placeholder("set when you connect")),
        h("div.wf", lab(tr("Wallet"), "account"), G.account || plan.account ? h("div.mono", G.account || plan.account) : placeholder("the wallet you connect")),
        // The day it is valid from by name, in a sentence. The block the wallet also shows, said as nothing to
        // check. The node drafts with the newest final
        // block (api.rs).
        h("div.wf", lab(n ? `Authorization #${n}` : tr("Authorization"), "authVersion"), n ? h("div", n > 1 ? `Replaces #${n - 1}, valid from ${countsWords(S)}.` : tr`Your first authorization, valid from ${countsWords(S)}.`,
          m.refBlockNumber != null ? h("em", tr`${W} also shows an Ethereum block number, ${fmt(Number(m.refBlockNumber))}.`) : null) : placeholder("set when you connect")))),
    h("p.wnote", tr`You press Sign in ${name} itself.`)));
}

// The purpose sentence as the wallet shows it, in a plain labelled box: no
// quote mark ("odd open \""). The sentence itself is the grant's
// purpose field (P53 §5.2), never reworded. Its two hard phrases
// (which keys, and "TDH roots") glossed behind a How? (lean,
// docs/ui-words.md: the gloss sat open on every view,
// and Keys' review repeated it). short: the box on a view whose button
// must stay on the first screen (S6).
// w: {name, this}: the wallet's name and this machine's, for the gloss of
// "these keys" (three readers read "these keys" as
// several, with one key under it).
// The How? under the purpose sentence, wherever it shows (here, or in the
// preview on a review).
export const purposeHow = (plan, w = { name: "your wallet", this: "this computer" }) => {
  const n = plan && plan.keys ? plan.keys.length + (plan.keep_current ? 1 : 0) : 1;
  const these = !n ? `“These keys” are the keys listed under it in ${w.name}. Here there are none, so no key may sign for your identity.`
    : n > 1 || (plan && plan.keep_current) ? `“These keys” are the keys listed under it in ${w.name}, here your computers' keys.` : `“These keys” are the keys listed under it in ${w.name}, here only ${w.this}'s.`;
  return howBox(tr`${these} “TDH roots” are the daily results, each packed into one short code. “This account” is your identity, or this wallet alone if it's in no identity.${n ? " Signing allows nothing beyond the sentence." : ""}`, "keys", "authorize", tr("What it means"));
};
// Its two folds on one line under it (14 Nov: no fold alone on a
// line below the card).
// extra: the picture of the request, the third fold of the card it is
// about (14 Nov: alone under the side card it read as a row's link).
export const promise = (short, plan, w = { name: "your wallet", this: "this computer" }, extra = null) => h(short ? "div.promise.short" : "div.promise", h("span.label.mb8", tr("Your wallet will show this sentence")), h("q", PURPOSE), h("div.howrow", purposeHow(plan, w), publicHow(), extra));
// Who can see the authorization ("how is it public?"), behind a
// How? beside the button (all five read "strangers can
// tie my wallet to this" on the open screen before the button, with
// nothing to do about it): as public as the wallet already is, what it
// shows and what it never does.
const publicHow = () => howBox(tr("The authorization is public, like everything your wallet does on Ethereum. It shows this wallet and its keys, never where you are, and it can't move anything."), "keys", "authorize", tr("Who sees it"));
// "9f3a2c71 at 60% and 4c1b77e0 at 40%": the keys and their parts, as
// signed, in a sentence (no colon list).
function splitWords(G) {
  const ks = (G.draft && G.draft.typed && G.draft.typed.message.keys) || [];
  const parts = apportion(ks.map((k) => Number(k.share)), SHARE_TOTAL);
  const each = ks.map((k, i) => `${keyCode(k.pubkey)} at ${pctText(parts[i])}`);
  return each.length > 1 ? tr`${each.slice(0, -1).join(", ")} and ${each[each.length - 1]}` : each.join("");
}
// The keys the signed authorization lists.
const nKeys = (G) => (G.draft && G.draft.typed && Array.isArray(G.draft.typed.message.keys) ? G.draft.typed.message.keys.length : 1);

// A setup on a computer whose account already has keys: keep them and add
// this one (the default), or replace them.
function keepChoice(S, A, G, variant) {
  if (variant !== "setup" || !G.others || G.phase === "signing") return null;
  const v = (G.acct && G.acct.latest_grant) || {};
  // Keeping them goes to the shares (toSplit); keeping only this key drafts
  // again. The choice's words match the split step's, and the key step's
  // "Choose “Keep only this computer's key”".
  const radio = (on, title, sub) => h("button", { class: `radio${!!G.keep === on ? " on" : ""}`, type: "button", role: "radio", "aria-checked": !!G.keep === on ? "true" : "false",
    onclick: async () => { if (!!G.keep === on) return; if (on) return toSplit(S, A, planOf(S)); G.keep = false; G.phase = "checking"; A.rerender(); await draft(S, A); } }, h("span.rd"), h("div", h("b", title), h("span", sub)));
  const where = G.others === 1 ? "another computer" : "other computers";
  return h("div.card.tight.mb16", h("b", `This identity already authorizes ${plural(G.others, "key")} on ${where}, in authorization #${v.auth_version || ""}. Signing here makes a new authorization that takes its place from the next day.`),
    h("div.radios.full.mt12", { role: "radiogroup", "aria-label": tr("Keep the other keys?") },
      radio(true, tr`Keep ${G.others === 1 ? "it" : "them"}, and add this computer`, tr("Each computer signs its own share of your identity. You choose the shares next.")),
      radio(false, tr("Keep only this computer's key"), tr`${G.others === 1 ? "That computer stops" : "Those computers stop"} signing for this identity from the day this one counts. Past signatures stay in the record.`)));
}

function checkCard(S, G, pubkeys, variant) {
  const name = walletName(G);
  if (variant === "revoke") {
    // An account with no valid key leaves the day's list the day its
    // revocation counts (P53 §6.2): it stops counting toward agreement,
    // and nothing on 6529.io changes (a misread: "leaves
    // the list of accounts whose TDH counts" read as TDH lost on 6529.io).
    // "Your TDH on 6529.io never changes" read as TDH
    // that stops growing; what stopping leaves alone, said as such.
    return h("div.card.tight.bad-card.mb16", h("b", tr("From the next day, no key signs for your identity, so it stops counting toward each day's agreement.")),
      howBox(tr("Signatures already made stay in the record. Stopping doesn't touch your TDH, NFTs, funds or wallets, or anything on Ethereum."), "keys", "lost", tr("What stays")));
  }
  // Two checks, numbered ("One thing to check"
  // over two), each on its own line with what it checks (the key's chip floated at the title's edge, away from item 1).
  // Who asked, by what the address starts with and what that means
  // ("a number after a colon" was a thing to misread).
  const host = location.hostname || String(location.host || "").replace(/:\d+$/, "");
  const local = /^(127\.0\.0\.1|localhost|\[::1\])$/.test(host);
  return h("div.card.tight.you.mb16.check1",
    h("b", tr`Two things to check in ${name}`),
    h("div.spread.wrapgap.mt8", h("p.small.dim", `1. ${pubkeys.length > 1 ? tr("In this order, the keys end in") : tr("The key ends in")}`),
      h("div.stack", pubkeys.map((p) => keycode(p)))),
    h("p.cap.mt8", tr`2. At the top, ${name} shows who asked. It should start with `, h("b", host), `, ${local ? tr("this computer") : `${machine(S).this}'s own page`}. If not, press Reject.`));
}

// The first day this machine can have the history, when that is a later
// day: other validators send it once day one's result is final, at 19:30
// UTC on day one (readiness "found"), and the node knows a wallet's TDH
// once it has rebuilt that day (AccountView, the NOT_GRANTED alert). Null
// once it can come today (a day, said only where it is
// true).
function historyFrom(S) {
  const st = S.status;
  if (!st || st.data.history !== "NONE") return null;
  const net = netFacts(S);
  return net.firstFinal == null && net.day1 != null && net.day1 > st.today ? net.day1 : null;
}

// foot: the picture of the request, inside the card (14 Nov: a fold
// alone under the card).
function accountCard(S, G, foot = null) {
  const a = G.acct;
  const O = machine(S);
  const st = S.status;
  // While the wallet answers: the card's place is kept, so the column
  // doesn't jump when it arrives.
  // No card before a wallet is chosen: the wallets' own card is where it
  // is chosen (14 Nov: "Your wallet · Not connected yet" beside
  // the "Your wallet" card with the buttons).
  if (G.phase === "connect" && !G.wallet && !G.account && !onPhone(G)) return null;
  if (G.phase === "checking" || !G.account) {
    return h("div.card.tight.mb16.skeleton", { "aria-busy": "true" }, h("span.label.mb6", onPhone(G) ? tr("Wallet on your phone") : G.wallet ? tr`Connecting · ${walletName(G)}` : tr("Your wallet")),
      h("b.big16.dim", onPhone(G) ? tr("Looking up this wallet…") : G.wallet ? tr("Asking the wallet for its address…") : tr("Not connected yet")), foot);
  }
  const v = G.verdict || accountVerdict(S, a);
  const inAccount = v === "ok";
  return h("div.card.tight.mb16",
    // The address and its tick on one baseline.
    h("div.spread.acctrow", h("div", h("span.label.mb6", onPhone(G) ? tr("Wallet on your phone") : walletName(G)), h("b.mono.big16", short(G.account))), inAccount ? h("span.mark.ok", icon("check"), tr("in your identity")) : null),
    h("hr.rule.thin"),
    // Never "Your account: 1 wallet" for an address in no account.
    // The account and its keys first, TDH as the check it is
    // (C4: the first number at the moment of joining was wealth).
    inAccount && a ? h("dl.kv",
      h("dt", tr("Your identity")), h("dd", plural(a.wallets.length, "wallet")),
      h("dt", tr("Keys authorized")), h("dd", a.latest_grant ? String(a.latest_grant.keys.length) : tr("none")),
      // The day with the number (a bare date read as a
      // mistake).
      a.tdh != null ? [h("dt", "TDH"), h("dd", a.tdh_day ? `${fmt(a.tdh)}, as of ${dayDate(a.tdh_day)}` : fmt(a.tdh))] : null) : null,
    // Which wallet's validator takes the place, without signing rules and
    // with them (chain.js VALIDATOR_COVER, as in How keys work, from rule
    // version 12; validatorCover), and the way.
    inAccount ? h("p.cap.m0.mt8.coverline", coverWith(h, validatorCover(S.chain))) : null,
    // Release night: no history here yet, so no TDH to check against. Said
    // in the card, neutral, with what is at stake (a rose
    // warning above the button on every home holder's path).
    // What happens if it's the wrong wallet, said calmly.
    // The sentences of B31 and B28 stay word for word. That it can't
    // see the account's other wallets is said here, once (said again under the button), and what to do when unsure
    // (readers feared signing with the wrong wallet
    // unseen). Any later grant from a wallet of the account replaces it.
    // The box ran to eight sentences on every wallet
    // state; B31's two sentences and "You can still sign now" stay, the rest
    // folds under the question it answers. Today and Keys say when a grant
    // doesn't count (KeyView NOT_COUNTED, views.js NO_TDH_WORDS), so the
    // fold says where the holder will hear of it.
    // Four readers hesitated to sign what the program
    // couldn't check, and feared finding out days later. That every new
    // validator is in this state, which wallet (B28's sentence),
    // and where they will hear if it was the wrong one, all in view: the
    // Today page (views.js NO_TDH_WORDS: "Sign again with another wallet of
    // your account"), as soon as the node has the history.
    // "it can't check, so sign anyway" read backwards to
    // all five. B31's two sentences stay, then where the holder
    // hears if it was the wrong wallet, and when (views.js NO_TDH_WORDS on
    // Today, once the node has the history: firstSignDay's day at the
    // earliest). Which wallet is B28's sentence above, where
    // the wallets are chosen.
    // B31's two sentences in the open, the third behind its How? (lean,
    // docs/ui-words.md: the first screen held 356 words).
    // Its How? at the end of the sentence (14 Nov).
    v === "unknown" ? h("div.unchecked", icon("info", "g dim"), h("div", h("p.small", h("b", tr("Can't check this wallet yet. ")), tr("This validator looks up your identity's TDH once it has downloaded Ethereum's history."),
      howBox(tr`If the wallet you sign with holds no TDH, Today says so once ${O.this} has the history${historyFrom(S) ? `, on ${dayDate(historyFrom(S))} or later` : ""}, and you sign again with another.`, "keys", "authorize"))))
      // The node's own TDH only, in the TDH row: before the history it
      // sends none (node api.rs account view: a sentence
      // about 6529.io's file that no rc.5 holder sees).
      : null,
    foot);
}

// What was signed: authorization #n, its keys, the day it counts from.
function receiptCard(S, G) {
  const t = G.draft && G.draft.typed;
  const m = (t && t.message) || {};
  const keys = Array.isArray(m.keys) ? m.keys : [];
  const r = G.reply || {};
  const peers = S.status && S.status.net ? S.status.net.peers : 0;
  return h("div.card.receiptcard", h("div.spread", h("span.label.m0", tr("Signed")), h("span.mark.ok", icon("check"), peers ? tr`Received by ${plural(peers, "validator")}` : tr("Received by this validator"))),
    // Facts read down a column, as the Update page's (docs/ui-words.md:
    // rows of data, counted apart; rc.10).
    h("dl.kv.mt12", { "data-words": "data" },
      h("dt", tr("Authorization")), h("dd", `#${m.authVersion != null ? Number(m.authVersion) : ""}`),
      h("dt", tr("Wallet")), h("dd.mono", short(G.account)),
      h("dt", keys.length === 1 ? tr("Key") : tr("Keys")), h("dd", keys.length ? keys.map((k) => keyCode(k.pubkey)).join(", ") : tr("none")),
      // "Valid from", the authorization's own word for its day.
      h("dt", tr("Valid from")), h("dd", r.effective_from_day ? fromSentence(S, r.effective_from_day) : tr("the next day"))));
}

// ---------------------------------------------------------------- the app's window and the browser
// The 6529 Validator app's window has no wallet: it is a web view without
// browser extensions (crates/app). The node says which sessions the app's
// window opened (its login header; GET /api/v1/session `app`), so the page
// never guesses from the user agent. There the wallet signs in the default
// browser, and the window follows the node (setup.js signedElsewhere)
// until the authorization arrives (rc.5: "No wallet found in this
// browser ... it is going to confuse everyone").
export const inApp = (S) => !!(S.session && S.session.app);
// What the offline flow says of grant.json once saved: in an app that
// says how its saves end (rc.10), Saving until it does, then the name it
// got; else Saved as the save starts, where in the app's window.
export function grantSavedWords(S, X) {
  if (X.saved === false) return saveWords("saving", "grant.json");
  if (typeof X.saved === "string") return saveWords("saved", X.saved);
  return inApp(S) ? saveWords("saved", "grant.json") : "Saved as grant.json.";
}
// The page a link for this flow opens in a browser: the step itself during
// setup; on Keys, the page where the change is chosen, since the choice
// lives in this window.
export function entryPath(variant, plan) {
  // Uninstall's own step, where what it stops is chosen (rc.20).
  if (plan && plan.uninstall) return "/leave/uninstall";
  return { setup: "/setup/authorize", add: "/keys/add", replace: "/keys/replace", revoke: "/keys/stop", move: "/keys/move", another: "/keys/add-account" }[variant] || "/keys";
}
// The page may make one-time links: a signed-in page of a running node.
const mayLink = (S) => !!(S.session && S.session.admin && S.session.mode === "node");
// One one-time link, made ahead, so a press opens or copies it at once:
// the app's window hands a link to the default browser only while the
// press is fresh (a target="_blank" link, wry's new-window handler), and
// macOS lets a page copy only then. A link works once, so each use makes
// the next one. It is a link for this computer, usable for 5 minutes
// (routes.rs `local`, auth.rs LOCAL_LOGIN_TTL; B131), so one older than a
// minute is made again; Settings' too, since 0.30 (a phone has its own,
// deviceLinks).
const linkAge = () => 60;
// This computer's link's body: the step it opens, if any, and `local`.
const localBody = (next) => (next ? { next, local: true } : { local: true });
export function sessionLink(S, A, next) {
  const L = S.signLink;
  const fresh = !!(L && L.next === next && L.url && Date.now() / 1000 - L.at < linkAge(next));
  if (fresh) return L.url;
  if (!mayLink(S) || (L && L.next === next && (L.busy || (L.failed && Date.now() / 1000 - L.at < 30)))) return null;
  S.signLink = { next, url: (L && L.next === next && L.url) || null, at: Date.now() / 1000, busy: true };
  postJson("/api/v1/session/login-url", localBody(next)).then((r) => {
    S.signLink = { next, url: r && r.url ? r.url : null, at: Date.now() / 1000, busy: false };
    A.rerender();
  }, () => { S.signLink = { next, url: null, at: Date.now() / 1000, busy: false, failed: true }; });
  return null;
}
// After a link is used, the next press gets a new one.
function usedLink(S, A, next) {
  S.signLink = null;
  window.setTimeout(() => { sessionLink(S, A, next); }, 0);
}
// "Sign in your browser": the one button of the app's wallet step. The link
// opens the step in the default browser, signed in.
function browserButton(S, A, G, next) {
  const url = sessionLink(S, A, next);
  return h("a", { class: "btn btn-primary", id: "signbrowser", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer", "aria-disabled": url ? null : "true",
    onclick: (e) => {
      if (!url) { e.preventDefault(); A.flash(mayLink(S) ? tr("The link is on its way. Press again in a moment.") : tr("Open this page from 6529 Validator to sign in your browser."), !mayLink(S)); return; }
      // After the press: a link drawn away during its own click opens
      // nothing (a link must be in the page to be followed).
      G.opened = true;
      window.setTimeout(() => { usedLink(S, A, next); A.rerender(); }, 0);
    } }, icon("globe", ""), h("span", tr("Sign in your browser")));
}

// A one-time link for another browser on this computer, made by the page
// itself ("run validator open --print in a terminal").
// It works only from this computer, for 5 minutes (B131); made on the
// press, or in the app's window just before it (sessionLink), so the copy
// happens while the press is fresh. With `next`, it opens that step, signed
// in; without (Settings), the page. A phone has its own (deviceLinks).
export function linkButton(S, A, primary, next, label = "Copy a one-time link") {
  if (!mayLink(S)) return h("span", " ", ...parts`Run ${h("span.mono", "validator open --print")} on the validator for one.`);
  const done = (ok) => A.flash(ok ? (next ? tr("Copied. Paste it into the address bar of the browser that has your wallet. It works once, on this computer, within 5 minutes.") : tr("Copied. Paste it into the address bar of another browser on this computer. It works once, within 5 minutes.")) : tr`Couldn't copy here. Run ${"validator open --print"} on the validator for a link.`, !ok);
  const ready = inApp(S) ? sessionLink(S, A, next) : null;
  return h("span.linkrow", btn(label, { cls: primary ? "btn-sm btn-primary" : "btn-sm btn-ghost", icon: "copy", on: async () => {
    if (ready) { const ok = await copyText(ready); usedLink(S, A, next); return done(ok); }
    try {
      const r = await postJson("/api/v1/session/login-url", localBody(next));
      done(r && r.url ? await copyText(r.url) : false);
    } catch (_) { A.flash(tr`Couldn't make a link here. Run ${"validator open --print"} on the validator for one.`, true); }
  } }));
}

// A sign-in link to this step for the browser that has the wallet (B131:
// the app opens the default browser, and a tester's wallet was in another
// one). Copying the page's address would not do: the address bar holds no
// token after the sign-in, so another browser opens a page that can only
// show things (routes.rs: a session per browser, from its own link).
// lead: a question on the same line as the button (14 Nov: alone on
// its line it read as a fragment).
// 0.30: two links, each named for where it opens (deviceLinks); the
// caption sits right under the buttons (14 Nov: wrapped, it hung
// 30px below them), and says the time limit once for both.
export function signInRow(S, A, next, primary, lead = null) {
  if (!mayLink(S)) return h("p.small.mt8", lead ? [h("span.cap", lead), " "] : null, linkButton(S, A, primary, next));
  return h("div", h(`div.row.wrapgap.mt8.signrow${lead ? ".leadrow" : ""}`, lead ? h("span.cap.lead", lead) : null, ...twoButtons(S, A, next, primary)),
    h("p.cap.mt4", tr("Each link is private and works once, within 5 minutes.")), otherDevicePanel(S, A, next, true));
}

// The page's two one-time links (0.30), each named for where it opens.
// "Link for this computer": another browser here, the only place it
// opens, for 5 minutes (linkButton); shown only on a page this computer
// opened, since on a phone 127.0.0.1 is the phone. "Link for another
// device": a phone or a laptop on the home network, at the address
// Settings › Access shows, once, for 5 minutes (routes.rs `device`,
// auth.rs mint_network), as a QR code to scan and as the link itself
// (testers copied this computer's link to a phone, which can't open it).
// With Access off another device's makes no link and says how to turn
// Access on. `next`: the step both open; none, the page. `o.otherOnly`:
// another device's alone (Settings › Access, which is about them);
// `o.said`: the page already gave the time limit.
export function deviceLinks(S, A, next, primary = false, o = {}) {
  if (!mayLink(S)) return linkButton(S, A, primary, next);
  const buttons = o.otherOnly ? [otherButton(S, A, next)] : twoButtons(S, A, next, primary);
  return h("div.devlinks", h("div.row.wrapgap.signrow", ...buttons), otherDevicePanel(S, A, next, !!o.said));
}
// Whether this page was opened on this computer, as the node checks a link
// for this computer (GET /api/v1/session `here`: loopback, or the address
// it is bound to); from a node before the field, by the page's own address.
export const pageHere = (S) => {
  if (S && S.session && typeof S.session.here === "boolean") return S.session.here;
  const host = (typeof location !== "undefined" && (location.hostname || String(location.host || "").replace(/:\d+$/, ""))) || "";
  return /^(127(\.\d{1,3}){3}|localhost|\[::1\]|::1)$/i.test(host);
};
// Each in a .linkrow, so the two sit on one line; this computer's only
// where the page is on this computer.
const otherButton = (S, A, next) => h("span.linkrow", btn(tr("Link for another device"), { cls: "btn-sm btn-ghost", icon: "globe", on: () => otherDevice(S, A, next) }));
const twoButtons = (S, A, next, primary) => [pageHere(S) ? linkButton(S, A, primary, next, "Link for this computer") : null, otherButton(S, A, next)];
// How long another device's link works (auth.rs NETWORK_LOGIN_TTL): past
// it, the page shows it no more.
const OTHER_LINK_MS = 5 * 60 * 1000;
// A link as the node makes one: an address, then the sign-in; never on
// loopback, which on another device is that device.
const LINK_RE = /^http:\/\/[^/\s]+\/login\?token=[A-Za-z0-9_-]+(&next=\/[^\s]*)?$/;
const LOOPBACK_RE = /^http:\/\/(127(\.\d{1,3}){3}|localhost|\[::1\])(:\d+)?\//i;
const otherLink = (u) => typeof u === "string" && LINK_RE.test(u) && !LOOPBACK_RE.test(u);
// Another device's link, made on the press. With Access off (GET
// /api/v1/session `lan`) none is asked for; the node's own words when it
// has none to give (409: Access off, or no home-network address).
async function otherDevice(S, A, next) {
  const D = (S.devLink = { next, at: Date.now(), busy: false, url: null, err: null, off: false });
  if (!(S.session && S.session.lan)) { D.off = true; return A.rerender(); }
  D.busy = true;
  A.rerender();
  try {
    const r = await postJson("/api/v1/session/login-url", next ? { device: "other", next } : { device: "other" });
    if (S.devLink !== D) return;
    D.url = r && otherLink(r.url) ? r.url : null;
    if (!D.url) D.err = "The validator sent back something that isn't a link. Try again.";
  } catch (e) {
    if (S.devLink !== D) return;
    D.err = e && e.status === 409 && e.message ? e.message : "Couldn't make a link here. Try again.";
  }
  D.busy = false;
  A.rerender();
}
// What "Link for another device" shows: the QR code of the link alone, the
// link to read or copy, and its limits; with Access off, how to turn it
// on. `said`: the caption above already gave the time limit.
export function otherDevicePanel(S, A, next, said = false) {
  const D = S.devLink;
  if (!D || D.next !== next || Date.now() - D.at > OTHER_LINK_MS || (D.url && !otherLink(D.url))) return null;
  if (D.off) return h("p.small.mt8.devoff", tr("Another device opens this page only with Access on. "), h("a", { href: "/settings/access", "data-nav": "" }, tr("Turn it on in Settings")), ".");
  if (D.busy) return h("p.small.mt8", { role: "status" }, tr("Making the link…"));
  if (D.err) return h("p.small.bad.mt8", { role: "alert" }, D.err);
  const qr = qrCode(D.url, 4, "the one-time link for another device");
  const copy = async () => { const ok = await copyText(D.url); A.flash(ok ? tr("Copied. Open it on the other device.") : tr("Couldn't copy here. Select the link and copy it."), !ok); };
  // One column, the code first: it sits in a side card on a wide window
  // too, where the phone's grid of two had no room.
  return h("div.card.tight.mt12.devpanel", qr ? h("div.phoneqr", qr) : null,
    h(`p.small${qr ? ".mt12" : ""}`, qr ? tr("Scan it with your phone's camera, or open the link on the other device.") : tr("Open the link on the other device.")),
    h("input.input.linkin.mt8", { type: "text", readonly: "", value: D.url, "aria-label": tr("The one-time link for another device"), onfocus: (e) => e.currentTarget.select() }),
    h("div.btns.mt8", btn(tr("Copy the link"), { cls: "btn-sm btn-ghost", icon: "copy", on: copy })),
    h("p.cap.mt8", said ? tr("Open it on a device on the same home network.") : tr("It works once, within 5 minutes, on a device on the same home network.")));
}

// Every other way to sign, at once, one line each (rc.5: "show all
// options at the same time"): another browser on this computer, a hardware
// wallet, another device or a signing tool, and the terminal, folded.
function waysCard(S, A, G, plan, o) {
  const app = inApp(S);
  const digest = G.draft && G.draft.digest;
  return h("div.card.tight.mb16.wayscard", h("span.label", tr("Other ways to sign")), h("ul.list.ways4",
    // One line each, the rest behind a How? (lean, docs/ui-words.md).
    // With no wallet here, the link is the page's own card (o.noBrowser).
    o.noBrowser ? null : h("li", icon("globe"), h("span", h("b", tr("Another browser.")), tr(" Open this step there with a one-time link."), deviceLinks(S, A, o.next))),
    h("li", icon("key"), h("span", h("b", tr("A hardware wallet.")), app ? tr(" Through MetaMask or Rabby in your browser.") : tr(" Through MetaMask or Rabby."),
      howBox(digest ? tr`Most hardware wallets show the words. If yours shows only a long code, check that it starts ${digest.slice(0, 10)} and ends ${digest.slice(-8)}, then sign.` : tr("Most hardware wallets show the words. If yours shows only a long code, check it against the code the page shows after you connect."), "keys", "authorize"))),
    // Named for what it is, and opened by who it is for (three readers stopped at "Type your wallet's address" without
    // one).
    h("li", icon("computer"), h("details.ways.grow", { "data-key": "elsewhere", open: G.x && G.x.typed ? true : null }, h("summary", h("b", tr("Sign somewhere else and paste the signature"))), h("div.mt12", elsewhere(S, A, G, plan)))),
    h("li", icon("terminal"), h("details.ways.grow", { "data-key": "terminal" }, h("summary", h("b", tr("A terminal"))), h("div.mt8", o.terminal(),
      o.cmds.known || !(S.session && S.session.mode === "sign_page") ? null : h("p.cap.mt8", "Put your wallet's full address where it says 0xYOUR_WALLET.")))),
    o.other ? h("li", icon("key"), o.other) : null));
}

// The message to sign elsewhere, and the signature back, on this page: the
// wallet's address, Save the message (grant.json), paste the signature
// (a command with 0xYOUR_WALLET in it).
function elsewhere(S, A, G, plan) {
  const X = G.x || (G.x = { account: G.account || plan.account || "", sig: "", err: null, typed: null });
  const addr = h("input.input", { type: "text", spellcheck: "false", id: "offaddr", placeholder: tr("0x… your wallet's address"), value: X.account, "aria-label": tr("Your wallet's address") });
  addr.addEventListener("input", () => { X.account = addr.value.trim(); });
  const save = async () => {
    // This press: an answer for an earlier one changes nothing (its draft
    // or the app's word on its save can come after this press).
    const mine = X.press = (X.press || 0) + 1;
    // A new press replaces the message and its save: an earlier save's
    // answer is dropped (below), so its "Saving…" mustn't stay.
    X.err = null;
    X.typed = null;
    X.saved = null;
    if (!ADDRESS.test(X.account)) { X.err = "A wallet address is 0x followed by 40 characters."; return A.rerender(); }
    // Waiting, said as on the wallet's way (B132, B135).
    const why = draftWait(S);
    if (why) { X.err = WAIT_WORDS[why]; return A.rerender(); }
    // The account's keys stay here too, also those this page hasn't seen.
    const keep = !!plan.keep_current || keepUnseen(S, plan);
    try {
      const r = await sendChecked({ command: "draft_grant", account: X.account.toLowerCase(), auth_version: null, keys: plan.keys, keep_current: keep || undefined });
      // Nothing saved for a flow the holder left meanwhile, or for a press
      // a later one replaced.
      if (!live(S, G, null, "the signing tool's draft") || X.press !== mine) return;
      let typed = null;
      try { typed = JSON.parse(r.typed_data); } catch (_) { /* checked below */ }
      // The same check as the wallet's way (draft), so no message is saved
      // that stops a key this page didn't show (rc.20).
      if (staleDraft(plan, typed)) { X.err = STALE_DRAFT; return A.rerender(); }
      const problems = checkTypedData(typed, { account: X.account.toLowerCase(), codes: planCodes(S, plan), pubkeys: planPubkeys(S, plan), exact: !keep, network: S.status ? S.status.network.kind : S.session.network });
      if (problems.length) { X.err = "This request doesn't look like a 6529 Validator authorization, so it wasn't saved."; return A.rerender(); }
      X.typed = typed;
      X.digest = r.digest;
      // This draft is in force: an earlier press's error is gone with it.
      X.err = null;
      const url = URL.createObjectURL(new Blob([r.typed_data], { type: "application/json" }));
      const a = h("a", { href: url, download: "grant.json" });
      document.body.appendChild(a);
      a.click();
      a.remove();
      // An app that says how its saves end (rc.10, lib.js appSaysSaves):
      // Saving until it does, then the name it got, or not saved and what
      // to do, with Save the message to press again.
      if (appSaysSaves(S)) {
        X.saved = false;
        whenAppSaved((ok, name) => {
          URL.revokeObjectURL(url);
          // Only the save in force: a later Save, or a flow the holder
          // left, keeps its own state (an answer for this save can come
          // long after, from a Mac's Downloads prompt).
          if (X.press !== mine || !live(S, G, null, "the signing tool's save")) return;
          if (ok) { X.saved = name || "grant.json"; X.err = null; }
          else { X.typed = null; X.saved = null; X.err = saveWords("failed", name || "grant.json", machine(S).os); }
          A.rerender();
        }, url);
      } else {
        X.saved = null;
        window.setTimeout(() => URL.revokeObjectURL(url), 10000);
      }
    } catch (e) {
      // A later press's draft is the one in force (review, slice 2c).
      if (X.press !== mine) return;
      X.err = WAIT_ETH.test(e.message || "") ? WAIT_WORDS.eth : WAIT_GRANTS.test(e.message || "") ? WAIT_WORDS.grants : e.message;
    }
    A.rerender();
  };
  const sigIn = h("input.input", { type: "text", spellcheck: "false", id: "offsig", placeholder: tr("0x… the signature (130 characters after 0x)"), value: X.sig, "aria-label": tr("The signature") });
  sigIn.addEventListener("input", () => { X.sig = sigIn.value.trim(); });
  const submit = async () => {
    X.err = null;
    if (!X.typed) { X.err = "Save the message first. Your wallet signs that message."; return A.rerender(); }
    if (!/^0x[0-9a-fA-F]{130}$/.test(X.sig)) { X.err = "A signature is 0x and 130 characters."; return A.rerender(); }
    try {
      const version = Number(X.typed.message.authVersion);
      G.account = X.account.toLowerCase();
      G.draft = { typed: X.typed, text: JSON.stringify(X.typed), digest: X.digest, problems: [] };
      const reply = await sendChecked({ command: "submit_grant", account: G.account, auth_version: version, signature: X.sig }, { checking: () => { X.note = CHECKING; A.rerender(); } });
      X.note = null;
      if (!live(S, G, null, "the validator's answer")) return;
      G.reply = reply;
      G.phase = "done";
      S.lastGrant = { ...G.reply, account: G.account, version, keys: X.typed.message.keys, at: S.now(), peers: S.status ? S.status.net.peers : null };
      A.granted(S.lastGrant);
    } catch (e) { X.note = null; X.err = e.message; A.rerender(); }
  };
  // Three steps, the signing in the tool among them (
  // readers couldn't follow from saving to pasting), opened by who it is
  // for (four readers couldn't picture signing a file).
  return h("div.card.tight.mb16.offline",
    h("p.small.mb12", tr("Skip this unless you already use a signing tool.")),
    h("label.field", { for: "offaddr" }, h("span", tr`1. Type your wallet's address and press Save the message. That saves ${"grant.json"}.`), addr),
    h("div.btns.eq2.mt8", btn(tr("Save the message"), { cls: "btn-sm btn-ghost", icon: "down", on: save })),
    // The app saves it to the Downloads folder itself (crates/app), with no
    // browser bar to show where.
    X.typed ? h("p.cap.mt8", grantSavedWords(S, X), X.digest ? [tr(" If your tool shows only a code for the message, check that it starts "), h("span.mono", X.digest.slice(0, 10)), tr(" and ends "), h("span.mono", X.digest.slice(-8)), "."] : null) : null,
    h("p.small.mt16", tr`2. Sign ${"grant.json"} with your signing tool and your wallet.`),
    h("label.field.mt16", { for: "offsig" }, h("span", tr("3. Paste the signature here and press Send the signature.")), sigIn),
    X.err ? h("p.small.bad.mt8", X.err) : null,
    X.err === STALE_DRAFT ? staleBack(S, A, plan, "btn-sm btn-ghost") : null,
    X.note ? h("p.small.mt8", { role: "status" }, X.note) : null,
    h("div.btns.eq2.mt8", btn(tr("Send the signature"), { cls: "btn-sm btn-ghost", icon: "check", on: submit, disabled: !X.typed })));
}

// ---------------------------------------------------------------- on your phone (rc.10)
// The way testers kept asking for ("a QR code for authorizing"), with no
// server in between (rc.10: "can't we assume someone can transfer
// text from phone to computer"): the wallet's address pasted here, the
// usual checks, then a code the phone scans. 6529.io's page shows the key
// to match and has the wallet sign; the signature comes back by paste.

// This computer's public keys, to mark them in the link.
const ownPubkeys = (S) => [...(((S.status && S.status.keys) || [])), ...(((S.keys && S.keys.keys) || []))].map((k) => k.key.pubkey).filter(Boolean);

// The wallet step's choice of the phone: a tile beside the browser's
// wallets (a button in the app's window and where this browser has none),
// which opens the box for the address under it.
const phoneOpen = (S, A, G) => () => { G.phoneForm = true; A.rerender(); };
function phoneTile(S, A, G) {
  return h("button.wallet.phonewallet", { type: "button", "aria-expanded": G.phoneForm ? "true" : "false", "aria-label": tr("Use the wallet on your phone"), disabled: G.phase === "checking", onclick: phoneOpen(S, A, G) },
    h("span.wl.none", icon("phone", "")), h("span", tr("Your phone")));
}
// The address of the wallet on the phone, and on: the account's address
// already in the box where this page knows it (Keys' changes).
function phoneForm(S, A, G, plan) {
  if (!G.phoneForm) return null;
  const st = S.status;
  // A move goes to another account: nothing in the box (the account this
  // computer signs for now is the one it leaves).
  const known = ["move", "another"].includes(plan.variant) ? "" : plan.account || (st && st.account && st.account.address) || "";
  const X = G.ph || (G.ph = { addr: known, err: null });
  const busy = G.phase === "checking";
  const inp = h("input.input", { type: "text", spellcheck: "false", autocomplete: "off", id: "phoneaddr", placeholder: tr("0x… your wallet's address"), value: X.addr, "aria-label": tr("Your wallet's address"), disabled: busy });
  inp.addEventListener("input", () => { X.addr = inp.value; });
  const go = () => {
    if (flow(S).phase === "checking") return;
    const a = pastedAddress(X.addr);
    if (!a) { X.err = "A wallet address is 0x and 40 more characters. Copy it from your phone's wallet and paste it here."; return A.rerender(); }
    if (plan.variant === "move" && plan.from && sameKey(a, plan.from)) { X.err = `${machine(S).This} already signs for ${short(a)}. Paste a wallet address of the identity it moves to.`; return A.rerender(); }
    X.err = null;
    phoneConnect(S, A, a);
  };
  inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } });
  return h("div.phoneform.mt16",
    h("label.field", { for: "phoneaddr" }, h("span", tr("Your wallet's address, from your phone"))),
    h("div.phonerow", inp, btn(busy ? tr("Looking it up…") : tr("Continue"), { cls: "btn-sm btn-ghost", on: go, disabled: busy })),
    X.err ? h("p.small.bad.mt8", { role: "alert" }, X.err) : null);
}

// The review for a wallet on the phone: the code and the link to the
// draft, the key to match, and the box for the signature, together.
function phoneSign(S, A, G, pubkeys) {
  const mine = ownPubkeys(S);
  const link = G.draft && !G.draft.problems.length ? draftLink(G.draft.typed, mine) : null;
  const own = pubkeys.filter((p) => mine.some((x) => sameKey(x, p)));
  // A code up to four keys, while it fits version 15; past that, the link
  // alone (a four-key draft of a test network, with its salt, doesn't fit).
  const qr = link && pubkeys.length <= QR_MAX_KEYS ? qrCode(link, 4, "the link to sign on your phone") : null;
  const sig = h("textarea.input.sigin", { id: "phonesig", rows: "3", spellcheck: "false", autocomplete: "off", placeholder: tr("0x… the signature from your phone"), "aria-label": tr("The signature from your phone") });
  sig.value = G.psig || "";
  sig.addEventListener("input", () => { G.psig = sig.value; });
  // What to check on the phone before signing: every key it lists, in its
  // order, this computer's marked.
  const mineOf = (p) => own.some((x) => sameKey(x, p));
  const check = !pubkeys.length ? "Sign only if your phone shows an empty list of keys."
    : pubkeys.length === 1 && own.length === 1 ? ["Sign only if your phone shows this computer's key ", keycode(pubkeys[0]), "."]
      : ["Sign only if your phone lists ", pubkeys.map((p, i) => [i ? (i === pubkeys.length - 1 ? " and " : ", ") : null, keycode(p), mineOf(p) ? " (this computer)" : null]), pubkeys.length > 1 ? ", in that order." : "."];
  const copy = async () => {
    const ok = link ? await copyText(link) : false;
    if (!ok) G.showLink = true;
    A.flash(ok ? tr("Copied. Send it to your phone, for example in a message to yourself, and open it there.") : tr("Couldn't copy here. Select the link and copy it."), !ok);
    if (!ok) A.rerender();
  };
  // The link as text to select, where there is no code or Copy failed.
  const linkText = link && (!qr || G.showLink) ? h("input.input.linkin.mt8", { type: "text", readonly: "", value: link, "aria-label": tr("The link to sign on your phone"), onfocus: (e) => e.currentTarget.select() }) : null;
  return h("div.card.tight.mb16.phonesign",
    h("b", { "data-answer": "" }, qr ? tr("Scan with your phone, sign there, then paste the signature here.") : tr("Open the link on your phone, sign there, then paste the signature here.")),
    h("div.phonegrid.mt12",
      qr ? h("div.phoneqr", qr) : null,
      h("div.phonesteps",
        link ? null : h("p.small.bad", tr("No link to show: this request isn't a 6529 Validator authorization.")),
        h("p.small", check),
        link ? h("div.btns.mt8", btn(tr("Copy the link"), { cls: "btn-sm btn-ghost", icon: "copy", on: copy })) : null,
        linkText,
        h("div.mt16", sig),
        G.perr ? h("p.small.bad.mt8", { role: "alert" }, G.perr) : null,
        G.checking ? h("p.small.mt8", { role: "status" }, CHECKING) : null,
        h("div.btns.mt12", { "data-answer": "" }, btn(G.checking ? tr("Checking…") : G.sending ? tr("Sending…") : tr("Send the signature"), { icon: "check", on: () => pasteSigned(S, A), disabled: !link || G.sending, busy: G.sending })))));
}

// The grant flow's body. o: {variant, setup}: returns {main, side, h1, lede}.
// What the account's other computers say of an authorization signed here
// (GRANT_CHANGED), once it lists keys besides this computer's: null with
// none, or for a stop.
// In 13 words: the done screen's first screen keeps within 90 on a phone.
// Stopping only this computer's key leaves every key listed another
// computer's (rc.20), so one is enough to raise it.
export function flagWords(S, variant, n, me, leaving) {
  if (variant === "revoke" || n < (leaving ? 1 : 2)) return null;
  const many = leaving ? n > 1 : n > 2;
  const adds = ["add", "setup", "cli", "move", "replace", "another"].includes(variant) && me && me.key && me.key.pubkey;
  if (adds) return many ? tr`If your other computers' alerts name key ${keyCode(me.key.pubkey)}, press That was me on each.` : tr`If your other computer's alert names key ${keyCode(me.key.pubkey)}, press That was me there.`;
  return many ? tr("Your other computers will show an alert: press That was me on each.") : tr("Your other computer will show an alert: press That was me there.");
}

// What counts as your identity: how many wallets count as one, by the
// chain's most where the node gives it, else with no number.
export const capLine = (cap) => (cap != null ? tr`Up to ${cap} wallets count as one identity.` : tr("All the wallets in an identity count as one."));
export function grantBody(S, A, o = {}) {
  const G = flow(S);
  const plan = planOf(S);
  const variant = plan.variant || o.variant || "setup";
  const name = walletName(G);
  const who = { name, this: machine(S).this };
  const list = foundWallets();
  discover(() => { if (G.phase === "connect") A.rerender(); });
  const pubkeys = G.draft && G.draft.typed && Array.isArray(G.draft.typed.message.keys) ? G.draft.typed.message.keys.map((k) => k.pubkey) : planPubkeys(S, plan);
  const codes = pubkeys.map(keyCode);
  const cmds = grantCommands(S, { account: G.account || plan.account, codes: planCodes(S, plan), revoke: variant === "revoke" });
  let h1 = null, lede = null, main, side;
  // The wallet's button is the primary button on every page, revoke included
  // (README, "Buttons"): the page around it says what stopping does.
  const signBtn = (label) => btn(label || tr`Open ${name} to sign`, { cls: "btn-primary", icon: "wallet", on: () => sign(S, A) });
  // The terminal way, folded under the one button: its
  // commands are in Settings › Advanced, or here on the page that
  // `validator grant sign-page` serves alone.
  const terminal = () => (S.session && S.session.mode === "sign_page")
    ? [cmdline(tr("Save the message:"), cmds.draft), cmdline(tr("Bring back the signature:"), cmds.import)]
    : h("p.small", tr("The terminal commands are in "), h("a", { href: "/settings#advanced", "data-nav": "" }, tr("Settings, under Advanced")), ".");
  // The code check said as for one kind of wallet only (
  // all five tried it, and three asked which of two checks mattered), with
  // the condition first (a Ledger owner couldn't tell
  // whether it applied). On a stop the one check in the wallet is the
  // empty list (no key ending to check).
  const otherWays = (digest) => h("details.ways.mt16", h("summary", tr("Hardware wallet or terminal")),
    h("div.mt8", terminal(),
      // A Ledger owner feared blind-signing: most show
      // the words, and the code is the fallback.
      digest ? h("p.cap.mt12", tr("Most hardware wallets show these words. If yours shows only a long code, check that it starts "), h("span.mono", digest.slice(0, 10)), tr(" and ends "), h("span.mono", digest.slice(-8)), ", then sign.") : null));
  const na = S.network && S.network.next_accounts;
  // The count only from a node with weights, which resolves wallets to
  // accounts ("the 3 accounts" while 5 had).
  const joins = variant === "setup" && na > 1 && hasWeights(S) ? h("p.cap.mt12", tr`With this signature your identity joins the ${plural(na, "identity", "identities")} that have authorized keys so far.`) : null;
  switch (G.phase) {
    case "connect": case "checking": {
      // Lean (docs/ui-words.md, setup budget 70): the purpose sentence, the
      // wallets, B28's sentence on which wallet; who sees it and
      // another computer's way behind their folds (374
      // words on the page). Every other way in view under them
      // (rc.5: "show all options at the same time").
      const ways = (noBrowser) => waysCard(S, A, G, plan, { next: entryPath(variant, plan), terminal, cmds, noBrowser, other });
      // B28's sentence, then what it means for a holder who
      // never consolidated (a collector with two
      // unconsolidated wallets, and one with a Ledger and a MetaMask, had
      // no "one wallet"): each is its own account, so the one with the
      // most TDH (the word is TDH, never "cards").
      // B28's sentence in view, what it means for a holder who never
      // consolidated behind its How? (UI-04: the no-wallet view was 166
      // words on the first screen, against 120).
      // Under the wallets, in their card, its fold a question (14
      // Nov: a fold's summary read as the end of the sentence before it).
      // B28's sentence, then the answer for a holder who never
      // consolidated, in the open (14 Nov: no fold named as a
      // question; no 6529.io where nobody need go).
      // 0.31.7: another account, a wallet of that account.
      const which = h("p.cap.mt12", variant === "another" ? tr("Use a wallet of the identity you are adding. Wallets of the identities already here can't authorize this key.") : tr("Use any of the wallets in the identity that holds your TDH. No identity? Use the wallet with the most TDH."));
      // A closed link that opens the other computer's way (the join code was a new idea in the way of a first setup).
      // One of the other ways to sign, in their card (14 Nov: no
      // fold alone under the page).
      const other = ["setup", "cli"].includes(variant) && S.status && S.status.keys[0] ? h("details.ways.grow", { "data-key": "fromother" }, h("summary", h("b", tr("Another computer that runs the validator"))), fromOther(S, A, G)) : null;
      if (inApp(S)) {
        // The app's window: one button that opens the step in the default
        // browser, where the wallet is; the window moves on by itself once
        // the node has the authorization (setup.js signedElsewhere). On
        // Keys the browser opens the page where the change is chosen.
        // Which wallet is said where it is chosen, on the browser's page.
        // The other ways beside the button (rc.5).
        // The default browser may not be the one with the wallet (B131):
        // a sign-in link to the step, with its Copy, under the button.
        const step = variant === "setup";
        main = [promise(false, plan, who, preview(S, G, plan)), joins,
          // The answer is the button and what it does; a wallet in another
          // browser is the other way, after it (rc.10: app-grant-add's
          // answer was 53 of 40 words with it).
          h("div.mt24.mb16.browsersign", h("div", { "data-answer": "" }, h("div.btns", browserButton(S, A, G, entryPath(variant, plan)), btn(tr("Sign with your phone's wallet"), { cls: "btn-ghost", icon: "phone", on: phoneOpen(S, A, G) })),
            G.opened ? h("p.small.mt12.waitline", { role: "status" }, icon("busy", "g you"), h("span", step ? tr("Finish in your browser. This window moves on once you've signed.") : tr("Finish in your browser. Keys shows the change here once your wallet has signed.")))
              : h("p.cap.mt12", step ? tr("This step opens in your default browser.") : tr("Keys opens in your default browser. Make the same change there and sign."))),
            signInRow(S, A, entryPath(variant, plan), false, tr("Wallet in another browser?"))),
          phoneForm(S, A, G, plan)];
        side = [ways(true)];
        break;
      }
      // No wallet in this browser: the way to the browser that has one is
      // this card's, its button the page's one primary button, and no empty
      // "Your wallet" card beside it (UI-04).
      const none = !list.length && !G.account && !G.wallet;
      main = [promise(false, plan, who, preview(S, G, plan)), joins, none
        ? h("div.card.tight.mt24.mb16", { "data-answer": "" }, h("span.label", tr("No wallet in this browser")),
          h("p.small", tr("Open this step where your wallet is, with a one-time link.")), signInRow(S, A, entryPath(variant, plan), true),
          h("div.btns.mt12", btn(tr("Sign with your phone's wallet"), { cls: "btn-sm btn-ghost", icon: "phone", on: phoneOpen(S, A, G) })), phoneForm(S, A, G, plan), which)
        : h("div.card.tight.mt24.mb16", { "data-answer": "" }, h("span.label", tr("Your wallet")),
          // "Each wallet supplies its own name and
          // icon" made a reader ask whether a fake wallet could show
          // MetaMask's name, and answered nothing.
          // Each by its name; "found" under every one said the label again
          // (rc.9: the first screen within its 120 words at 1440).
          // rc.10: the phone beside them, as one more wallet.
          list.length ? h("div.wallets", list.map((w) => h("button.wallet", { type: "button", disabled: G.phase === "checking", onclick: () => connect(S, A, w) }, walletIcon(w), h("span", w.info.name, G.phase === "checking" && G.wallet === w ? h("small", "asking…") : null))), phoneTile(S, A, G))
            : h("p.small", tr("No wallet found in this browser.")), phoneForm(S, A, G, plan), which)];
      // The other ways beside the wallets (rc.5: "show all options at
      // the same time"), under the card the wallet fills.
      side = [none ? null : accountCard(S, G), ways(none)];
      break;
    }
    case "review": case "signing": {
      const waiting = G.phase === "signing";
      const unknown = (G.verdict || accountVerdict(S, G.acct)) === "unknown" && variant !== "revoke";
      // The button before the details, so it is on the first screen with the
      // test strip shown (S6).
      // The one check comes before the button that opens the wallet, so
      // it is read first; the quote keeps one
      // caption line to leave the button on the first screen.
      // On a phone the check and the button come first, the sentence after
      // (the button straddled the fold at 390).
      // While the wallet is open, its status comes first under the heading.
      // 356 words on the first screen. The purpose
      // sentence, the checks with the button straight under them, and two folds; the picture of the request is a fold too.
      main = h("div.reviewflow", waiting ? null : promise(true, plan, who, preview(S, G, plan)), h(waiting ? "div.reviewact" : "div.mt20.reviewact",
        leftWarning(S, G), crossWallet(G),
        pooled(S, G, plan),
        G.split && !waiting ? h("p.cap.mb12", h("a", { href: "#", onclick: (e) => { e.preventDefault(); if (G.phase === "signing") return; G.phase = "split"; G.split = null; G.draft = null; A.rerender(); } }, tr("Adjust shares"))) : keepChoice(S, A, G, variant),
        // The founding count stays at the moment of decision, above the checks, so nothing comes between them and the
        // button.
        joins && !waiting ? h("p.small.mb12.joins", joins.textContent) : null,
        // While signing, the status takes the check's place, on the first
        // screen of a short laptop.
        // On the phone: the code, the link and the box for the signature
        // in the check's place, together (rc.10).
        onPhone(G) ? [phoneSign(S, A, G, pubkeys), h("div.btns", h("button.btn.btn-quiet.alt", { type: "button", onclick: () => { resetFlow(S); A.rerender(); } }, tr("Use another wallet")))]
          : waiting ? null : checkCard(S, G, pubkeys, variant),
        onPhone(G) ? null : waiting ? h("div.card.tight.row.mb16.waitcard", { role: "status", "data-answer": "" }, icon("busy", "g you"), G.checking ? h("div.grow", h("b", CHECKING)) : h("div.grow", h("b", tr`Waiting for ${name}…`), h("p.small.dim", codes.length ? [tr("Check the key ends in "), h("b.mono", codes.join(", ")), ", then press Sign there. Nothing is sent until you do."] : tr("Press Sign there. Nothing is sent until you do."))),
          h("button.btn.btn-sm.btn-ghost", { type: "button", onclick: () => { resetFlow(S); A.rerender(); } }, tr("Cancel")))
          // The second choice as text.
          : h("div.btns", { "data-answer": "" }, signBtn(), h("button.btn.btn-quiet.alt", { type: "button", onclick: () => { resetFlow(S); A.rerender(); } }, tr("Use another wallet"))),
        // No word of networks: the domain has no chainId (P53 §5.2,
        // eip712.rs), so the wallet never asks to switch (
        // the line raised a question nobody had).
        // Said under the button, so it stays on the first screen (B32);
        // the account card says it while it can't check the wallet.
        G.acct && G.acct.wallets_known === false && G.acct.tdh_state !== "ZERO" && !unknown ? h("p.cap.mt8", tr("This validator can't see your identity's other wallets until it has downloaded Ethereum's history. You can still sign now.")) : null,
        // While the wallet is open, only its status.
        waiting || onPhone(G) ? null : otherWays(G.draft && G.draft.digest ? G.draft.digest : null)));
      // While the wallet is open the promise card isn't shown, so the
      // picture of the request stays in the account card then.
      side = [accountCard(S, G, waiting ? preview(S, G, plan) : null)];
      break;
    }
    case "wait": {
      // B132, B135: the draft waits, said in the check's place, with the
      // wallet's button off until it can go on, which it does by itself.
      // The purpose sentence comes back with the request (lean: the first
      // screen's 120 words).
      waitLoop(S, A);
      main = h("div.reviewflow", h("div.reviewact",
        leftWarning(S, G), crossWallet(G),
        waitCard(S, G),
        h("div.btns", { "data-answer": "" }, btn(onPhone(G) ? tr("Show the code") : tr`Open ${name} to sign`, { cls: "btn-primary", icon: onPhone(G) ? "phone" : "wallet", disabled: true }), h("button.btn.btn-quiet.alt", { type: "button", onclick: () => { resetFlow(S); A.rerender(); } }, tr("Use another wallet")))));
      side = [accountCard(S, G, preview(S, G, plan))];
      break;
    }
    case "split": {
      const where = G.others === 1 ? "another computer" : "other computers";
      const v = (G.acct && G.acct.latest_grant) || {};
      // That the new authorization replaces this one is said once, by the
      // button (three times on one page).
      // Shares, never "weight" or "split" (they sounded
      // like an investment). Leaving the other computers out is its own
      // step with a warning button (a quiet link could
      // switch the other computer off by mistake).
      const them = G.others === 1 ? "the other computer's key" : "the other computers' keys";
      main = [h("div.card.tight.mb16", h("b", `This identity already authorizes ${plural(G.others, "key")} on ${where}, in authorization #${v.auth_version || ""}.`),
          // Each computer signs only its own share ("more
          // computers means more risk?").
          h("p.small.mt4", tr("Choose each computer's share of your identity.")),
          howBox(tr("The shares add up to 100%. Each computer signs its own share, so one that's off leaves only that share unsigned that day."), "keys", "rules")),
        leftWarning(S, G), crossWallet(G),
        h("div.card", h("span.label", tr("Your identity's keys")), splitEditor(S, A, G.E, { noAdd: true, label: `Continue to ${name}`, onDone: (keys, pubkeys) => { G.split = { keys, pubkeys }; G.phase = "checking"; A.rerender(); draft(S, A); } })),
        // "Keep only", never "list only" (read as removing
        // the other computer by list).
        h("div.card.tight.mt16", h("b", tr("Or keep only this computer's key")),
          h("p.small.mt4", tr`${G.others === 1 ? tr("The other computer then stops") : tr("The other computers then stop")} signing for this identity from the day this authorization counts. Past signatures stay in the record.`),
          h("div.btns.mt12", btn(tr`Remove ${them}`, { cls: "btn-sm btn-danger", on: () => { G.keep = false; G.split = null; G.phase = "checking"; A.rerender(); draft(S, A); } })))];
      side = [accountCard(S, G, preview(S, G, plan))];
      break;
    }
    case "refused": {
      main = [h("div.card.tight.bad-card.mb16", h("div.row", icon("alert", "g bad"), h("b", tr("This request doesn't look like a 6529 Validator authorization, so it wasn't sent to your wallet."))),
          h("ul.list.tight.mt8", G.draft.problems.map((p) => h("li", icon("stop", "g bad"), h("span", tr`It ${p.replace(/^it /, "")}.`)))),
          h("p.small.mt8", tr`Nothing was signed. Restart the validator service and try again. If it happens again, report it ${REPORT_WHERE}.`)),
        h("div.btns", btn(tr("Start again"), { on: () => { resetFlow(S); A.rerender(); } }))];
      side = preview(S, G, plan);
      break;
    }
    case "wrongacct": case "contract": {
      h1 = G.phase === "contract" ? tr("Sign with an ordinary wallet.") : tr("Try a wallet in your identity.");
      // B28's sentence once on the page, in the card that says
      // what counts (three times on one screen).
      // A vault, said as one ("smart contract" and
      // "multisig" were jargon, and a collector couldn't tell whether a
      // vault wallet ruled them out).
      // 20 words (docs/ui-words.md); the card under it says which wallet.
      lede = G.phase === "contract" ? "A vault such as a Safe can't sign this authorization. Use an ordinary wallet in the same identity." : tr("Any TDH above zero is enough.");
      main = [leftWarning(S, G), G.phase === "wrongacct" ? h("div.card.tight.bad-card.mb16", h("div.row", icon("info", "g bad"), h("b", G.acct && G.acct.delegate_only ? tr`${short(G.account)} is a wallet you only delegated to. Delegation doesn't make it part of your identity, so it can't authorize a validator.` : noTdhWords(S, G))),
          h("p.small.mt8", onPhone(G) ? tr("Paste the address of another wallet in your identity.") : tr`In ${name}, switch to another wallet in your identity, then connect again.`)) : null,
        // From the phone, back to the box for the address, open.
        h("div.btns", { "data-answer": "" }, btn(onPhone(G) ? tr("Paste another address") : tr("Connect again"), { on: () => { const ph = onPhone(G); resetFlow(S); if (ph) S.gf.phoneForm = true; A.rerender(); } }))];
      // The answer, not a link to it (the card ended over
      // 400 px of nothing). A heading that says what the card says. One line each, the rest behind its How? (lean,
      // docs/ui-words.md); that any TDH counts is the lede's.
      side = [h("div.card", h("span.label", tr("What counts as your identity")), h("ul.list.tight",
          // B28's sentence with the one under it wherever it
          // shows (two readers didn't know whether they
          // had ever consolidated).
          h("li", icon("checkc", "g ok"), h("span", tr("Any of the wallets in the identity that holds your TDH. A wallet in no identity counts on its own: use the one with the most TDH."))),
          // the chain's most, where the node gives it (lib.js walletCap);
          // never a number of the page's own
          h("li", icon("checkc", "g ok"), h("span", capLine(walletCap(S)))),
          h("li", icon("stop", "g dim"), h("div", h("span", tr("A vault such as a Safe can't sign in this version.")), howBox("Use an ordinary wallet in the same identity as the vault.", "keys", "authorize"))),
          // Which wallet then (a collector mints with a
          // delegated wallet), never the struck "holds your cards" (B28), and
          // no "hot wallet" (jargon to a collector who had
          // delegated on 6529.io).
          // Two readers mint with a delegated wallet and
          // still didn't know which to use.
          h("li", icon("stop", "g dim"), h("div", h("span", tr("A wallet you only delegated to can't sign.")), howBox("Permission to mint does not authorize a validator. Use the wallet you delegated from if it belongs to this identity.", "keys", "authorize")))))];
      break;
    }
    case "rejected": {
      // What happened and Try again first, on the first screen
      // (the button sat at the fold under the quote).
      // Dashed and neutral: nothing is wrong.
      main = [h("div.card.tight.dashed.mb16", h("div.row", icon("info", "g dim"), h("b", tr`You cancelled in ${name}. Nothing was signed.`)),
          // rc.5 has no password to type ("locked" read as
          // one).
          // No date here (one date per page, the first
          // signature's, and that page comes after signing).
          h("p.small.dim.mt8", variant === "setup" ? tr`Your key is still on ${machine(S).this}. Sign whenever you're ready.` : tr("Your current authorization stays as it is. Sign whenever you're ready."))),
        h("div.btns.mb24", btn(tr("Try again"), { icon: "wallet", on: () => sign(S, A) }), btn(tr("Later"), { href: "/", cls: "btn-ghost" })),
        variant === "setup" ? h("p.cap.mb16", tr("Later takes you to Today. You can come back to this step from there.")) : null,
        promise(true, plan, who, preview(S, G, plan))];
      // the connected card stays, so the column doesn't reflow between states
      side = [accountCard(S, G)];
      break;
    }
    case "unsupported": {
      main = [h("div.card.tight.mb16", h("div.row", icon("info", "g dim"), h("b", tr("This wallet can't sign this kind of message."))),
          h("p.small.dim.mt8", "Use MetaMask or Rabby, a hardware wallet through them, or the command line.")),
        terminal(),
        h("div.btns.mt16", btn(tr("Use another wallet"), { cls: "btn-ghost", on: () => { resetFlow(S); A.rerender(); } }))];
      side = [accountCard(S, G, preview(S, G, plan))];
      break;
    }
    case "error": {
      main = [h("div.card.tight.bad-card.mb16", h("b", !G.afterSign ? tr("That didn't work. Nothing was signed.") : G.noAnswer ? tr("Your wallet signed, but the validator didn't answer.") : tr("Your wallet signed, but the validator didn't take it.")), h("p.small.mt8", G.msg || "")),
        /another device prepared|stale|already/i.test(G.msg || "") ? h("p.cap.mb16", tr("Another device may have prepared an authorization. Wait for it to spread, then try again.")) : null,
        // From the phone, back to the box with the address in it.
        G.msg === STALE_DRAFT ? staleBack(S, A, plan)
          : h("div.btns", btn(tr("Try again"), { on: () => { const ph = onPhone(G) ? G.ph : null; resetFlow(S); if (ph) Object.assign(S.gf, { phoneForm: true, ph }); A.rerender(); } }))];
      side = preview(S, G, plan);
      break;
    }
    case "done": {
      const r = G.reply || {};
      const peers = S.status && S.status.net.peers;
      // The receipt, in two rows (B39 and B58): where the
      // authorization went, and what it holds. The headline and the lede
      // say what it does. The sign page holds no peer count: the terminal
      // says whether the running validator sent it.
      const n = nKeys(G);
      const me = S.status && S.status.keys[0];
      const mine = me && [me.granted_for, me.authorized_by].some((a) => a && String(a).toLowerCase() === String(G.account || "").toLowerCase());
      // 0.31.7: adding another account, the key its other computers' alerts
      // name is the new one here.
      const flagKey = variant === "another" && plan.pubkeys && plan.pubkeys[0] ? { key: { pubkey: plan.pubkeys[0] } } : me;
      // Prose values left-aligned beside their labels (right-aligned two-line sentences).
      main = [r.already_submitted ? h("p.small.mb16", { role: "status" }, tr("Your first send went through. The validator had it already.")) : null,
        h("div.card.tight.mb16", h("dl.kv.words",
          h("dt", tr("Sent")), h("dd", S.session && S.session.mode === "sign_page" ? tr("The terminal that opened this page says whether the running validator has sent it to the other validators.") : sentWords(peers, machine(S))),
          // "Public part" and "internet address", as every other screen
          // says them.
          // The key by its code, as every setup screen shows it ("public part" was jargon to the artist).
          h("dt", tr("Contains")), h("dd", n === 0 ? tr("Your wallet address and an empty key list.") : tr`Your wallet address, ${n === 1 ? "the key's code and its share" : "the keys' codes and their shares"}. It doesn't contain your internet address or where you are.`))),
        // After a move, the old account's authorization (B24).
        // What is done, then what is left (all five lost
        // the thread of "stops using ... still lists it, so that key's share
        // doesn't count there until you sign a new authorization for that
        // account without it"): the account this computer leaves, then the
        // old key's share there and who can remove it. Only once the old key
        // is retired: a key not retired yet goes on signing, and the lede
        // says so.
        // All five saw a trap in the long sentence; what
        // this computer no longer does in the open, the old key's share
        // behind its How?.
        variant === "move" && plan.from && G.retired !== false ? h("div.mb16", h("p.small", tr`${machine(S).This} no longer signs for ${short(plan.from)}${plan.retire && G.retired ? `, and its old key ${plan.replaces || ""} is retired` : ""}.`),
          howBox(tr`That identity still lists ${plan.replaces ? `key ${plan.replaces}` : "the old key"}, so its share there goes unsigned until a wallet of that identity removes it in Keys.`, "keys", "lost")) : null,
        // A computer left signing for no account says what is next (B58),
        // with no role's name (the names belong to This
        // computer and Keys), and the record that stays.
        // The record that stays, as the network keeps it ("about six years" surprised three readers, and one asked
        // whether to delete it).
        // When it stops is the headline's (rc.10: "From Sun 15 Nov, this
        // Mac signs for no account." said it again).
        variant === "revoke" && (mine || !me || (!me.granted_for && !me.authorized_by)) ? h("p.small.mb16", tr`To sign for another identity, make a new key in Keys.${S.status && S.status.cycles && record(S).certs ? tr` ${record(S).certs === 1 ? `The one day ${machine(S).this} signed stays` : `The ${record(S).certs} days ${machine(S).this} signed stay`} in the network's public record.` : ""}`) : null,
        // The sign page's server stops once the grant is in: no button to
        // a page that no longer answers.
        // The account's other computers raise GRANT_CHANGED for it, as
        // they can't tell this computer from a thief's (the safety lane's
        // alert): said here, with the key it names when this computer's
        // key is the new one, so the holder checks it before That was me
        // (review 7).
        flagWords(S, variant, n, flagKey, plan.leaving) ? h("p.small.mb16", flagWords(S, variant, n, flagKey, plan.leaving)) : null,
        S.session && S.session.mode === "sign_page" ? h("p.cap", tr("To open your validator's page, run validator open in a terminal."))
          : variant === "revoke" && !plan.uninstall ? h("div.btns", { "data-answer": "" }, btn(tr("Back to Today"), { href: "/", arrow: true }))
            // Uninstall's second step comes next (rc.20).
            : plan.uninstall ? h("div.btns", { "data-answer": "" }, btn(tr("Back to Uninstall"), { href: "/leave/uninstall", arrow: true }))
            : h("div.btns", { "data-answer": "" }, btn(tr("Back to Keys"), { href: "/keys", arrow: true }))];
      // The receipt replaces the request once it is signed.
      side = receiptCard(S, G);
      break;
    }
    default:
      main = null;
  }
  return { main, side, h1, lede, variant };
}


// ---------------------------------------------------------------- shares and the split (B24)
// An authorization lists up to 16 keys, each with a share of 1 to 10,000
// (P53 §5.2). A key's part of the account's weight is its share over the
// sum (§6.4). The page asks for percentages and signs shares out of 10,000.
export const MAX_KEYS = 16;
export const SHARE_TOTAL = 10000;
const sameKey = (a, b) => String(a || "").toLowerCase() === String(b || "").toLowerCase();

// Splits `total` over `weights` (whole numbers, not all 0) by largest
// remainder: the parts add up to `total` exactly; a tie goes to the earlier.
export function apportion(weights, total) {
  const sum = weights.reduce((a, b) => a + b, 0);
  if (!sum) return weights.map(() => 0);
  const parts = weights.map((w) => Math.floor((w * total) / sum));
  const order = weights.map((w, i) => [(w * total) % sum, i]).sort((a, b) => b[0] - a[0] || a[1] - b[1]);
  let left = total - parts.reduce((a, b) => a + b, 0);
  for (let k = 0; left > 0; k++, left--) parts[order[k][1]] += 1;
  return parts;
}
// "60", "33.33": hundredths of a percent are shares out of 10,000.
export const pctText = (hundredths) => `${(hundredths / 100).toFixed(2).replace(/\.?0+$/, "")}%`;
const pctValue = (hundredths) => (hundredths / 100).toFixed(2).replace(/\.?0+$/, "");
// Shares as percentages that add up to exactly 100 (two decimals).
export const pctsOf = (shares) => apportion(shares.map(Number), SHARE_TOTAL).map(pctValue);
export const equalPcts = (n) => pctsOf(Array(n).fill(1));
// The percentages typed, to shares out of 10,000: {shares} or {err}.
export function sharesOf(pcts) {
  if (!pcts.length) return { err: tr("An authorization needs at least one key.") };
  if (pcts.length > MAX_KEYS) return { err: tr`An authorization lists at most ${MAX_KEYS} keys.` };
  const parts = [];
  for (const x of pcts) {
    const t = String(x).trim().replace(",", ".");
    if (!/^\d{1,3}(\.\d{1,2})?$/.test(t)) return { err: "Type each share as a percentage, such as 60 or 33.33." };
    parts.push(Math.round(Number(t) * 100));
  }
  if (parts.some((p) => p < 1)) return { err: tr("Each key needs a share above 0%. To leave a key out, remove it.") };
  const total = parts.reduce((a, b) => a + b, 0);
  if (total !== SHARE_TOTAL) return { err: tr`The shares add up to ${pctText(total)}. Make them add up to 100%.` };
  return { shares: parts };
}
// The other computer's key code, pasted: one line of JSON with its public
// key, its proof that it holds the key, and the account it is for
// (`validator keygen --code`, or that computer's setup). The node checks
// the proof itself when it drafts.
export function parseKeyCode(text, account, listed) {
  const t = String(text || "").trim();
  if (!t) return { err: tr("Paste the other computer's join code.") };
  if (/^[0-9a-f]{8}$/i.test(t)) return { err: tr("That's the key's 8-character code. Paste the whole join code, the long line the other computer shows.") };
  const a = t.indexOf("{"), b = t.lastIndexOf("}");
  let v = null;
  try { v = a >= 0 && b > a ? JSON.parse(t.slice(a, b + 1)) : null; } catch (_) { v = null; }
  if (!v || typeof v !== "object") return { err: tr("That isn't a join code. Copy the whole line the other computer shows.") };
  const pubkey = String(v.pubkey || ""), pop = String(v.pop || ""), acct = String(v.account || "");
  if (!/^0x[0-9a-f]{96}$/i.test(pubkey)) return { err: tr("The join code has no valid public key.") };
  if (!/^0x[0-9a-f]{192}$/i.test(pop)) return { err: tr("The join code has no valid proof that its computer holds the key.") };
  if (account && !sameKey(acct, account)) return { err: tr`This join code is for ${ADDRESS.test(acct) ? short(acct) : "another wallet"}. On the other computer, make it for ${short(account)}.` };
  if ((listed || []).some((p) => sameKey(p, pubkey))) return { err: tr`Key ${keyCode(pubkey)} is already listed.` };
  return { pubkey, code: JSON.stringify({ pubkey, pop, account: acct }) };
}
// The public key of one of this machine's keys, by keyId.
export function localPubkey(S, id) {
  const all = [...(((S.status && S.status.keys) || [])), ...(((S.keys && S.keys.keys) || []))];
  const k = all.find((x) => sameKey(x.key.key_id, id));
  return k ? k.key.pubkey : null;
}
// A name for another computer's key, as Keys' Rename gave it (the
// validator keeps it, rc.20).
export const keyName = (S, pubkey) => keyNameOf(S, pubkey) || "Another computer";

// The rows of a split: the keys an authorization lists with their shares,
// then the keys to add (each at an equal part).
export function splitInit(S, grant, add) {
  const me = S.status && S.status.keys[0];
  const rows = [];
  const g = grant && grant.keys ? grant : null;
  if (g) g.keys.forEach(([id, share], i) => rows.push({ id, pubkey: (g.pubkeys || [])[i] || localPubkey(S, id), share, mine: !!(me && sameKey(me.key.key_id, id)) }));
  for (const k of add || []) if (!rows.some((r) => sameKey(r.pubkey, k.pubkey))) rows.push({ id: k.id || null, code: k.code || null, pubkey: k.pubkey, share: null, mine: !!k.mine });
  // A key whose public key isn't known can't be shown or checked in the
  // wallet: the editor keeps it (by keyId) under "key code not known".
  const known = rows;
  const pcts = known.every((r) => r.share) ? pctsOf(known.map((r) => r.share)) : equalPcts(known.length);
  known.forEach((r, i) => { r.pct = pcts[i]; });
  return { account: g ? g.account : null, version: g ? g.auth_version : null, rows: known, add: "", addErr: null };
}

// The split editor (B24): each key with its percentage, remove, add a
// computer by its key code, and the shares the authorization will list.
// o: {label, onDone(keys, pubkeys, shares), cancel}.
export function splitEditor(S, A, E, o = {}) {
  const O = machine(S);
  const res = sharesOf(E.rows.map((r) => r.pct));
  const listed = E.rows.map((r) => r.pubkey);
  const rows = E.rows.map((r, i) => {
    const inp = h("input.input.pctin", { type: "text", inputmode: "decimal", id: `pct-${i}`, value: r.pct, "aria-label": `${r.mine ? O.This : r.pubkey ? keyName(S, r.pubkey) : "Another computer"}${r.pubkey ? `, key ${keyCode(r.pubkey)}` : ""}: share in percent` });
    inp.addEventListener("input", () => { r.pct = inp.value; A.update(); });
    return h("div.splitrow",
      h("div.who", h("div.wname", h("span", r.mine ? keyNameOf(S, r.pubkey) || O.device : r.pubkey ? keyName(S, r.pubkey) : tr("Another computer")), r.mine && (keyNameOf(S, r.pubkey) || O.device !== O.This) ? h("span.tag", O.This) : null),
        r.pubkey ? keycode(r.pubkey) : h("span.cap", tr("key code not known"))),
      h("div.pctbox", inp, h("span", "%")),
      // Percentages only ("share 6,000" beside "60 %");
      // the wallet's own numbers are said on the review.
      h("span.cap.sharev", ""),
      E.rows.length > 1 ? h("button.btn.btn-sm.btn-quiet", { type: "button", "aria-label": r.pubkey ? tr`Remove key ${keyCode(r.pubkey)}` : tr("Remove this key"), onclick: () => { E.rows.splice(i, 1); A.rerender(); } }, tr("Remove")) : h("span"));
  });
  const ta = h("textarea.input.codein", { id: "keycode-add", rows: "3", spellcheck: "false", placeholder: tr("Paste the join code from the other computer"), "aria-label": tr("The other computer's join code") });
  ta.value = E.add || "";
  ta.addEventListener("input", () => { E.add = ta.value; });
  const add = () => {
    const r = parseKeyCode(E.add, E.account, listed);
    if (r.err) E.addErr = r.err;
    else if (E.rows.length >= MAX_KEYS) E.addErr = `An authorization lists at most ${MAX_KEYS} keys. Remove one first.`;
    else {
      E.rows.push({ id: null, code: r.code, pubkey: r.pubkey, mine: false });
      const p = equalPcts(E.rows.length);
      E.rows.forEach((x, i) => { x.pct = p[i]; });
      E.add = ""; E.addErr = null;
    }
    A.rerender();
  };
  const equal = () => { const p = equalPcts(E.rows.length); E.rows.forEach((x, i) => { x.pct = p[i]; }); A.rerender(); };
  return h("div.splitedit",
    E.note ? h("p.small.mb16", E.note) : null,
    h("div.splitrows", rows),
    res.err ? h("p.small.bad.mt12", { "data-live": "split" }, res.err)
      : h("p.cap.mt12", { "data-live": "split" }, tr("They add up to 100%.")),
    E.rows.length > 1 ? h("div.btns.mt8", btn(tr("Split equally"), { cls: "btn-sm btn-ghost", on: equal })) : null,
    o.noAdd ? null : h("div.addkey.mt20",
      h("label.field", { for: "keycode-add" }, h("span", tr("Join code")), ta),
      E.addErr ? h("p.small.bad.mt8", E.addErr) : null,
      h("div.btns.mt8", btn(tr("Add this key"), { cls: "btn-sm btn-ghost", icon: "plus", on: add }))),
    h("p.cap.mt20", tr`${E.version ? `The new authorization counts from the next day and replaces authorization #${E.version}.` : tr("The authorization counts from the next day.")} Anyone can see its keys and their shares.`),
    h("div.btns.mt12", btn(o.label || tr("Review and sign"), { icon: "wallet", disabled: !res.shares, on: () => res.shares && o.onDone(E.rows.map((r, i) => [r.code || r.id, res.shares[i]]), E.rows.map((r) => r.pubkey), res.shares) }),
      o.cancel ? h("button.btn.btn-quiet", { type: "button", onclick: o.cancel }, tr("Cancel")) : null));
}

// This computer's key code for an account, to add it from another computer
// (B50: "When it asks you to authorize, it shows its key code").
function fromOther(S, A, G) {
  const me = S.status && S.status.keys[0];
  if (!me) return null;
  const X = G.other || (G.other = { account: "", code: null, err: null });
  const inp = h("input.input", { type: "text", id: "other-account", spellcheck: "false", placeholder: tr("0x… a wallet in your identity"), value: X.account, "aria-label": tr("A wallet in your identity") });
  inp.addEventListener("input", () => { X.account = inp.value.trim(); });
  const show = async () => {
    X.err = null; X.code = null;
    if (!ADDRESS.test(X.account)) { X.err = "A wallet address is 0x followed by 40 characters."; return A.rerender(); }
    try {
      const r = await sendChecked({ command: "key_code", key_id: me.key.key_id, account: X.account.toLowerCase() });
      X.code = r && r.code ? JSON.stringify((({ pubkey, pop, account }) => ({ pubkey, pop, account }))(JSON.parse(r.code))) : null;
    } catch (e) { X.err = e.message; }
    A.rerender();
  };
  return h("div.mt12",
    // What a join code is, where it first appears, and what to do with it
    // in order (four readers met "join code" with
    // nothing saying what it is; "Its wallet" was ambiguous).
    // The question is the fold's summary, so the steps.
    h("p.small", tr("Paste the address of a wallet in your identity below. This page then shows this computer's join code. On the other computer, open Keys › Add a computer and paste it there. Your wallet signs once there, and this computer signs its share from the next day.")),
    h("label.field.mt12", { for: "other-account" }, h("span", tr("A wallet in your identity")), inp),
    h("div.btns.mt8", btn(tr("Show this computer's join code"), { cls: "btn-sm btn-ghost", on: show })),
    X.err ? h("p.small.bad.mt8", X.err) : null,
    X.code ? [h("p.cap.mt12", tr`The join code of key ${keyCode(me.key.pubkey)}, for ${short(X.account)}. It holds the key's public part, a proof that this computer has the key, and your wallet's address. None of it can sign anything, so it's safe to copy.`), h("pre.codebox", X.code),
      h("div.btns.mt8", btn(tr("Copy the join code"), { cls: "btn-sm btn-ghost", icon: "copy", on: async () => { const ok = await copyText(X.code); A.flash(ok ? tr("Copied. Paste it on the other computer.") : tr("Couldn't copy here. Select the text and copy it."), !ok); } }))] : null);
}

// rc.26: the connected wallet left the account (AccountView.departed): said
// before the wallet signs, never refused (the holder may mean it).
export function leftWarning(S, G) {
  if (!G.left || !G.account) return null;
  return h("div.card.tight.bad-card.mb16", h("b", tr`${short(G.account)} left your identity.`),
    h("p.small.mt4", tr("An authorization it signs doesn't count for your identity any more. To change your identity's keys, use a wallet still in it.")));
}
// What the holder signs differs from what the account now has (B32): the
// account's authorization is another wallet's, or this validator can't
// check the account's other wallets yet.
function crossWallet(G) {
  const a = G.acct;
  if (!a || !G.account) return null;
  const ag = a.account_grant;
  if (ag && !sameKey(ag.account, G.account) && (ag.keys || []).length) {
    return h("div.card.tight.mb16", h("b", `Your identity's current authorization, #${ag.auth_version}, is from ${short(ag.account)} and lists ${plural(ag.keys.length, "key")}.`),
      h("p.small.mt4", tr`An authorization from ${short(G.account)} replaces it and can't keep those keys, because each key's proof is made for the wallet that signs. To keep them, connect ${short(ag.account)} instead.`));
  }
  return null;
}

// A key of this computer that another account still lists (P53 §5.3, no
// pools): on a day both list it, it counts for neither. This computer
// signs a possession proof for each wallet that authorizes its key (keys
// bls.rs sign_pop binds the account), so the usual cause is wallets of
// two accounts each authorizing it, such as after switching wallets during
// setup (four readers read "only a computer
// holding this key could make that" as someone having their key).
export function pooled(S, G, plan) {
  const ks = (S.status && S.status.keys) || [];
  const ids = (plan.keys || []).map(([id]) => String(id));
  // The account that has the key now: today's list's, or (0.31.7) the
  // wallet whose authorization counts it from a later day. Another wallet
  // of the account signing now is the same account, never another.
  const holder = (k) => k.granted_for || (k.standing === "AUTHORIZED_LATER" ? k.authorized_by : null) || null;
  const ours = (w) => sameKey(w, G.account) || ((G.acct && G.acct.wallets) || []).some((x) => sameKey(x, w));
  const hit = ks.find((k) => ids.some((id) => sameKey(id, k.key.key_id)) && holder(k) && G.account && !ours(holder(k)));
  if (!hit) return null;
  return h("div.card.tight.bad-card.mb16", h("b", tr`Key ${keyCode(hit.key.pubkey)} is still in ${short(holder(hit))}'s authorization.`),
    // "two accounts list this computer's key" left four
    // readers asking how, and which wallet fixes it.
    h("p.small.mt4", tr("Another identity already lists this computer's key. If this identity lists it too, the key counts for neither until one removes it in Keys. Sign with a wallet of the identity this computer signs for, or make a new key first.")),
    h("div.btns.mt8", btn(tr`Withdraw it from ${short(holder(hit))}`, { cls: "btn-sm btn-ghost", href: "/keys/stop" })));
}

// "It lists 5e6f7a8b instead of 9f3a2c71": the new key from the plan, the
// old one as the plan named it before anything was signed.
export function replaceLine(plan, me) {
  const fresh = plan && plan.pubkeys && plan.pubkeys[0] ? keyCode(plan.pubkeys[0]) : null;
  const old = plan && plan.replaces ? plan.replaces : me && fresh && keyCode(me.key.pubkey) !== fresh ? keyCode(me.key.pubkey) : null;
  if (fresh && old) return tr`It lists ${fresh} instead of ${old}.`;
  if (fresh) return tr`It lists ${fresh}, the new key.`;
  return tr("It lists the new key instead of the old one.");
}

// /grant: opened from Keys (add, replace, stop) or `validator grant sign-page`.
export function grantPage(S, A) {
  const plan = planOf(S);
  const v = plan.variant;
  const G = flow(S);
  const st = S.status;
  const me = st && st.keys[0];
  // Opened on a machine whose key the newest authorization already lists:
  // nothing to sign ("Authorization #2 · Authorize this key"
  // for a key already in #1).
  if ((v === "setup" || v === "cli") && G.phase === "connect" && me && listsKey(latestGrant(S), me)) {
    const g = latestGrant(S);
    const main = h("main#main.anim", { tabindex: "-1" }, h("div.wrap", h("section.setup.wide", h("div",
      h("span.label.rise", { "data-answer": "" }, `Authorization #${g.auth_version}`),
      h("h1.display.rise.d1.mt14", { "data-answer": "" }, tr("This computer's key is already authorized.")),
      // 20 words at most (docs/ui-words.md); adding a computer is Keys'.
      h("p.lede.rise.d2.mb24", { "data-answer": "" }, `Authorization #${g.auth_version} lists ${keyCode(me.key.pubkey)}, so there is nothing to sign.`),
      // "Keys authorized" ("Keys it lists" was an odd
      // phrase).
      h("div.btns", { "data-answer": "" }, btn(tr("Back to Keys"), { href: "/keys", arrow: true }))), h("aside.side.rise.d3", h("div.card", h("span.label", tr("Keys authorized")), h("p.small", plural((g.keys || []).length, "key")), h("p.cap.mt8", tr("Your wallet decides which keys count. Every change is one new signature, and the newest replaces the last.")))))));
    // Nothing to sign here, so the footer that says "This page asks your
    // wallet to sign one message" gives way to the anti-scam line alone.
    return { top: { crumb: tr("Authorize keys"), plain: true }, main, foot: { minimal: true }, title: tr("Authorize keys") };
  }
  const b = grantBody(S, A, {});
  // Once signed, the eyebrow names the authorization just made, the same
  // number as its receipt ("#3" above "#2"); once drafted,
  // the number the wallet signs (LB17: the account's latest + 1 could be
  // another account's, or another number than the draft's).
  const drafted = G.draft && G.draft.typed && G.draft.typed.message ? Number(G.draft.typed.message.authVersion) : null;
  const next = G.phase === "done" && S.lastGrant && S.lastGrant.version ? S.lastGrant.version
    : drafted != null && Number.isFinite(drafted) ? drafted
      : v !== "another" && st && st.account && st.account.latest_grant ? st.account.latest_grant.auth_version + 1 : null;
  // Each lede in 20 words with what the signature replaces and what it
  // costs (docs/ui-words.md: 28 to 40 words on Keys'
  // wallet steps). What each key's share is, the preview shows.
  const T = {
    setup: [tr("Authorize this key"), tr("Your wallet signs one message. It lets this validator key sign your identity's daily TDH result.")],
    cli: [tr("Authorize this key"), S.session && S.session.account ? tr`This computer's key needs one signature from ${short(S.session.account)}.` : tr("This computer's key needs one signature from a wallet in your identity.")],
    add: [tr("Add this computer"), tr("It lists your keys and this computer's.")],
    // The old key's code from the plan, made before the grant: after it the
    // machine's first key is the new one ("It
    // lists the new key instead of e5d35c73", the new key's own code).
    replace: [tr("Authorize the new key"), replaceLine(plan, me)],
    // The protocol's sentence stays (B29), and what an empty list under it
    // means is said under the preview's empty list (preview: signing "these keys may sign" to stop read as the
    // opposite of the wish). One name for it everywhere, "Stop your keys".
    revoke: [tr("Stop your keys"), tr("Your wallet signs a new authorization that lists no keys.")],
    // One label for changing shares ("Change the keys",
    // "Change the split" and Replace read as the same thing).
    edit: plan.leaving ? [tr("Stop this computer's key"), tr`It lists only ${plan.keys.length === 1 ? "your other computer's key" : "your other computers' keys"}.`]
      : [plan.adding ? tr("Add a computer") : tr("Change shares"), tr`It lists ${plural(plan.keys.length, "key")}, each with the share you chose.`],
    move: [tr("Sign for another identity"), tr("Connect a wallet of the identity this computer joins.")],
    drop: [tr("Keep only this computer's key"), tr("It lists only this computer's key.")],
    // 0.31.7, the family pack, on one page: the key is made once the wallet
    // is known.
    another: [tr("Add another identity"), tr`${machine(S).This} makes a new key for it, and that identity's wallet authorizes the key. Your own key keeps signing.`],
  }[v] || ["Authorize keys", ""];
  // The name typed for the account being added, else its address.
  const added = v === "another" ? (String(plan.name || "").trim() || (G.account ? short(G.account) : "that identity")) : null;
  // The five places with the account being added (family.js fivePlaces).
  const places = () => fivePlaces(S, accountHere(S, G.account || "") ? {} : { adding: true, addName: added === "that identity" ? null : added });
  const r = G.reply || {};
  const from = r.effective_from_day ? fromWords(S, r.effective_from_day) : "the next day";
  const nk = nKeys(G);
  // A first authorization, here or through the CLI, is the moment
  // ("Done." twice). A stop ends on what it did, with no closing
  // line.
  const first = G.phase === "done" && (v === "cli" || v === "setup") && next === 1;
  const doneH1 = G.phase === "done" ? (v === "replace" ? tr`The new key signs from ${from}.` : v === "revoke" ? tr`Your keys stop signing on ${from}.` : first ? tr("You're a validator.")
    : v === "edit" && plan.leaving ? tr`This computer's key stops signing on ${from}.`
    : v === "add" || (v === "edit" && plan.adding) ? (nk > 2 ? tr`Your ${nk} computers sign from ${from}.` : tr`Both computers sign from ${from}.`) : v === "edit" ? tr`The new shares count from ${from}.`
      : v === "move" ? tr`This computer signs for ${G.account ? short(G.account) : "that identity"} from ${from}.` : v === "drop" ? tr`Only this computer's key signs from ${from}.`
        : v === "another" ? tr`${machine(S).This} signs for ${added} from ${from}.` : tr`Your authorization counts from ${from}.`) : null;
  // What the authorization lists; the account is the eyebrow's and the day
  // the headline's (B58: "Done. No key signs from Mon 2 Nov." named
  // no account), in 20 words (docs/ui-words.md: 30).
  // A key not retired yet is a step the holder takes, so it stays here.
  const what = v === "revoke" ? tr("The new authorization lists no keys.")
    : v === "edit" && plan.leaving ? tr`It lists only ${nk === 1 ? "your other computer's key" : "your other computers' keys"}.`
    : v === "replace" ? replaceLine(plan, me)
      : v === "move" ? tr`It lists ${plural(nk, "key")}, ${splitWords(G)}.${plan.retire && G.retired === false ? ` The old key, ${plan.replaces || ""}, isn't retired yet. Retire it in Keys before ${from}, or it goes on signing for ${plan.from ? short(plan.from) : "the old identity"}.` : ""}`
        : nk > 1 ? tr`It lists ${plural(nk, "key")}, ${splitWords(G)}.`
          : first ? tr`It lists this computer's key, which signs for this identity from ${from}.` : v === "another" ? tr("It lists this computer's new key.") : tr("It lists this computer's key.");
  const doneLede = G.phase === "done" ? `${what} It cost no gas.` : null;
  const main = h("main#main.anim", { tabindex: "-1" }, h("div.wrap", h("section.setup.wide",
    // The address keeps its case in an uppercase eyebrow (
    // "FOR 0XF39F…2266").
    h("div", h("span.label.rise", { "data-answer": "" }, next ? [`Authorization #${next}`, G.account ? [" · for ", h("span.nocase", short(G.account))] : null] : tr("Authorize keys")),
      h("h1.display.rise.d1.mt14", { "data-answer": "" }, doneH1 || b.h1 || `${T[0]}.`),
      // "It replaces" only where there is one to replace.
      // That #n replaces the last one, where nothing else on the page says
      // it: the split's note by its button, and a stop's card, say it there
      // (three times on one page).
      // Adding this computer to an authorization in force: the headline and
      // the keys listed below say what it lists, so the lede says what it
      // replaces, in the screen's words (docs/ui-words.md: 120 on the first
      // screen, once the eyebrow names the number, LB17).
      h("p.lede.rise.d2.mb24", { "data-answer": "" }, doneLede || b.lede || (next != null && next > 1 && G.phase !== "split" && v !== "revoke"
        ? `${v === "add" ? "" : `${T[1]} `}It replaces #${next - 1} from the next day and costs no gas.` : tr`${T[1]} It costs no gas.`)),
      // 0.31.7: adding another account, what sharing this computer means and
      // its name here, then the wallet; once signed, the account in one
      // line, so a wrong wallet is easy to spot.
      // On a phone the five places come first, above the fold; the
      // aside's own card, below everything there, is the desktop's.
      v === "another" ? h("div.fpphone.mb16", { "aria-hidden": "true" }, places()) : null,
      v === "another" && G.phase !== "done" ? addHead(S, plan) : null,
      v === "another" && G.phase === "done" ? addedLine(G.acct, (plan.pubkeys || [])[0], G.account) : null,
      b.main),
    h("aside.side.rise.d3", v === "another" ? h("div.card.mb16.fpdesk", h("span.label", tr`Identities on ${machine(S).this}`), places(),
      h("p.cap.mt8", tr`Up to ${MAX_ACCOUNTS} identities, each with its own key on ${machine(S).this}. A key belongs to one identity only.`)) : null, b.side))));
  // On the validator's own page the nav stays (after signing
  // the page lost its way back); the CLI's sign page has none to show.
  const own = S.session && S.session.mode === "node";
  // One footer under the app's top bar (the setup
  // footer sat under the app's own bar); the CLI's sign page keeps the
  // setup footer, which says what the page asks.
  return { top: own ? { on: "keys" } : { crumb: tr("Authorize keys"), plain: true }, main, foot: own ? undefined : { setup: true, grant: true }, title: tr("Authorize keys"), tab: own ? "keys" : undefined };
}

export { copyText, rich, keycode };
