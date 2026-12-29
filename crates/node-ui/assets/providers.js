import { tr } from "./language.js";
// AI providers (the AI row, P61 1.17; 6529 AI's chain transactions at
// the draft): a wallet lists itself as a 6529 AI provider (PROVIDER_REGISTER),
// changes its listing or pauses it (PROVIDER_UPDATE), and publishes the
// keys its AI computers sign their work with (SERVING_GRANT). One input
// screen a type, in identity.js's pattern: the page checks what the chain
// checks (its steps 1 and 6 on the body, and its handler's checks against
// this node's state of the provider), shows the fee, who pays it and what
// the chain holds after, has the node draft it, checks the draft
// (identity.js checkIdentityDraft), and only then asks the wallet.
//
// A key list (SERVING_GRANT) comes in two forms. In the own form the
// provider's wallet signs the transaction and pays its fee. In the signed
// form it signs the key list alone (6529 AI's ChainServingGrant), which
// costs nothing, and hands the text to anyone; that account posts it from
// /providers/keys/post and pays the fee. The provider's own computers can
// then post it without the provider's wallet on them. A signed list names a
// recent point of the chain (its anchor: an ended epoch, final at this
// node, and that epoch's RANDAO mix), so it can be posted at most 7 days
// after that point, whatever date it names.
//
// Money: all three are wallet-only, with no identity, so the fee comes
// from the signing wallet's own balance; a signed list's poster pays, never
// the provider. The screens open only when this node's rule set runs the
// three operations (GET ops lists them), never by a date or a version.

import { h, icon, btn, copyText, whenHere, here, postJson, appTalks, lostAnswer, short, opListed, opsOpen } from "./lib.js";
import { discover, foundWallets, sessionLink, linkButton } from "./grant.js";
import { amount, feeAmount, isAddress } from "./chain.js";
import { checkIdentityDraft, normalizeSig, ID_API } from "./identity.js";
import { layout, nodeNow } from "./send.js";
import * as K from "./aikeys.js";
import { pendingRefusal, pendingSent, askAbout, noteSent, spaceOfHeader } from "./pending.js";
import { WAITING, FINAL_SOON, afterBlock, afterWords, memo } from "./txstate.js";

// ---------------------------------------------------------------- paths and the gate
export const PV = { register: "/providers/register", listing: "/providers/listing", keys: "/providers/keys", post: "/providers/keys/post" };
export const isProviderPath = (p) => p === "/providers" || p.startsWith("/providers/");
const TX_PATH = /^\/providers\/tx\/(0x[0-9a-fA-F]{64})$/;
export const txPath = (id) => `/providers/tx/${String(id).toLowerCase()}`;
// The three operations by the names GET ops lists, and the EIP-712 types of
// their bodies (chain-tx schema.rs; a key list's two forms each a type of
// its own), so a draft whose types differ never reaches a wallet.
export const PROVIDER_OPS = ["PROVIDER_REGISTER", "PROVIDER_UPDATE", "SERVING_GRANT"];
const LISTING = [["offers", "uint8"], ["classes", "uint8"], ["docCid", "bytes"], ["docHash", "bytes32"]];
const GRANT = [["account", "address"], ["authVersion", "uint64"], ["keys", "bytes32[]"], ["keyProofs", "bytes[]"], ["keyCount", "uint8"], ["postBefore", "uint64"]];
export const SPECS = {
  REGISTER: { op: "PROVIDER_REGISTER", primary: "ProviderRegister", fields: [...LISTING, ["contact", "bytes[]"]] },
  UPDATE: { op: "PROVIDER_UPDATE", primary: "ProviderUpdate", fields: [["expectedVersion", "uint32"], ...LISTING, ["pause", "uint8"], ["contact", "bytes[]"]] },
  OWN: { op: "SERVING_GRANT", primary: "ServingGrantOwn", fields: [...GRANT, ["postBeforeSeconds", "uint64"]], variantCase: 2 },
  POST: { op: "SERVING_GRANT", primary: "ServingGrantPost", fields: [...GRANT, ["anchorEpoch", "uint64"], ["anchorMix", "bytes32"], ["signature", "bytes"]], variantCase: 1 },
};
// These screens open only while this node's rule set runs all three:
// opListed(pvOps(S), ...PROVIDER_OPS), over their own read of GET ops.
// Transactions lists each while the chain runs its own (txEntries).
export const pvOps = (S) => (S.pv ? S.pv.ops : undefined);

const ZERO32 = "0x" + "0".repeat(64);
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => lc(a) === lc(b) && a != null && b != null;
const mono = (a) => h("span.mono", short(a));
const curOf = (S) => (S.chain && S.chain.currency ? S.chain.currency.symbol : "$fake6529");
const sec = (ms) => Math.floor(Number(ms) / 1000);
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const upFirst = (t) => t.charAt(0).toUpperCase() + t.slice(1);
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
// The next hour boundary after a block of time t, and the second: a key a
// list leaves out stops at the first, a new key starts at the second.
const nextHour = (t) => (Math.floor(t / K.HOUR_MS) + 1) * K.HOUR_MS;
const secondHour = (t) => nextHour(t) + K.HOUR_MS;
// The same, said of a key list not in a block yet.
const LEFT_OUT = "Keys left out stop at the next full hour after it's in a block, and new keys start an hour after that.";

// ---------------------------------------------------------------- what the page reads
const pv = (S) => S.pv || (S.pv = { ops: undefined, tx: {}, ex: {} });
// app.js's reads: the chain and GET ops (the gate), on these screens; on a
// change's own page, where it is (GET tx, every 3 s)
// and, once a block holds it, its record (the explorer's GET chain/tx).
// `changed` marks the page to be drawn again.
export function providerReads(S, get, changed) {
  const V = pv(S);
  const gate = () => (V.ops === undefined ? "u" : opListed(V.ops, ...PROVIDER_OPS) ? "open" : "shut");
  const was = gate();
  // a read that fails with anything but a 404 (a 503, a timeout) is said, and
  // asked again every 10 s until one answers
  get("pv:ops", `${ID_API}/ops`, V.ops === undefined ? 10000 : 60000, (v) => { V.ops = (v && v.data) || null; V.opsFailed = false; if (gate() !== was) changed(); },
    (e) => { if (e && e.status === 404) { V.ops = null; if (was !== "shut") changed(); } else if (V.ops === undefined && !V.opsFailed) { V.opsFailed = true; changed(); } });
  get("chain", "/api/v1/chain", 10000, (v) => { S.chain = v; }, (e) => { if (e && e.status === 404) S.chain = null; });
  const m = TX_PATH.exec(S.path);
  if (!m) return;
  const id = lc(m[1]);
  const t = V.tx[id];
  const done = t && (t.status === "final" || t.status === "failed");
  get(`pv:tx:${id}`, `${ID_API}/tx/${id}`, done ? 60000 : 3000, (v) => { V.tx[id] = (v && v.data) || null; changed(); }, (e) => { if (e && e.status === 404) { V.tx[id] = null; changed(); } });
  if (t && t.status && t.status !== "pending") get(`pv:ex:${id}`, `/api/v1/chain/tx/${id}`, done ? 60000 : 5000, (v) => { V.ex[id] = v; changed(); }, () => {});
}

// The screen the reads add up to, a word for each, so the tests can hold
// each one.
export function screenOf(S) {
  const c = S.chain, ops = pvOps(S);
  if (c === undefined) return "loading";
  if (c === null) return "no-chain";
  if (c.state === "off" || c.state === "stopped") return "chain-off";
  if (c.state === "before_start") return "chain-soon";
  if (c.state === "catching_up") return "catching-up";
  if (ops === undefined) return S.pv && S.pv.opsFailed ? "no-answer" : "loading";
  if (ops === null) return "no-routes";
  if (!opListed(ops, ...PROVIDER_OPS)) return "not-open";
  return "open";
}

// ---------------------------------------------------------------- the flow
const flow = (S) => S.pvf || (S.pvf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, draft: null, handover: null, seen: {} });
export function resetProviderFlow(S) { if (S.pvf) Object.assign(S.pvf, { phase: "idle", msg: null, form: {}, pre: null, draft: null, handover: null }); }

// ---------------------------------------------------------------- Transactions
// The four screens, as Transactions' group (txfamilies.js txEntries), only
// while GET ops lists all three of the row's operations, as the screens
// themselves open; the page lists each while the chain runs the operation
// it sends, and each opens empty, with no unsigned choice from an earlier
// visit. Never by a date or a rule version number.
export function txEntries(S) {
  if (!opsOpen(S, ...PROVIDER_OPS)) return null;
  const e = (route, glyph, name, line, op) => ({ route, glyph, name, line, op, start: resetProviderFlow });
  return { key: "ai", label: tr("AI providers"), entries: [
    e(PV.register, "chip", tr("Become an AI provider"), tr("Lists a wallet as a 6529 AI provider. That wallet signs and pays the fee."), "PROVIDER_REGISTER"),
    e(PV.listing, "cert", tr("Change your provider listing"), tr("What you offer, where you're reached, or a pause. The provider's wallet signs and pays the fee."), "PROVIDER_UPDATE"),
    e(PV.keys, "key", tr("Publish serving keys"), tr("The keys your AI computers sign with. The provider's wallet signs."), "SERVING_GRANT"),
    e(PV.post, "in", tr("Post a signed key list"), tr("One a provider's wallet signed and gave you. Your wallet pays the fee."), "SERVING_GRANT"),
  ] };
}
const isBusy = (F) => ["connecting", "drafting", "signing", "sending"].includes(F.phase);

// Small reads a form needs, asked once and kept a while (identity.js's
// pattern): undefined while asked, "?" when the node didn't say, which is
// asked again after 15 s at most whatever the read's own time.
const UNSAID_MS = 15000;
function asked(S, A, key, load, ttl) {
  const F = flow(S), now = Date.now();
  const v = F.ask[key];
  if (v && "at" in v && now - v.at < (v.value === "?" ? Math.min(ttl, UNSAID_MS) : ttl)) return v.value;
  if (v && v.busy) return v.value;
  F.ask[key] = { busy: true, value: v && "value" in v ? v.value : undefined };
  load().then((value) => { F.ask[key] = { at: Date.now(), value }; A.rerender(); }, () => { F.ask[key] = { at: Date.now(), value: "?" }; A.rerender(); });
  return v && "value" in v ? v.value : undefined;
}
const answerOf = (path) => fetch(path, { credentials: "same-origin", cache: "no-store" }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
const dataOr404 = (r) => (r.status === 404 ? false : r.status === 200 && r.body && r.body.data ? r.body.data : "?");
// A wallet's provider record (GET providers/{address} at the head): its
// JSON, false for none.
export const recordOf = (S, A, a) => asked(S, A, `p:${lc(a)}`, () => answerOf(`${ID_API}/providers/${lc(a)}?at=head`).then(dataOr404), 15000);
// A serving key's owner (GET providers/keys/{key}): { provider, keyIndex,
// listed }, false for a key no provider ever listed.
const ownerOf = (S, A, k) => asked(S, A, `o:${lc(k)}`, () => answerOf(`${ID_API}/providers/keys/${lc(k)}?at=head`).then(dataOr404), 30000);
// The point of the chain a signed list names (GET anchor, at the
// finalized block): { epoch, mix, until }, a list naming it posted only
// before `until`, the earlier of a week after the point ended and the
// chain's deletion of its random number; false where the node names none.
// With `epoch`, that epoch's, at the head, for a list to post, read again
// after 15 s: false for one not reached here yet or no longer held.
const anchorJson = (r) => {
  const d = r.status === 200 && r.body ? r.body.data : null;
  if (d && Number.isSafeInteger(Number(d.epoch)) && /^0x[0-9a-f]{64}$/.test(lc(d.mix)) && Number.isSafeInteger(Number(d.until))) return { epoch: Number(d.epoch), mix: lc(d.mix), until: Number(d.until) };
  return r.status === 404 ? false : "?";
};
const anchorOf = (S, A) => asked(S, A, "anchor", () => answerOf(`${ID_API}/anchor`).then(anchorJson), 60000);
const anchorAt = (S, A, e) => asked(S, A, `an:${e}`, () => answerOf(`${ID_API}/anchor/${e}?at=head`).then(anchorJson), 15000);
// How close to a list's end the page still posts it: a transaction needs
// time to reach a block.
const POST_MARGIN_MS = 120_000;
// A wallet's balance in base units, "0" for none on the chain.
const balanceOf = (S, A, a) => asked(S, A, `b:${lc(a)}`, () => answerOf(`/api/v1/chain/account/${lc(a)}`).then((r) => (r.status === 404 ? "0" : r.status === 200 && r.body && digits(String(r.body.available)) ? String(r.body.available) : "?")), 15000);

// Proofs and keys checked once each: the checks are plain arithmetic, a few
// milliseconds each, and the page draws again on every key typed.
function enrollableKey(S, k) {
  const F = flow(S), key = `e:${lc(k)}`;
  if (!(key in F.seen)) F.seen[key] = K.enrollable(lc(k));
  return F.seen[key];
}
const proofHolds = (S, k, proof, account) => proofOk(S.chain.network_id, k, proof, account);
// Whether `proof` is `k`'s proof that it serves `account` on network `net`,
// each answer kept: the forms and the records draw again every few seconds,
// and a record of a long list would check its proofs each time.
const PROOFS = new Map();
function proofOk(net, k, proof, account) {
  const key = [net, k, proof, account].map(lc).join(":");
  if (!PROOFS.has(key)) {
    if (PROOFS.size >= 4096) PROOFS.clear();
    const d = K.popDigest(lc(net), lc(k), lc(account));
    PROOFS.set(key, !!d && K.verifyEd25519(lc(k), d, lc(proof)));
  }
  return PROOFS.get(key);
}

// ---------------------------------------------------------------- the page
const TITLES = { [PV.register]: "Become an AI provider.", [PV.listing]: "Change your provider listing.", [PV.keys]: "Publish serving keys.", [PV.post]: "Post a signed key list." };
const LEDES = {
  [PV.register]: "Lists a wallet as a 6529 AI provider: what it offers and where it's reached. Serving keys come next.",
  [PV.listing]: "Changes what your provider offers or where it's reached, or pauses it so it takes no requests.",
  [PV.keys]: "Serving keys are the keys your AI computers sign their work with. This list replaces the one on the chain.",
  [PV.post]: "Posts serving keys a provider's wallet signed and handed to you. Your wallet pays the fee.",
};
export function providersPage(S, A) {
  const p = S.path;
  const tx = TX_PATH.exec(p);
  const top = { on: "transactions", crumb: tr("AI provider") };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap.idpage", kids)), tab: "transactions", title: tr("AI provider") });
  const sc = screenOf(S);
  if (sc === "loading") return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (sc === "no-answer") return wrap(answer(tr("AI providers"), tr("This validator didn't answer. This page asks it again every few seconds.")));
  if (sc === "no-chain") return wrap(answer(tr("AI providers aren't here yet."), tr("This release of the validator doesn't run the 6529 chain.")));
  if (sc === "chain-off") return wrap(answer(tr("AI providers"), tr("The 6529 chain isn't running on this computer now.")));
  if (sc === "chain-soon") return wrap(answer(tr("AI providers"), tr("AI providers open once the 6529 chain starts and its rules take them.")));
  if (sc === "catching-up") return wrap(answer(tr("AI providers"), tr("This computer is catching up with the 6529 chain. These screens open once it has the latest blocks.")));
  if (sc === "no-routes") return wrap(answer(tr("AI providers aren't here yet."), tr("This release of the validator doesn't read AI providers. They come with an update.")));
  if (sc === "not-open") return wrap(answer(tr("AI providers aren't open yet."), tr("They open with a chain update. This page shows them once the chain's rules take them.")));
  if (tx) return wrap(changePage(S, A, lc(tx[1])));
  if (!TITLES[p]) return wrap(answer(tr("AI providers"), tr("Choose what to do on Transactions."), h("div.btns", btn(tr("Open Transactions"), { href: "/transactions" }))));
  return wrap(screen(S, A, p));
}
function answer(title, lede, extra) {
  return h("div.idanswer", { "data-answer": "" }, h("h1.h1.mb12", title), h("p.lede", lede), extra ? h("div.mt24", extra) : null);
}

// One input screen: its headline and line, the form, what it does, the fee
// and who pays, the wallet and what to check in it, then Sign.
function screen(S, A, path) {
  const F = flow(S);
  const head = [h("h1.h1", TITLES[path]), h("p.lede", LEDES[path])];
  const lay = (body, side) => layout(".idflow", head, body, side);
  if (S.session && S.session.admin === false) return lay([h("p.cap.mt16", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to make changes."))], []);
  if (appTalks(S)) return lay(appWindow(S, A, path), []);
  discover(() => A.rerender());
  if (!F.wallet) return lay(chooseWallet(S, A), otherWays(S, A, path));
  listen(S, A, F.wallet);
  // a signed key list made here: the text to hand on, nothing else
  if (path === PV.keys && F.handover && same(F.handover.account, F.account)) return lay(handoverView(S, A), [walletCard(S, A, { who: { ok: true, words: tr("The provider's wallet. It signed the list.") } })]);
  const form = formFor(S, A, path);
  const busy = isBusy(F);
  const ready = form.ready && form.who.ok && !form.blocked;
  // a complete transaction is drafted in the background, so the fee and the
  // check card show the draft's own limit before anything is signed
  if (!busy && form.tx) preDraft(S, A, ready ? draftReq(form.spec()) : null);
  const fee = ready && form.tx ? feeLine(S, A, form) : null;
  const can = ready && !(fee && fee.short);
  const msg = F.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", F.msg))) : null;
  const what = form.what && ready ? h("div.idfee.idwhat", { "data-what": "" }, form.what) : null;
  const check = () => (can || busy) && form.check ? form.check() : null;
  const action = () => actionRow(S, A, form, can);
  const body = busy
    ? [h("div.phone-only.waitfirst", action(), check()), form.fields, what, fee && fee.node, msg, h("div.wide-only", action())]
    : [form.fields, what, fee && fee.node, msg, h("div.phone-only.idcards", walletCard(S, A, form), check()), action()];
  return lay(body, [h("div.wide-only.idcards", walletCard(S, A, form), check())]);
}

// ---------------------------------------------------------------- the wallet
// The wallets this page listens to, kept here: a wallet's announcement may
// be frozen, and no page script writes to a wallet, its info or its provider.
const LISTENING = new WeakSet();
function listen(S, A, w) {
  if (!w || !w.provider || typeof w.provider.on !== "function" || LISTENING.has(w.provider)) return;
  LISTENING.add(w.provider);
  try {
    w.provider.on("accountsChanged", (accounts) => {
      const F = flow(S);
      if (F.wallet !== w) return;
      const a = accounts && accounts[0] ? String(accounts[0]) : "";
      if (isAddress(a)) { F.account = a; F.msg = null; F.pre = null; A.rerender(); }
    });
  } catch (_) { /* a wallet without events: the next press asks again */ }
}
function chooseWallet(S, A) {
  const F = flow(S), wallets = foundWallets();
  return [wallets.length ? h("div.card", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connect(S, A, w) },
      w.info.icon && /^data:image\/(png|svg\+xml|webp|jpeg|gif);/i.test(w.info.icon) ? h("img", { src: w.info.icon, alt: "" }) : h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()),
      h("span", w.info.name || tr("Browser wallet"), h("small", F.phase === "connecting" && F.wallet === w ? tr("Connecting…") : "found"))))))
    : h("div.card.dashed", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is, or one of the other ways."))),
  F.msg ? h("p.fielderr", icon("alert", "g"), F.msg) : null,
  h("div.btns.mt20", btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet" }))];
}
function otherWays(S, A, path) {
  return h("div.card", h("span.label", tr("Other ways to sign")), h("ul.list.tight",
    h("li", icon("globe", "g"), h("span", h("b", tr("Another browser on this computer. ")), tr("Copy a one-time link, then paste it into the address bar of the browser with your wallet."), h("br"), linkButton(S, A, false, path))),
    h("li", icon("key", "g"), h("span", h("b", tr("A hardware wallet. ")), "Connect it through MetaMask or Rabby in your browser."))));
}
function appWindow(S, A, path) {
  const url = sessionLink(S, A, path);
  return [h("div.btns", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer", "aria-disabled": url ? null : "true", onclick: (e) => { if (!url) { e.preventDefault(); A.flash(tr("The link is on its way. Press again in a moment.")); } } }, icon("globe", ""), h("span", tr("Sign in your browser")))),
    h("p.cap.mt12", tr("This opens the step in your default browser, signed in. Your wallet signs there."))];
}
async function connect(S, A, w) {
  const F = flow(S);
  const req = ++F.req;
  Object.assign(F, { wallet: w, phase: "connecting", msg: null });
  A.rerender();
  try {
    const accounts = await w.provider.request({ method: "eth_requestAccounts" });
    if (F.req !== req) return;
    const acct = accounts && accounts[0] ? String(accounts[0]) : "";
    if (!isAddress(acct)) throw Object.assign(new Error("no wallet"), { code: -1 });
    Object.assign(F, { account: acct, phase: "idle" });
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { wallet: null, phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${w.info.name || "your wallet"}. Nothing was connected.` : tr`${w.info.name || "Your wallet"} didn't answer. Try again.` });
  }
  A.rerender();
}
function walletCard(S, A, form) {
  const F = flow(S), name = F.wallet.info.name || "Your wallet";
  const who = form.who || { ok: true, words: "" };
  const line = h(who.ok ? "div.wline" : "div.wline.bad", icon(who.ok ? "checkc" : "alert", "g"), h("span", who.words));
  return h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", (name || "?").slice(0, 1)), name), h("div.waddr", short(F.account)), line,
    !who.ok ? h("div.btns.mt16", btn(tr("Connect again"), { cls: "btn-sm btn-ghost", on: () => connect(S, A, F.wallet) })) : null);
}

// ---------------------------------------------------------------- the fee
// The draft request for a transaction, as Sign sends it.
const draftReq = (spec) => (spec ? { opType: spec.op, ...(spec.variantCase ? { variantCase: spec.variantCase } : {}), principal: null, signer: lc(spec.signer), body: spec.body } : null);
// A complete transaction is drafted once the holder stops typing (600 ms),
// and again when a field changes: a draft changes nothing on the chain.
const PRE_MS = 600;
function preDraft(S, A, req) {
  const F = flow(S);
  let key = null;
  try { key = req ? JSON.stringify(req) : null; } catch (_) { key = null; }
  if (!key) { if (F.preT) clearTimeout(F.preT); F.preT = null; F.pre = null; return; }
  if (F.pre && F.pre.key === key) return;
  if (F.preT) clearTimeout(F.preT);
  F.pre = { key, state: "wait" };
  F.preT = setTimeout(() => {
    F.preT = null;
    if (!F.pre || F.pre.key !== key) return;
    postJson(`${ID_API}/draft`, req).then((r) => {
      if (!F.pre || F.pre.key !== key) return;
      const fee = r && r.data && r.data.fee;
      F.pre = fee && digits(String(fee.maxFee)) ? { key, state: "ok", maxFee: String(fee.maxFee), worst: digits(String(fee.worst)) ? String(fee.worst) : null } : { key, state: "fail" };
      A.rerender();
    }, (e) => { if (F.pre && F.pre.key === key) { F.pre = { key, state: "fail", words: refusalWords(e) }; A.rerender(); } });
  }, S.pvPreMs != null ? S.pvPreMs : PRE_MS);
}
// What the payer must hold (chain-exec fees.rs `cover`, no tip): the lower
// of the signed limit and the worst case at the draft's terms.
const reserveOf = (maxFee, worst) => { const m = BigInt(maxFee); return worst != null && BigInt(worst) < m ? BigInt(worst) : m; };
// The fee line: the most it can cost, and the wallet that pays it, always
// the signing wallet's own balance (these transactions carry no identity).
function feeLine(S, A, form) {
  const F = flow(S), cur = curOf(S), payer = lc(F.account);
  const pre = F.draft && F.draft.fee ? { maxFee: String(F.draft.fee.maxFee), worst: F.draft.fee.worst != null ? String(F.draft.fee.worst) : null } : F.pre && F.pre.state === "ok" ? F.pre : null;
  F.shownMost = pre ? pre.maxFee : null;
  if (!pre) return { node: F.pre && F.pre.state === "fail" ? h("div.fnote.bad", icon("alert", "g"), h("span", F.pre.words || tr("This validator couldn't work out the fee. Sign tries again."))) : h("p.idfee", tr("Fee: working it out…")), short: !!(F.pre && F.pre.words), most: null };
  const bal = balanceOf(S, A, payer);
  // a signed list's poster pays; when that is the provider's own wallet, it says so
  const by = form.poster && !form.mine ? ["Your wallet pays it: ", mono(payer)] : form.poster ? ["Paid by this wallet, the provider's own, ", mono(payer)] : ["Paid by this wallet, ", mono(payer)];
  const line = h("p.idfee", tr`Fee: up to ${feeAmount(pre.maxFee, true)} ${cur}. `, by, digits(bal) ? `, which holds ${amount(bal)}.` : ".", form.poster && !form.mine ? tr(" The provider's wallet pays nothing.") : "");
  const need = reserveOf(pre.maxFee, pre.worst);
  if (!digits(bal) || BigInt(bal) >= need) return { node: line, short: false, most: pre.maxFee };
  return { node: h("div.idfeewrap", line, h("div.fnote.bad", icon("alert", "g"), h("span", tr`This wallet holds ${amount(bal)} ${cur}, less than the fee. Send it a little ${cur} from another wallet.`))), short: true, most: pre.maxFee };
}

// ---------------------------------------------------------------- the forms
// Each form: { fields, ready, blocked, who ({ ok, words }: the connected
// wallet), tx (it is a transaction this page drafts), spec() (the
// transaction: op, variantCase, signer, body, compare: the body as the
// draft must carry it), check() (what the wallet shows), what (what the
// chain holds after), poster (the signed form's second step), record (what
// the change's page says it was) }.
function formFor(S, A, path) {
  const F = flow(S), f = F.form || (F.form = {});
  const busy = isBusy(F);
  const acct = lc(F.account), name = F.wallet.info.name || "your wallet";
  const note = (n) => (n ? h("div", { class: `fnote ${n[0]}` }, icon(n[0] === "ok" ? "checkc" : n[0] === "bad" ? "alert" : "info", "g"), h("span", n[1])) : null);
  const field = (label, extra, input, ...notes) => h("div.fld", h("span.fl", h("span.flname", label, busy ? icon("lock", "g lockmark") : null), extra || null), input, notes.map((n) => n || null));
  const C = { S, A, F, f, busy, acct, name, note, field };
  if (path === PV.post) return postForm(C);
  const rec = recordOf(S, A, acct);
  const waiting = (words) => ({ fields: h("div.card.sendcard", note(["dim", words])), ready: false, blocked: true, who: { ok: true, words: tr("Checking this wallet…") } });
  if (rec === undefined) return waiting("Checking whether this wallet is a provider…");
  if (rec === "?") return { ...waiting("This validator didn't say whether this wallet is a provider. It asks again in a moment."), who: { ok: false, words: tr("Not checked yet.") } };
  if (path === PV.register) {
    if (rec) return { fields: h("div.card.sendcard", note(["bad", tr("This wallet is already an AI provider. Change its listing instead.")]), h("div.btns.mt16", btn(tr("Change the listing"), { href: PV.listing, cls: "btn-ghost" }))), ready: false, blocked: true, who: { ok: false, words: [tr("This wallet is a provider already. Switch in "), name, " to another wallet to register it."] } };
    return listingForm(C, null);
  }
  if (!rec) {
    return { fields: h("div.card.sendcard", note(["bad", tr("This wallet isn't an AI provider yet.")]), h("div.btns.mt16", btn(tr("Become an AI provider"), { href: PV.register, cls: "btn-ghost" }))), ready: false, blocked: true, who: { ok: false, words: [tr("Not a provider. Switch in "), name, " to your provider's wallet."] } };
  }
  return path === PV.listing ? listingForm(C, rec) : keysForm(C, rec);
}

// A chip that toggles: aria-pressed says its state.
const chip = (C, on, label, click) => h("button", { type: "button", class: `idchip${on ? " on" : ""}`, "aria-pressed": on ? "true" : "false", disabled: C.busy, onclick: click }, label);
const textBox = (C, key, label, rows, placeholder) => h("span", { class: `inp addr${C.busy ? " locked" : ""}` }, h("textarea.v.mono", { rows: String(rows), "aria-label": label, autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder, disabled: C.busy, oninput: (e) => { C.f[key] = e.target.value; C.A.rerender(); } }, C.f[key] || ""));
const lineBox = (C, key, label, placeholder) => h("span", { class: `inp${C.busy ? " locked" : ""}` }, h("input.v.mono", { type: "text", "aria-label": label, autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder, value: C.f[key] || "", disabled: C.busy, oninput: (e) => { C.f[key] = e.target.value.trim(); C.A.rerender(); } }));

// The listing's own fields, read from the form: { offers, classes, contact
// (hex), docCid (hex), docHash, problems }; shared by Become and Change.
export function listingOf(f) {
  const offers = Number(f.offers) || 0, classes = offers & K.AI_MODELS ? Number(f.classes) || 0 : 0;
  const c = K.contactList(f.contacts);
  const cid = K.cidBytes(f.cid);
  const raw = cid.bytes ? K.rawCidHash(cid.bytes) : null;
  const hashText = String(f.hash || "").trim().toLowerCase();
  let docHash = ZERO32, hashProblem = null;
  if (cid.bytes && cid.bytes.length) {
    if (raw) docHash = raw;
    else if (!/^0x[0-9a-f]{64}$/.test(hashText) || hashText === ZERO32) hashProblem = hashText ? "A fingerprint is 0x and 64 characters, digits and a to f." : "Add the document's fingerprint.";
    else docHash = hashText;
  }
  return {
    offers, classes, contact: c.list, docCid: cid.bytes ? K.toHex(cid.bytes) : "0x", docHash, raw: !!raw,
    problems: { offers: K.offersProblem(offers, classes), contacts: String(f.contacts || "").trim() || f.touched ? c.problem : null, cid: cid.problem || null, hash: hashProblem },
    ok: !K.offersProblem(offers, classes) && !c.problem && !cid.problem && !hashProblem,
  };
}
// A record's listing as the form's fields, for Change.
const formOfRecord = (r) => ({ offers: r.offers, classes: r.classes, contacts: (r.contact || []).map((c) => K.contactText(c) || c).join("\n"), cid: K.cidText(r.docCid), hash: r.docHash === ZERO32 ? "" : r.docHash });

// The four kinds of AI, one plain line each (6529 AI's classes: float,
// proved, TEE, upstream).
export const KINDS_LINE = "Standard runs open models on your machines. Proved gives answers anyone can check. Secure hardware keeps prompts hidden, even from you. Another company's AI passes requests on to that company, which can read them.";

// PROVIDER_REGISTER (rec null) and PROVIDER_UPDATE (rec, the wallet's record).
function listingForm(C, rec) {
  const { S, A, F, f, busy, acct, name, note, field } = C;
  // Change starts from the listing on the chain, once a version
  if (rec && f.from !== `${acct}:${rec.version}`) { Object.assign(f, formOfRecord(rec), { from: `${acct}:${rec.version}`, pause: 0 }); }
  const L = listingOf(f);
  const offerChips = h("div.idchips", K.OFFERS.map(([bit, label]) => chip(C, !!(L.offers & bit), label, () => { f.offers = L.offers ^ bit; A.rerender(); })));
  const classChips = L.offers & K.AI_MODELS ? h("div.idchips", K.CLASSES.map(([bit, label]) => chip(C, !!(L.classes & bit), label, () => { f.classes = (Number(f.classes) || 0) ^ bit; A.rerender(); }))) : null;
  const paused = rec && rec.status === "paused";
  const pause = Number(f.pause) || 0;
  const status = rec ? field(tr("Requests"), null, h("div.idchips",
    chip(C, pause === 0, paused ? tr("Stay paused") : tr("Keep taking requests"), () => { f.pause = 0; A.rerender(); }),
    paused ? chip(C, pause === 2, tr("Resume"), () => { f.pause = 2; A.rerender(); }) : chip(C, pause === 1, tr("Pause"), () => { f.pause = 1; A.rerender(); })),
  h("p.cap.m0", paused ? tr("Paused now: the network sends it no requests.") : tr("Taking requests now. A paused provider gets none until it resumes."))) : null;
  // nothing would change (the chain refuses it, 0x100C): said, and Sign stays off
  const unchanged = rec && pause === 0 && L.offers === rec.offers && L.classes === rec.classes && lc(L.docCid) === lc(rec.docCid) && lc(L.docHash) === lc(rec.docHash) && JSON.stringify(L.contact) === JSON.stringify((rec.contact || []).map(lc));
  // a missing kind of AI is said under the kinds, anything else under the offers
  const noKind = !!(L.offers & K.AI_MODELS) && !L.classes;
  const fields = h("div.card.sendcard",
    field(tr("What it offers"), null, offerChips, note(L.problems.offers && !noKind && f.offers !== undefined ? ["bad", L.problems.offers] : null)),
    classChips ? field(tr("Kinds of AI"), null, classChips, noKind ? note(["bad", L.problems.offers]) : h("p.cap.m0", KINDS_LINE)) : null,
    field(tr("Where it's reached"), h("span", tr("Up to 3")), textBox(C, "contacts", "Where it's reached", 3, "/onion3/…:443"), note(L.problems.contacts ? ["bad", L.problems.contacts] : null), h("p.cap.m0", tr("Public on the chain for good. Copy them from your 6529 AI app."))),
    field(tr("Provider document"), h("span", tr("Optional")), lineBox(C, "cid", tr("Provider document"), "bafk…"), note(L.problems.cid ? ["bad", L.problems.cid] : null),
      L.problems.cid ? null : h("p.cap.m0", tr("The document your 6529 AI app publishes about your provider. Copy its ID from the app.")),
      L.docCid !== "0x" && !L.raw ? [lineBox(C, "hash", tr("The document's fingerprint"), "0x…"), note(L.problems.hash ? ["bad", L.problems.hash] : ["dim", tr("Its fingerprint, as your 6529 AI app shows it.")])] : null),
    status,
    unchanged ? note(["bad", tr("Nothing would change. Change a field, or pause or resume.")]) : null);
  const ready = L.ok && !unchanged;
  const cur = curOf(S);
  const body = rec
    ? { expectedVersion: rec.version, offers: L.offers, classes: L.classes, docCid: L.docCid, docHash: L.docHash, pause, contact: L.contact }
    : { offers: L.offers, classes: L.classes, docCid: L.docCid, docHash: L.docHash, contact: L.contact };
  const spec = () => ({ ...(rec ? SPECS.UPDATE : SPECS.REGISTER), signer: acct, body, compare: body });
  const offers = K.offerWords(L.offers), kinds = L.classes ? ` (${K.classWords(L.classes)})` : "";
  const reached = plural(L.contact.length, "address", "addresses");
  const what = rec
    ? [h("p.m0", pause === 1 ? tr("Your provider pauses: the network sends it no requests until you resume.") : pause === 2 ? tr("Your provider resumes taking requests.") : tr("Your listing changes. Your serving keys stay as they are.")),
      changes(rec, L, pause)]
    : [h("p.m0", mono(acct), tr` becomes a 6529 AI provider offering ${offers}${kinds}, reached at ${reached}.`), h("p.cap.m0", tr("It takes no requests until you publish serving keys."))];
  return {
    fields, ready, tx: true, spec, what,
    who: rec ? { ok: true, words: tr("The provider's wallet, so it can sign. It pays the fee.") } : { ok: true, words: tr("This wallet becomes the provider. It signs and pays the fee.") },
    check: () => checkCard(S, [
      ...(rec ? [["expectedVersion", String(rec.version), "the listing you're changing"]] : []),
      ["offers", String(L.offers), upFirst(offers)],
      ["classes", String(L.classes), L.classes ? upFirst(K.classWords(L.classes)) : "none: no AI models"],
      ["docCid", L.docCid === "0x" ? "0x" : L.docCid.slice(-8), L.docCid === "0x" ? "no document" : "the document", L.docCid !== "0x"],
      ["docHash", L.docCid === "0x" ? "" : L.docHash.slice(-8), L.docCid === "0x" ? "all zeros: no document" : "the document's fingerprint", L.docCid !== "0x"],
      ...(rec ? [["pause", String(pause), pause === 1 ? "pause" : pause === 2 ? "resume" : "no change to requests"]] : []),
      ["contact", "", `${reached}, written as hex`],
    ]),
    record: { op: rec ? "UPDATE" : "REGISTER", pause, cur },
  };
}
// What Change changes, field by field: now, and after.
function changes(rec, L, pause) {
  const rows = [];
  if (L.offers !== rec.offers || L.classes !== rec.classes) rows.push([tr("Offers"), `${upFirst(K.offerWords(rec.offers))}${rec.classes ? ` (${K.classWords(rec.classes)})` : ""}`, `${upFirst(K.offerWords(L.offers))}${L.classes ? ` (${K.classWords(L.classes)})` : ""}`]);
  const was = (rec.contact || []).map((c) => K.contactText(c) || short(c)), now = L.contact.map((c) => K.contactText(c) || short(c));
  if (JSON.stringify(was) !== JSON.stringify(now)) rows.push([tr("Reached at"), was.join(", "), now.join(", ")]);
  if (lc(L.docCid) !== lc(rec.docCid) || lc(L.docHash) !== lc(rec.docHash)) rows.push([tr("Document"), rec.docCid === "0x" ? tr("None") : tr("A document"), L.docCid === "0x" ? tr("None") : lc(L.docCid) === lc(rec.docCid) ? tr("The same, a new fingerprint") : tr("Another document")]);
  if (pause) rows.push([tr("Requests"), pause === 1 ? tr("Taking them") : tr("Paused"), pause === 1 ? tr("Paused") : tr("Taking them")]);
  if (!rows.length) return null;
  return h("table.idchecktab.pvdiff", h("thead", h("tr", h("th", ""), h("th", tr("Now")), h("th", tr("After")))), h("tbody", rows.map(([k, a, b]) => h("tr", h("td", k), h("td", a), h("td", b)))));
}

// ---------------------------------------------------------------- serving keys
// The keys typed to add, one a line: a key and its proof, as the serving
// computer prints them. [{ line, key, proof, problem }].
export function addedKeys(text) {
  return String(text == null ? "" : text).split(/\r?\n/).map((l, i) => ({ l: l.trim(), i })).filter((x) => x.l).map(({ l, i }) => {
    const m = /^(?:0x)?([0-9a-fA-F]{64})[\s,;:]+(?:0x)?([0-9a-fA-F]+)$/.exec(l);
    if (!m) return { line: i + 1, problem: "a serving key is 0x and 64 characters, digits and a to f, then its proof, 0x and 128 characters." };
    if (m[2].length !== 128) return { line: i + 1, key: `0x${m[1].toLowerCase()}`, problem: "a proof is 0x and 128 characters, digits and a to f." };
    return { line: i + 1, key: `0x${m[1].toLowerCase()}`, proof: `0x${m[2].toLowerCase()}` };
  });
}
// A key list from what the form holds, against the provider's record: the
// keys it keeps (the record's, less those marked to stop), then the ones
// added, each checked as the chain checks it. { keys, proofs, kept, added,
// stopped, problem, waiting }.
export function keyList(S, A, rec, f, account) {
  const listed = (rec.keys || []).map((k) => ({ ...k, publicKey: lc(k.publicKey) }));
  const stop = f.stop || {};
  const kept = listed.filter((k) => !stop[k.publicKey]);
  const stopped = listed.filter((k) => stop[k.publicKey]);
  const added = addedKeys(f.added);
  const seen = new Set(kept.map((k) => k.publicKey));
  let problem = null, waiting = false;
  const say = (a, words) => { if (!problem) problem = added.length > 1 || a.line > 1 ? tr`Line ${a.line}: ${words}` : upFirst(words); };
  // the chain's counts first (step 1), before any line's key or proof is
  // checked: of the keys typed, each counts once and only when the provider
  // doesn't list it already (that line says so on its own, below)
  const typed = [...new Map(added.filter((a) => a.key && !listed.some((k) => k.publicKey === a.key)).map((a) => [a.key, a])).values()];
  const count = kept.length + typed.length, fresh = typed.filter((a) => a.proof).length;
  if (count > K.MAX_KEYS) problem = tr`A key list holds at most ${K.MAX_KEYS} keys. Stop some first.`;
  else if (fresh > K.MAX_NEW) problem = tr`Add at most ${K.MAX_NEW} new keys at once. Publish the rest in a second list.`;
  for (const a of problem ? [] : added) {
    if (a.problem) { say(a, a.problem); continue; }
    if (listed.some((k) => k.publicKey === a.key)) { say(a, "this key already serves. Keep it in the list above instead of adding it."); continue; }
    if (seen.has(a.key)) { say(a, "this key is in the list twice."); continue; }
    seen.add(a.key);
    if (!enrollableKey(S, a.key)) { say(a, "this isn't a key the chain takes. Copy it again from the serving computer."); continue; }
    if (!proofHolds(S, a.key, a.proof, account)) { say(a, "this proof wasn't made by this key for this wallet on this chain. Make it again on the serving computer."); continue; }
    const o = ownerOf(S, A, a.key);
    if (o === undefined) { waiting = true; continue; }
    if (o === "?") { waiting = true; continue; }
    if (o && !same(o.provider, account)) { say(a, "this key belongs to another provider. A key serves one provider for good."); continue; }
    a.back = !!o;
  }
  const keys = [...kept.map((k) => k.publicKey), ...added.filter((a) => a.key).map((a) => a.key)];
  const proofs = added.filter((a) => a.proof).map((a) => a.proof);
  if (!problem && Number(rec.nextKeyIndex) + proofs.length > K.MAX_KEY_INDEXES) problem = tr("This provider has used all its key numbers. Register another wallet as a provider.");
  return { keys, proofs, kept, added: added.filter((a) => a.key), stopped, problem, waiting };
}

// A key in a list: short, its whole in the tooltip and its copy button.
function keyRow(C, k, tags, extra) {
  return h("li.idwrow.pvkey", h("span.idwaddr", h("span.mono", { title: k }, short(k, 6, 6))),
    h("button.idcopy", { type: "button", "aria-label": tr`Copy ${k}`, title: tr("Copy the key"), onclick: () => copyText(k).then((ok) => C.A.flash(ok ? tr("Copied.") : tr("Couldn't copy here."), !ok)) }, icon("copy", "")),
    tags.length ? h("span.idwtags", tags) : null, extra || null);
}
// When a listed key serves: "Serving since …", or "Starts …" before it does.
const servesWords = (k, now) => (Number(k.activeFrom) > now ? tr`Starts ${whenHere(sec(k.activeFrom))}` : tr`Serving since ${whenHere(sec(k.activeFrom))}`);

// SERVING_GRANT from the provider's own wallet, in either form.
function keysForm(C, rec) {
  const { S, A, F, f, busy, acct, note, field } = C;
  const now = nodeNow(S), cur = curOf(S);
  const L = keyList(S, A, rec, f, acct);
  const form = f.form === "signed" ? "signed" : "own";
  const days = [1, 3, 7].includes(Number(f.days)) ? Number(f.days) : 1;
  // a signed list names the chain's newest final point: it can be posted
  // only within 7 days after it, a minute's margin kept
  const anchor = form === "signed" ? anchorOf(S, A) : null;
  const anchorOk = form !== "signed" || (!!anchor && typeof anchor === "object" && anchor.until > now + 60_000);
  // a list can be posted until a day after it's made (6529 AI's client),
  // or up to 7 days for one handed on, no later than its point allows;
  // whole seconds, so the date a wallet shows is the exact end
  const latest = anchorOk && anchor ? Math.floor(anchor.until / 1000) * 1000 : Infinity;
  const postBefore = form === "own" ? Math.floor((now + 86_400_000) / 1000) * 1000 : Math.min(Math.floor((now + days * 86_400_000) / 1000) * 1000, latest);
  const authVersion = (BigInt(rec.grantVersion || "0") + 1n).toString();
  const all = !L.keys.length;
  const allOk = !all || f.allOk === true;
  const listed = (rec.keys || []);
  const current = listed.length ? h("ul.idwlist", listed.map((k) => {
    const off = !!(f.stop || {})[lc(k.publicKey)];
    // its state in the tag; one quiet button turns it, as a wallet's Leave on Identity
    return keyRow(C, lc(k.publicKey), [h("span", { class: `tag${off ? " partial" : ""}` }, off ? tr("Stops") : tr("Kept"))],
      h("span.pvkeyact", h("small.dim", servesWords(k, now)), h("button.idwact.quiet", { type: "button", disabled: C.busy, "aria-label": `${off ? "Keep" : "Stop"} ${short(k.publicKey, 6, 6)}`, onclick: () => { f.stop = { ...(f.stop || {}), [lc(k.publicKey)]: !off }; f.allOk = false; A.rerender(); } }, off ? tr("Keep it") : tr("Stop it"))));
  })) : h("p.cap.m0", tr("None yet."));
  const fields = h("div.card.sendcard",
    field(tr("Your keys on the chain"), h("span", tr`${listed.length} of ${K.MAX_KEYS}`), current),
    field(tr("Add keys"), h("span", tr`Up to ${K.MAX_NEW} at once`), textBox(C, "added", "Add keys", 3, "0x… key, then 0x… proof"),
      note(L.problem ? ["bad", L.problem] : L.waiting ? ["dim", tr("Checking the keys…")] : L.added.length ? ["ok", `${plural(L.added.length, "new key")}, each with its proof.`] : null),
      h("p.cap.m0", tr("One key a line, with its proof after it, as your serving computer shows them."))),
    field(tr("Who posts it"), null, h("div.idchips", chip(C, form === "own", tr("This wallet, now"), () => { f.form = "own"; A.rerender(); }), chip(C, form === "signed", tr("Someone else, later"), () => { f.form = "signed"; A.rerender(); })),
      h("p.cap.m0", form === "own" ? tr("This wallet signs the transaction and pays its fee.") : tr("This wallet signs the list and pays nothing. Whoever posts it pays the fee, such as one of your computers."))),
    form === "signed" ? field(tr("It can be posted for"), null, h("div.idchips", [1, 3, 7].map((d) => chip(C, days === d, d === 1 ? tr("A day") : d === 7 ? tr("A week") : tr`${d} days`, () => { f.days = d; A.rerender(); }))),
      anchorOk ? h("p.cap.m0", tr`Until ${whenHere(sec(postBefore))}.`) : null,
      !anchorOk ? note(anchor === undefined ? ["dim", tr("Reading the chain's latest final point…")] : anchor === "?" ? ["dim", tr("This node didn't answer. It's asked again in a moment.")] : ["bad", tr("This node can't name a recent final point of the chain yet, so a signed list can't be made now. You can publish from this wallet instead.")]) : null,
      anchorOk ? h("p.cap.m0", tr("The list is tied to the chain's latest final point, so it can be posted only within a week of it.")) : null) : null,
    all && listed.length ? field(tr("Before you sign"), null, note(["bad", tr("This stops every serving key. Your provider can't serve until you publish keys again.")]),
      h("div.idchips", chip(C, f.allOk === true, tr("Stop every key"), () => { f.allOk = !f.allOk; A.rerender(); }))) : null);
  const ready = !L.problem && !L.waiting && allOk && anchorOk && (L.keys.length > 0 || listed.length > 0 || f.allOk === true);
  const point = form === "signed" && anchorOk && anchor ? { anchorEpoch: String(anchor.epoch), anchorMix: anchor.mix } : {};
  const g = { account: acct, authVersion, keys: L.keys, keyProofs: L.proofs, postBefore: String(postBefore), ...point };
  const body = { ...g, keyCount: L.keys.length, postBeforeSeconds: K.secs(postBefore) };
  // the hours count from the block that takes it, about now
  const start = here(sec(secondHour(now))), stop = here(sec(nextHour(now)));
  const leaves = !!(L.stopped.length || all);
  const when = [
    leaves ? tr`Keys left out stop at the next full hour after it's in a block, about ${stop}.` : null,
    L.added.length ? (leaves ? tr`New keys start an hour after that, about ${start}.` : tr`New keys start at the second full hour after it's in a block, about ${start}.`) : null,
    !L.added.length && !leaves ? tr`It also ends any key list this wallet signed for number ${authVersion} that hasn't been posted.` : null,
  ].filter(Boolean).join(" ");
  const what = [
    h("p.m0", all ? tr("Every serving key stops.") : tr`Your serving keys become these ${L.keys.length}: ${[L.kept.length ? tr`${L.kept.length} kept` : null, L.added.length ? tr`${L.added.length} new` : null].filter(Boolean).join(", ")}.`,
      !all && L.stopped.length ? tr` ${plural(L.stopped.length, "key")} ${L.stopped.length === 1 ? "stops" : "stop"} serving.` : "",
      !L.added.length && !L.stopped.length && !all ? tr(" Nothing else changes.") : ""),
    h("p.cap.m0", form === "own" ? when : LEFT_OUT),
  ];
  const spec = () => ({ ...SPECS.OWN, signer: acct, body, compare: body });
  const yours = (a) => (a.back ? "back" : "new");
  return {
    fields, ready, tx: form === "own", spec, what, signed: form === "signed", grant: () => g,
    who: { ok: true, words: form === "own" ? tr("The provider's wallet, so it can sign. It pays the fee.") : tr("The provider's wallet. It signs the list; whoever posts it pays.") },
    check: () => (form === "own"
      ? checkCard(S, [[tr("account"), acct.slice(-4), "your provider's wallet", true], ["authVersion", authVersion, tr`key list number ${authVersion}`],
        [tr("keys"), "", L.keys.length ? tr`the ${plural(L.keys.length, "key")} above, as hex` : tr("none")], ["keyProofs", "", L.proofs.length ? `${plural(L.proofs.length, "proof")}, one for each new key` : "none: no new key"], ["keyCount", String(L.keys.length), plural(L.keys.length, "key")],
        ["postBefore", String(postBefore), tr`posted before ${whenHere(sec(postBefore))}`], ["postBeforeSeconds", K.secs(postBefore), "the same time, in seconds"]])
      : grantCheckCard(S, g, L.keys.length)),
    record: { op: "GRANT", added: L.added.map((a) => [a.key, yours(a)]), stopped: L.stopped.map((k) => k.publicKey), kept: L.kept.map((k) => k.publicKey), authVersion, cur },
  };
}

// What to check in the wallet for the signed form: the ChainServingGrant's
// lines, under 6529 AI's own name.
function grantCheckCard(S, g, n) {
  const F = flow(S), name = (F.wallet && F.wallet.info.name) || "your wallet";
  const rows = [
    ["purpose", tr("These keys may serve 6529 AI offers…"), "the fixed sentence: nothing else"],
    [tr("account"), lc(g.account).slice(-4), "your provider's wallet", true],
    ["networkId", lc(S.chain.network_id).slice(-4), "this chain", true],
    ["authVersion", String(g.authVersion), tr`key list number ${g.authVersion}`],
    ["postBefore", String(g.postBefore), tr`posted before ${whenHere(sec(g.postBefore))}`],
    ["keyCount", String(n), plural(n, "key")],
    ...anchorRows(g),
    [tr("keys"), "", n ? tr`the ${plural(n, "key")} above, each in full` : tr("none")],
  ];
  return h("div.card.you.checkcard.idcheck", h("h3", tr`Check this in ${name}`),
    h("p.small.idwallet", tr`${name} opens a Signature request from 6529 AI. Under Message, find these lines. It costs nothing to sign.`),
    checkTable(rows));
}
// The anchor's two lines as a wallet shows them, in words.
const anchorRows = (g) => [
  ["anchorEpoch (Chain epoch)", String(g.anchorEpoch), "a recent point of the chain: the list can be posted only within 7 days after it"],
  ["anchorMix (not every wallet shows it)", lc(g.anchorMix).slice(-4), "the chain's random number at that point, so the list fits this chain alone", true],
];
const checkTable = (rows) => h("table.idchecktab", h("thead", h("tr", h("th", tr("Your wallet shows")), h("th", tr("Means")))),
  h("tbody", rows.map(([k, v, meaning, ends]) => h("tr", h("td", h("span.idfield", k), v ? [" ", ends ? h("span.idends", "ends ", h("span.tail", v)) : h("span.tail", v)] : null), h("td", meaning || "–")))));
// What to check in the wallet for a transaction: its lines, then the fee
// limit, the draft's own figure once it's back.
function checkCard(S, lines) {
  const F = flow(S), name = (F.wallet && F.wallet.info.name) || "your wallet", cur = curOf(S);
  const most = F.draft && F.draft.fee ? String(F.draft.fee.maxFee) : F.shownMost;
  const pretty = (x) => `${amount(x, { dp: 18 }).replace(/\.?0+$/, "")} ${cur}`;
  const fee = most ? [["maxFee", most, `at most ${pretty(most)}, written with 18 decimal places`]] : [];
  return h("div.card.you.checkcard.idcheck", h("h3", tr`Check this in ${name}`),
    h("p.small.idwallet", tr`${name} opens a Signature request from this page. Under Message, find these lines.`), checkTable([...lines, ...fee]));
}

// ---------------------------------------------------------------- the signed form, handed on
// The text a signed key list travels as: what the poster's screen reads
// back, every field the chain needs and nothing else.
export const HANDOVER_TYPE = "6529-ai-key-list";
export const handoverText = (networkId, g, signature) => JSON.stringify({ type: HANDOVER_TYPE, network: lc(networkId), account: lc(g.account), authVersion: String(g.authVersion), keys: g.keys.map(lc), keyProofs: g.keyProofs.map(lc), postBefore: String(g.postBefore), anchorEpoch: String(g.anchorEpoch), anchorMix: lc(g.anchorMix), signature: lc(signature) });
// The text read back: { list } or { problem }, in words.
export function readHandover(text) {
  let v;
  try { v = JSON.parse(String(text || "").trim()); } catch (_) { return { problem: tr("That isn't a signed key list. Copy the whole text again.") }; }
  const want = ["type", "network", "account", "authVersion", "keys", "keyProofs", "postBefore", "anchorEpoch", "anchorMix", "signature"];
  // a list an older release made: the same type, and no point of the chain
  const older = want.filter((k) => k !== "anchorEpoch" && k !== "anchorMix");
  if (v && typeof v === "object" && v.type === HANDOVER_TYPE && Object.keys(v).length === older.length && older.every((k) => k in v)) return { problem: tr("This list was made by an older release and can't be posted. Ask the provider for a new one.") };
  if (!v || typeof v !== "object" || v.type !== HANDOVER_TYPE || Object.keys(v).some((k) => !want.includes(k)) || want.some((k) => !(k in v))) return { problem: tr("That isn't a signed key list. Copy the whole text again.") };
  const hex = (x, n) => typeof x === "string" && new RegExp(`^0x[0-9a-f]{${n}}$`).test(x);
  if (!hex(v.network, 64) || !isAddress(v.account) || !/^\d{1,20}$/.test(v.authVersion) || !/^\d{1,20}$/.test(v.postBefore) || !/^\d{1,20}$/.test(v.anchorEpoch) || !hex(v.anchorMix, 64) || !Array.isArray(v.keys) || !Array.isArray(v.keyProofs) || typeof v.signature !== "string" || !/^0x[0-9a-f]*$/.test(v.signature)) return { problem: tr("Part of that key list is damaged. Copy the whole text again.") };
  if (!v.keys.every((k) => hex(k, 64)) || !v.keyProofs.every((p) => typeof p === "string" && /^0x[0-9a-f]*$/.test(p))) return { problem: tr("Part of that key list is damaged. Copy the whole text again.") };
  return { list: { network: v.network, account: lc(v.account), authVersion: v.authVersion, keys: v.keys, keyProofs: v.keyProofs, postBefore: v.postBefore, anchorEpoch: v.anchorEpoch, anchorMix: v.anchorMix, signature: v.signature } };
}

// A signed key list against the chain's rules, the body's first (steps 1
// and 6, as chain-tx ai_ops check_grant runs them), then the record's (its
// handler's checks 1 to 8) against this node's state. The words for the
// first that fails; null when the chain takes it; "wait" while a read is out.
export function listProblem(S, A, g, rec, now) {
  if (g.keys.length > K.MAX_KEYS) return tr`It lists more than ${K.MAX_KEYS} keys, so the chain refuses it.`;
  if (g.keyProofs.length > K.MAX_NEW) return tr`It adds more than ${K.MAX_NEW} keys at once, so the chain refuses it.`;
  if (/^0x0{40}$/.test(g.account)) return tr("It names no provider.");
  if (BigInt(g.authVersion) < 1n) return tr("Its key list number is 0, which the chain refuses.");
  const dup = new Set();
  for (const [i, k] of g.keys.entries()) {
    if (dup.has(k)) return tr`Key ${i + 1} is listed twice, so the chain refuses it.`;
    dup.add(k);
    if (!enrollableKey(S, k)) return tr`Key ${i + 1} isn't a key the chain takes.`;
  }
  if (g.keyProofs.length > g.keys.length) return tr("It has more proofs than keys, so the chain refuses it.");
  if (g.keyProofs.some((p) => (K.hexBytes(p) || []).length !== 64)) return tr("One of its proofs isn't 64 bytes, so the chain refuses it.");
  const sp = K.signatureProblem(g.signature);
  if (sp) return tr`Its signature ${sp}, so the chain refuses it.`;
  if (lc(g.network) !== lc(S.chain.network_id)) return tr("It was signed for another network, so this chain can't take it.");
  // the record's checks: the window, the record, its number, the wallet's signature, each key
  const pb = Number(g.postBefore);
  if (pb <= now) return tr`It could be posted only until ${whenHere(sec(pb))}. Ask the provider for a new one.`;
  if (pb - now > K.MAX_POST_MS) return tr`It can be posted only in its last 7 days, from ${whenHere(sec(pb - K.MAX_POST_MS))}.`;
  // its point of the chain, at this node's head: ended, within 7 days, the
  // same random number
  const an = anchorAt(S, A, g.anchorEpoch);
  if (an === undefined || an === "?") return "wait";
  if (!an) return tr("This node hasn't reached that point of the chain yet, or it is more than a week old. Wait a minute, or ask the provider for a new list.");
  if (an.mix !== lc(g.anchorMix)) return tr("It's tied to a point on another branch of the chain, so the chain refuses it. Ask the provider for a new one.");
  if (an.until <= now) return tr`It could be posted only until ${whenHere(sec(an.until))}, a week after its point of the chain. Ask the provider for a new one.`;
  // the list's real end, the earlier of its date and its point's: too close
  // to it, the transaction would reach a block after it and the fee be lost
  const end = Math.min(pb, an.until);
  if (end - now < POST_MARGIN_MS) return tr`It can be posted only until ${whenHere(sec(end))}, too soon to reach a block. Ask the provider for a new one.`;
  if (rec === undefined) return "wait";
  if (rec === "?") return "wait";
  if (!rec) return tr("That wallet isn't an AI provider, so the chain refuses it.");
  const next = BigInt(rec.grantVersion || "0") + 1n;
  const n = BigInt(g.authVersion);
  if (n < next) return tr`It's key list number ${n}, and the provider has published number ${next - 1n} already, so it can't be posted. Ask the provider for a new one.`;
  if (n > next) return tr`It's key list number ${n}, and the provider's next is number ${next}. It can be posted only once number ${n - 1n} is on the chain.`;
  const digest = K.grantDigest(S.chain.network_id, g);
  if (!digest || !same(K.recoverAddress(digest, g.signature), g.account)) return tr("Its signature isn't the provider wallet's, so the chain refuses it.");
  const listed = new Set((rec.keys || []).map((k) => lc(k.publicKey)));
  const fresh = g.keys.filter((k) => !listed.has(lc(k)));
  // every key's owner asked at once, then read in the list's order
  const owners = g.keys.map((k) => ownerOf(S, A, k));
  if (owners.some((o) => o === undefined || o === "?")) return "wait";
  for (const [i, o] of owners.entries()) if (o && !same(o.provider, g.account)) return tr`Key ${i + 1} belongs to another provider, so the chain refuses it.`;
  if (g.keyProofs.length !== fresh.length) return fresh.length > g.keyProofs.length ? tr("It lists a key as kept that the provider no longer has, so the chain refuses it. Ask the provider for a new list.") : tr("It carries a proof for a key the provider already has, so the chain refuses it.");
  for (const [j, k] of fresh.entries()) if (!proofHolds(S, k, g.keyProofs[j], g.account)) return tr`The proof of new key ${j + 1} isn't that key's, so the chain refuses it.`;
  if (Number(rec.nextKeyIndex) + fresh.length > K.MAX_KEY_INDEXES) return tr("The provider has used all its key numbers, so the chain refuses it.");
  return null;
}

// SERVING_GRANT's signed form, posted: any wallet posts it and pays.
function postForm(C) {
  const { S, A, F, f, acct, note, field } = C;
  const now = nodeNow(S);
  const read = String(f.list || "").trim() ? readHandover(f.list) : null;
  const g = read && read.list ? read.list : null;
  const rec = g ? recordOf(S, A, g.account) : undefined;
  const why = g ? listProblem(S, A, g, rec, now) : null;
  const ok = !!g && !why;
  const listed = rec && rec.keys ? rec.keys.map((k) => lc(k.publicKey)) : [];
  const fresh = g ? g.keys.filter((k) => !listed.includes(lc(k))) : [];
  const gone = rec && g ? listed.filter((k) => !g.keys.includes(k)) : [];
  const showList = ok ? h("ul.idwlist", g.keys.map((k) => keyRow(C, k, [h("span.tag", fresh.includes(k) ? tr("New") : tr("Kept"))]))) : null;
  const fields = h("div.card.sendcard",
    field(tr("Signed key list"), null, textBox(C, "list", "Signed key list", 4, "{\"type\":\"6529-ai-key-list\", …}"),
      !read ? h("p.cap.m0", tr("Paste the whole text the provider's wallet made on Publish serving keys.")) : null,
      note(read && read.problem ? ["bad", read.problem] : why === "wait" ? ["dim", tr("Checking it against the chain…")] : why ? ["bad", why] : ok ? ["ok", [tr("Signed by the provider's wallet, "), mono(g.account), `. Key list number ${g.authVersion}.`]] : null)),
    ok ? field(tr("Its keys"), h("span", tr`${g.keys.length} of ${K.MAX_KEYS}`), g.keys.length ? showList : h("p.cap.m0", tr("None: it stops every key the provider has.")), gone.length ? note(["dim", tr`${plural(gone.length, "key")} the provider has now ${gone.length === 1 ? "stops" : "stop"} serving.`]) : null) : null,
    ok ? h("p.cap.m0", tr`It can be posted until ${whenHere(sec(g.postBefore))}.`) : null);
  const body = g ? { account: g.account, authVersion: g.authVersion, keys: g.keys, keyProofs: g.keyProofs, keyCount: g.keys.length, postBefore: g.postBefore, anchorEpoch: g.anchorEpoch, anchorMix: g.anchorMix, signature: g.signature } : null;
  // the provider's own wallet may post its list too: then it pays, and the words say so
  const mine = !!g && same(g.account, acct);
  const keysLine = g && g.keys.length ? `${plural(g.keys.length, "key")}, ${fresh.length} new` : "none, so every key stops";
  return {
    fields, ready: ok, tx: true, poster: true, mine,
    who: { ok: true, words: mine ? tr("The provider's own wallet. It posts the list and pays the fee.") : tr("This wallet posts the list and pays the fee.") },
    spec: () => ({ ...SPECS.POST, signer: acct, body, compare: body }),
    what: ok ? [h("p.m0", ...(mine ? [`You post your provider's serving keys: ${keysLine}.`] : ["You post serving keys for ", mono(g.account), `: ${keysLine}.`])),
      h("p.cap.m0", LEFT_OUT)] : null,
    check: () => ok ? checkCard(S, [[tr("account"), g.account.slice(-4), "the provider's wallet", true], ["authVersion", g.authVersion, tr`key list number ${g.authVersion}`],
      [tr("keys"), "", g.keys.length ? `the ${plural(g.keys.length, "key")} above` : tr("none")], ["keyCount", String(g.keys.length), plural(g.keys.length, "key")],
      ["postBefore", g.postBefore, tr`posted before ${whenHere(sec(g.postBefore))}`], ...anchorRows(g), [tr("signature"), g.signature.slice(-4), "the provider wallet's signature", true]]) : null,
    record: ok ? { op: "POST", provider: g.account, added: fresh.map((k) => [k, "new"]), stopped: gone, kept: g.keys.filter((k) => !fresh.includes(k)), authVersion: g.authVersion, cur: curOf(S) } : null,
  };
}

// The text to hand on, once the provider's wallet signed the list.
function handoverView(S, A) {
  const F = flow(S), H = F.handover;
  return [h("div.card.sendcard",
    h("p.statehead", icon("checkc", "g you"), h("b", tr("Signed. Hand this text to whoever posts it."))),
    h("span", { class: "inp addr" }, h("textarea.v.mono", { rows: "5", readonly: true, "aria-label": tr("The signed key list") }, H.text)),
    h("div.btns.mt16", btn(tr("Copy"), { icon: "copy", on: () => copyText(H.text).then((ok) => A.flash(ok ? tr("Copied.") : tr("Couldn't copy here."), !ok)) }), btn(tr("Done"), { href: "/transactions", cls: "btn-quiet", on: () => resetProviderFlow(S) })),
    h("p.small", tr`Anyone with this text can post it once, until ${whenHere(sec(H.postBefore))}, on Post a signed key list. They pay the fee; your wallet pays nothing.`),
    h("p.cap.m0", tr`It sets your keys only while key list number ${H.authVersion} is the next one. To cancel it before it's posted, publish a key list yourself from this wallet now: that ends it.`))];
}

// ---------------------------------------------------------------- signing
function actionRow(S, A, form, can) {
  const F = flow(S), name = F.wallet.info.name || "your wallet";
  if (isBusy(F)) {
    const words = F.phase === "signing" ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting it ready…") : F.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    return h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words),
      h("p.small.dim.m0", F.phase === "signing" ? tr`Check the table, then sign in ${name}.` : tr("Nothing changes until you sign."))),
      F.phase === "signing" ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { F.req++; Object.assign(F, { phase: "idle", draft: null }); A.rerender(); } }) : null);
  }
  const label = form.signed ? tr`Sign the list with ${name}` : tr`Sign with ${name}`;
  return h("div.signrow", h("div.btns", btn(label, { on: () => (form.signed ? signList(S, A, form) : start(S, A, form)), disabled: !can }), btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet" })),
    can ? h("p.cap", form.signed ? tr("Signing costs nothing and sends nothing.") : tr("Nothing changes until you sign.")) : null);
}

// The node's refusal as the page says it: the chain's words for a code it
// knows (the AI row's and the transaction's own), else its own.
const WORDS = {
  ALREADY_EXISTS: "This wallet is already an AI provider.",
  NOT_FOUND: "That wallet isn't an AI provider.",
  STALE_VERSION: "The listing or key list changed on the chain meanwhile. Reload and try again.",
  STATUS: "This provider is already paused, or already taking requests.",
  NO_CHANGE: "Nothing would change.",
  SERVING_KEY: "A key belongs to another provider, or a proof doesn't match its key.",
  BAD_PATH_OR_SIG: "The key list's signature isn't the provider wallet's.",
  EXPIRED_AT_EXECUTION: "The key list's time to be posted has passed.",
  LIMIT: "That goes over a limit of the chain.",
  NONCE: "Another transaction from this wallet went first. Try again.",
  EXPIRED: "It expired before it reached a block.",
  FEE_UNCOVERED: "The wallet's balance can't pay the fee.",
  BAD_SIGNATURE: "A signature doesn't match its wallet.",
};
export function refusalWords(e) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  if (err && err.code === "not_admitted") return tr("The chain's rules don't take this yet, so nothing was changed.");
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(err ? String(err.message || "") : "");
  if (m && WORDS[m[1]]) return tr`${WORDS[m[1]]} Nothing was changed.`;
  if (e && e.status === 404) return tr("This validator doesn't run AI providers, so nothing was changed.");
  if (e && (e.status === 503 || e.status === 504)) return tr("This validator didn't answer in time. Nothing was changed. Try again in a minute.");
  if (m) return tr`The chain refused it (${m[1].toLowerCase().replace(/_/g, " ")}). Nothing was changed.`;
  return tr("This validator couldn't prepare it. Nothing was changed. Try again in a moment.");
}

// One change at a time in the provider wallet's nonce namespace at
// principal zero (pending.js): a change of it still on its way, from this
// page or another (a Send, a merge's Finish, another provider change),
// would share this draft's nonce, and only one would land. Words, or null.
export const providerChangeWait = (S, account, changed = () => {}) => pendingRefusal(S, { principal: null, signer: account, now: nodeNow(S), changed });

// The provider changes that set or count a wallet's key list number.
const LIST_CHANGES = ["REGISTER", "UPDATE", "GRANT", "POST"];
// Why the provider's wallet shouldn't sign a key list to hand on now, in
// words; null when it can. A list carries the next key list number
// (`g.authVersion`), so it waits while this tab has a provider change of
// that wallet with no height yet, which may take that number first; and
// while a list this tab handed on for the wallet can still be posted
// (its number not reached, its postBefore not passed): two lists with
// one number, and only one can be posted. `now` in ms.
export function listSignWait(S, F, g, now, changed = () => {}) {
  const acct = lc(g.account);
  const mine = pendingSent(S, now).filter(([, r]) => LIST_CHANGES.includes(r.op) && same(r.provider, acct));
  for (const [id] of mine) askAbout(S, id, now, changed);
  if (mine.length) return tr("Your last change to this provider is still waiting for a block. Sign a key list once it's in.");
  const H = F && F.handover;
  if (H && same(H.account, acct) && BigInt(H.authVersion) >= BigInt(g.authVersion) && Number(H.postBefore) > now) {
    return tr`You handed on key list number ${H.authVersion} for this wallet, which can be posted until ${whenHere(sec(H.postBefore))}. Sign a new one after it's posted or after that time.`;
  }
  return null;
}

async function start(S, A, form) {
  const F = flow(S);
  const spec = form.spec();
  if (!spec || !form.ready || !form.who.ok) return;
  const wait = providerChangeWait(S, spec.signer, () => A.rerender());
  if (wait) { F.msg = wait; return A.rerender(); }
  const req = ++F.req;
  const name = F.wallet.info.name || "your wallet";
  const shown = F.shownMost;
  const ask = draftReq(spec);
  Object.assign(F, { phase: "drafting", msg: null, draft: null });
  A.rerender();
  let d;
  try {
    const r = await postJson(`${ID_API}/draft`, ask);
    d = r && r.data;
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", msg: refusalWords(e) });
    return A.rerender();
  }
  if (F.req !== req) return;
  const problems = d && d.typedData ? checkIdentityDraft(d.typedData, { spec: { primary: spec.primary, body: spec.fields }, body: spec.compare, principal: null, signer: spec.signer, networkId: S.chain.network_id, txId: d.txId, maxFee: d.fee && d.fee.maxFee, now: nodeNow(S), mainnet: !!(S.session && S.session.network === "mainnet") }) : ["it isn't a draft"];
  if (problems.length) {
    Object.assign(F, { phase: "idle", msg: tr`This validator prepared a different transaction from the one you asked for, so it never reached ${name}: ${problems[0]}. Nothing was changed.` });
    return A.rerender();
  }
  // fees rose since the page showed its limit: show the new one first
  if (shown != null && d.fee && BigInt(String(d.fee.maxFee)) > BigInt(shown)) {
    F.pre = { key: JSON.stringify(ask), state: "ok", maxFee: String(d.fee.maxFee), worst: d.fee.worst != null ? String(d.fee.worst) : null };
    Object.assign(F, { phase: "idle", msg: tr`Fees went up while you filled this in. The fee can now be as much as ${feeAmount(String(d.fee.maxFee), true)} ${curOf(S)}. Check it, then sign again.` });
    return A.rerender();
  }
  // the signing wallet pays: checked again at the draft's own figures
  const bal = (F.ask[`b:${lc(spec.signer)}`] || {}).value;
  if (digits(bal) && BigInt(bal) < reserveOf(String(d.fee.maxFee), d.fee.worst != null ? String(d.fee.worst) : null)) {
    Object.assign(F, { phase: "idle", msg: tr`This wallet holds ${amount(bal)} ${curOf(S)}, less than the fee. Send it a little ${curOf(S)} from another wallet. Nothing was changed.` });
    return A.rerender();
  }
  // the wallet still connected is the one the draft names
  if (!same(F.account, spec.signer)) {
    Object.assign(F, { phase: "idle", msg: tr`${name} is on ${short(F.account)} now. Switch back to ${short(spec.signer)}, then sign again. Nothing was changed.` });
    return A.rerender();
  }
  F.draft = d;
  F.phase = "signing";
  A.rerender();
  let sig;
  try {
    sig = normalizeSig(await F.wallet.provider.request({ method: "eth_signTypedData_v4", params: [F.account, JSON.stringify(d.typedData)] }));
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", draft: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was changed.` : tr`${name} didn't sign. Nothing was changed.` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { Object.assign(F, { phase: "idle", draft: null, msg: tr`${name} gave a signature the chain can't use. Nothing was changed.` }); return A.rerender(); }
  F.phase = "sending";
  A.rerender();
  const until = Number(d.typedData.message.header.expiresAt);
  const rec = { ...form.record, at: nodeNow(S), until };
  // for the gate (pending.js): this change's namespace, and whose list it moves
  const gate = { op: rec.op, provider: lc(rec.provider || spec.signer), at: rec.at, until, space: spaceOfHeader(d.typedData.message.header) };
  try {
    const r = await postJson(`${ID_API}/submit`, { unsigned: d.unsigned, signatures: [{ role: 0, keyType: 1, sig }] });
    const id = lc((r && r.data && r.data.txId) || d.txId);
    remember(S, id, rec);
    noteSent(S, id, gate);
    done(S);
    A.go(txPath(id));
  } catch (e) {
    if (F.req !== req) return;
    // the answer didn't arrive: it may have gone out, and its page follows it
    if (lostAnswer(e)) { remember(S, lc(d.txId), rec); noteSent(S, lc(d.txId), gate); done(S); return A.go(txPath(d.txId)); }
    Object.assign(F, { phase: "idle", draft: null, msg: refusalWords(e) });
    A.rerender();
  }
}
const done = (S) => { const F = flow(S); Object.assign(F, { phase: "idle", msg: null, form: {}, pre: null, draft: null }); for (const k of Object.keys(F.ask)) if (k.startsWith("p:") || k.startsWith("b:")) delete F.ask[k]; };

// The signed form's first step: the provider's wallet signs the
// ChainServingGrant (6529 AI's domain, no transaction, no fee); the page
// checks the signature is that wallet's, and shows the text to hand on.
async function signList(S, A, form) {
  const F = flow(S);
  if (!form.ready || !form.signed) return;
  const g = form.grant();
  const wait = listSignWait(S, F, g, nodeNow(S), () => A.rerender());
  if (wait) { F.msg = wait; return A.rerender(); }
  const req = ++F.req;
  const name = F.wallet.info.name || "your wallet";
  const typed = K.grantTypedData(S.chain.network_id, g);
  Object.assign(F, { phase: "signing", msg: null });
  A.rerender();
  let sig;
  try {
    sig = normalizeSig(await F.wallet.provider.request({ method: "eth_signTypedData_v4", params: [F.account, JSON.stringify(typed)] }));
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was signed.` : tr`${name} didn't sign. Nothing was signed.` });
    return A.rerender();
  }
  if (F.req !== req) return;
  // a signature this page can't recover to the provider's wallet is never handed on
  const by = sig ? K.recoverAddress(K.grantDigest(S.chain.network_id, g), sig) : null;
  if (!sig || !same(by, g.account)) {
    Object.assign(F, { phase: "idle", msg: tr`${name} signed as another wallet, or in a form the chain can't use. Nothing was handed on. Check that ${name} is on ${short(g.account)}, then sign again.` });
    return A.rerender();
  }
  F.handover = { account: g.account, authVersion: g.authVersion, postBefore: Number(g.postBefore), text: handoverText(S.chain.network_id, g, sig) };
  F.phase = "idle";
  A.rerender();
}

// ---------------------------------------------------------------- after sending
// The changes sent from this tab, so a change's own page can say what it
// was after a reload. Storage can be off: this tab's memory then.
const SENT_KEY = "validator.providers.sent";
function remember(S, id, rec) {
  (S.pvSent || (S.pvSent = {}))[lc(id)] = rec;
  try {
    const all = JSON.parse(window.sessionStorage.getItem(SENT_KEY) || "{}") || {};
    all[lc(id)] = rec;
    window.sessionStorage.setItem(SENT_KEY, JSON.stringify(all));
  } catch (_) { /* storage off */ }
}
function recalled(S, id) {
  const m = (S.pvSent || {})[lc(id)];
  if (m) return m;
  try { return (JSON.parse(window.sessionStorage.getItem(SENT_KEY) || "{}") || {})[lc(id)] || null; } catch (_) { return null; }
}
const HEADS = {
  REGISTER: ["You're an AI provider.", "Your listing is on its way.", "The listing wasn't made."],
  UPDATE: ["Your listing changed.", "Your listing is changing.", "The listing didn't change."],
  GRANT: ["Your serving keys are set.", "Your serving keys are on their way.", "The serving keys didn't change."],
  POST: ["The key list is posted.", "The key list is on its way.", "The key list wasn't posted."],
};
const STEP = (cls, title, when) => h("div", { class: `step ${cls}` }, h("span.dot", cls === "done" || cls === "ok-final" ? icon("check", "") : null), h("b", title), h("span", when));
// A change's own page: where it is (Signed, In a block, Final), what it
// was, and once a block holds it, its record, as Chain's page shows it.
function changePage(S, A, id) {
  const V = pv(S), t = V.tx[id], rec = recalled(S, id), cur = curOf(S);
  const [doneW, goingW, failW] = (rec && HEADS[rec.op]) || [tr("Done."), tr("It's on its way."), tr("It didn't go through.")];
  const link = h("dl.kv", h("dt", tr("Change ID")), h("dd", h("a.mono", { href: `/chain/tx/${id}`, "data-nav": "" }, short(id))));
  if (t === undefined) return h("p.loading", tr("Reading the change…"));
  // Seen in a block that wasn't kept (txstate.js): waiting for a later
  // block; past its expiry, to look for it first. A 503 or no answer
  // leaves the page as it was.
  const m = memo(S), fin = S.chain && S.chain.finalized ? S.chain.finalized.time : null;
  const after = afterWords(m, afterBlock(m, id, t, { finalTime: fin, until: rec && rec.until, redraw: A && A.rerender ? () => A.rerender() : null }), id, { now: nodeNow(S), at: (ms) => whenHere(sec(ms)) });
  if (after && t === null) return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", after.label ? `${after.label}.` : tr("It hasn't shown up yet.")), h("p.lede", after.note)), h("div.card.txcard", link));
  if (t === null) {
    const until = rec && Number(rec.until);
    if (until && nodeNow(S) < until + 180000) return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("It hasn't shown up yet.")), h("p.lede", tr`It can still go out until ${whenHere(sec(until))}. Don't sign it again before then. This page checks every few seconds.`)), h("div.card.txcard", link));
    return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("No such change here.")), h("p.lede", tr("This validator has no change with that ID."))));
  }
  const rv = V.ex[id] || null;
  const prov = rv ? providerOf(rv) : null;
  const record = rv ? providerRecord(S, A, rv, prov ? recordOf(S, A, prov) : null) : null;
  if (t.status === "failed") {
    const paid = t.result && digits(String(t.result.feePaid)) ? `${feeAmount(String(t.result.feePaid))} ${cur}` : null;
    const words = t.result && WORDS[t.result.name] ? WORDS[t.result.name] : tr("The chain refused it in its block.");
    return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", failW), h("p.lede", words)),
      h("div.card.bad-card.failcard", h("p.statehead.bad", icon("alert", "g"), h("span", tr`Only the fee was paid${paid ? `: ${paid}, from the signing wallet` : ""}, in block ${Number(t.height).toLocaleString("en-US")}. Nothing else changed.`))),
      h("div.card.txcard", link));
  }
  // done as soon as it is in a block with its result, with the note until
  // it is final; one with no result recorded says only where it is
  const final = t.status === "final", inBlock = final || t.status === "in_block";
  const done = final || (inBlock && !!t.result);
  return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", after ? `${after.label || WAITING}.` : done ? doneW : goingW),
    h("p.lede", after ? after.note : final ? nextWords(rec) : done ? `${FINAL_SOON}. ${nextWords(rec)}` : inBlock ? tr`It's in a block. ${FINAL_SOON}. You can close this page.` : tr("It's waiting for a block, which usually takes under a minute."))),
  h("div.card.txcard", h("div.steps.txsteps", STEP("done", tr("Signed"), ""), STEP(inBlock ? "done" : "now", tr("In a block"), t.height != null ? tr`Block ${Number(t.height).toLocaleString("en-US")}` : tr("Waiting")), STEP(final ? "ok-final" : inBlock ? "now" : "", tr("Final"), "")), link),
  record);
}
const nextWords = (rec) => (!rec ? tr("It's on the chain.") : rec.op === "REGISTER" ? tr("Publish your serving keys next, so your computers can serve.") : rec.op === "UPDATE" ? (rec.pause === 1 ? tr("Your provider is paused. It takes no requests until you resume.") : tr("The new listing is on the chain.")) : tr("Keys left out stop at the next hour, and new keys start an hour after that."));

// ---------------------------------------------------------------- the record
// A provider change's record from the explorer's transaction JSON (node-api
// TxView, with `op`: its type and its fields, chain-api tx_ops): what it
// set, who signed and who paid. Chain's transaction page and a change's own
// page draw it. `now`: the provider's record at the head (GET providers),
// for the keys a list stopped; optional.
// The `op` type the node names each provider kind's fields by.
const OP_TYPES = { "0x1004": "provider_register", "0x1005": "provider_update", "0x1009": "serving_grant" };
// A provider change's `op`, only when its type is its kind's; else null.
const opOf = (t) => {
  const op = t && t.op, type = t ? OP_TYPES[lc(t.kind)] : null;
  return type && op && typeof op === "object" && op.type === type ? op : null;
};
// The codes their handlers refuse with (chain-tx codes.rs), by the names
// WORDS says them by; a result gives the code alone.
const CODES = { "0x1001": "STALE_VERSION", "0x1002": "NOT_FOUND", "0x1003": "ALREADY_EXISTS", "0x1006": "LIMIT", "0x100c": "NO_CHANGE", "0x100e": "EXPIRED_AT_EXECUTION", "0x3008": "SERVING_KEY", "0x3043": "BAD_PATH_OR_SIG", "0x305c": "STATUS" };
const bigOf = (x) => { try { return /^\d+$/.test(String(x)) ? BigInt(String(x)) : null; } catch (_) { return null; } };
// `now`: the provider's record at the head; `before`: its record just
// before the change's block. Either may be null.
export function recordFacts(t, now, before = null) {
  const op = opOf(t);
  if (!op) return null;
  const went = !!(t.result && t.result.ok);
  const from = lc(t.from);
  if (op.type !== "serving_grant") {
    return {
      kind: op.type === "provider_register" ? "register" : "update", went, provider: from, payer: from,
      offers: Number(op.offers) || 0, classes: Number(op.classes) || 0,
      contacts: (Array.isArray(op.contact) ? op.contact : []).map((c) => K.contactText(c) || c), doc: typeof op.doc_cid === "string" && op.doc_cid !== "0x" ? K.cidText(op.doc_cid) : null,
      requests: op.type === "provider_register" ? "new" : op.pause === "pause" ? "paused" : op.pause === "resume" ? "resumed" : "same",
    };
  }
  if (!isAddress(String(op.provider))) return null;
  const account = lc(op.provider), keys = (Array.isArray(op.keys) ? op.keys : []).map(lc), proofs = (Array.isArray(op.key_proofs) ? op.key_proofs : []).map(lc);
  // which keys were new: the proofs are the new keys', in order, each made by
  // its own key (the chain's check 7); null while it didn't go through
  const fresh = new Set();
  if (went && t.netId) {
    let j = 0;
    for (const k of keys) {
      if (j >= proofs.length) break;
      if (proofOk(t.netId, k, proofs[j], account)) { fresh.add(k); j++; }
    }
  }
  const at = t.block ? Number(t.block.time) : null;
  const number = bigOf(op.number);
  // The keys it stopped, exactly: the provider's record just before its
  // block (GET providers ?height=H-1), when that record's key list is the
  // one this list was the next number of. What it listed then and this list
  // leaves out.
  const prior = went && number !== null && !!before && typeof before === "object" && Array.isArray(before.keys) && bigOf(before.grantVersion || "0") === number - 1n;
  // Else the keys that stopped at this block's next hour, as the provider's
  // record at the head says. Another list in the same hour stops keys at the
  // same time, so the record says when, and that it may be either list's.
  // Only from a record that has seen this list (its number at least this
  // one's): one read just before the block would show none stopped. null
  // when it can't say: no such record, or `retired` at its most (api_mode
  // providers.rs RETIRED_MOST), where older keys are left out.
  const whole = !!now && Array.isArray(now.retired) && now.retired.length < RETIRED_MOST && number !== null && (bigOf(now.grantVersion || "0") ?? -1n) >= number;
  const stopped = !went || !at ? null
    : prior ? before.keys.map((k) => lc(k.publicKey)).filter((k) => !keys.includes(k))
      : whole ? now.retired.filter((k) => Number(k.retiredAt) === nextHour(at)).map((k) => lc(k.publicKey)).filter((k) => !keys.includes(k)) : null;
  return {
    kind: "grant", went, provider: account, payer: from, signed: op.form === "signed", number: String(op.number),
    keys: keys.map((k) => ({ key: k, fresh: went && t.netId ? fresh.has(k) : null })), stopped, exact: !!prior && !!at,
    starts: at ? nextHour(at) + K.HOUR_MS : null, stops: at ? nextHour(at) : null, postBefore: op.post_before != null ? Number(op.post_before) : null,
  };
}
// The keys a list stopped, as the provider's record can tell them apart.
export const STOPPED_BY = "Keys left out by this list, or by another key list posted in the same hour.";
// The most retired keys GET providers lists (api_mode providers.rs RETIRED_MOST).
const RETIRED_MOST = 60;
// The provider a change names: a key list's provider, a listing's signer;
// null for any other transaction.
export const providerOf = (t) => {
  const op = opOf(t);
  if (!op) return null;
  const a = String(op.type === "serving_grant" ? op.provider : t.from);
  return isAddress(a) ? lc(a) : null;
};
// A provider's record at height N (GET providers ?height=N), with the block
// it was read at (the answer's `read`): { data, height, root }; false where
// the node doesn't hold that height or the provider had no record; "?"
// when the node didn't answer. Kept an hour, under the block it was asked
// for as well as the height.
const recordAt = (S, A, a, height, of) => asked(S, A, `p:${lc(a)}@${height}:${lc(of)}`, () => answerOf(`${ID_API}/providers/${lc(a)}?height=${height}`).then((r) => {
  const read = r.body && r.body.read;
  if (r.status === 200 && read && r.body.data && typeof read.root === "string") return { data: r.body.data, height: Number(read.height), root: lc(read.root) };
  return r.status >= 500 ? "?" : false;
}), 3_600_000);
// A block's parent, by the block's root (GET chain/block/{root}): { height,
// root }, false where the node can't say. A block's parent never changes,
// so it is kept as long as the page.
const parentOf = (S, A, root) => asked(S, A, `par:${lc(root)}`, () => answerOf(`/api/v1/chain/block/${lc(root)}`).then((r) => {
  const p = r.status === 200 && r.body ? r.body.parent : null;
  if (p && typeof p.root === "string" && Number.isSafeInteger(Number(p.height))) return { height: Number(p.height), root: lc(p.root) };
  return r.status >= 500 ? "?" : false;
}), Infinity);
// The record as the page draws it: one section, "What it set". `now`: the
// provider's record at the head, when read. A key list that went through
// asks for the record just before its block, for the keys it stopped, and
// takes it only when it was read at that block's own parent: after a
// reorg, the node may still hold another branch's state at that height.
export function providerRecord(S, A, t, now) {
  const op = opOf(t);
  const listed = !!op && op.type === "serving_grant" && t.result && t.result.ok && t.block && Number(t.block.height) > 0 && typeof t.block.root === "string";
  const prov = listed ? providerOf(t) : null;
  const h1 = listed ? Number(t.block.height) - 1 : null;
  const parent = prov ? parentOf(S, A, t.block.root) : null;
  const pinned = prov ? recordAt(S, A, prov, h1, t.block.root) : null;
  const before = parent && typeof parent === "object" && pinned && typeof pinned === "object" && parent.height === h1 && pinned.height === h1 && pinned.root === parent.root ? pinned.data : null;
  const r = recordFacts({ ...t, netId: S.chain && S.chain.network_id }, now && typeof now === "object" ? now : null, before && typeof before === "object" ? before : null);
  if (!r) return null;
  const C = { A };
  const rows = [];
  const tag = (w, cls) => h("span", { class: `tag${cls ? ` ${cls}` : ""}` }, w);
  const who = (a) => h("a.mono", { href: `/chain/account/${a}`, "data-nav": "" }, short(a));
  if (r.kind !== "grant") {
    rows.push([tr("Provider"), who(r.provider)]);
    rows.push([tr("Offers"), `${upFirst(K.offerWords(r.offers))}${r.classes ? ` (${K.classWords(r.classes)})` : ""}`]);
    rows.push([tr("Reached at"), h("span", r.contacts.map((c, i) => [i ? h("br") : null, h("span.mono", c)]))]);
    rows.push([tr("Document"), r.doc ? h("span.mono", { title: r.doc }, `${r.doc.slice(0, 10)}…${r.doc.slice(-6)}`) : tr("None")]);
    rows.push([tr("Requests"), { new: "It takes them once it has serving keys", paused: "Paused: it takes none until it resumes", resumed: "Resumed: it takes them again", same: "As they were" }[r.requests]]);
  } else {
    rows.push([tr("Provider"), who(r.provider)]);
    rows.push([tr("Sent"), r.signed ? (same(r.payer, r.provider) ? tr("Signed and posted by the provider's wallet") : [tr("Signed by the provider's wallet, posted by "), who(r.payer)]) : tr("By the provider's own wallet")]);
    rows.push([tr("Key list"), tr`Number ${r.number}`]);
    rows.push([r.went ? tr("Keys after") : tr("Keys it listed"), r.keys.length ? h("ul.idwlist", r.keys.map((k) => keyRow(C, k.key, k.fresh === true ? [tag("New")] : k.fresh === false ? [tag("Kept")] : []))) : r.went ? tr("None: every key stopped") : tr("None")]);
    if (r.went && r.stops) {
      const at = here(sec(r.stops));
      if (!r.stopped) rows.push([tr("Stopped"), tr`Any key it left out stopped at ${at}`]);
      else if (!r.stopped.length) rows.push([tr("Stopped"), tr("None")]);
      else rows.push([tr`Stopped at ${at}`, [h("span", r.stopped.map((k, i) => [i ? ", " : "", h("span.mono", { title: k }, short(k, 6, 6))])), r.exact ? null : h("small", STOPPED_BY)]]);
    }
    if (r.went && r.starts && r.keys.some((k) => k.fresh)) rows.push([tr("New keys start"), whenHere(sec(r.starts))]);
  }
  // refused in its block: why, in the chain's words for its code
  const why = t.result && !t.result.ok ? WORDS[CODES[lc(t.result.code)]] : null;
  if (why) rows.push([tr("Why it failed"), tr`${why} Only the fee was paid.`]);
  rows.push([tr("Paid by"), [who(r.payer), r.kind === "grant" && r.signed && !same(r.payer, r.provider) ? ", not the provider" : ", the signing wallet"]]);
  return h("section.section.pvrecord", h("h2.sechead", r.went ? (r.kind === "grant" ? tr("What it set") : tr("The listing it set")) : tr("What it asked for")),
    h("div.card.exdlcard", h("dl.exdl.wide", rows.map(([k, v]) => h("div", h("dt", k), h("dd", v))))));
}
