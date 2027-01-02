import { isHandle, displayHandle } from "./chain.js";
import { tr } from "./language.js";
// Fees that just work (P61 "Fee sponsors", fee mode 1). When a live
// sponsorship covers this operation for the connected wallet, a screen
// drafts in fee mode 1 by default and says whose sponsorship pays. "Pay the
// fee myself" goes back to the signer's own fee, and the screen can switch
// back. The node's draft runs step 9's checks for the sponsorship; when it
// refuses one (gone, not this wallet or operation, a cap, a failure the
// wallet can't cover), the screen falls back to the signer's own fee and
// says why. Nothing here signs or sends.
//
// For any screen that drafts through the identity routes:
//   const cover = coverFor(S, A, { wallet, spec, ops, now });
//   draft request: { ...request, ...coverFields(cover) }
//   draft check: the header's feeMode and sponsorRef are coverFee(cover)'s,
//   and coverPayerProblem(cover, draft) is null (the node's payer)
//   under the fee line: coverLine(S, A, cover)
//   a draft or submit refused for the sponsorship: coverRefused(S, cover, e)
// escrow.js's signScreen does all of this for its screens (escrow and the
// fee sponsors' own); identity.js and send.js can call the same.
//
// Reads: GET /api/v1/chain/id/sponsors/for/{address} (its first page, the
// allowances that cover the address or its identity, live ones only), and
// the sponsor's identity by its wallet for a handle.

import { h, icon, short } from "./lib.js";
import { ID_API } from "./identity.js";

// Fee modes 1 and 2 are refused for these (P61 "Fee modes 1 and 2"): the
// claims, which pay from what they claim; keeping or leaving an identity,
// whose fee can be waived; and a sponsorship's own setting and ending.
export const NOT_SPONSORED = ["0x0903", "0x0905", "0x010d", "0x010e", "0x0a01", "0x0a02"];
// Step 9's refusals of a sponsorship (0x0306-0x0308; 0x0305 detail 0, a
// failure's second payer short; 0x0213, a tip it doesn't allow; 0x0309, a
// mode the rules or the operation don't take).
const SPONSOR_CODES = ["0x0306", "0x0307", "0x0308", "0x0213", "0x0309"];
const ZERO32 = "0x" + "0".repeat(64);
const lc = (a) => String(a == null ? "" : a).toLowerCase();
const isWord = (x) => /^0x[0-9a-f]{64}$/.test(lc(x));
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);

// ---------------------------------------------------------------- reads
const state = (S) => S.spfee || (S.spfee = { ask: {}, own: {}, bad: {} });
function asked(S, A, key, url, pick, ttl) {
  const T = state(S), v = T.ask[key];
  if (v && "at" in v && Date.now() - v.at < ttl) return v.value;
  if (v && v.busy) return v.value;
  T.ask[key] = { busy: true, value: v && "value" in v ? v.value : undefined };
  fetch(url, { credentials: "same-origin", cache: "no-store" })
    .then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }))
    .then((r) => pick(r), () => "?")
    .then((value) => { T.ask[key] = { at: Date.now(), value }; if (A) A.rerender(); });
  return v && "value" in v ? v.value : undefined;
}
// Which of an allowance's beneficiaries the wallet is: `address` (it is
// listed as the address) and `identity` (its identity is listed). The read
// gives addressSlot and identitySlot, each the first such beneficiary or
// null; a node before them gave one `via`.
const slotOk = (x) => Number.isInteger(x) && x >= 0;
function slotsOf(a) {
  if ("addressSlot" in a || "identitySlot" in a) return { address: slotOk(a.addressSlot), identity: slotOk(a.identitySlot) };
  return { address: a.via === "address", identity: a.via === "identity" };
}
// The covering read's data, checked: { identity, allowances } with each
// allowance's id, sponsor, covered codes, beneficiary slots, expiry, what's
// left and flags; null when the node doesn't serve it, "?" when it didn't
// say.
export function coversOf(body) {
  const d = body && typeof body === "object" ? body.data : null;
  if (!d || typeof d !== "object" || !Array.isArray(d.allowances)) return "?";
  const list = d.allowances.filter((a) => a && isWord(a.allowanceId) && /^0x[0-9a-f]{40}$/.test(lc(a.sponsor)) && Array.isArray(a.covers)
    && digits(a.left) && digits(String(a.expiresAt)) && (slotsOf(a).address || slotsOf(a).identity))
    .map((a) => ({ allowanceId: lc(a.allowanceId), sponsor: lc(a.sponsor), covers: a.covers.map(lc), ...slotsOf(a), left: a.left, expiresAt: Number(a.expiresAt), flags: Number(a.flags) || 0 }));
  return { identity: isWord(d.identity) ? lc(d.identity) : null, allowances: list };
}
const coverRead = (S, A, wallet) => asked(S, A, `for:${lc(wallet)}`, `${ID_API}/sponsors/for/${lc(wallet)}?at=head`,
  (r) => (r.status === 404 ? null : r.status === 200 ? coversOf(r.body) : "?"), 30000);
const handleOf = (S, A, a) => asked(S, A, `who:${lc(a)}`, `${ID_API}/identities/by-wallet/${lc(a)}?at=head`,
  (r) => { const d = r.status === 200 && r.body ? r.body.data : null; return d && typeof d.handle === "string" && isHandle(d.handle.toLowerCase()) ? displayHandle(d.handle) : null; }, 300000);

// ---------------------------------------------------------------- the choice
// The best allowance of `list` for operation `code`, signed by the wallet
// with header principal `principal` (null for zero), at `now`: one that
// covers the code, is live, has something left and wasn't refused here.
// The chain picks the slot by who signs (P61's sponsor resolution): the
// wallet for itself (principal zero) pays from the address slot only; the
// wallet for its identity from either. These screens sign with the wallet,
// never a session key. The most left first.
export function pickCover(d, code, principal, now, bad = {}) {
  if (!d || typeof d !== "object") return null;
  const p = principal && isWord(principal) && lc(principal) !== ZERO32 ? lc(principal) : null;
  const ok = d.allowances.filter((a) => a.covers.includes(lc(code)) && a.expiresAt > now && BigInt(a.left) > 0n && !bad[a.allowanceId]
    && (a.address || (a.identity && !!p && p === d.identity)));
  ok.sort((x, y) => (BigInt(y.left) > BigInt(x.left) ? 1 : BigInt(y.left) < BigInt(x.left) ? -1 : 0));
  return ok[0] || null;
}
// The sponsorship this screen's transaction uses: null when none covers it
// (or the node doesn't say), the signer pays and nothing shows; else
// { key, use, allowanceId, sponsor, paysFailures, name, why }. `use` false
// when the holder chose to pay the fee, or the sponsorship was refused
// here (`why`). `spec`: { op, principal } as signScreen's form gives it;
// `ops`: the node's /ops (codes by name), or `code`, the operation's code.
export function coverFor(S, A, o) {
  const { wallet, spec, ops } = o || {};
  if (!wallet || !spec || !spec.op) return null;
  const row = o.code ? null : ops && Array.isArray(ops.ops) ? ops.ops.find((x) => x && x.name === spec.op) : null;
  if (!o.code && (!row || !Number.isInteger(row.opType))) return null;
  const code = o.code ? lc(o.code) : `0x${row.opType.toString(16).padStart(4, "0")}`;
  if (NOT_SPONSORED.includes(code)) return null;
  const T = state(S);
  const d = coverRead(S, A, wallet);
  const key = `${lc(wallet)}:${code}:${lc(spec.principal || "")}`;
  const now = o.now != null ? o.now : Date.now();
  // one this page hasn't set aside, else the one it set aside, to say why
  const a = pickCover(d, code, spec.principal, now, T.bad) || pickCover(d, code, spec.principal, now);
  if (!a) return null;
  const name = handleOf(S, A, a.sponsor);
  const base = { key, allowanceId: a.allowanceId, sponsor: a.sponsor, paysFailures: (a.flags & 1) !== 0, name: typeof name === "string" ? `@${name}` : short(a.sponsor) };
  // another sponsorship this page set aside first: said under the fee
  const first = pickCover(d, code, spec.principal, now);
  if (first && first.allowanceId !== a.allowanceId && T.bad[first.allowanceId]) {
    const n1 = handleOf(S, A, first.sponsor);
    base.asideFrom = { name: typeof n1 === "string" ? `@${n1}` : short(first.sponsor), why: T.bad[first.allowanceId] };
  }
  if (T.bad[a.allowanceId]) return { ...base, use: false, why: T.bad[a.allowanceId] };
  return { ...base, use: !T.own[key] };
}
// The draft request's fields: fee mode 1 naming the allowance, or none.
export const coverFields = (cover) => (cover && cover.use ? { feeMode: 1, sponsorRef: cover.allowanceId } : {});
// The same for the local transfer route (POST /api/v1/transfers/draft),
// snake_case as that API is.
export const coverLocalFields = (cover) => (cover && cover.use ? { fee_mode: 1, sponsor_ref: cover.allowanceId } : {});
// The fee sponsors' rule version (P61 "Fee sponsors: rule version 11"):
// before it no screen asks for a sponsorship.
export const SPONSOR_FROM = 11;
export const sponsorRule = (c) => !!c && Number(c.rule_version) >= SPONSOR_FROM;
// What fee mode 1 adds to a transaction's work bound (P61 "Fee sponsors",
// step 9): its sponsorWork, three reads (11,100 RU), and its sponsorState,
// a first SponsorUse record of 156 bytes at stateRuPerByte 50 (7,800 RU),
// at the first chain's prices. A rule version that changes them makes a
// sponsored draft fail the page's check, and the holder can pay the fee.
export const SPONSOR_BOUND = 18_900;
const CENT = 10n ** 16n;
// The most a sponsored transfer's fee can be, from the page's figure for
// the holder's own fee (`most`, at `maxWork`): the same fee over the
// larger bound, which grows no faster than the work does, rounded up to
// the cent the page shows. Null when either isn't known.
export function coverMost(most, maxWork) {
  if (most == null || maxWork == null || !/^\d+$/.test(String(maxWork)) || BigInt(maxWork) === 0n) return null;
  const w = BigInt(maxWork), up = (BigInt(most) * (w + BigInt(SPONSOR_BOUND)) + w - 1n) / w + 16n;
  return ((up + CENT - 1n) / CENT) * CENT;
}
// What the draft's header must say of its fee: { mode, ref }.
export const coverFee = (cover) => (cover && cover.use ? { mode: 1, ref: cover.allowanceId } : { mode: 3, ref: ZERO32 });
// Whether the node's answer says the sponsorship shown pays, as the screen
// said it would: API mode's draft's feePayer ({ kind "sponsor", mode 1,
// allowanceId, paysFailure }), or the local transfer draft's `sponsor`
// ({ allowance_id, pays_failure }). No sponsorship shown, none may pay.
// Null when it holds, else the problem in a draft check's words.
export function coverPayerProblem(cover, d) {
  const fp = d && d.feePayer && d.feePayer.kind === "sponsor" ? d.feePayer : null;
  const got = fp ? { id: fp.allowanceId, mode: Number(fp.mode), pays: fp.paysFailure, sponsor: fp.account }
    : d && d.sponsor && typeof d.sponsor === "object" ? { id: d.sponsor.allowance_id, mode: 1, pays: d.sponsor.pays_failure, sponsor: d.sponsor.sponsor } : null;
  if (!cover || !cover.use) return got ? "its fee is paid by a sponsorship this page didn't show" : null;
  // the allowance, its mode, whether it pays a failure, and the sponsor the screen names
  const ok = got && got.mode === 1 && typeof got.id === "string" && lc(got.id) === cover.allowanceId && !!got.pays === cover.paysFailures
    && typeof got.sponsor === "string" && lc(got.sponsor) === cover.sponsor;
  return ok ? null : "its sponsorship isn't the one shown";
}

// A refusal's code ("0x…"), detail and words: the local API's Refusal
// ({ code, detail, words }, the transfers routes'), or API mode's error,
// whose message starts with the code and ends with the words.
function refusalOf(e) {
  const d = e && e.data;
  if (d && typeof d.code === "string" && /^0x[0-9a-f]{4}$/i.test(d.code)) {
    return { code: lc(d.code), detail: Number(d.detail), words: typeof d.words === "string" ? d.words : "" };
  }
  const msg = String((d && d.error && d.error.message) || "");
  const m = /^0x[0-9a-fA-F]{4}/.exec(msg);
  if (!m) return null;
  const det = /detail (\d+)/.exec(msg);
  return { code: lc(m[0]), detail: det ? Number(det[1]) : null, words: msg.includes(": ") ? msg.slice(msg.indexOf(": ") + 2) : "" };
}
// Whether `e` refuses the sponsorship itself (not the transaction): then
// the sponsorship is set aside for this page, with the node's plain words,
// and the screen drafts with the signer's own fee. Returns those words.
export function coverRefused(S, cover, e) {
  if (!cover || !cover.use) return null;
  const r = refusalOf(e);
  if (!r || !(SPONSOR_CODES.includes(r.code) || (r.code === "0x0305" && r.detail === 0))) return null;
  const words = r.words || tr("It can't pay for this now.");
  state(S).bad[cover.allowanceId] = words;
  return words;
}

// Sets a sponsorship aside for this page with `words` (a screen's own
// finding, such as a pre-draft naming another payer); the screen then
// drafts with the signer's own fee.
export function coverSetAside(S, cover, words) {
  if (!cover) return;
  state(S).bad[cover.allowanceId] = words;
}
// The words when the node names another payer than the screen shows.
export const OTHER_PAYER = "This validator named another payer for its fee.";

// ---------------------------------------------------------------- what the screen shows
// The line under the fee: whose sponsorship pays, and the switch.
export function coverLine(S, A, cover) {
  if (!cover) return null;
  const T = state(S);
  const flip = (own) => () => { T.own[cover.key] = own; if (A) A.rerender(); };
  // the node is still checking it (a screen's probe draft, send.js): nothing said of who pays yet
  if (cover.checking) return h("p.small.dim.cover", icon("info", "g"), tr` Checking ${cover.name}'s sponsorship…`);
  if (cover.why) return h("p.small.dim.cover", icon("info", "g"), ` ${cover.name}'s sponsorship can't pay for this now: ${cover.why} You pay the fee.`);
  if (!cover.use) {
    return h("p.small.cover", tr("You pay the fee. "), h("button.linkbtn", { type: "button", onclick: flip(false) }, tr`Let ${cover.name}'s sponsorship pay it`));
  }
  return h("div.cover", h("p.small.m0", icon("checkc", "g"), tr` Fee paid by ${cover.name}'s sponsorship. `, h("button.linkbtn", { type: "button", onclick: flip(true) }, tr("Pay the fee myself"))),
    cover.paysFailures ? null : h("p.small.dim.m0", tr("If it fails, you pay its fee.")),
    cover.asideFrom ? h("p.small.dim.m0", `${cover.asideFrom.name}'s sponsorship was set aside: ${cover.asideFrom.why}`) : null);
}
// The wallet's lines that show the sponsorship: feeMode and sponsorRef.
export const coverCheckLines = (cover) => (cover && cover.use
  ? [["feeMode", "1", `the fee is paid by ${cover.name}'s sponsorship`], ["sponsorRef", cover.allowanceId.slice(-4), "that sponsorship", true]]
  : []);
