import { displayHandle } from "./chain.js";
import { tr } from "./language.js";
// A transaction record's details list: each of the transaction's own values
// under a plain name, as the node decodes them (GET /api/v1/chain/tx/{id},
// its `op`: chain-api tx_ops.rs). The explorer's transaction page draws it
// under the record's sentence (records.js) as "Details of the change":
// what was signed, and the IDs the chain derives from it. Kept apart from
// records.js so the families' record sentences and this list don't edit
// one file.
//
// Every field a tx_ops.rs row writes is named here once: in FIELDS, with
// its plain name and how its value reads, or in HIDDEN, with why it isn't
// shown (a version the chain checks, a proof's bytes, a number another
// field already says in words). Every word it writes as a value has the
// page's words here too (WORD, FIELD_WORD). The page test that reads
// tx_ops.rs fails on a field or a word in neither, so a family's new one
// can't show under its code name or go missing without a word. No code,
// field name or nonce is ever shown.

import { h, short, dayDate, whenHere } from "./lib.js";
import { partsNodes, who, exact, pollChoices, opAsk, OP_CODE, labelOf } from "./records.js";
import { tdhText, listWords } from "./ptdh.js";
import { typeOf } from "./statements.js";
import { collectionName, useCaseName } from "./identity.js";
import { placeWords } from "./escrow.js";

// The most items of one list the details show; the rest are counted.
export const DETAILS_MAX = 16;

// ---------------------------------------------------------------- words
// The words of a value the node writes as a word (tx_ops.rs `word`), by
// field where one word means another thing there.
const WORD = {
  anchor_post: "A champion list", bind_release: "A change to an identity restriction",
  mixed_request: "A request with ratings or votes", power_cancel: "A cancellation of a pending change",
  main_stage_set: "A Main Stage change",
  network_proposal: "A network proposal",
  ethCallApprove: "Approve an Ethereum call",
  ethLaneVoid: "Void an Ethereum call",
  freezeApply: "Freeze a champion",
  freezeLift: "Lift a champion freeze",
  ethLimitLower: "Lower an Ethereum limit",
  ethRegisterEnd: "Change an Ethereum register end date",
  bridgeLineSet: "Set a bridge line",
  bridgeLineMove: "Move a bridge line",
  outboundAuthorize: "Authorize an action on another chain",
  rep: "REP", nic: "NIC", tdh: "TDH", level: "Level", card_set_tdh: "TDH of a card set",
  identity: "An identity", address: "A wallet", wallet: "A wallet", helper: "A recovery helper", key: "An app or device",
  admin: "Admin", moderator: "Moderator", curator: "Curator",
  public: "Public", chat: "Chat", archive: "Archived",
  rank: "Ranks its submissions", approve: "Approves submissions by vote", current: "As it stands when each vote is cast",
  list_only: "The members listed", all_clauses: "Those who meet every condition",
  money: "Money", policy: "Signing rules", recovery: "Recovery", everyday: "Everyday", stop: "Stopping a change",
  any_bound: "Any wallet of the identity", anchor_only: "The main wallet only",
  none: "No", required: "Yes",
  secp256k1: "An Ethereum-style key", ed25519: "An app's key",
  grant: "A permission", group: "A group", wave: "A wave", decision: "A decision", entry: "A submission", result: "A result",
  award: "An award", asset: "An asset", sponsor_allowance: "Fees paid for others",
  float: "Plain", proved: "Proved", tee: "Secure hardware", upstream: "Another provider's",
  inference: "Answers", vm: "Computers", hosting: "Hosting", ipfs: "File storage", egress: "Network traffic",
  proxy_use: "May act through another app", unlimited: "Everything", decisions: "Votes in every decision", wave_rep: "Wave REP",
};
const FIELD_WORD = {
  kind: { weakening: "A waiting change to the rules", recovery: "A recovery", proposal: "A proposed payment", fee: "Fees", fee_cycle: "Fees each cycle", transaction: "A transaction" },
  mode: { auto: "Paid automatically", claim: "Held until claimed" },
  pause: { keep: "Unchanged", pause: "Paused", resume: "Taking requests again" },
  form: { signed: "Signed by the provider, posted by anyone", own: "Sent by the provider" },
  handles: { kept: "Each keeps its own", swapped: "They swap handles" },
  // (a delayed payment's, rule version 17, in its record's words:
  // records.js HOLD_WORDS)
  action: { lock: "Lock", unlock: "Open the lock", disqualify: "Disqualify", hold: "Delayed", cancel: "Cancelled" },
  set_by: { wallet: "A wallet", device: "A signed-in device" },
  scope: { identity: "Every wallet of the identity", wallet: "This wallet" },
  credit_scope: { decision: "Per decision", entry: "Per submission" },
  budget_scope: { decision: "Per decision", entry: "Per submission" },
  accept_mode: { none: "No", required: "Yes" },
  statement_class: { profile: "The identity, or a device signed in for it", wallet_only: "Only a wallet of the identity" },
  // escrow and fee sponsors (rule version 11), as their screens say them
  // (escrow.js, sponsor.js)
  template: { controlled: "A held payment", prize: "A prize" },
  flag_names: { covers_failures: "Failed transactions", allows_tips: "Tips", encrypted: "Encrypted" },
  // reading Ethereum by proof (rule version 13): what a step proves, which
  // part of a receipt it carries, and how a block's header is reached
  step: { account: "An Ethereum address's details", storage_slot: "A value stored at an Ethereum address", receipt: "A transaction's receipt", receipt_part: "Part of a transaction's receipt" },
  part: { first: "The first part", middle: "A middle part", last: "The last part" },
  via: { child: "From the block after it", history: "From Ethereum's list of recent blocks" },
  // a member's own step on a shared wallet's proposal (rule version 15),
  // and a change to a work's content (rule version 18)
  act: { approve: "Approve the proposal", withdraw: "Take back the approval", close: "Close the proposal", offer: "Offer a new version", freeze: "Lock the content",
    set: "Add or move a submission", remove: "Take a submission out" },
  // what a content change names, the right it gives up, and the change
  // waiting that an undo stops (rule version 18)
  object_kind: { work: "A work" },
  power: { edit: "Offering new versions" },
  undoes: { power_ending: "Giving up a right", freeze: "Locking the content" },
  // what a founder's change to its champion changes (rule version 17)
  field_names: { charter_hash: "Charter", daily_out_cap: "Most it can send a day", paused: "Status" },
};
const wordOf = (field, v) => (v == null ? null : tr((FIELD_WORD[field] && FIELD_WORD[field][v]) || WORD[v] || "Another kind"));
// Whether the page has words for a value the node writes as a word, in
// any field: the page test holds every word tx_ops.rs writes to it.
const owns = (m, w) => Object.prototype.hasOwnProperty.call(m, w);
export const knownWord = (w) => owns(WORD, w) || Object.values(FIELD_WORD).some((m) => owns(m, w));

// ---------------------------------------------------------------- values
// How one value reads. Each takes (v, o, C, field): the value, the op it
// is in, the record's context (records.js: unit, mine, name, href) and
// the field's name; and gives a node, text, or null to leave the row out.
const mono = (v, full) => h("span.mono", { title: v }, full ? v : short(v, 6, 4));
const isHex = (v) => typeof v === "string" && /^0x[0-9a-f]*$/i.test(v);
const ACCOUNT = (v, o, C) => (isHex(v) ? partsNodes([who(v, null)], { ...C, full: true, lower: true }) : null);
const ID = (v) => (isHex(v) ? mono(v) : null);
const HEX = ID;
const MONEY = (v, o, C) => (/^\d+$/.test(String(v)) ? `${exact(v)}${C && C.unit ? ` ${C.unit}` : ""}` : null);
const BIG = (v) => (/^-?\d+$/.test(String(v)) ? tdhText(v) : null);
const COUNT = (v) => (Number.isSafeInteger(Number(v)) ? tdhText(String(v)) : null);
// A place the node counts from 0, said counting from 1.
const NTH = (v) => (v !== "" && v != null && Number.isSafeInteger(Number(v)) && Number(v) >= 0 ? tdhText(String(Number(v) + 1)) : null);
// A time, a day: none (0) leaves the row out.
const isSet = (v) => Number(v) > 0 && Number.isSafeInteger(Number(v));
const TIME = (v) => (isSet(v) ? whenHere(Math.floor(Number(v) / 1000)) : null);
// A destination can check the exact millisecond. Do not round either end.
const INSTANT = (v) => {
  if (typeof v !== "string" || !/^\d+$/.test(v)) return null;
  if (Number(v) > 8640000000000000) return v + " ms since 1 January 1970 UTC";
  return new Date(Number(v)).toISOString().replace("T", " ").replace("Z", " UTC");
};
const SECONDS = (v) => (isSet(v) ? whenHere(Number(v)) : null);
const DAY = (v) => (isSet(v) ? dayDate(Number(v), true) : null);
const DAYS = (v) => (Number.isSafeInteger(Number(v)) ? `${v} ${Number(v) === 1 ? "day" : "days"}` : null);
const BOOL = (v) => (typeof v === "boolean" ? (v ? tr("Yes") : tr("No")) : null);
const WORDV = (v, o, C, f) => wordOf(f, v);
const WORDS = (v, o, C, f) => (Array.isArray(v) && v.length ? listWords(v.map((x) => wordOf(f, x))) : null);
const TEXT = (v) => (typeof v === "string" && v ? v : null);
const HANDLE = (v) => (typeof v === "string" && v ? `@${displayHandle(v)}` : null);
// A duration in ms: days, hours and minutes.
function DURATION(v) {
  if (!/^\d+$/.test(String(v))) return null;
  const m = Math.round(Number(v) / 60000), d = Math.floor(m / 1440), hr = Math.floor((m % 1440) / 60), mi = m % 60;
  const parts = [d ? `${d} ${d === 1 ? "day" : "days"}` : "", hr ? `${hr} ${hr === 1 ? "hour" : "hours"}` : "", mi ? `${mi} ${mi === 1 ? "minute" : "minutes"}` : ""].filter(Boolean);
  return parts.length ? listWords(parts) : null;
}
// Many of one kind: each read as `one`, at most DETAILS_MAX, the rest counted.
const LIST = (one) => (v, o, C, f) => {
  if (!Array.isArray(v) || !v.length) return null;
  const shown = v.slice(0, DETAILS_MAX).map((x) => one(x, o, C, f)).filter((x) => x != null);
  const more = v.length - Math.min(v.length, DETAILS_MAX);
  if (!shown.length && !more) return null;
  return [...shown.map((x) => h("div", x)), more > 0 ? h("div.exdim", `and ${more} more`) : null];
};
// An object's own fields, each a line "Name: value", by the same table.
const NESTED = (v, o, C) => {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  if (v.type === "outboundAuthorize" && (v.opVersion !== 1 || C.t.kind !== "0x0108" ||
      o.type !== "proposal_create" || v !== o.action)) return null;
  const rows = rowsOf(v, C);
  return rows.length ? rows.map(([k, x]) => h("div", `${k}: `, x)) : null;
};
// A wave's group setting: the group, by its ID.
const GROUP = (v) => (v && typeof v === "object" && isHex(v.group) ? mono(v.group) : null);
// A member, a grantee, a recipient: its kind and its account.
const MEMBER = (key) => (x, o, C) => (x && isHex(x[key]) ? [x.kind_name || typeof x.kind === "string" ? `${wordOf("member", x.kind_name || x.kind)}: ` : "", ...[].concat(ACCOUNT(x[key], o, C))] : null);
// A group's condition: its measure, its bounds (0 sets none), and the
// category or rater it counts, by ID.
const CLAUSE = (x) => {
  if (!x || typeof x !== "object") return null;
  const bound = (v) => (BIG(v) && String(v) !== "0" ? BIG(v) : null);
  const min = bound(x.min), max = bound(x.max);
  return [wordOf("metric", x.metric), min ? `, at least ${min}` : "", max ? `, at most ${max}` : "", isHex(x.category) ? [", category ", mono(x.category)] : "", isHex(x.rater) ? [", as rated by ", mono(x.rater)] : ""];
};
const SCOPE = (x) => (x && isHex(x.object) ? [`${wordOf("object", x.object_kind_name)} `, mono(x.object)] : null);
// A permission's limit: fees in the chain's currency; REP, NIC or an
// asset's units as a number, the asset by its ID.
function BUDGET(x, o, C) {
  if (!x || typeof x !== "object" || !BIG(x.limit)) return null;
  const limit = x.kind === "fee" || x.kind === "fee_cycle" ? MONEY(x.limit, o, C)
    : x.kind === "asset" && isHex(x.asset) ? [`${BIG(x.limit)} of asset `, mono(x.asset)] : BIG(x.limit);
  return [`${wordOf("kind", x.kind)}: up to `, limit];
}
const RECIPIENT = (x, o, C) => (x && isHex(x.recipient) ? [...[].concat(ACCOUNT(x.recipient, o, C)), Number.isFinite(Number(x.bps)) ? `, ${Number(x.bps) / 100}%` : ""] : null);
const SUBJECT = (x) => (x && isHex(x.subject) ? mono(x.subject) : null);
// A fee sponsor's limit, "0" for none (tx_ops.rs fee_sponsor_set); one
// that applies only with failed transactions paid, "0" left out.
const MOST = (v, o, C) => (String(v) === "0" ? tr("No limit") : MONEY(v, o, C));
const MOST_SET = (v, o, C) => (String(v) === "0" ? null : MONEY(v, o, C));
// An escrow's payout: its payee and amount, or a prize's place (no payee:
// that place's winner) and amount, the place as escrow.js says it.
const PAYOUT = (x, o, C) => {
  const amount = x && typeof x === "object" ? MONEY(x.amount, o, C) : null;
  if (!amount) return null;
  return isHex(x.payee) ? [...[].concat(ACCOUNT(x.payee, o, C)), `, ${amount}`] : Number.isSafeInteger(Number(x.rank)) && Number(x.rank) > 0 ? `${placeWords(x.rank)}, ${amount}` : null;
};
const ESCROW = (o) => o.type === "escrow_create";
// An escrow's controller: its kind in words, then the account ("An
// identity: " even where the identity's handle isn't known).
const CONTROLLER = (v, o, C) => {
  const a = ACCOUNT(v, o, C);
  return a && ESCROW(o) && typeof o.controller_kind === "string" ? [`${wordOf("member", o.controller_kind)}: `, ...[].concat(a)] : a;
};

// ---------------------------------------------------------------- the fields
// Each field a tx_ops.rs row writes: [its plain name, how its value reads].
// One name may sit in several rows: its name fits each, or is a function
// of the object it is in (`o`, whose `type` is the op's at the top).
const ROLE_OPS = new Set(["role_grant", "role_revoke"]);
// A champion's change (rule version 17): whether its founder pauses it.
const CHAMPION = (o) => o.type === "champion_update";
const CHAMPION_PAUSE = { keep: "Unchanged", pause: "Paused", resume: "Running again" };
// A size in bytes.
const SIZE = (v) => (/^\d+$/.test(String(v)) ? `${tdhText(String(v))} ${String(v) === "1" ? "byte" : "bytes"}` : null);
// A span of time in seconds: days, hours and minutes.
const SPAN_S = (v) => (/^\d+$/.test(String(v)) ? DURATION(String(Number(v) * 1000)) : null);
// A delivery reward (rule version 18, tx_ops.rs delivery_job_fund): its
// item by number, and its reward at first and at most, in money.
const FUND = (o) => o.type === "delivery_job_fund";
// A change to a work's content (rule version 18): its new version's files,
// and the work an object names.
const CONTENT = (o) => o.type === "content_set";
const CONTENT_OBJECT = (o) => o.type === "power_renounce" || o.type === "power_cancel";
export const FIELDS = {
  // A champion list records a fingerprint for one minute. The list itself stays off the page.
  namespace: ["List", (v, o) => o.type === "anchor_post" && v === 3 ? tr("Champion commitments") : null],
  window: ["Minute covered", (v, o) => o.type === "anchor_post" && Number.isInteger(v) && v >= 0 && v <= 0xffffffff ? whenHere(v * 60) : null],
  root: ["List's fingerprint", (v, o) => o.type === "anchor_post" && /^0x[0-9a-f]{64}$/i.test(v) ? HEX(v) : null],
  count: ["Actions in the request", (v, o) => o.type === "mixed_request" && Number.isInteger(v) && v > 0 ? COUNT(v) : null],
  move: ["Requested change", (v, o) => o.type === "bind_release" && v === 1 ? tr("Remove the identity restriction") : null],
  // who and what; a validator seat's account is the wallet that holds
  // the identity's seat (validator_seat_set), every other one a shared
  // wallet
  // (and an Ethereum address a proof reads, external_input_submit's)
  account: [(o) => (o.type === "validator_seat_set" ? tr("Wallet for the validator seat") : o.type === "external_input_submit" ? tr("Ethereum address") : tr("Shared wallet")),
    (v, o, C) => (o.type === "external_input_submit" ? HEX(v) : ACCOUNT(v, o, C))],
  identity: ["Identity", ACCOUNT], holder: [(o) => (o.type === "content_accept" ? tr("Holder") : tr("For")), ACCOUNT], delegate: ["Delegate", ACCOUNT],
  wallet: ["Wallet", ACCOUNT], member: ["Member", ACCOUNT], voter: ["Voter", ACCOUNT], provider: ["Provider", ACCOUNT],
  controller: [(o) => (ESCROW(o) ? tr("Who can release it") : tr("Controller")), CONTROLLER], creditor: ["Whose credit counts", ACCOUNT], rater: ["Rater", ACCOUNT],
  recipient: ["To", ACCOUNT], into: ["Into", ACCOUNT], from: ["From", ACCOUNT], solo_stop: ["May stop a recovery alone", ACCOUNT],
  // (a header's held Ethereum block, external_checkpoint_submit's anchor)
  anchor: [(o) => (o.type === "external_checkpoint_submit" ? tr("Found from Ethereum block") : tr("Main wallet")), (v, o, C) => (o.type === "external_checkpoint_submit" ? BIG(v) : ACCOUNT(v, o, C))],
  previous_anchor: ["Main wallet before", ACCOUNT], id: ["Account", ACCOUNT],
  // the other side of a rating or a permission: an identity, a wave or a
  // key; an escrow's target is its total
  target: [(o) => (ESCROW(o) ? tr("Total") : "To"), (v, o, C) => (ESCROW(o) ? MONEY(v, o, C) : o.target_kind === "identity" ? ACCOUNT(v, o, C) : ID(v))],
  grantee: ["To", (v, o, C) => (o.grantee_kind === "identity" ? ACCOUNT(v, o, C) : ID(v))],
  target_kind: ["Given to", WORDV], grantee_kind: ["Given to", WORDV], recipient_kind: ["Kind of account", WORDV],
  // things on the chain, by their IDs
  merge: ["Merge", ID], grant: ["Permission", ID], group: ["Group", ID], wave: ["Wave", ID], decision: ["Decision", ID],
  entry: [(o) => (FUND(o) ? tr("Item to deliver") : tr("Submission")), (v, o) => (FUND(o) ? BIG(v) : ID(v))], replaces: ["Submission it replaces", ID], curation: ["Curation", ID], post: ["Post reference", ID], poll: ["Poll", ID], proposal: ["Proposal", ID], asset: ["Asset", ID], memo: ["Note", ID],
  key_id: ["Key", ID], validator_key: ["Validator key", ID], subject: ["Submission", ID],
  object: [(o) => (CONTENT_OBJECT(o) && o.object_kind === "work" ? tr("Work") : tr("Object")), ID],
  grants: ["Permissions", LIST(ID)], pending: ["Payments", LIST(ID)], keys: ["Keys", LIST(ID)],
  categories: ["Categories", LIST(ID)], rep_waves: ["Waves for REP", LIST(ID)], waves: ["Waves", LIST(ID)], decisions: ["Decisions", LIST(ID)],
  collection: ["Collection", (v) => (isHex(v) ? [collectionName(v), " ", h("span.mono.exdim", v)] : null)],
  escrow: ["Escrow", ID], allowance: ["Sponsorship", ID], channel: ["Paid channel", ID],
  // amounts and numbers. A bridge burn's amount is in its line's asset,
  // which the row doesn't name, never the currency: it's left out.
  amount: [(o) => (o.type === "vote_set" ? tr("Votes") : tr("Amount")), (v, o, C) => (o.type === "vote_set" ? BIG(v) : o.type === "bridge_burn" ? null : MONEY(v, o, C))],
  amounts: ["TDH", LIST(BIG)], value: ["Amount", (v, o) => o.type === "bind_release" ? null : BIG(v)], daily_limit: ["Everyday payments a day", MONEY],
  limit: ["Up to", BIG], min: ["At least", BIG], max: [(o) => (FUND(o) ? tr("Reward at most") : tr("At most")), (v, o, C) => (FUND(o) ? MONEY(v, o, C) : BIG(v))], min_tdh: ["Least TDH to answer", BIG], min_vote: ["Smallest vote", BIG], max_vote: ["Largest vote", BIG],
  per_entry_cap: ["Most votes for one submission", BIG], threshold: ["Votes to approve", BIG],
  work_credit_au: ["Work credit", BIG], work_fund_tokens: ["Work fund", BIG],
  approvals: ["Approvals", COUNT], option_count: ["Choices", COUNT], max_choices: ["Most choices", COUNT],
  max_entries_per_author: ["Most submissions each", COUNT], max_winners: ["Most winners", COUNT],
  winners_per_result: ["Winners each result", COUNT], number: ["List number", BIG], occurrence: ["Result", COUNT],
  bps: ["Share", (v) => (Number.isFinite(Number(v)) ? `${Number(v) / 100}%` : null)],
  starters: ["Started by", (v) => (Array.isArray(v) ? `${v.length} ${v.length === 1 ? "signer" : "signers"}` : null)],
  selection: ["Choices", (v) => { const ns = pollChoices(v); return ns.length ? `${ns.length === 1 ? "Option" : "Options"} ${listWords(ns.map(String))}` : null; }],
  // an escrow's money (escrow.js's words)
  pool: ["Pool", ID], asset_a: ["First asset", ID], asset_b: ["Second asset", ID], asset_in: ["Asset to swap", ID],
  amount_a: ["First asset, base units", BIG], amount_b: ["Second asset, base units", BIG],
  max_a: ["Maximum first asset, base units", BIG], max_b: ["Maximum second asset, base units", BIG],
  min_a: ["Minimum first asset, base units", BIG], min_b: ["Minimum second asset, base units", BIG],
  min_shares: ["Minimum pool shares, base units", BIG], shares: ["Pool shares, base units", BIG],
  fee_bps: ["Swap fee, basis points", BIG], amount_in: ["Offered, base units", BIG], min_out: ["Minimum return, base units", BIG],
  initial_amount: ["Put in now", MONEY], payouts: [(o) => (o.template === "prize" ? tr("Pays the winners") : tr("Pays out to")), LIST(PAYOUT)],
  rank: ["Place", COUNT], payee: ["Paid to", ACCOUNT], refund_to: ["Money comes back to", ACCOUNT],
  // a paid channel's money (rule version 15): what a voucher says the
  // buyer owes in all and adds, and what a close pays the provider in all
  cumulative: ["Owed in all", MONEY], increase: ["Added by this voucher", MONEY], final_paid: ["Paid to the provider in all", MONEY],
  // a fee sponsor's limits (sponsor.js's words)
  // (those it pays for may be wallets or identities: "each one it pays for")
  total_cap: ["Set aside", MONEY], per_action_cap: ["Most for one transaction", MONEY], per_beneficiary_cap: ["Most for each one it pays for", MOST],
  per_beneficiary_day_cap: ["Most for each one it pays for, each day", MOST], per_beneficiary_day_fail_cap: ["Failed transactions, most for each one it pays for, each day", MOST_SET],
  // times
  expires_at: ["Ends", TIME], not_before: ["Starts", TIME], close_time: ["Closes", TIME],
  start: [(o) => (FUND(o) ? tr("Reward at first") : tr("From")), (v, o, C) => (FUND(o) ? MONEY(v, o, C) : TIME(v))], end: ["Until", TIME],
  until: ["Until", TIME], participation_start: ["Submissions open", TIME], participation_end: ["Submissions close", TIME],
  voting_start: ["Voting opens", TIME], voting_end: ["Voting closes", TIME], first_result: ["First result", TIME],
  schedule_end: ["Last result", TIME], post_before: ["Post by", TIME], expiry_s: ["Ends", SECONDS], post_before_s: ["Post by", SECONDS],
  // an escrow's deadline: unpaid by then, its money goes back (to refund_to,
  // or the funder); its result time, which only a prize has (chain-tx
  // escrow.rs check 8)
  deadline: ["Comes back if not paid out by", TIME], result_time: ["Winners known at", TIME],
  // a paid channel's voucher, its date, and how long a close counts
  issued_at: ["Voucher dated", TIME], valid_until: ["Counts until", TIME],
  end_day: ["Ends", DAY], snapshot_day: ["TDH as of", DAY], recovery_delay_days: ["A recovery waits", DAYS],
  hold_ms: ["Held for", DURATION], time_lock: ["Locked for", DURATION], gaps: ["Between results", LIST(DURATION)],
  // yes or no
  all: ["All that could be claimed", BOOL], all_collections: ["Every collection", BOOL], all_tokens: ["Every token", BOOL],
  only_posters: ["Only those who posted", BOOL], rolling: ["Repeats", BOOL], accept: ["Accepted", BOOL],
  // kinds, in words
  matter: ["What", WORDV], role: ["Role", WORDV], mode: ["Awards", (v, o, C, f) => o.type === "anchor_post" ? null : WORDV(v, o, C, f)], form: ["Sent as", WORDV],
  // a provider's listing, or a champion its founder pauses or lets run
  // again (rule version 17)
  pause: [(o) => (CHAMPION(o) ? tr("Status") : tr("Listing")), (v, o, C, f) => (CHAMPION(o) ? CHAMPION_PAUSE[v] || null : wordOf(f, v))],
  handles: ["Handles", WORDV], visibility: ["Seen by", WORDV], predicate_mode: ["Members", WORDV], metric: ["Counts", WORDV],
  wave_type: ["Kind of wave", WORDV], disposition: ["Afterwards", WORDV], set_by: ["Set by", WORDV],
  funds_policy: ["Who may spend", WORDV], previous_funds_policy: ["Who could spend before", WORDV],
  credit_source: ["Votes come from", WORDV], credit_scope: ["Vote credit", WORDV], credit_mode: ["Credit counted", WORDV],
  ballots: ["Ballots", WORDV], budget_scope: ["Vote credit", WORDV], accept_mode: ["Must accept", WORDV],
  act: [(o) => (o.type === "curation_entry_set" || o.type === "curation_post_set" ? tr("What the curator does") : CONTENT(o) ? tr("Change") : tr("What the member does")),
    (v, o, C, f) => o.type === "curation_post_set"
      ? (v === "set" ? tr("Add or move a post reference") : v === "remove" ? tr("Take a post reference out") : null)
      : WORDV(v, o, C, f)],
  kind: [(o) => (o.type === "policy_cancel" ? tr("Stops") : tr("Kind")), (v, o, C, f) => (typeof v === "string" ? wordOf(f, v) : null)],
  kind_name: ["Kind", WORDV], object_kind_name: ["Kind", WORDV], grantee_key_type_name: ["Kind of key", WORDV],
  voucher_key_type_name: ["Kind of voucher key", WORDV],
  classes: ["Rules for", (v, o, C, f) => (Array.isArray(v) ? WORDS(v, o, C, f) : null)],
  class_names: ["Kinds of model", WORDS], offer_names: ["Offers", WORDS],
  flag_names: [(o) => (o.type === "capability_grant" ? tr("Also") : o.type === "fee_sponsor_set" ? tr("Also pays for") : o.type === "store_root_set" ? tr("Kept") : tr("Covers")), WORDS],
  template: ["Kind", WORDV],
  use_case: ["Use", (v) => (Number.isInteger(Number(v)) ? useCaseName(v) : null)],
  token_id: ["Token", (v) => (/^\d+$/.test(String(v)) ? `#${v}` : null)],
  statement_type: ["Detail", (v) => {
    if (!Number.isInteger(Number(v))) return null;
    const k = typeOf(v);
    return k ? k.noun.charAt(0).toUpperCase() + k.noun.slice(1) : tr`A detail of type ${Number(v)}`;
  }],
  // words and text
  handle: ["Handle", HANDLE], previous: ["Handle before", HANDLE], category_name: ["Category", TEXT],
  // documents and hashes, as stored elsewhere
  doc_cid: ["Document", HEX], metadata_cid: ["Details document", HEX], content_cid: ["Content", HEX],
  content_hash: ["Content's fingerprint", HEX], manifest_hash: [(o) => (CONTENT(o) ? tr("Description file's fingerprint") : tr("Submission's fingerprint")), HEX],
  doc_hash: ["Document's fingerprint", HEX],
  // a work's new version (rule version 18): its original file's
  // fingerprint, and the fingerprint of the note that says what changed
  content_root: ["Original file's fingerprint", HEX], note_hash: ["Note's fingerprint", HEX],
  def_hash: ["Definition's fingerprint", HEX], options_hash: ["Choices' fingerprint", HEX], reason_hash: ["Reason's fingerprint", HEX],
  outcome_template_hash: ["Outcome's fingerprint", HEX], credit_param: ["Credit setting", HEX],
  grantee_public_key: ["Key", HEX], contact: ["Contact addresses", LIST(HEX)],
  // a paid channel's voucher key, its voucher's number and the newest
  // receipt the buyer accepted
  voucher_key: ["Voucher key", HEX], seq: ["Voucher number", BIG], last_receipt: ["Last receipt's fingerprint", HEX],
  // groups and lists
  read_group: ["Who reads", GROUP], post_group: ["Who posts", GROUP], admin_group: ["Who runs it", GROUP],
  submit_group: ["Who submits", GROUP], vote_group: ["Who votes", GROUP], curators: ["Curators' group", GROUP],
  members: ["Members", LIST(MEMBER("id"))], includes: ["Listed", LIST(MEMBER("member"))], excludes: ["Left out", LIST(MEMBER("member"))],
  grantees: ["To", LIST(MEMBER("grantee"))], recipients: ["Paid to", LIST(RECIPIENT)], clauses: ["Conditions", LIST(CLAUSE)],
  beneficiaries: ["Who it pays for", LIST(MEMBER("member"))],
  scopes: ["Limited to", LIST(SCOPE)], budgets: ["Limits", LIST(BUDGET)], subjects: ["Submissions", LIST(SUBJECT)],
  // a curation's place among its wave's, or a submission's in a curation:
  // a 16-byte number the curator's app picks between its new neighbours'
  order_key: ["Place in the list", HEX],
  // a permission's kinds in its signer's words; an allowance's in the words
  // of those it pays for ("they hold"), whoever set it up
  ops: [(o) => (o.type === "fee_sponsor_set" ? tr("Transactions it pays for") : tr("May sign")), (v, o, C, f) => LIST((n) => { const a = opAsk(n, C.t || {}, C, o.type === "fee_sponsor_set"); return a ? a.charAt(0).toUpperCase() + a.slice(1) : tr("Another kind of transaction"); })(v, o, C, f)],
  statement_class: ["Who may set it", WORDV],
  // an op's other parts: a proposal's payment, a decision's settings, a proxy's reach
  action: ["Action", (v, o, C, f) => (v && typeof v === "object" ? NESTED(v, o, C) : wordOf(f, v))],
  config: ["Settings", NESTED],
  // founder-run champions (rule version 17): the champion, its charter's
  // fingerprint and the most it can send in a day, fees included; what a
  // change changes; and one of its four knowledge stores, counted from 1,
  // its contents' address and size
  champion: ["Champion", ACCOUNT],
  term: ["Key term", BIG], attempt: ["Attempt", BIG], turn: ["Turn", BIG],
  seat_table: ["Seat list", ID], sender_day: ["Sender's day", BIG], sender_index: ["Sender index", BIG],
  charter_hash: [(o) => (o.type === "champion_update" ? tr("New charter's fingerprint") : tr("Charter's fingerprint")), HEX],
  daily_out_cap: ["Most it can send a day, fees included", MONEY], field_names: ["Changes", WORDS],
  store: ["Knowledge store", NTH], cid: ["Contents", HEX], size_bytes: ["Size", SIZE],
  // a delayed payment (rule version 17): the transaction it delays, by the
  // name its own record has (a cancel delays none), and the delayed
  // payment a cancel names (none: all of them)
  held_op: ["Delayed transaction", (v, o) => (o.action === "cancel" ? null : (owns(OP_CODE, String(v)) && labelOf(OP_CODE[v])) || tr("Another kind"))],
  hold_id: ["Delayed payment", ID],
  // a bridge transfer returned to its sender (rule version 18): its number
  transfer: ["Transfer number", BIG],
  scope: [(o) => (ROLE_OPS.has(o.type) ? "Wave" : typeof o.scope === "string" ? tr("Whose") : tr("Covers")),
    (v, o, C, f) => (v && typeof v === "object" ? NESTED(v, o, C) : ROLE_OPS.has(o.type) ? ID(v) : wordOf(f, v))],
  destination_chain_id: ["Destination chain ID", (v) => typeof v === "string" && /^\d+$/.test(v) ? v : null],
  receiver: ["Receiving contract", HEX],
  action_type: ["Action identifier", HEX],
  payload_hash: ["Payload fingerprint", HEX],
  valid_from_ms: ["Valid from", INSTANT],
  valid_until_ms: ["Valid before", INSTANT],
  // a proposal's action names its kind of transaction
  type: ["Kind", (v) => (v === "balance_transfer" ? tr("A transfer") : ["anchor_post", "bind_release", "mixed_request", "power_cancel", "main_stage_set", "network_proposal", "ethCallApprove", "ethLaneVoid", "freezeApply", "freezeLift", "ethLimitLower", "ethRegisterEnd", "bridgeLineSet", "bridgeLineMove", "outboundAuthorize"].includes(v) ? WORD[v] : tr("Another kind"))],
  // reading Ethereum by proof (rule version 13): the block, its
  // fingerprint, how it is reached, and what each step proves
  ethereum_block: ["Ethereum block", BIG], ethereum_hash: ["Ethereum block's fingerprint", HEX],
  via: ["How it was found", WORDV], step: [(o) => o.type === "champion_list" ? tr("Key creation step") : tr("What it proves"),
    (v, o, C, f) => o.type === "champion_list" ? BIG(v) : o.type === "bind_release" ? null : WORDV(v, o, C, f)], part: ["Which part", WORDV],
  // the node writes both counted from 0 (the transaction's index in its
  // block, the event's in its receipt); a person counts from 1
  receipt: ["Transaction number in its block", NTH], log: ["Event number in its receipt", NTH],
  key: ["Where the value is stored", (v, o) => (o.step === "storage_slot" ? HEX(v) : null)],
  // the decision export and the delivery jobs (rule version 18): where a
  // decision's results go on Ethereum, the notice before a result acts
  // there, the time it can act, a result's time, a delivery reward, and how
  // long that reward rises
  export_line: ["Where its results go on Ethereum", HEX], notice_s: ["Notice before a result acts", SPAN_S],
  window_s: ["Time a result can act", SPAN_S], at: ["Result's time", TIME],
  job: ["Delivery reward", ID], rise_seconds: ["Rises to its most over", SPAN_S],
  // a contract wallet's approval proved from Ethereum (rule version 18):
  // what it approves, and the block its wallet's code was read at
  approval: ["Approval", ID], code_block: ["Wallet's code read at Ethereum block", BIG],
  // the 6529 NFT's content changes (rule version 18): the work, the right
  // given up and by which creator (the node counts them from 0), the
  // change waiting that an undo stops, and the version a holder takes for
  // one numbered unit (0: their counted units of that kind)
  work: ["Work", ID], power: ["Right", WORDV], creator: ["Creator number", NTH], undoes: ["Undoes", WORDV],
  class_index: ["Kind of unit", COUNT], serial: ["Unit", (v) => (/^[1-9]\d*$/.test(String(v)) ? `#${v}` : null)],
  content_version: ["Version", COUNT],
};
// Fields never shown, each for a reason.
export const HIDDEN = new Set([
  // The key ceremony's proof and participant bitmaps are for validators to check.
  "digest", "endorsers", "mark", "out", "seats",
  // versions the chain checks a change against: not a person's choice
  "version", "config_version", "pause_version", "prior_version", "policy_version", "export_version", "wave_version", "curation_version",
  // numbers another field says in words, or the record's sentence does
  "words", "flags", "offers", "grantee_key_type", "voucher_key_type", "object_kind", "nodes",
  // the chain's own bookkeeping: slots, lanes, the next number, batch sizes
  "slot", "lane", "next", "pause_id", "max_units", "max_entries", "max_credits", "rep_reads", "key_count", "p2p_seq_cutoff",
  // a pause's reason, 1 to 6 (chain-tx decision_ops.rs check_wave_pause_set):
  // chain-tx names no words for the six, so the page has none to show yet,
  // and a number alone says nothing to a person
  "reason",
  // proofs and the bytes behind them: a provider's, and an Ethereum
  // proof's header, child header, place on its path and reserved line;
  // and a bridge transfer's line, whose asset the page doesn't read yet
  "key_proofs", "signature", "anchor_epoch", "anchor_mix", "header", "child", "skip_nibbles", "line",
  // a paid channel's close: each side's signature over it
  "payer_sig", "provider_sig",
  // IDs the chain derives from other fields the list shows: a detail's slot
  // ID from its identity and slot, and a rating's category ID from its
  // name (a group's condition names its category in its own line)
  "statement", "category",
  // a 6529.io profile's old ID, which this validator never looks up
  "legacy_id",
  // an escrow's controller's kind: its "Who can release it" row says it
  // before the account
  "controller_kind",
  // a delayed payment's: the delayed transaction's raw bytes; its type's
  // number, which its "Delayed transaction" row says in words; and its
  // version, which the chain checks
  "held_body", "held_op_type", "held_op_version",
  // a champion's: its wallet's signature that it agrees, and the number its
  // "Changes" row says in words
  "consent", "fields",
]);

// Rule version 12's operations: the model list (models.js), created
// assets (assets.js) and the 6529 NFT (nft.js); and rule version 18's
// batch payment (batch.js). Each has its own screens and pages; its
// record's sentence says what it did. This list has no plain words for
// their fields yet, so Chain's transaction page shows no details of the
// change for them (explorer.js; a batch's payments are its own rows
// there), and the page test reads only the fields it shows.
export const OWN_SCREEN = {
  model_register: "/models/list", model_withdraw: "/models/withdraw",
  asset_create: "/asset/create", asset_mint: "/asset/mint", asset_burn: "/asset/burn",
  collection_create: "/nft/collection/new", work_create: "/nft/work/new", nft_mint: "/nft/mint", nft_transfer: "/nft/send",
  nft_burn: "/nft/burn", creator_accept: "/nft/accept", class_add: "/nft/class", receipt_accept: "/nft/claim",
  order_create: "/market/sell", order_cancel: "/market/cancel", order_fill: "/market/buy",
  // a batch payment (rule version 18): its record lists each payment
  // (records.js batchPayments)
  batch_transfer: "/pay",
};
export const ownScreen = (t) => !!(t && t.op && typeof t.op === "object" && Object.prototype.hasOwnProperty.call(OWN_SCREEN, t.op.type));

// Messaging devices' and private groups' operations (rule version 18): a
// person sets a device and runs a group on 6529.io's screens, which say
// each field. This page keeps their records' labels and plain sentences
// (records.js) and shows no details of the change for them (explorer.js),
// so the page test reads none of their fields or words.
export const ON_6529IO = new Set([
  "mls_device_set", "mls_device_remove",
  "private_group_create", "key_epoch_commit", "key_epoch_proposal", "key_epoch_repair", "private_group_restart", "private_group_payer_set",
]);
// Whether Chain's transaction page leaves out the details of the change:
// an operation with its own screen here, or one whose screens are 6529.io's.
export const noDetails = (t) => ownScreen(t) || !!(t && t.op && typeof t.op === "object" && ON_6529IO.has(t.op.type));

// The rows of an object's fields: [plain name, value] in the node's order,
// a hidden field, an absent value and one no word fits left out.
function rowsOf(o, C) {
  const out = [];
  for (const [k, v] of Object.entries(o)) {
    if ((k === "type" && o === C.op) || (C.skip && o === C.op && C.skip.has(k))) continue;
    if (HIDDEN.has(k) || v == null || !Object.prototype.hasOwnProperty.call(FIELDS, k)) continue;
    const x = FIELDS[k][1](v, o, C, k);
    if (x == null || (Array.isArray(x) && !x.length)) continue;
    out.push([typeof FIELDS[k][0] === "function" ? FIELDS[k][0](o) : tr(FIELDS[k][0]), x]);
  }
  return out;
}

// A transfer's page shows its recipient, amount and asset already, in
// their own rows and its heading: its details list adds the rest.
const TRANSFER_SHOWN = new Set(["recipient", "recipient_kind", "amount", "asset"]);
// An escrow holds the chain's own currency, always (chain-tx escrow.rs
// check 2), which its Total already names: its asset's ID says nothing more.
const ESCROW_SHOWN = new Set(["asset"]);

// A transaction's details list: [plain name, value] rows of its `op`, for
// the record card's dl; [] when the node gave no fields. `C` is the
// record's context (records.js txRecord's ctx, with `href` for links).
export function opDetails(t, C = {}) {
  const op = t && t.op && typeof t.op === "object" && !Array.isArray(t.op) ? t.op : null;
  if (!op) return [];
  return rowsOf(op, { ...C, op, t, skip: String(t.kind).toLowerCase() === "transfer" ? TRANSFER_SHOWN : op.type === "escrow_create" ? ESCROW_SHOWN : null });
}
