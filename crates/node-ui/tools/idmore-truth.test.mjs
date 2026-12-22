// The identity page's History says only what the rest of the page shows:
// every row the History section draws from the page's merged render
// fixtures (tools/idfix-*.mjs, merged as tools/idpageshots.mjs merges
// them) is checked against the same fixtures: a detail row against the
// details list, the handle row against the identity read, a rating
// against the rated identity's handle, a transfer, a claim and a rules
// change against the identity's wallets and their rules. Every key and
// figure is made up.
//
//   node --test crates/node-ui/tools/idmore-truth.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
import { installDom, textOf, all } from "./dom.mjs";

installDom();
const Hs = await import("../assets/idhistory.js");
const D = await import("../assets/statements.js");

// ---------------------------------------------------------------- the merged fixtures, as idpageshots.mjs merges them
const HERE = dirname(fileURLToPath(import.meta.url));
const FIXES = readdirSync(HERE).filter((f) => /^idfix-[a-z0-9-]+\.mjs$/.test(f)).sort((a, b) => (a === "idfix-shell.mjs" ? -1 : b === "idfix-shell.mjs" ? 1 : a.localeCompare(b)));
const OWNS = { "idfix-wallets.mjs": /\/api\/v1\/chain\/account\/|\/chain\/id\/held\/|\/chain\/id\/wallets\//, "idfix-more.mjs": /\/chain\/id\/(holdings|assets)\/by-wallet\/|\/chain\/id\/delegations\// };
const ROUTES = {}, MODS = {};
const SHOTS = await import(pathToFileURL(join(HERE, "idpageshots.mjs")).href);
for (const f of FIXES) MODS[f] = await import(pathToFileURL(join(HERE, f)).href);
for (const f of FIXES) {
  Object.assign(ROUTES, MODS[f].routes || {});
  for (const u of MODS[f].missing || []) ROUTES[u] = { __status: 404 };
}
for (const [f, re] of Object.entries(OWNS)) for (const [u, v] of Object.entries((MODS[f] && MODS[f].routes) || {})) if (re.test(u)) ROUTES[u] = v;
const SHELL = MODS["idfix-shell.mjs"];
const ID = "/api/v1/chain/id";
const answer = (u) => { const v = ROUTES[u]; return v === undefined ? undefined : v && v.__status === 404 ? { error: { status: 404 } } : v; };
const dataOf = (v) => (v && typeof v === "object" && "data" in v ? v.data : v);

// The identity as the page reads it, and the History section's data in rounds.
const P = SHELL.P;
const identity = dataOf(answer(`${ID}/identities/${P}?at=head`)) || dataOf(answer(`${ID}/identities/by-wallet/${SHELL.PRIMARY}?at=head`));
const ctx = { principalId: P, identity, mine: true, session: {}, app: false, now: SHELL.NOW, go() {}, rerender() {} };
function rounds() {
  let data = {}, seen = null;
  for (let i = 0; i < 4; i++) {
    const list = Hs.reads(ctx, data);
    const k = JSON.stringify(list.map((r) => r.url));
    data = Object.fromEntries(list.map(({ key, url }) => [key, answer(url)]));
    if (k === seen) break;
    seen = k;
  }
  return data;
}
const lc = (x) => String(x || "").toLowerCase();
const short = (a) => `${a.slice(0, 6)}…${a.slice(-4)}`;

test("every History row the page draws is true against the page's own fixtures", () => {
  assert.ok(identity && identity.handle, "the identity read");
  const data = rounds();
  const el = Hs.render(ctx, data);
  const shown = all(el, "li.idm-tx").map((li) => textOf(all(li, "span.idm-txw")[0]));
  const rows = Hs.mergedRows(ctx, data).rows.slice(0, Hs.SHOWN);
  assert.ok(rows.length >= 5, "rows to check");
  const wallets = new Set((identity.wallets || []).map(lc));
  const details = (dataOf(answer(`${ID}/identities/${P}/statements?at=head`)) || {}).statements || [];
  const handleOfWallet = (a) => { const d = dataOf(answer(`${ID}/identities/by-wallet/${lc(a)}?at=head`)); return d && d.handle ? d.handle : null; };
  const handleOfId = (p) => { const d = dataOf(answer(`${ID}/identities/${lc(p)}?at=head`)); return d && d.handle ? d.handle : null; };
  const said = (t) => shown.find((s, i) => rows[i] && rows[i].id === t.id) || shown[rows.indexOf(t)];
  const checked = new Set();
  for (const t of rows) {
    const k = lc(t.kind), line = said(t) || "";
    const op = (answer(`/api/v1/chain/tx/${lc(t.id)}`) || {}).op || t.op || null;
    if (k === "0x0131") {
      assert.ok(op, `a detail row reads its own change: ${line}`);
      const type = D.typeOf(op.statement_type);
      assert.ok(details.some((d) => Number(d.type) === Number(op.statement_type)), `"${line}": the details list holds no ${type ? type.name : op.statement_type}`);
      assert.ok(type && line.includes(type.noun), `"${line}" names its detail`);
      checked.add("detail");
    } else if (k === "0x0103") {
      assert.ok(identity.handle, `"${line}": the identity has a handle`);
      checked.add("handle");
    } else if (k === "0x0701") {
      assert.ok(op && op.target, `"${line}": a rating reads its own change`);
      const hd = handleOfId(op.target);
      assert.ok(hd && line.includes(hd), `"${line}" names the rated identity as the page reads it (${hd})`);
      checked.add("rating");
    } else if (k === "transfer") {
      const ours = [t.from, t.to].filter((a) => wallets.has(lc(a)));
      assert.ok(ours.length, `"${line}": a wallet of the identity is on one side`);
      for (const a of [t.from, t.to].filter((x) => x && !wallets.has(lc(x)))) {
        const hd = handleOfWallet(a);
        assert.ok(line.includes(hd || short(lc(a))), `"${line}" names the other side as the page reads it (${hd || short(lc(a))})`);
      }
      checked.add("transfer");
    } else if (k === "0x0105") {
      assert.ok(wallets.has(lc(t.from)), `"${line}": the wallet is the identity's`);
      const r = dataOf(answer(`${ID}/wallets/${lc(t.from)}?at=head`));
      assert.ok(r && r.policy, `"${line}": that wallet has rules on the page`);
      assert.ok(line.includes(short(lc(t.from))), `"${line}" names the wallet`);
      checked.add("rules");
    } else if (k === "0x0905") {
      assert.ok(wallets.has(lc(t.from)), `"${line}": the claiming wallet is the identity's`);
      checked.add("claim");
    }
  }
  for (const kind of ["detail", "handle", "rating", "transfer", "rules", "claim"]) assert.ok(checked.has(kind), `a ${kind} row was checked`);
});

// ---------------------------------------------------------------- fixtures hold only served fields
// Each route the page reads, by its path's shape, and the fields the node
// serves there, from the Rust reads. `data` lists a data object's keys;
// `list` names the array under data (or "*" for data itself) and `item`
// the keys of each of its rows. The envelope is chain-api routes.rs:4-8,
// :190-191: read, data, next, error.
const ENV = ["read", "data", "next", "error"];
const DELEG = ["scope", "holder", "collection", "delegate", "useCase", "allTokens", "tokenId", "expiry", "expired", "source", "setHeight", "setBy", "ethBlock", "logIndex"]; // reads.rs:935-960
const TX = ["id", "kind", "from", "to", "amount", "asset", "fee", "max_fee", "computation", "nonce", "result", "state", "block", "final_time", "final_eta", "own", "tx", "held", "held_unknown", "fee_paid_by"]; // node-api chain/explorer.rs:259-327
// node-api status.rs:291 CycleRecord
const CYCLE = ["format", "day", "state", "waiting", "not_signed", "window", "finalized_unix", "history_kind", "header", "cycle_root", "history_root", "history_count", "source", "dual_run", "keys", "certificate", "other_roots", "compare", "compute_millis", "computed_unix", "compute_failed_unix", "updated_unix"];
// One of the node's keys in its status and keys answers (node-api status.rs KeyView)
const KEY_VIEW = ["key", "granted_for", "share", "weight", "excluded_until", "last_signed_day", "streak_days", "standing", "counts_from_day", "counts_from_settled", "authorized_by", "auth_version", "first_signed_day", "first_signed_sure", "certificates", "listed_since_day", "listed_since_settled", "elsewhere", "authorization_note", "departed_wallets", "departed_only", "unlisted", "unknown_account", "counted_lately", "uncountable", "account"];
const SERVED = [
  // reads.rs:998-1062 control, the identity control rule's view of p
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/control\?/, { top: ENV, data: ["principalId", "controlRule", "decides", "policyInForce", "tdhDay", "wallets", "seniors", "atOnceSigners", "memberChangeDelayMs", "pending", "lapsed"],
    rows: { wallets: ["wallet", "standing"], pending: ["changeId", "kind", "proposer", "wallet", "policyMembers", "dueMs"], lapsed: ["changeId", "kind", "proposer", "wallet", "policyMembers", "dueMs", "lapsedMs", "reason", "reasonCode"] } }],
  // chain-api api_mode/reads.rs:1621-1648 works_of
  [/\/chain\/id\/works\/by-identity\//, { top: ENV, data: ["count", "more", "next", "works"], list: "works", item: ["workId", "collectionId", "status", "maker", "controller", "creators", "accepted", "classCount", "bornMs", "expiresMs"] }],
  // reads.rs:1462-1530 work
  [/\/chain\/id\/works\/0x[0-9a-f]{64}\?/, { top: ENV, data: ["workId", "collectionId", "maker", "controller", "status", "retired", "creators", "accepted", "classCount", "contentRoot", "manifestHash", "contentCid", "bornMs", "primarySplit", "resaleSplit", "classes", "rights", "powers", "floor", "expiresMs", "conservationTier", "delayDays", "storageGrade", "mutability", "noExport", "hasOriginal", "reEditionOf"] }],
  // reads.rs:1649-1668 collections_of
  [/\/chain\/id\/collections\/by-identity\//, { top: ENV, data: ["count", "more", "next", "collections"], list: "collections", item: ["collectionId", "controller", "creator", "workCount", "bornMs"] }],
  // reads.rs:1822-1868 holdings
  [/\/chain\/id\/holdings\/by-wallet\//, { top: ENV, data: ["count", "more", "next", "holdings"], list: "holdings", item: ["workId", "classIndex", "numbered", "quantity", "locked", "granted", "primaryQty", "openReceipts", "avgAcquiredMs"] }],
  // reads.rs:770-800 assets of a wallet
  [/\/chain\/id\/assets\/by-wallet\//, { top: ENV, list: "*", item: ["assetId", "amount", "kind", "kindName", "symbol", "decimals"] }],
  // reads.rs:935-960 delegation rows
  [/\/chain\/id\/delegations\/by-(holder|delegate)\//, { top: ENV, list: "*", item: DELEG }],
  // ptdh.rs:120-145 grants
  [/\/chain\/id\/ptdh\/grants\/by-(grantor|grantee)\//, { top: ENV, list: "*", item: ["grantId", "grantor", "grantee", "status", "amount", "held", "used", "endDay", "scope", "settleDay", "cutDay", "votesEnded"], objs: ["grantee", "used", "scope"] }],
  // keys.rs:70-110
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/keys/, { top: ENV, data: ["principalId", "timeMs", "more", "keys", "lanesUsed"], list: "keys", item: ["keyId", "keyType", "status", "addedHeight", "revokedHeight", "grantId", "grant", "publicKey", "grantSigner", "grantSignerRecorded"] }],
  // reads.rs:155-211 identity (and by-wallet, the same object; rep and nic :195-196), takeBack from idextras
  [/\/chain\/id\/identities\/(by-wallet\/)?0x[0-9a-f]{40,64}\?/, { top: ENV, data: ["principalId", "kind", "status", "handle", "wallets", "primary", "primarySource", "policy", "hasPolicy", "mergedInto", "merge", "takeBack", "rep", "nic", "anchor", "createdHeight", "createdMs", "updatedHeight", "docCid", "founder", "handleClaim", "legacyId", "level", "profile", "seatDefault", "validatorSeat", "version"], dobjs: ["rep", "nic", "level", "profile", "takeBack"] }],
  // wallets.rs:185-221 a wallet's rules
  [/\/chain\/id\/wallets\/0x[0-9a-f]{40}\?/, { top: ENV, data: ["wallet", "policy", "lock", "lockCooldown", "pending", "everyday", "balance", "seq", "lastSoloStopMs", "soloStopAgainAtMs", "timeMs"], dobjs: ["policy", "pending", "everyday", "lock"] }],
  // node-api chain/explorer.rs TxList (with complete and ratings_received_from, what a list may leave out), ChainTx
  [/\/api\/v1\/chain\/account\/0x[0-9a-f]{40,64}\/txs/, { top: ["transactions", "more", "returns", "as_of", "complete", "ratings_received_from"], list: "transactions", item: TX, at: "top" }],
  // node-api chain/explorer.rs:300-327: a transaction's page adds op and signers
  [/\/api\/v1\/chain\/tx\/0x[0-9a-f]{64}$/, { top: [...TX, "op", "signers"] }],
  // chain-api docs.rs:329-345: a document this node stores; docs/ipfs.rs
  // shown() :142-149: with ?principal=, the document the chain names and
  // the pictures it names
  [/\/chain\/id\/docs\//, { top: ENV, data: ["kind", "doc", "nonce", "docCid", "chainDocCid", "refreshed", "images"] }],
  // chain-api api_mode/held.rs:141-179: transfers held for a wallet
  [/\/chain\/id\/held\//, { top: ENV, data: ["address", "usedChain", "holdsNow", "waitingForYou", "yourWaitingSends", "complete", "counts", "minPendingAmount", "pendingExpiryMs", "claimMaxItems"] }],
  // reads.rs:310-329: an identity's details
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/statements/, { top: ENV, data: ["principalId", "slots", "statements"], list: "statements", item: ["slot", "type", "walletOnly", "version", "contentHash", "setBy"] }],
  // routes.rs:568-584 (log: reads.rs:711-714): the membership import
  [/\/chain\/id\/membership\?/, { top: ENV, data: ["log", "import", "daysSaved"] }],
  // draft.rs:1763-1854 (rows :1786-1794): the operations the chain runs
  [/\/chain\/id\/ops$/, { top: ENV, data: ["ruleVersion", "currencyAsset", "rejoinWaitMs", "maxValidityMs", "assetCreateFee", "nft", "policyDelayMs", "recoveryDelayMs", "policyFeePerDay", "maxProposalMs", "maxApprovalsPerTx", "fit", "ops"], list: "ops", item: ["opType", "opVersion", "name", "primaryType", "body", "variant", "principalZero"] }],
  // api_mode/key_days.rs: the node's record for each key.
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/validators\/days$/, { top: ENV, data: ["principalId", "from", "to", "held", "gaps", "keys"], dobjs: ["held"], list: "keys", item: ["keyId", "wallet", "account", "code", "status", "listed", "signed", "missed"] }],
  // api_mode/validators.rs:147-184 of, :186-217 account_json: an identity's
  // validators, each wallet's row (`account` for the identity's own)
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/validators\?/, { top: ENV, data: ["principalId", "day", "standsFor", "count", "wallets", "identityAccount"], dobjs: ["standsFor", "identityAccount"], list: "wallets", item: ["state", "runs", "leaseEndsMs", "authVersion", "weight", "spendable", "keys", "wallet", "account"] }],
  // reads.rs:554-599 identity_tdh: its TDH on a day and the day before
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/tdh\?/, { top: ENV, data: ["principalId", "day", "tdh", "previousDay", "previousTdh", "change"] }],
  // waves.rs:873-909 identity_groups: the groups it is in, a page walked
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/groups\?/, { top: ENV, data: ["principalId", "active", "groups"], list: "groups", item: ["groupId", "legacyId", "version", "controller", "member", "how"] }],
  // reads.rs:1288-1323 ratings_by_target: the ratings an identity was given
  [/\/chain\/id\/ratings\/by-target\//, { top: ENV, list: "*", item: ["rater", "target", "matter", "category", "value", "updatedHeight", "viaGrant"], objs: ["category"] }],
  // policy.rs:282-330 account_rules: an account's signing rules, `policy`
  // null for none (policy_json :212-233; `cameDue` with a record only)
  [/\/chain\/id\/policy\/0x[0-9a-f]{64}\?/, { top: ENV, data: ["account", "kind", "status", "policy", "pending", "seq", "nowMs", "cameDue", "wallets"], dobjs: ["policy", "pending"], list: "wallets", item: ["address", "proven"] }],
  // draft.rs:1417-1441 draft: a transaction to sign (`merge` for IDENTITY_MERGE only)
  [/\/chain\/id\/draft$/, { top: ENV, data: ["txId", "opType", "opName", "opVersion", "typedData", "unsigned", "envelope", "signatures", "fee", "feePayer", "sponsorApproval", "handleClaimTdh", "readAt", "walletPolicy", "merge"], dobjs: ["typedData", "envelope", "fee"] }],
  // policy.rs:1219-1249 describe: who signs a transaction and what it does
  [/\/chain\/id\/describe$/, { top: ENV, data: ["txId", "opType", "opName", "opVersion", "typedData", "header", "admission", "principal", "entry0", "entry0KeyType", "walletPolicy", "joiner", "class", "rule", "signatures", "complete", "submit", "room", "roomPasskey", "workOk", "window", "nonce", "fee", "effect", "ready"], dobjs: ["typedData", "header", "principal", "window", "nonce", "fee"] }],
  // policy.rs:359-426: the accounts a wallet is a member of
  [/\/chain\/id\/policy\/by-member\//, { top: ENV, data: ["wallet", "proven", "boundTo", "accounts"], list: "accounts", item: ["account", "kind", "handle", "member", "inWaitingChange", "classes"] }],
  // proposals.rs:132-258: one proposal
  [/\/chain\/id\/proposal\//, { top: ENV, data: ["account", "status", "takesApprovals", "closedWhy", "action", "creator", "ruleVersion", "createdMs", "expiresMs", "queuedMs", "memberApprovals", "approvals", "members", "approvers", "weights", "snapshotTotal", "execute", "repChecked", "approve", "proposals"], dobjs: ["action", "creator"] }],
  // reads.rs:1107-1146: the ratings an identity gave
  [/\/chain\/id\/ratings\/by-rater\//, { top: ENV, list: "*", item: ["rater", "targetKind", "target", "matter", "category", "value", "updatedHeight", "viaGrant"], objs: ["category"] }],
  // reads.rs:1150-1179: an identity's rating totals
  [/\/chain\/id\/ratings\/totals\//, { top: ENV, list: "*", item: ["matter", "category", "total", "raters"], objs: ["category"] }],
  // proposals.rs:243-308: a shared wallet's proposals
  [/\/chain\/id\/shared\/0x[0-9a-f]{64}\/proposals/, { top: ENV, list: "*", item: ["account", "status", "takesApprovals", "closedWhy", "action", "creator", "ruleVersion", "createdMs", "expiresMs", "queuedMs", "memberApprovals", "approvals", "proposalId"], objs: ["action", "creator"] }],
  // node-api chain.rs:95 ChainView
  [/\/api\/v1\/chain$/, { top: ["state", "reason", "rule_version", "seat_default", "network_id", "registry_domain", "proposes", "proposes_why", "start_day", "start_date", "start_time", "head", "finalized", "safe", "catch_up", "slot_ms", "epoch_slots", "final_after_ms", "safe_after_ms", "currency", "switch", "rules", "fees", "state_records", "pending", "sync", "own_turns", "own_turns_day", "hide_block_turns_upload", "refetch", "tdh_days"] }],
  // node-api chain/explorer.rs:474 ChainAccount
  [/\/api\/v1\/chain\/account\/0x[0-9a-f]{40,64}$/, { top: ["account", "kind", "own", "currency", "available", "vesting", "holdings", "validator", "keys", "days", "totals", "faults", "as_of"] }],
  // node-api chain.rs:1312 AuthorizationView
  [/\/api\/v1\/chain\/authorization/, { top: ["wallet", "state", "auth_version", "tdh", "other_wallets", "keys", "joins_day", "full_weight_day", "first_spendable_day", "cut_time", "id", "height", "left_day", "left_out", "seated_keys", "named_from_day", "named_seat", "named_left_out", "seat_block", "seat_from_tdh_day"] }],
  // node-api chain/explorer.rs:124 ChainBlock
  [/\/api\/v1\/chain\/block\/\w+$/, { top: ["height", "root", "slot", "time", "day", "date", "currency", "state", "final_time", "parent", "next", "proposer", "roots", "rule_version", "body_bytes", "resources", "fees", "transactions", "votes", "votes_recorded", "around", "chain_block", "as_of"], list: "transactions", item: TX.filter((k) => !["tx", "held", "held_unknown", "fee_paid_by"].includes(k)), at: "top" }],
  // node-api chain.rs:1590 ChainMe
  // the validator's awards (node-api chain.rs:717-735 AwardsView); the page reads only account
  [/\/api\/v1\/awards$/, { top: ["account", "kind", "role", "spendable", "vesting", "next_payout", "projection", "roster", "today", "totals", "totals_from_day", "incident", "as_of", "keys"] }],
  [/\/api\/v1\/chain\/me$/, { top: ["keys", "wallet"] }],
  // node-api status.rs:291 CycleRecord, a bare array (node-ui routes.rs:1051-1065)
  [/\/api\/v1\/cycles(\?|$)/, { bare: true, item: CYCLE }],
  // node-api status.rs:382 CycleDetail
  [/\/api\/v1\/cycles\/\d+$/, { top: ["record", "votes_by_root", "reports", "accounts"], sub: { record: CYCLE } }],
  // node-api status.rs:1752 KeysView
  [/\/api\/v1\/keys$/, { top: ["keys", "grants", "account_keys"], rows: { keys: KEY_VIEW } }],
  // node-api status.rs:1841 NetworkView
  [/\/api\/v1\/network$/, { top: ["cycle_day", "accounts", "keys", "w", "parties", "cap_inactive", "recent", "continents", "places", "next_keys", "next_accounts", "next_members", "first_day", "latest_certified_day", "latest_final_day", "first_day_exact", "history_held", "unheld", "roster_weights", "own_weight", "reported", "newest_agreed", "newest_agreed_checkpoint", "newest_agreed_header", "members", "peer_roster", "connections"] }],
  // node-api status.rs:2302 StatusSnapshot
  [/\/api\/v1\/status$/, { top: ["format", "release", "rule_version", "network", "now_unix", "clock", "mode", "name", "signing_paused", "paused_unix", "today", "cycles", "keys", "data", "tor", "net", "alerts", "setup_pending", "account", "record", "update_by_unix", "cli_data_dir", "power", "location", "update", "role", "day", "restart_gap"], list: "cycles", item: CYCLE, at: "top", rows: { keys: KEY_VIEW } }],
];
// Each fixture file's answers against the fields and kinds their routes serve.
// The kinds of value the routes give, where a made-up answer could differ:
// s a string (decimal amounts and most Unix ms), n a number, x a hex word,
// never null. [where, kinds]: "item" each row of the route's list, "data"
// the answer's data, else the data field of that name (its rows, or the
// object itself).
const TY = [
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/control\?/, [["data", { n: ["tdhDay", "seniors", "atOnceSigners", "memberChangeDelayMs"], x: ["principalId"], need: ["principalId", "controlRule", "decides", "policyInForce", "tdhDay", "wallets", "seniors", "atOnceSigners", "memberChangeDelayMs", "pending", "lapsed"] }],
    ["wallets", { x: ["wallet"], s: ["standing"], need: ["wallet", "standing"] }], ["pending", { x: ["changeId", "proposer"], s: ["kind"], n: ["dueMs"], need: ["changeId", "kind", "proposer", "wallet", "policyMembers", "dueMs"] }]]], // reads.rs:1027-1061
  [/\/chain\/id\/policy\/0x[0-9a-f]{64}\?/, [["data", { s: ["kind", "status", "seq", "nowMs"], x: ["account"], need: ["account", "kind", "status", "policy", "pending", "seq", "nowMs"] }],
    ["policy", { n: ["version"], need: ["version", "members", "rules", "recovery", "body"] }], ["wallets", { x: ["address"], need: ["address", "proven"] }]]], // policy.rs:212-233, 282-330
  [/\/chain\/id\/works\/by-identity\//, [["item", { s: ["accepted"], n: ["classCount", "bornMs", "expiresMs"], x: ["workId", "collectionId", "contentRoot", "manifestHash"] }]]], // reads.rs:1890-1900
  [/\/chain\/id\/works\/0x[0-9a-f]{64}\?/, [["data", { s: ["accepted"], n: ["classCount", "bornMs", "expiresMs"], x: ["workId", "collectionId", "contentRoot", "manifestHash"] }]]], // reads.rs:1751-1780
  [/\/chain\/id\/collections\/by-identity\//, [["item", { s: ["workCount"], n: ["bornMs"], x: ["collectionId"] }]]], // reads.rs:1917-1923
  [/\/chain\/id\/holdings\/by-wallet\//, [["item", { s: ["quantity", "locked", "granted", "primaryQty"], n: ["classIndex", "openReceipts", "avgAcquiredMs"], x: ["workId"] }]]], // reads.rs:2115-2125
  [/\/chain\/id\/assets\/by-wallet\//, [["item", { s: ["amount"], x: ["assetId"] }]]], // reads.rs:931
  [/\/chain\/id\/delegations\/by-(holder|delegate)\//, [["item", { s: ["expiry"], n: ["setHeight", "useCase"], x: ["tokenId"] }]]], // reads.rs:1069-1095
  [/\/chain\/id\/ptdh\/grants\/by-(grantor|grantee)\//, [["item", { s: ["amount", "held"], n: ["index", "endDay", "settleDay", "cutDay"], x: ["grantId", "grantor"] }]]], // ptdh.rs:127-142
  [/\/chain\/id\/held\//, [["waitingForYou", { s: ["amount", "expiresAt", "sentAt"], x: ["pendingId", "txId"] }], ["yourWaitingSends", { s: ["amount", "expiresAt", "sentAt"], x: ["pendingId", "txId"] }]]], // held.rs:141-149
  [/\/chain\/id\/proposal\//, [["data", { s: ["createdMs", "expiresMs", "queuedMs", "snapshotTotal"], n: ["memberApprovals", "approvals"] }]]], // proposals.rs:223, 268-272
  [/\/chain\/id\/shared\/0x[0-9a-f]{64}\/proposals/, [["item", { s: ["createdMs", "expiresMs", "queuedMs"], n: ["memberApprovals", "approvals"], x: ["proposalId"] }]]], // proposals.rs:529-533
  [/\/chain\/id\/ratings\/by-rater\//, [["item", { n: ["targetKind", "value", "updatedHeight"], x: ["rater", "target"] }]]], // reads.rs:1263-1271
  [/\/chain\/id\/ratings\/totals\//, [["item", { s: ["total"], n: ["raters"] }]]], // reads.rs:1299-1303
  [/\/chain\/id\/ratings\/by-target\//, [["item", { n: ["value", "updatedHeight"], x: ["rater", "target"], s: ["matter"], need: ["rater", "target", "matter", "category", "value", "updatedHeight", "viaGrant"] }]]], // reads.rs:1308-1318
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/validators\/days$/, [["data", { n: ["from", "to"], x: ["principalId"], need: ["principalId", "from", "to", "held", "gaps", "keys"] }], ["held", { n: ["from", "to"], need: ["from", "to"] }],
    ["keys", { s: ["code", "status"], x: ["keyId"], n: ["listed"], need: ["keyId", "code", "listed", "signed", "missed", "status"] }]]],
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/validators\?/, [["data", { n: ["day", "count"], x: ["principalId"], need: ["principalId", "day", "standsFor", "count", "wallets", "identityAccount"] }], ["standsFor", { x: ["account"], s: ["how"], need: ["wallet", "account", "how"] }],
    ["wallets", { s: ["state", "weight", "spendable"], n: ["leaseEndsMs", "authVersion"], need: ["state", "runs", "leaseEndsMs", "authVersion", "weight", "spendable", "keys"] }]]], // validators.rs:173-216, 259-261
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/tdh\?/, [["data", { n: ["day", "previousDay"], s: ["tdh", "previousTdh", "change"], x: ["principalId"], need: ["principalId", "day", "tdh", "previousDay", "previousTdh", "change"] }]]], // reads.rs:591-598
  [/\/chain\/id\/identities\/0x[0-9a-f]{64}\/groups\?/, [["data", { x: ["principalId"], need: ["principalId", "active", "groups"] }], ["groups", { n: ["version"], x: ["groupId", "controller"], s: ["legacyId", "how"], need: ["groupId", "legacyId", "version", "controller", "member", "how"] }]]], // waves.rs:895-905
  [/\/chain\/id\/identities\/(by-wallet\/)?0x[0-9a-f]{40,64}\?/, [["data", { n: ["createdHeight"], x: ["principalId", "anchor", "primary"] }], ["rep", { s: ["total"], n: ["raters"] }], ["nic", { s: ["total"], n: ["raters"] }], ["level", { s: ["raw", "rep", "tdh"], n: ["level", "tdhDay"] }], ["takeBack", { n: ["reservedUntil"] }]]], // reads.rs:191-206, 241, 447
  [/\/chain\/id\/wallets\/0x[0-9a-f]{40}\?/, [["data", { s: ["balance"], n: ["seq", "timeMs"] }]]], // wallets.rs:211-220
  [/\/api\/v1\/awards$/, [["data", { s: ["account", "kind", "role", "spendable", "vesting"] }]]], // node-api chain.rs:717-723
  [/\/api\/v1\/chain\/block\/\w+$/, [["data", { n: ["height", "slot", "time"] }]]], // node-api chain/explorer.rs ChainBlock
  [/\/api\/v1\/chain\/account\/0x[0-9a-f]{40,64}\/txs/, [["item", { s: ["fee", "max_fee", "amount"], n: ["nonce", "final_time", "final_eta"] }], ["data", { n: ["ratings_received_from"] }]]], // node-api chain/explorer.rs ChainTx, TxList
  [/\/api\/v1\/chain\/authorization/, [["data", { n: ["auth_version", "joins_day", "full_weight_day", "first_spendable_day", "cut_time", "height", "left_day"] }], ["tdh", { n: ["day"], s: ["date", "wallet_tdh"] }], ["keys", { n: ["share"], s: ["code", "pubkey"] }]]], // node-api chain.rs:1327-1355, 1535-1541, 1575-1583
  [/\/api\/v1\/keys$/, [["account_keys", { s: ["key_id", "pubkey", "standing"], n: ["counts_from_day", "listed_since_day", "days_from"] }]]], // node-api status.rs:1662-1689
  [/\/api\/v1\/cycles\/\d+$/, [["accounts", { s: ["wallet"], n: ["tdh", "weight", "keys"] }]]], // node-api ring.rs:27-46
  // an identity's money: holdings has all three fields (node-api chain/explorer.rs AccountHoldings), the sum the page reads
  [/\/api\/v1\/chain\/account\/0x[0-9a-f]{40,64}$/, [["data", { s: ["available"] }], ["holdings", { s: ["total", "identity"], need: ["total", "identity", "wallets"] }]]],
];
const KIND = { s: (v) => typeof v === "string", n: (v) => typeof v === "number", x: (v) => typeof v === "string" && /^0x[0-9a-fA-F]+$/.test(v) };
const KIND_WORDS = { s: "a string", n: "a number", x: "a hex word" };

export function unserved() {
  const out = [], unchecked = new Set();
  // every fixture file's own answers, those another file's answer shadows
  // when the pages are drawn included
  const own = FIXES.flatMap((f) => Object.entries(MODS[f].routes || {}).map(([u, v]) => [f, u, v]));
  // and each render scenario's own answers (idpageshots.mjs)
  const scene = SHOTS.scenarioList().flatMap(([name, sc]) => Object.entries((sc && sc.routes) || {}).map(([u, v]) => [`idpageshots.mjs ${name}`, u, v]));
  for (const [f, u, v] of [...own, ...scene]) {
    if (!v) continue;
    const spec = (SERVED.find(([re]) => re.test(u)) || [])[1];
    if (!spec) { unchecked.add(u.replace(/0x[0-9a-fA-F]{40,64}/g, "{x}").replace(/\?.*$/, "")); continue; }
    const bad = (k, where) => out.push(`${f}: ${u.replace(/0x([0-9a-fA-F]{4})[0-9a-fA-F]{32,56}([0-9a-fA-F]{4})/g, "0x$1…$2")}: ${where}${k}`);
    // an error answer: the chain's {read, error: {code, message}} (chain-api
    // api_mode/routes.rs:194), the node's own {"error": "..."} for its
    // routes (node-ui src/http.rs Response::error)
    if (v.__status) {
      const b = v.body;
      if (spec.top === ENV) {
        if (!b || typeof b !== "object" || !b.error || typeof b.error !== "object" || typeof b.error.code !== "string" || typeof b.error.message !== "string" || Object.keys(b).some((k) => k !== "read" && k !== "error")) bad("the chain's {read, error: {code, message}}", `a ${v.__status} not `);
      } else if (!b || typeof b !== "object" || Array.isArray(b) || typeof b.error !== "string" || Object.keys(b).length !== 1) bad(`the node's {"error": "..."}`, `a ${v.__status} not `);
      continue;
    }
    // a bare array: each element's keys
    if (spec.bare) { if (!Array.isArray(v)) bad("a list", "the answer is not "); else for (const r of v) for (const k of Object.keys(r || {})) if (!spec.item.includes(k)) bad(k, "[]."); continue; }
    if (Array.isArray(v) || typeof v !== "object") { bad("an object", "the answer is not "); continue; }
    for (const k of Object.keys(v)) if (!spec.top.includes(k)) bad(k, "");
    // a list where the route answers an object, or the other way round
    const dd = spec.at === "top" ? v : v.data;
    if (spec.at !== "top" && spec.top === ENV && dd !== undefined) {
      if (spec.list === "*" && !Array.isArray(dd)) bad("a list", "data is not ");
      if (spec.data && (Array.isArray(dd) || !dd || typeof dd !== "object")) bad("an object", "data is not ");
    }
    if (spec.list && spec.list !== "*" && dd && typeof dd === "object" && !Array.isArray(dd) && dd[spec.list] !== undefined && !Array.isArray(dd[spec.list])) bad(`${spec.list} a list`, "data's ");
    // the rows of a list the answer holds, each row's keys
    for (const [l, keys] of Object.entries(spec.rows || {})) { const at = spec.top === ENV ? (v.data || {})[l] : v[l]; if (Array.isArray(at)) for (const r of at) for (const k of Object.keys(r || {})) if (!keys.includes(k)) bad(k, `${l}[].`); }
    for (const [s, keys] of Object.entries(spec.sub || {})) if (v[s] && typeof v[s] === "object") for (const k of Object.keys(v[s])) if (!keys.includes(k)) bad(k, `${s}.`);
    const d = spec.at === "top" ? v : v.data;
    if (spec.data && d && typeof d === "object" && !Array.isArray(d)) for (const k of Object.keys(d)) if (!spec.data.includes(k)) bad(k, "data.");
    const rows = spec.list === "*" ? d : spec.list && d ? d[spec.list] : null;
    if (spec.item && Array.isArray(rows)) for (const r of rows) for (const k of Object.keys(r || {})) if (!spec.item.includes(k)) bad(k, `${spec.list === "*" ? "data" : spec.list}[].`);
    // fields the route answers as objects, never a plain value or a list
    if (spec.dobjs && dd && typeof dd === "object" && !Array.isArray(dd)) for (const k of spec.dobjs) if (dd[k] != null && (typeof dd[k] !== "object" || Array.isArray(dd[k]))) bad(`${k} an object`, "data: not ");
    // fields the route answers as objects, never a plain value
    if (spec.objs && Array.isArray(rows)) for (const r of rows) for (const k of spec.objs) if (r && r[k] != null && (typeof r[k] !== "object" || Array.isArray(r[k]))) bad(`${k} an object`, `${spec.list === "*" ? "data" : spec.list}[]: not `);
    // the kinds of value, where the route gives a string, a number or a hex word
    // the node's own routes answer without the {read, data} envelope
    const base = spec.top === ENV ? v.data : v;
    for (const [where, kinds] of (TY.find(([re]) => re.test(u)) || [])[1] || []) {
      const at = where === "item" ? rows : where === "data" ? base : base && typeof base === "object" ? base[where] : null;
      const objs = Array.isArray(at) ? at : at && typeof at === "object" ? [at] : [];
      const name = where === "item" ? `${spec.list === "*" ? "data" : spec.list}[]` : where === "data" ? "data" : `data.${where}${Array.isArray(at) ? "[]" : ""}`;
      for (const o of objs) if (o && typeof o === "object") for (const [k, fs] of Object.entries(kinds)) for (const f of fs) {
        // need: fields the route always gives
        if (k === "need") { if (!(f in o)) bad(f, `${name}: no `); continue; }
        if (f in o && !(k !== "x" && o[f] === null) && !KIND[k](o[f])) bad(`${f} ${KIND_WORDS[k]}`, `${name}: not `);
      }
    }
  }
  return { fields: [...new Set(out)].sort(), unchecked: [...unchecked].sort() };
}

// A route a fixture answers with no entry in the table above is a read
// nobody has checked against its route: the check goes red.
test("every route a fixture or a render scenario answers has its entry in the table", () => {
  const { unchecked } = unserved();
  assert.deepEqual(unchecked, [], `routes with no entry:\n${unchecked.join("\n")}`);
});

test("every field of this section's fixture (idfix-more.mjs) is one its route serves", (t) => {
  const { fields } = unserved();
  for (const x of fields) t.diagnostic(`shape: ${x}`);
  const mine = fields.filter((x) => x.startsWith("idfix-more.mjs:"));
  assert.deepEqual(mine, [], `fields no route serves:\n${mine.join("\n")}`);
});

// The other sections' fixtures: the same rule, so the renders show only
// what a live node serves.
test("every field of the other sections' fixtures is one its route serves", () => {
  const others = unserved().fields.filter((x) => !x.startsWith("idfix-more.mjs:"));
  assert.deepEqual(others, [], `fields no route serves:\n${others.join("\n")}`);
});
