// 0.29.0, transaction records (assets/records.js; 29 Nov 2026:
// every transaction type gets "a beautiful explanatory transaction
// record"): each type the chain runs in one sentence of plain words, who
// signed, its fee, its block and where it is, and a refusal in words; a
// type this release doesn't know in a neutral sentence. The explorer's
// transaction page, a block's rows and an account's history rows draw
// them, and no page ever shows a type's code or its name in the chain's
// own spelling.
//
//   node --test crates/node-ui/tools/records29.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { actions } from "./fixtures.mjs";

installDom();
const R = await import("../assets/records.js");
// the families' records join the base's, as the app has them:
// txfamilies.js merges them into records.js as it loads (the waves and
// decisions family's are settle.js's, created assets' assets.js's)
await import("../assets/txfamilies.js");
const E = await import("../assets/explorer.js");
const L = await import("../assets/lib.js");
const SRC = readFileSync(new URL("../assets/records.js", import.meta.url), "utf8");

const FAKE = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const STORY = FAKE.stories.awards, X = STORY.explorer, CHAIN = STORY.chain, YOU = STORY.awards.account;
const clone = (x) => JSON.parse(JSON.stringify(x));
const short = (x, a, b) => L.short(x, a, b);

// ---------------------------------------------------------------- fixtures
// Accounts as the node writes them (chain-api account_text): an address is
// 0x and 40 hex, any other account (an identity, a shared wallet) 0x and 64.
const WALLET = "0x6daa00000000000000000000000000000000dad1";
const OTHER = "0x5e8400000000000000000000000000000000f134";
const ID = "0x" + "ab".repeat(30) + "cd01";

// A TxView of kind `kind` signed by `from`, final in a block, its result
// recorded, as GET /api/v1/chain/tx/{id} gives one that isn't a transfer:
// no recipient, no amount, no asset.
function txv(kind, from = ID, o = {}) {
  const t = clone(X.tx.done);
  return { ...t, id: "0x" + kind.slice(2).padStart(64, "9"), kind, from, to: null, amount: null, asset: null, own: null,
    result: { ok: true, code: "0x0000", detail: 0, words: "It went through." }, ...o };
}
// What the node's identity route said of a 64-digit account, as the page
// keeps it: { handle, kind }, kind "identity" or "shared".
const named = (handle, kind = "identity") => ({ [ID]: { handle, kind } });
const NAMED = named("samplealice"), KNOWN = named(null);
// a made-up handle and a made-up shared wallet's, in their at-sign form
const at = (h) => "@" + h;
const ALICE = at("samplealice"), SHARED = at("sampleshared");
const ctx = (names = {}) => ({ unit: "$fake6529", mine: (a, own) => own === true || (own == null && a === YOU), name: (a) => names[a] || null });
const said = (t, names) => R.sentence(R.txRecord(t, ctx(names)), ctx(names));

// Every type the chain runs (chain-tx ops.rs `code`): what its record says
// once done, signed by an identity the node knows, with no handle; and
// when this computer's account signed it (own "out"): "you", "your".
const IDW = `Identity ${short(ID)}`;
const DONE = {
  "0x0101": [`${short(WALLET)} created an identity.`, "You created an identity.", WALLET],
  "0x0102": [`${IDW} edited its identity.`, "You edited your identity."],
  "0x0103": [`${IDW} claimed a handle.`, "You claimed a handle."],
  "0x0104": [`${IDW} changed its main wallet or which wallets can spend.`, "You changed your main wallet or which wallets can spend."],
  "0x0140": [`${short(WALLET)} turned its wallet's lock on or off.`, "You turned your wallet's lock on or off.", WALLET],
  "0x0141": [`${short(WALLET)} chose or cleared the wallet for its identity's validator seat.`, "You chose or cleared the wallet for your identity's validator seat.", WALLET],
  "0x0142": [`${short(WALLET)} delayed a payment or cancelled a delayed one.`, "You delayed a payment or cancelled a delayed one.", WALLET],
  "0x0105": [`${IDW} set new signing rules; a looser rule waits before it applies.`, "You set new signing rules; a looser rule waits before it applies."],
  "0x0106": [`${IDW} started a recovery, which waits before it applies.`, "You started a recovery, which waits before it applies."],
  "0x0108": [`${IDW} submitted a proposal.`, "You submitted a proposal."],
  "0x0109": [`${IDW} submitted an approval.`, "You submitted an approval."],
  "0x010a": [`${IDW} created a shared wallet.`, "You created a shared wallet."],
  "0x010b": [`${IDW} cancelled a waiting change or proposal.`, "You cancelled a waiting change or proposal."],
  "0x010c": [`${IDW} requested execution of a proposal.`, "You requested execution of a proposal."],
  "0x010d": [`A wallet of identity ${short(ID)} voted to keep it together.`, "A wallet of your identity voted to keep it together."],
  "0x010e": [`A wallet left identity ${short(ID)}.`, "A wallet left your identity."],
  "0x010f": [`A wallet joined identity ${short(ID)}.`, "A wallet joined your identity."],
  "0x0110": [`${IDW} removed a wallet.`, "You removed a wallet."],
  // rule version 9: the wallet signs as itself
  "0x0112": [`${short(WALLET)} left its identity.`, "You left your identity.", WALLET],
  // rule version 10: merges and details, as a block's row says them (no op
  // fields; a transaction's page says more, merges10 and details10)
  "0x0113": [`${IDW} started merging another identity into its own.`, "You started merging another identity into your own."],
  "0x0114": [`${short(WALLET)} helped finish a merge.`, "You helped finish a merge.", WALLET],
  "0x0131": [`${IDW} set a detail on its identity.`, "You set a detail on your identity."],
  "0x0132": [`${IDW} removed a detail from its identity.`, "You removed a detail from your identity."],
  "0x0120": [`${IDW} added a delegation.`, "You added a delegation."],
  "0x0121": [`${IDW} revoked a delegation.`, "You revoked a delegation."],
  // rule version 9: a manager's and a delegate's wallet sign as themselves
  "0x0122": [`${short(WALLET)} set a delegation as a delegation manager.`, "You set a delegation as a delegation manager.", WALLET],
  "0x0123": [`${short(WALLET)} removed a delegation as a delegation manager.`, "You removed a delegation as a delegation manager.", WALLET],
  "0x0124": [`${short(WALLET)} refused a delegation that named it.`, "You refused a delegation that named you.", WALLET],
  // rule version 19: a contract wallet chooses the wallet that signs for it,
  // and that wallet stops, each signing as itself
  "0x0126": [`${short(WALLET)} chose or removed the wallet that signs for it.`,
    "You chose or removed the wallet that signs for you.", WALLET],
  "0x0127": [`${short(WALLET)} stopped signing for a wallet.`, "You stopped signing for a wallet.", WALLET],
  "0x0130": [`${IDW} released its handle.`, "You released your handle."],
  "0x0201": [`${IDW} cancelled transactions one of its keys had waiting.`, "You cancelled transactions one of your keys had waiting."],
  "0x0301": [`${IDW} gave someone permission to act for it.`, "You gave someone permission to act for you."],
  "0x0302": [`${IDW} accepted or turned down a permission it was given.`, "You accepted or turned down a permission you were given."],
  "0x0303": [`${IDW} took back a permission it gave.`, "You took back a permission you gave."],
  "0x0401": [`${IDW} created a group.`, "You created a group."],
  "0x0402": [`${IDW} changed a group.`, "You changed a group."],
  "0x0403": [`${IDW} gave a role in a wave.`, "You gave a role in a wave."],
  "0x0404": [`${IDW} took back a role in a wave.`, "You took back a role in a wave."],
  "0x0501": [`${IDW} created a wave.`, "You created a wave."],
  "0x0502": [`${IDW} changed a wave's rules.`, "You changed a wave's rules."],
  "0x0503": [`${IDW} closed a wave.`, "You closed a wave."],
  "0x0504": [`${IDW} made a moderation decision in a wave.`, "You made a moderation decision in a wave."],
  // a wave's curations (P61 "Curation"): with no operation given, the
  // kind of change
  "0x0505": [`${IDW} created a curation in a wave.`, "You created a curation in a wave."],
  "0x0506": [`${IDW} changed a curation.`, "You changed a curation."],
  "0x0507": [`${IDW} closed a curation.`, "You closed a curation."],
  "0x0509": [`${IDW} added, moved or removed a post reference in a curation.`, "You added, moved or removed a post reference in a curation."],
  "0x0508": [`${IDW} added, moved or removed a submission in a curation.`, "You added, moved or removed a submission in a curation."],
  "0x05f0": [`${IDW} took part in a discussion.`, "You took part in a discussion."],
  "0x0601": [`${IDW} set a pause in a decision.`, "You set a pause in a decision."],
  "0x0602": [`${IDW} removed a pause from a decision.`, "You removed a pause from a decision."],
  "0x0603": [`${IDW} opened a decision.`, "You opened a decision."],
  "0x0604": [`${IDW} made a submission.`, "You made a submission."],
  "0x0605": [`${IDW} withdrew a submission.`, "You withdrew a submission."],
  "0x060c": [`${IDW} edited a submission.`, "You edited a submission."],
  "0x0606": [`${IDW} voted on a submission.`, "You voted on a submission."],
  "0x0607": [`${IDW} created a poll.`, "You created a poll."],
  "0x0608": [`${IDW} answered a poll.`, "You answered a poll."],
  "0x0609": [`${IDW} asked for a decision's count.`, "You asked for a decision's count."],
  "0x060a": [`${IDW} released votes in a decision.`, "You released votes in a decision."],
  // the decision export (rule version 18): the wave's controller sets it
  "0x060b": [`${IDW} chose where a decision's results go on Ethereum.`, "You chose where a decision's results go on Ethereum."],
  "0x0610": [`${IDW} created a decision.`, "You created a decision."],
  "0x0611": [`${IDW} archived a decision.`, "You archived a decision."],
  "0x0701": [`${IDW} gave a rating.`, "You gave a rating."],
  "0x0801": [`${IDW} granted proxy TDH for others to rate and vote with.`, "You granted proxy TDH for others to rate and vote with."],
  "0x0802": [`${IDW} ended proxy TDH.`, "You ended proxy TDH."],
  "0x0803": [`${IDW} changed when proxy TDH ends.`, "You changed when proxy TDH ends."],
  "0x0804": [`${IDW} gave a rating with proxy TDH it held.`, "You gave a rating with proxy TDH you held."],
  "0x0901": [`${IDW} made a transfer.`, "You made a transfer."],
  "0x0902": [`${short(WALLET)} changed where its awards are paid.`, "You changed where your awards are paid.", WALLET],
  "0x0903": [`${short(WALLET)} claimed payments waiting for it.`, "You claimed payments waiting for you.", WALLET],
  "0x0904": [`${short(WALLET)} chose how its awards are paid.`, "You chose how your awards are paid.", WALLET],
  "0x0905": [`${short(WALLET)} claimed its awards.`, "You claimed your awards.", WALLET],
  "0x0909": [`${short(WALLET)} paid several people at once.`, "You paid several people at once.", WALLET],
  "0x0a01": [`${IDW} set which fees to pay for others.`, "You set which fees to pay for others."],
  "0x0d01": [`${IDW} recorded an Ethereum block by proof.`, "You recorded an Ethereum block by proof."],
  "0x0d02": [`${IDW} proved a piece of Ethereum data.`, "You proved a piece of Ethereum data."],
  // the decision export and the delivery jobs (rule version 18), each
  // signed by a wallet
  "0x0d09": [`${short(WALLET)} queued a decision's result for delivery to Ethereum.`, "You queued a decision's result for delivery to Ethereum.", WALLET],
  "0x0d0a": [`${short(WALLET)} offered a reward for a delivery to Ethereum.`, "You offered a reward for a delivery to Ethereum.", WALLET],
  "0x0d0b": [`${short(WALLET)} claimed a reward for a delivery to Ethereum.`, "You claimed a reward for a delivery to Ethereum.", WALLET],
  "0x0d0c": [`${short(WALLET)} closed an expired delivery and returned its rewards to whoever offered them.`, "You closed an expired delivery and returned its rewards to whoever offered them.", WALLET],
  // the bridge (rule version 18): a wallet signs each; with no operation
  // given, the kind of change
  "0x1301": [`${short(WALLET)} sent some of the currency to Ethereum.`, "You sent some of the currency to Ethereum.", WALLET],
  "0x1302": [`${short(WALLET)} withdrew some of an asset to Ethereum.`, "You withdrew some of an asset to Ethereum.", WALLET],
  "0x1304": [`${short(WALLET)} returned an unfinished Ethereum transfer to its sender.`, "You returned an unfinished Ethereum transfer to its sender.", WALLET],
  // pools (rule version 19): the wallet whose balance moves signs
  "0x1501": [`${short(WALLET)} opened a pool.`, "You opened a pool.", WALLET],
  "0x1502": [`${short(WALLET)} added to a pool.`, "You added to a pool.", WALLET],
  "0x1503": [`${short(WALLET)} withdrew from a pool.`, "You withdrew from a pool.", WALLET],
  "0x1504": [`${short(WALLET)} placed a swap in a pool.`, "You placed a swap in a pool.", WALLET],
  // a contract wallet's approval, proven from Ethereum (rule version 18)
  "0x0128": [`${IDW} proved a contract wallet's approval from Ethereum.`, "You proved a contract wallet's approval from Ethereum."],
  // 6529 AI's providers (P61 1.17), each signed by a wallet
  "0x1004": [`${short(WALLET)} became a 6529 AI provider.`, "You became a 6529 AI provider.", WALLET],
  "0x1005": [`${short(WALLET)} changed its AI provider listing.`, "You changed your AI provider listing.", WALLET],
  "0x1009": [`${short(WALLET)} set its serving keys.`, "You set your serving keys.", WALLET],
  // 6529 AI's model list (its part A), each signed by a wallet
  "0x1001": [`${short(WALLET)} listed a model.`, "You listed a model.", WALLET],
  "0x1002": [`${short(WALLET)} withdrew a model listing.`, "You withdrew a model listing.", WALLET],
  // 6529 AI's paid channels (rule version 15), each signed by a wallet
  "0x1010": [`${short(WALLET)} opened a paid channel.`, "You opened a paid channel.", WALLET],
  "0x1012": [`${short(WALLET)} claimed a payment from a paid channel.`, "You claimed a payment from a paid channel.", WALLET],
  "0x1013": [`${short(WALLET)} closed a paid channel.`, "You closed a paid channel.", WALLET],
  // founder-run champions (rule version 17), each signed for an identity
  "0x1101": [`${IDW} made an identity a champion.`, "You made an identity a champion."],
  "0x1134": [`${IDW} set a knowledge store's root.`, "You set a knowledge store's root."],
  "0x1135": [`${IDW} changed a champion.`, "You changed a champion."],
  // champion key creation (rule version 18): a list, signed for a roster
  // member, and a release, signed for the founder
  "0x1136": [`${IDW} recorded a step in making a champion's key.`, "You recorded a step in making a champion's key."],
  "0x1137": [`${IDW} released a champion.`, "You released a champion."],
  "0x0a02": [`${IDW} stopped paying fees for others.`, "You stopped paying fees for others."],
  "0x0b01": [`${short(WALLET)} set up an escrow.`, "You set up an escrow.", WALLET],
  "0x0b02": [`${short(WALLET)} added to an escrow.`, "You added to an escrow.", WALLET],
  "0x0b03": [`${short(WALLET)} paid out an escrow.`, "You paid out an escrow.", WALLET],
  "0x0b04": [`${short(WALLET)} sent an escrow's money back.`, "You sent an escrow's money back.", WALLET],
  "0x0b05": [`${short(WALLET)} cancelled an escrow.`, "You cancelled an escrow.", WALLET],
  // created assets (rule version 12): an identity creates and issues; the
  // holding wallet burns
  "0x1401": [`${IDW} created an asset.`, "You created an asset."],
  "0x1402": [`${IDW} issued more of one of its assets.`, "You issued more of one of your assets."],
  "0x1403": [`${short(WALLET)} burned some of an asset.`, "You burned some of an asset.", WALLET],
  // the 6529 NFT (rule version 12): an identity makes, adds, answers and
  // issues; the holding wallet sends, burns and claims. With no operation
  // given, the kind of change.
  "0x1405": [`${IDW} made a collection.`, "You made a collection."],
  "0x1407": [`${IDW} proposed a work.`, "You proposed a work."],
  "0x1411": [`${IDW} added a kind of unit to a work.`, "You added a kind of unit to a work."],
  "0x1410": [`${IDW} answered a draft work.`, "You answered a draft work."],
  "0x1408": [`${IDW} issued units of a work.`, "You issued units of a work."],
  "0x1409": [`${short(WALLET)} sent units of a work.`, "You sent units of a work.", WALLET],
  "0x140a": [`${short(WALLET)} burned units of a work.`, "You burned units of a work.", WALLET],
  "0x1413": [`${short(WALLET)} claimed units that waited for it to claim them.`, "You claimed units that waited for you to claim them.", WALLET],
  // rule version 18's content changes: an identity's three, and a holding
  // wallet's take of a version
  "0x1406": [`${IDW} gave up offering new versions of a work.`, "You gave up offering new versions of a work."],
  "0x140b": [`${IDW} offered a new version of a work, or locked its content.`, "You offered a new version of a work, or locked its content."],
  "0x1415": [`${IDW} undid a change to a work that was waiting.`, "You undid a change to a work that was waiting."],
  "0x1430": [`${short(WALLET)} took a new version of a work.`, "You took a new version of a work.", WALLET],
  // the 6529 NFT market (rule version 14): the selling or buying wallet
  // signs; with no operation given, the kind of change, and a bid never
  // says it bought
  "0x140c": [`${short(WALLET)} listed an NFT for sale.`, "You listed an NFT for sale.", WALLET],
  "0x140d": [`${short(WALLET)} cancelled a listing.`, "You cancelled a listing.", WALLET],
  "0x140e": [`${short(WALLET)} bid on a listed NFT. Its block's end decided whether it bought.`, "You bid on a listed NFT. Its block's end decided whether it bought.", WALLET],
  // messaging devices and private groups (rule version 18): a label and a
  // plain sentence each, whatever the node decoded
  "0x0210": [`${IDW} added or updated a messaging device.`, "You added or updated a messaging device."],
  "0x0211": [`${IDW} removed a messaging device.`, "You removed a messaging device."],
  "0x0510": [`${IDW} created a private group.`, "You created a private group."],
  "0x0511": ["A private group moved to new keys.", "A private group moved to new keys."],
  "0x0512": ["A private group's key change was proposed.", "A private group's key change was proposed."],
  "0x0513": [`${IDW} repaired a private group's keys.`, "You repaired a private group's keys."],
  "0x0514": [`${IDW} restarted a private group.`, "You restarted a private group."],
  "0x0515": [`${IDW} changed who pays for a private group's key changes.`, "You changed who pays for a private group's key changes."],
};
const fromOf = (kind) => (DONE[kind] && DONE[kind][2]) || ID;
// chain-tx's op codes, read from its source: every one has a record here
const OPS = readFileSync(new URL("../../chain-tx/src/ops.rs", import.meta.url), "utf8");
const CODES = [...OPS.slice(OPS.indexOf("pub mod code {"), OPS.indexOf("\n}\n", OPS.indexOf("pub mod code {"))).matchAll(/: u16 = (0x[0-9A-Fa-f]{4});/g)].map((m) => m[1].toLowerCase());
// and rule version 19's two, a contract wallet's delegate: their module's
// own until the registry assigns them (chain-tx wallet_delegates.rs OPS)
const WD = readFileSync(new URL("../../chain-tx/src/wallet_delegates.rs", import.meta.url), "utf8");
const WD_OPS = WD.match(/pub const OPS: \[u16; \d+\] = \[([^\]]*)\];/);
assert.ok(WD_OPS, "wallet_delegates.rs's OPS read");
const codeOf = (name) => {
  const m = (WD + OPS).match(new RegExp(`pub const ${name.split("::").pop()}: u16 = (0x[0-9A-Fa-f]{4});`));
  assert.ok(m, `${name}: its code read`);
  return m[1].toLowerCase();
};
const WD_CODES = WD_OPS[1].split(",").map((n) => n.trim()).filter((n) => n).map(codeOf);
CODES.push(...WD_CODES.filter((c) => !CODES.includes(c)));

// ---------------------------------------------------------------- a record per type
test("every type the chain runs has a record, in its own exact sentence", () => {
  // 82, the model list's and the seat's three, rule version 13's two, the market's three,
  // 6529 AI's paid channels' three, rule version 17's delayed payment, founder-run champions' three and
  // SUBMISSION_EDIT, rule version 18's champion list and release, BATCH_TRANSFER, its two messaging device
  // operations, its six private group operations, its decision export and delivery jobs' five,
  // the bridge's three, contract wallet approval and the eight curation and content operations,
  // four pool operations, two delegate operations and public post curation.
  // MAIN_STAGE_SET is always nested inside a proposal. No transaction can name it directly.
  assert.equal(CODES.length, 134, "chain-tx's op codes, read whole");
  assert.match(OPS, /MAIN_STAGE_SET: u16 = 0x0D08;/);
  assert.ok(CODES.includes("0x0d08"));
  const transactions = CODES.filter((code) => code !== "0x0d08");
  assert.deepEqual(transactions.filter((c) => !DONE[c]), [], "a type the chain runs with no record");
  // the check itself: a record dropped, one of rule version 19's, fails it
  const less = { ...DONE };
  delete less["0x0127"];
  assert.deepEqual(transactions.filter((c) => !less[c]), ["0x0127"]);
  for (const [kind, [words]] of Object.entries(DONE)) assert.equal(said(txv(kind, fromOf(kind)), KNOWN), words, kind);
});

test("devices and private groups: a label and a plain sentence, no value of the change said, no one named but the signer", () => {
  const G = "0x" + "47".repeat(32);
  const commit = (form) => ({ ...txv("0x0511"), op: { type: "key_epoch_commit", group: G, epoch: 4, form } });
  const proposal = { ...txv("0x0512"), op: { type: "key_epoch_proposal", group: G, epoch: 4, index: 0 } };
  const payer = (day_cap) => ({ ...txv("0x0515"), op: { type: "private_group_payer_set", group: G, day_cap, pay_until: 20_819 * 86_400_000 } });
  const device = (version) => ({ ...txv("0x0210"), op: { type: "mls_device_set", key_id: "0x" + "11".repeat(32), version } });
  // what the node decoded changes no sentence: no joiner, cap, end date or version said
  assert.equal(said(commit("epoch_key"), NAMED), "A private group moved to new keys.");
  assert.equal(said(commit("joiner"), NAMED), "A private group moved to new keys.", "a joiner's key change names no one");
  assert.equal(said(proposal, NAMED), "A private group's key change was proposed.");
  for (const cap of ["5000000000000000000", "0"]) assert.equal(said(payer(cap), NAMED), `${ALICE} changed who pays for a private group's key changes.`, cap);
  assert.equal(said({ ...payer("0"), own: "out" }, KNOWN), "You changed who pays for a private group's key changes.");
  assert.equal(said({ ...payer("5"), own: "out", state: "waiting_for_block", block: null, result: null }, KNOWN), "You asked to change who pays for a private group's key changes.");
  for (const v of [0, 3]) assert.equal(said(device(v), NAMED), `${ALICE} added or updated a messaging device.`, `version ${v}`);
  assert.equal(said({ ...device(0), own: "out", state: "failed", result: { ok: false } }, KNOWN), "You tried to add or update a messaging device.");
  for (const kind of ["0x0510", "0x0511", "0x0512", "0x0513", "0x0514", "0x0515"]) assert.equal(R.txRecord(txv(kind), ctx()).label, "Private group");
  for (const kind of ["0x0210", "0x0211"]) assert.equal(R.txRecord(txv(kind), ctx()).label, "Messaging device");
  // each sentence starts with the signer or with the group, and names no other handle
  for (const t of [txv("0x0510"), commit("epoch_key"), commit("joiner"), proposal, txv("0x0513"), txv("0x0514"), payer("0"), device(0), txv("0x0211")]) {
    const s = said(t, NAMED);
    const bySigner = s.startsWith(`${ALICE} `);
    assert.ok(bySigner || s.startsWith("A private group"), s);
    assert.equal(s.split("@").length - 1, bySigner ? 1 : 0, `no other handle: ${s}`);
  }
  // the group's own key signs as the group, never as a person
  const signer = (t) => R.signerText(R.txRecord(t, ctx(NAMED)), ctx(NAMED));
  for (const t of [commit("epoch_key"), proposal, txv("0x0512")]) assert.equal(signer(t), "By the private group's own key");
  assert.equal(signer(commit("joiner")), `For identity ${ALICE}`);
  // a key change the node didn't decode may be a joining wallet's: its account, unless its signer's key type is 4
  assert.equal(signer(txv("0x0511")), `For identity ${ALICE}`, "an undecoded key change from an identity");
  assert.equal(signer({ ...txv("0x0511"), signers: [{ role: "signer", key_type: 4 }] }), "By the private group's own key");
  assert.equal(signer({ ...txv("0x0511"), signers: [{ role: "signer", key_type: 1 }] }), `For identity ${ALICE}`);
  // the records' provisional numbers have no record
  for (const kind of ["0x1a01", "0x1a02"]) assert.equal(R.hasRecord(kind), false, kind);
});

test("a wallet's lock: on or off as its decoded action says", () => {
  const on = { ...txv("0x0140", WALLET), op: { type: "wallet_lock", action: "lock", words: "Wallet locked" } };
  const off = { ...txv("0x0140", WALLET), op: { type: "wallet_lock", action: "unlock", words: "Wallet unlocked" } };
  assert.equal(said(on, KNOWN), `${short(WALLET)} turned its wallet's lock on.`);
  assert.equal(said({ ...on, own: "out" }, KNOWN), "You turned your wallet's lock on.");
  assert.equal(said(off, KNOWN), `${short(WALLET)} turned its wallet's lock off.`);
  assert.equal(said({ ...off, own: "out" }, KNOWN), "You turned your wallet's lock off.");
  assert.equal(said({ ...off, own: "out", state: "failed", result: { ok: false } }, KNOWN), "You tried to turn your wallet's lock off.");
  assert.equal(said(txv("0x0140", WALLET), KNOWN), `${short(WALLET)} turned its wallet's lock on or off.`, "no decoded action: both");
  assert.equal(said({ ...txv("0x0140", WALLET), op: { type: "wallet_lock", action: "freeze" } }, KNOWN), `${short(WALLET)} turned its wallet's lock on or off.`, "an action this page doesn't know: neither");
  assert.equal(said({ ...txv("0x0140", WALLET), op: { type: "wallet_lock" } }, KNOWN), `${short(WALLET)} turned its wallet's lock on or off.`);
  assert.equal(R.txRecord(on, ctx()).label, "Wallet lock");
});

test("a validator seat: the wallet chosen, named, or cleared, as its decoded account says", () => {
  const set = { ...txv("0x0141", WALLET), op: { type: "validator_seat_set", account: OTHER, words: "Validator seat set" } };
  const clear = { ...txv("0x0141", WALLET), op: { type: "validator_seat_set", account: null, words: "Validator seat cleared" } };
  assert.equal(said(set, KNOWN), `${short(WALLET)} chose wallet ${short(OTHER)} for its identity's validator seat.`);
  assert.equal(said({ ...set, own: "out" }, KNOWN), `You chose wallet ${short(OTHER)} for your identity's validator seat.`);
  assert.equal(said({ ...set, own: "out", state: "waiting_for_block", block: null, result: null }, KNOWN), `You asked to choose wallet ${short(OTHER)} for your identity's validator seat.`);
  assert.equal(said(clear, KNOWN), `${short(WALLET)} cleared its identity's validator seat.`);
  assert.equal(said({ ...clear, own: "out" }, KNOWN), "You cleared your identity's validator seat.");
  assert.equal(said({ ...clear, own: "out", state: "failed", result: { ok: false } }, KNOWN), "You tried to clear your identity's validator seat.");
  assert.equal(said({ ...txv("0x0141", WALLET), op: { type: "validator_seat_set" } }, KNOWN), `${short(WALLET)} chose or cleared the wallet for its identity's validator seat.`, "no decoded account: both");
  assert.equal(R.txRecord(set, ctx()).label, "Validator seat");
});

test("a delayed payment: delayed, or one or all cancelled, as its decoded action says", () => {
  const held = (o) => ({ ...txv("0x0142", WALLET), op: { type: "payment_hold", ...o } });
  const hold = held({ action: "hold", held_op_type: 0x0901, held_op: "balance_transfer", hold_id: null });
  const one = held({ action: "cancel", held_op_type: 0, held_op: "0x0000", hold_id: "0x" + "42".repeat(32) });
  const all = held({ action: "cancel", held_op_type: 0, held_op: "0x0000", hold_id: null });
  assert.equal(said(hold, KNOWN), `${short(WALLET)} delayed a payment.`);
  assert.equal(said({ ...hold, own: "out" }, KNOWN), "You delayed a payment.");
  assert.equal(said({ ...hold, own: "out", state: "waiting_for_block", block: null, result: null }, KNOWN), "You asked to delay a payment.");
  assert.equal(said(one, KNOWN), `${short(WALLET)} cancelled a delayed payment.`);
  assert.equal(said(all, KNOWN), `${short(WALLET)} cancelled all its delayed payments.`);
  assert.equal(said({ ...all, own: "out" }, KNOWN), "You cancelled all your delayed payments.");
  assert.equal(said(txv("0x0142", WALLET), KNOWN), `${short(WALLET)} delayed a payment or cancelled a delayed one.`, "no decoded action: both");
  assert.equal(said(held({ action: "release" }), KNOWN), `${short(WALLET)} delayed a payment or cancelled a delayed one.`, "an action this page doesn't know: both");
  assert.equal(R.txRecord(hold, ctx()).label, "Delayed payment");
});

test("a delayed payment only asked: cancel one, cancel all, or either way when its action isn't known", () => {
  const held = (o) => ({ ...txv("0x0142", WALLET), op: { type: "payment_hold", ...o } });
  const asked = (t) => ({ ...t, own: "out", state: "waiting_for_block", block: null, result: null });
  const one = held({ action: "cancel", held_op_type: 0, held_op: "0x0000", hold_id: "0x" + "42".repeat(32) });
  const all = held({ action: "cancel", held_op_type: 0, held_op: "0x0000", hold_id: null });
  assert.equal(said(asked(one), KNOWN), "You asked to cancel a delayed payment.");
  assert.equal(said(asked(all), KNOWN), "You asked to cancel all your delayed payments.");
  const both = "You asked to delay a payment or cancel a delayed one.";
  assert.equal(said(asked(txv("0x0142", WALLET)), KNOWN), both, "no decoded action: both");
  assert.equal(said(asked(held({ action: "release" })), KNOWN), both, "an action this page doesn't know: both");
});

test("a contract wallet's signing wallet: chosen, removed or given up, as its decoded fields say", () => {
  const set = (o) => ({ ...txv("0x0126", WALLET), op: { type: "wallet_delegate_set", ...o } });
  const yours = (t, o = {}) => said({ ...t, own: "out", ...o }, KNOWN);
  const asked = { state: "waiting_for_block", block: null, result: null };
  const failed = { state: "failed", result: { ok: false } };
  const chose = set({ delegate: OTHER }), removed = set({ delegate: null });
  assert.equal(said(chose, KNOWN), `${short(WALLET)} chose wallet ${short(OTHER)} to sign for it.`);
  assert.equal(yours(chose), `You chose wallet ${short(OTHER)} to sign for you.`);
  assert.equal(yours(chose, asked), `You asked to choose wallet ${short(OTHER)} to sign for you.`);
  assert.equal(said(removed, KNOWN), `${short(WALLET)} removed the wallet that signed for it.`);
  assert.equal(yours(removed, failed), "You tried to remove the wallet that signs for you.");
  const both = `${short(WALLET)} chose or removed the wallet that signs for it.`;
  assert.equal(said(set({}), KNOWN), both, "no decoded delegate: both");
  const gaveUp = { ...txv("0x0127", OTHER), op: { type: "wallet_delegate_renounce", wallet: WALLET } };
  assert.equal(said(gaveUp, KNOWN), `${short(OTHER)} stopped signing for wallet ${short(WALLET)}.`);
  assert.equal(yours(gaveUp), `You stopped signing for wallet ${short(WALLET)}.`);
  assert.equal(yours({ ...gaveUp, op: { type: "wallet_delegate_renounce" } }), "You stopped signing for a wallet.");
  assert.equal(R.txRecord(chose, ctx()).label, "Signing wallet");
  assert.equal(R.txRecord(gaveUp, ctx()).label, "Signing wallet");
});

test("what waits until later is said only once it happened, never of one tried or only asked", () => {
  for (const kind of ["0x0105", "0x0106"]) {
    const t = txv(kind, ID);
    assert.match(said(t, KNOWN), /waits before it applies\.$/, kind);
    assert.doesNotMatch(said({ ...t, state: "failed", result: { ok: false } }, KNOWN), /wait/, `${kind}: tried`);
    assert.doesNotMatch(said({ ...t, state: "waiting_for_block", block: null, result: null }, KNOWN), /wait/, `${kind}: asked`);
  }
  assert.equal(said({ ...txv("0x0106"), state: "failed", result: { ok: false } }, KNOWN), `${IDW} tried to start a recovery.`);
  assert.equal(said({ ...txv("0x0105"), state: "waiting_for_block", block: null, result: null }, KNOWN), `${IDW} asked to set new signing rules.`);
  assert.doesNotMatch(SRC, /\(a looser/, "no bracket");
});

test("a permission given reads right for every signer", () => {
  assert.equal(said(txv("0x0301"), NAMED), `${ALICE} gave someone permission to act for it.`);
  assert.equal(said(txv("0x0301", ID, { own: "out" }), KNOWN), "You gave someone permission to act for you.");
  assert.equal(said({ ...txv("0x0301", ID, { own: "out" }), state: "failed", result: { ok: false } }, KNOWN), "You tried to give someone permission to act for you.");
});

test("a champion key list reads right for its first signer, a roster wallet at principal zero", () => {
  const w = txv("0x1136", WALLET);
  assert.equal(said(w, KNOWN), `${short(WALLET)} recorded a step in making a champion's key.`);
  assert.equal(said({ ...w, own: "out" }, KNOWN), "You recorded a step in making a champion's key.");
  assert.equal(said({ ...w, own: "out", state: "failed", result: { ok: false } }, KNOWN), "You tried to record a step in making a champion's key.");
  assert.equal(said({ ...w, state: "waiting_for_block", block: null, result: null }, KNOWN), `${short(WALLET)} asked to record a step in making a champion's key.`);
  assert.equal(R.signerText(R.txRecord(w, ctx()), ctx()), `By ${short(WALLET)}`);
});

test("signed by this computer's account: every type says you and your, never it or its of you", () => {
  for (const [kind, [, words]] of Object.entries(DONE)) {
    const t = txv(kind, fromOf(kind), { own: "out" });
    assert.equal(said(t, KNOWN), words, kind);
    // tried and asked say the same past their verb, in the same forms
    assert.equal(said({ ...t, state: "failed", result: { ok: false } }, KNOWN).replace(/ tried to [a-z]+/, ""), said({ ...t, state: "waiting_for_block", block: null, result: null }, KNOWN).replace(/ asked to [a-z]+/, ""), kind);
  }
  assert.equal(said({ ...txv("0x0905", WALLET, { own: "out" }), state: "failed", result: { ok: false } }), "You tried to claim your awards.");
  assert.equal(said({ ...txv("0x0302", ID, { own: "out" }), state: "waiting_for_block", block: null, result: null }), "You asked to accept or turn down a permission you were given.");
});

test("a 64-digit account is an identity, or a shared wallet, only where the node says so", () => {
  // the node said nothing (no route, not read yet, or not one): a neutral "account"
  assert.equal(said(txv("0x0103")), `ID ${short(ID)} claimed a handle.`);
  assert.equal(said(txv("0x010f")), `A wallet joined ID ${short(ID)}.`);
  assert.equal(said(txv("0x0103"), KNOWN), `Identity ${short(ID)} claimed a handle.`);
  assert.equal(said(txv("0x0103"), NAMED), `${ALICE} claimed a handle.`);
  assert.equal(said(txv("0x010f"), NAMED), `A wallet joined identity ${ALICE}.`);
  assert.equal(said(txv("0x0109"), named(null, "shared")), `Shared wallet ${short(ID)} submitted an approval.`);
  assert.equal(said(txv("0x010f"), named(null, "shared")), `A wallet joined shared wallet ${short(ID)}.`);
  assert.equal(said(txv("0x0109"), named("sampleshared", "shared")), `${SHARED} submitted an approval.`);
  assert.equal(said(txv("0x0120", WALLET)), `${short(WALLET)} added a delegation.`, "a wallet's own delegation");
  // a delegation manager by name: use case 998 appointed and cancelled, the
  // delegate as the node read it (txrecords312 has the rest)
  const mgr = (kind) => txv(kind, ID, { op: { type: kind === "0x0120" ? "delegation_set" : "delegation_revoke", scope: "identity", holder: ID, collection: "0x" + "88".repeat(20), all_collections: true, delegate: WALLET, use_case: 998, all_tokens: true, token_id: null } });
  assert.equal(said(mgr("0x0120"), KNOWN), `${IDW} appointed ${short(WALLET)} as a delegation manager, with no end date.`);
  assert.equal(said(mgr("0x0121"), KNOWN), `${IDW} cancelled ${short(WALLET)} as a delegation manager.`);
  assert.equal(said({ ...mgr("0x0120"), op: { ...mgr("0x0120").op, use_case: 2 } }, KNOWN), `${IDW} gave ${short(WALLET)} a delegation, with no end date.`);
  // the identity route's kinds, as the page keeps them
  assert.deepEqual(E.nameOf({ principalId: ID, kind: "person", handle: "samplealice" }), { handle: "samplealice", kind: "identity" });
  assert.deepEqual(E.nameOf({ kind: "shared", handle: null }), { handle: null, kind: "shared" });
  for (const d of [{ kind: "other", handle: "x" }, {}, null, undefined, "x"]) assert.equal(E.nameOf(d), null, JSON.stringify(d));
});

test("a transfer: every digit of its amount; into an identity only where the node says it is one", () => {
  const t = { ...clone(X.tx.done), from: WALLET, to: OTHER, amount: "69420000000000000000000", own: null };
  assert.equal(said(t), "0x6daa…dad1 sent 69,420.00 $fake6529 to 0x5e84…f134.");
  assert.equal(R.txRecord(t, ctx()).label, "Transfer");
  // every digit, at least two decimals: 1 base unit isn't 0.00, 1.999 isn't 1.99
  assert.equal(said({ ...t, amount: "1" }), "0x6daa…dad1 sent 0.000000000000000001 $fake6529 to 0x5e84…f134.");
  assert.equal(said({ ...t, amount: "1999000000000000000" }), "0x6daa…dad1 sent 1.999 $fake6529 to 0x5e84…f134.");
  assert.equal(said({ ...t, amount: "1500000000000000000" }), "0x6daa…dad1 sent 1.50 $fake6529 to 0x5e84…f134.");
  assert.deepEqual(["0", "10", "1234567890123456789012"].map(R.exact), ["0.00", "0.00000000000000001", "1,234.567890123456789012"]);
  // your own, as this computer's account
  assert.equal(said({ ...t, from: YOU, own: "out" }), `You sent 69,420.00 $fake6529 to ${short(OTHER)}.`);
  assert.equal(said({ ...t, to: YOU, own: "in" }), `${short(WALLET)} sent 69,420.00 $fake6529 to you.`);
  // into an identity the node knows, by its handle where it has one; else
  // a neutral account; a shared wallet sent to
  const f = { ...t, to: ID, amount: "10000000000000000000" };
  assert.equal(said(f, KNOWN), `${short(WALLET)} added 10.00 $fake6529 to identity ${short(ID)}.`);
  assert.equal(said(f, NAMED), `${short(WALLET)} added 10.00 $fake6529 to identity ${ALICE}.`);
  assert.equal(said(f), `${short(WALLET)} sent 10.00 $fake6529 to ID ${short(ID)}.`);
  assert.equal(said(f, named(null, "shared")), `${short(WALLET)} sent 10.00 $fake6529 to shared wallet ${short(ID)}.`);
  assert.equal(R.txRecord(f, ctx(NAMED)).label, "Transfer");
  // an identity that sends, named by its handle
  assert.equal(said({ ...t, from: ID }, NAMED), `${ALICE} sent 69,420.00 $fake6529 to ${short(OTHER)}.`);
  // an asset not the chain's currency: by its ID
  // an asset the node couldn't name: its whole units, never a currency's figure
  assert.equal(said({ ...t, asset: { id: "0x" + "12".repeat(32), symbol: null } }), `${short(WALLET)} sent 69,420,000,000,000,000,000,000 units of an asset this validator can't name to ${short(OTHER)}.`);
});

test("tense by what happened: done, tried and failed, only asked", () => {
  const t = txv("0x0103");
  // failed in its block: tried, and why in the page's words (the node's say "transfer")
  const failed = { ...t, state: "failed", result: { ok: false, code: "0x2101", detail: 0, words: "The chain refused this transfer in its block. Its fee was charged and the amount didn't move." } };
  const rf = R.txRecord(failed, ctx(KNOWN));
  assert.equal(R.sentence(rf, ctx(KNOWN)), `${IDW} tried to claim a handle.`);
  assert.equal(rf.refusal, "The chain refused it in its block. Its fee was charged and nothing changed.");
  assert.equal(rf.state.words, "Failed");
  // the identity extras' codes say why: a manager the holder's rules, or its wallet's identity's, stop
  const mgr = { ...txv("0x0122"), state: "failed", result: { ok: false, code: "0x2122", detail: 2 << 16, words: "The chain refused this transfer in its block. Its fee was charged and the amount didn't move." } };
  assert.equal(R.txRecord(mgr, ctx(KNOWN)).refusal, "The chain refused it in its block. The wallet that signed wasn't their manager, or signing rules protect them, so a manager can't act for them. Its fee was charged and nothing changed.");
  assert.match(R.txRecord({ ...mgr, result: { ...mgr.result, code: "0x2212" } }, ctx(KNOWN)).refusal, /^The chain refused it in its block. The wallet is listed in the identity's signing rules, so it can leave only with the signers those rules ask for. Its fee was charged and nothing changed.$/);
  // a transfer that failed keeps the node's own words
  const ft = { ...clone(X.tx.failed) };
  assert.equal(R.txRecord(ft, ctx()).refusal, ft.result.words);
  assert.match(R.sentence(R.txRecord(ft, ctx()), ctx()), / tried to send /);
  // waiting, never sent, and in a block with no result recorded: only asked
  const waiting = { ...t, state: "waiting_for_block", block: null, result: null, fee: null };
  assert.equal(said(waiting, KNOWN), `${IDW} asked to claim a handle.`);
  assert.equal(R.txRecord(waiting, ctx()).state.words, "Waiting for a block");
  for (const [st, words, why] of [["refused", "Not sent", "This validator refused it."], ["expired", "Expired, not sent", "No block took it before it expired."], ["replaced", "Replaced, not sent", "Another transaction from the same sender took its place."]]) {
    const r = R.txRecord({ ...waiting, state: st }, ctx(KNOWN));
    assert.equal(R.sentence(r, ctx(KNOWN)), `${IDW} asked to claim a handle.`, st);
    assert.deepEqual([r.state.words, r.refusal, r.fee.words], [words, why, "None"], st);
  }
  const unrec = R.txRecord({ ...t, result: null, fee: null }, ctx(KNOWN));
  assert.equal(R.sentence(unrec, ctx(KNOWN)), `${IDW} asked to claim a handle.`);
  assert.equal(unrec.note, "This validator didn't record its result.");
  assert.equal(unrec.fee.words, "Not recorded");
  // only a block off the chain holds it
  const lost = R.txRecord({ ...t, state: "waiting_for_block", result: null, fee: null }, ctx(KNOWN));
  assert.deepEqual([lost.state.words, lost.block.lost, R.sentence(lost, ctx(KNOWN))], ["Not on the chain", true, `${IDW} asked to claim a handle.`]);
  // this computer's own: waiting for a later block, with the note
  const mine = R.txRecord({ ...t, own: "out", state: "waiting_for_block", result: null, fee: null }, ctx(KNOWN));
  assert.deepEqual([mine.state.words, mine.state.note], ["Waiting for a block", "The block it was in wasn't kept. It can still go into a later block."]);
});

test("who signed: an address by itself; for a 64-digit account only that it was signed for it", () => {
  const sig = (t, names) => R.signerText(R.txRecord(t, ctx(names)), ctx(names));
  assert.equal(sig(txv("0x0103"), NAMED), `For identity ${ALICE}`);
  assert.equal(sig(txv("0x010f"), NAMED), `For identity ${ALICE}, and by the joining wallet`);
  assert.equal(sig(txv("0x0103")), `For ID ${short(ID)}`);
  assert.equal(sig(txv("0x0109"), named(null, "shared")), `For shared wallet ${short(ID)}`);
  assert.equal(sig(txv("0x0103", ID, { own: "out" }), KNOWN), "For your identity");
  assert.equal(sig(txv("0x0101", WALLET)), `By ${short(WALLET)}`);
  assert.equal(sig({ ...clone(X.tx.own) }), "By you");
  // the fee, the block and where it is
  const r = R.txRecord(txv("0x0103"), ctx(NAMED));
  assert.deepEqual(r.fee, { words: "0.22 $fake6529", paid: true, most: "Signed for at most 0.80" });
  assert.deepEqual([r.block.height, r.state.words, r.state.key, r.state.note], [X.tx.done.block.height, "Done", "final", null]);
  const inb = R.txRecord({ ...txv("0x0103"), state: "in_block" }, ctx()).state;
  assert.deepEqual([inb.words, inb.note, inb.done], ["Done", "Final in a few minutes", true]);
});

// ---------------------------------------------------------------- the unknown
test("a type this release doesn't know: a neutral sentence, never its code", () => {
  for (const kind of ["0x0fff", "0x0107", "0x9999", "", "transfers", null]) {
    const r = R.txRecord(txv("0x0103", ID, { kind }), ctx());
    assert.equal(R.sentence(r, ctx()), "A transaction of a type this page doesn't describe yet.", String(kind));
    assert.equal(r.label, "Transaction");
    assert.equal(r.type, "unknown");
  }
  assert.equal(R.UNKNOWN, "A transaction of a type this page doesn't describe yet.");
});

// ---------------------------------------------------------------- the explorer's page
// The page as app.js builds it: its reads answered, then drawn. `names`:
// the handles the node's identity route gives, each a person's identity.
function page(t, names = {}) {
  const S = { path: `/chain/tx/${t.id}`, search: "", chain: CHAIN, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  const get = (name, url, ms, ok, bad) => {
    asked.push(url);
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/tx/${t.id}`) return ok(clone(t));
    const m = /^\/api\/v1\/chain\/id\/identities\/(0x[0-9a-f]{64})$/.exec(p);
    if (m) return names[m[1]] !== undefined ? ok({ read: {}, data: { principalId: m[1], kind: "person", handle: names[m[1]] } }) : bad({ status: 404 });
    if (p === "/api/v1/chain") return ok(CHAIN);
    if (p === "/api/v1/awards") return ok(STORY.awards);
    if (p === "/api/v1/chain/me") return ok(STORY.me);
    bad({ status: 404 });
  };
  E.explorerReads(S, get);
  E.explorerReads(S, get);
  return { v: E.explorerPage(S, actions()), asked };
}
// the words as drawn, the page's no-break spaces (lib.js typeset) as spaces
const plainText = (n) => n.textContent.replace(/ /g, " ");
const h1Of = (v) => plainText(all(v.main, "h1")[0]);
const ledeOf = (v) => ({ textContent: plainText(all(all(v.main, "[data-answer]")[0], "p.lede")[0]) });
const details = (v) => textOf(all(v.main, "section.exsec")[0]);
// What no page may show of a type: its code, in any case, or its name as
// the chain spells it.
const RAW = /0x0[0-9a-f]{3}\b|\b[A-Z]+_[A-Z_]+\b|Operation/i;

test("the transaction page: the record as its heading, never a code", () => {
  for (const kind of [...Object.keys(DONE), "0x0fff"]) {
    const t = txv(kind, fromOf(kind));
    const { v } = page(t);
    const rec = R.txRecord(t, ctx());
    assert.equal(h1Of(v), R.sentence(rec, ctx()), kind);
    assert.equal(v.title, rec.label, kind);
    const words = textOf(v.main).replace(t.id, "").replace(short(t.id, 8, 6), "").replace(short(t.id, 6, 4), "");
    assert.doesNotMatch(words, RAW, `${kind}: a code or a field name on the page`);
    assert.doesNotMatch(words, /nonce/i);
  }
  // its details: who it was signed for, in full; no From row repeating it
  const { v } = page(txv("0x0103"), { [ID]: "samplealice" });
  assert.equal(h1Of(v), `${ALICE} claimed a handle.`);
  assert.equal(textOf(all(v.main, "div.eyebrow1")[0]), "Handle Done");
  assert.equal(ledeOf(v).textContent, `In a block made on ${L.dayDate(Math.floor(X.tx.done.block.time / 86400000))} at ${new Date(X.tx.done.block.time).toISOString().slice(11, 16)} UTC.`);
  assert.match(details(v), new RegExp(`^Details Result Done It went through\\. Signed for identity ${ALICE} ${ID} ID `));
  assert.match(details(v), /Fee 0\.22 \$fake6529 Signed for at most 0\.80/);
  assert.match(details(v), new RegExp(`Block ${Number(X.tx.done.block.height).toLocaleString("en-US")} `));
  assert.doesNotMatch(details(v), /From|wallet of/);
  // the handle links its identity's page
  assert.deepEqual(all(all(v.main, "h1")[0], "a").map((a) => [a.textContent, a.getAttribute("href")]), [[ALICE, `/chain/account/${ID}`]]);
  // a transfer: signed by its address in full, to its recipient in full, every digit of its amount
  const tr = { ...clone(X.tx.done), from: WALLET, to: OTHER, amount: "1999000000000000000", own: null };
  const tv = page(tr).v;
  assert.equal(all(tv.main, "h1")[0].textContent.replace(/ /g, " "), "1.999$fake6529");
  assert.match(ledeOf(tv).textContent, /^0x6daa…dad1 sent 1\.999 \$fake6529 to 0x5e84…f134, on /);
  assert.match(details(tv), new RegExp(`Signed by ${WALLET} ID .* To ${OTHER} Block `));
  // an amount with all its decimals: under the arrow, at the right, where it doesn't fit between the boxes
  const long = page({ ...tr, amount: "1234567890123456789012" }).v;
  const svgs = all(all(long.main, "figure")[0], "svg.exfig");
  const amtOf = (svg) => all(svg, "text").find((x) => textOf(x) === "1,234.567890123456789012");
  assert.deepEqual(svgs.map((x) => [amtOf(x).getAttribute("text-anchor"), amtOf(x).getAttribute("class")]), [["end", "exf-amt"], ["end", "exf-amt"], [null, "exf-amt"]]);
  assert.deepEqual(amtOf(svgs[0]).getAttribute("x"), "520");
  const short2 = all(all(tv.main, "figure")[0], "svg.exfig").map((x) => all(x, "text").find((y) => textOf(y) === "1.999").getAttribute("text-anchor"));
  assert.deepEqual(short2, ["middle", "middle", null], "a short amount stays between the boxes");
  assert.equal(all(all(long.main, "h1")[0], "span.examt").length, 1, "the heading's amount wraps on a phone");
  // failed: the page's own words, never the node's "transfer"
  const f = page({ ...txv("0x0103"), state: "failed", result: { ok: false, code: "0x2101", detail: 0, words: "The chain refused this transfer in its block. Its fee was charged and the amount didn't move." } }).v;
  assert.equal(h1Of(f), `ID ${short(ID)} tried to claim a handle.`);
  assert.match(textOf(f.main), /It failed: nothing changed and its fee was charged\./);
  assert.match(textOf(f.main), /Result Failed The chain refused it in its block\. Its fee was charged and nothing changed\. Signed for ID /);
  assert.doesNotMatch(textOf(f.main), /transfer/i);
});

test("rule version 10's types on the transaction page: what the node read of each, never a code or a field's name", () => {
  const Q = "0x" + "ef".repeat(32);
  const cases = [
    [txv("0x0113", ID, { op: { type: "identity_merge", merge: "0x" + "13".repeat(32), into: ID, from: Q, handles: "kept", max_units: 48 } }), `${ALICE} started merging identity ${at("sampleother")} into its own.`, "Merge"],
    [txv("0x0114", WALLET, { op: { type: "identity_merge_step", into: ID, max_units: 48 } }), `${short(WALLET)} helped finish the merge into identity ${ALICE}.`, "Merge"],
    [txv("0x0131", ID, { op: { type: "profile_statement_set", statement: "0x" + "31".repeat(32), slot: 2, version: 0, statement_type: 0x0106, statement_class: "profile", content_hash: "0x" + "c7".repeat(32), set_by: "device" } }), `${ALICE} added its GitHub account, set by a signed-in device.`, "Detail"],
    [txv("0x0132", ID, { op: { type: "profile_statement_remove", statement: "0x" + "31".repeat(32), slot: 2, version: 4 } }), `${ALICE} removed a detail from its identity.`, "Detail"],
  ];
  for (const [t, words, label] of cases) {
    const { v } = page(t, { [ID]: "samplealice", [Q]: "sampleother" });
    assert.equal(h1Of(v), words, t.kind);
    assert.equal(v.title, label);
    const rest = textOf(v.main).replace(t.id, "").replace(short(t.id, 8, 6), "").replace(short(t.id, 6, 4), "");
    assert.doesNotMatch(rest, RAW, `${t.kind}: a code or a field name on the page`);
    assert.doesNotMatch(rest, /statement|slot|content_hash|max_units/i);
  }
});

test("the page reads an identity's handle from the node's identity route, and only a 64-digit account's", () => {
  const t = { ...clone(X.tx.done), from: WALLET, to: ID, amount: "10000000000000000000", own: null };
  const { v, asked } = page(t, { [ID]: "samplealice" });
  assert.deepEqual(asked.filter((u) => u.includes("/chain/id/")), [`/api/v1/chain/id/identities/${ID}?at=head`]);
  assert.equal(ledeOf(v).textContent.split(",")[0], `${short(WALLET)} added 10.00 $fake6529 to identity ${ALICE}`);
  assert.equal(v.title, "Transfer");
  assert.match(details(v), new RegExp(`To ${ALICE} ${ID} Block `), "its handle, then its ID in full");
  // the node doesn't know it, or has no such route: a neutral account by its ID
  const none = page(t).v;
  assert.match(ledeOf(none).textContent, new RegExp(`^${short(WALLET)} sent 10\\.00 \\$fake6529 to ID ${short(ID)},`));
  // an address alone asks nothing
  assert.deepEqual(page({ ...t, to: OTHER }).asked.filter((u) => u.includes("/chain/id/")), []);
  assert.equal(E.nameUrl(ID), `/api/v1/chain/id/identities/${ID}?at=head`);
});

// ---------------------------------------------------------------- before its block, in any tab
// A signing screen links the transaction's page; that page works in any tab
// and after a reload: before a block holds it, the node's pool says it has it.
function poolPage(id, pool) {
  const S = { path: `/chain/tx/${id}`, search: "", chain: CHAIN, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  const get = (name, url, ms, ok, bad) => {
    asked.push([url, ms]);
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/id/tx/${id}`) return pool === undefined ? undefined : pool === null ? bad({ status: 404 }) : typeof pool === "number" ? bad({ status: pool }) : ok({ read: {}, data: pool });
    if (p === "/api/v1/chain") return ok(CHAIN);
    bad({ status: 404 });
  };
  E.explorerReads(S, get);
  E.explorerReads(S, get);
  return { S, asked, v: E.explorerPage(S, actions()) };
}
test("a transaction no block holds yet: the pool's answer, in any tab, read again until a block takes it", () => {
  const id = "0x" + "4e".repeat(32);
  const { v, asked, S } = poolPage(id, { txId: id, status: "pending" });
  assert.deepEqual(asked.filter(([u]) => u.includes(id)), [[`/api/v1/chain/tx/${id}`, 5000], [`/api/v1/chain/tx/${id}`, 5000], [`/api/v1/chain/id/tx/${id}`, 5000]]);
  assert.equal(E.poolUrl(id), `/api/v1/chain/id/tx/${id}`);
  assert.equal(v.title, "Transaction");
  assert.equal(textOf(all(v.main, "div.eyebrow1")[0]), "Transaction Waiting for a block");
  assert.equal(h1Of(v), "Waiting for a block.");
  assert.equal(ledeOf(v).textContent, "This validator has it. Once a block takes it, this page shows what it did.");
  assert.equal(textOf(all(v.main, "dl.chfacts")[0]), "In block Not yet Waiting for a block");
  assert.match(textOf(all(v.main, "div.exid")[0]), new RegExp(`^ID ${short(id, 8, 6)} ${short(id, 6, 4)} Copy$`));
  // a block takes it: the record replaces the words
  const t = txv("0x0103", ID, { id });
  E.explorerReads(S, (name, url, ms, ok) => { if (url.includes("/chain/tx/")) ok(clone(t)); });
  assert.equal(h1Of(E.explorerPage(S, actions())), `ID ${short(ID)} claimed a handle.`);
  // the pool doesn't hold it: not on this chain; not answered yet, or a
  // block holds it and the chain's read hasn't caught up: reading
  assert.match(textOf(poolPage(id, null).v.main), /^Transaction Not on this chain\./);
  assert.equal(textOf(poolPage(id, undefined).v.main), "Reading the transaction…");
  // only a 404 is "not on this chain": another error, the node didn't answer, and it is asked again
  const busy = poolPage(id, 503);
  assert.equal(textOf(busy.v.main), "Transaction This validator didn't answer. This page asks it again every few seconds.");
  const again = [];
  E.explorerReads(busy.S, (name, url, ms) => again.push([url, ms]));
  assert.deepEqual(again.filter(([u]) => u.includes(id)), [[`/api/v1/chain/tx/${id}`, 5000], [`/api/v1/chain/id/tx/${id}`, 5000]]);
  // after a 404: the chain's read every 30 s, the pool no more
  const gone = poolPage(id, null), later = [];
  E.explorerReads(gone.S, (name, url, ms) => later.push([url, ms]));
  assert.deepEqual(later.filter(([u]) => u.includes(id)), [[`/api/v1/chain/tx/${id}`, 30000]]);
  assert.equal(textOf(poolPage(id, { txId: id, status: "in_block", height: 9 }).v.main), "Reading the transaction…");
  assert.doesNotMatch(textOf(v.main), RAW);
});

// ---------------------------------------------------------------- a block's rows
test("a block's rows are records, an identity by its handle, never a code", () => {
  const BLOCK = 57693, b = clone(X.blocks[String(BLOCK)]);
  b.transactions[1] = { ...b.transactions[1], kind: "0x0701", from: ID, to: null, amount: null, asset: null, own: null };
  const S = { path: `/chain/block/${BLOCK}`, search: "", chain: CHAIN, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  const get = (name, url, ms, ok, bad) => {
    asked.push(url);
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/block/${BLOCK}`) return ok(clone(b));
    if (p === `/api/v1/chain/id/identities/${ID}`) return ok({ read: {}, data: { kind: "person", handle: "samplealice" } });
    if (p === "/api/v1/chain") return ok(CHAIN);
    bad({ status: 404 });
  };
  E.explorerReads(S, get);
  E.explorerReads(S, get);
  assert.deepEqual(asked.filter((u) => u.includes("/chain/id/")).slice(0, 1), [`/api/v1/chain/id/identities/${ID}?at=head`]);
  const tx = all(E.explorerPage(S, actions()).main, "section.exsec")[0];
  assert.deepEqual(all(tx, "span.exrec").map(plainText), [`${short(b.transactions[0].from)} sent ${amountOf(b.transactions[0])} $fake6529 to ${short(b.transactions[0].to)}.`, `${ALICE} gave a rating.`]);
  assert.doesNotMatch(textOf(tx), RAW);
});

// ---------------------------------------------------------------- the account's history
// Until the next release's route, an account's history lists its transfers
// only (the node indexes no other type by account).
test("an account's history rows are records: sent, received, into an identity", () => {
  const T = X.account_transfers.transfers;
  const out = { ...T[1] }, inn = { ...T[0] };
  const C = ctx();
  assert.equal(R.sentence(R.transferRecord(out, WALLET, C), C), `${short(WALLET)} sent ${amountOf(out)} $fake6529 to ${short(out.counterparty)}.`);
  assert.equal(R.sentence(R.transferRecord(inn, WALLET, C), C), `${short(inn.counterparty)} sent ${amountOf(inn)} $fake6529 to ${short(WALLET)}.`);
  assert.equal(R.sentence(R.transferRecord(out, YOU, C), C), `You sent ${amountOf(out)} $fake6529 to ${short(out.counterparty)}.`);
  const fund = { ...out, counterparty: ID };
  assert.equal(R.sentence(R.transferRecord(fund, WALLET, ctx(NAMED)), ctx(NAMED)), `${short(WALLET)} added ${amountOf(out)} $fake6529 to identity ${ALICE}.`);
  // a pool's words for one still waiting: why it may not go out
  const waiting = { ...out, state: "waiting_for_block", height: null, fee: null, error: { code: "0x0305", detail: 0, words: "The fee rose past the highest this transfer was signed for." } };
  const rw = R.transferRecord(waiting, WALLET, C);
  assert.deepEqual([R.sentence(rw, C), rw.refusal, rw.state.words], [`${short(WALLET)} asked to send ${amountOf(out)} $fake6529 to ${short(out.counterparty)}.`, waiting.error.words, "Waiting for a block"]);
  assert.equal(rw.id, out.id);
});
const amountOf = (t) => R.exact(t.amount);

test("the account page lists its history as records, an identity counterparty by its handle", () => {
  const a = X.account.validator.account, T = X.account_transfers.transfers;
  const rows = [{ ...T[1], counterparty: ID }, T[0]];
  const S = { path: `/chain/account/${a}`, search: "", chain: CHAIN, awards: STORY.awards, chainMe: STORY.me };
  const asked = [];
  const get = (name, url, ms, ok, bad) => {
    asked.push(url);
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/account/${a}/transfers`) return ok({ transfers: clone(rows), more: false });
    if (p === `/api/v1/chain/account/${a}`) return ok(clone(X.account.validator));
    if (p === `/api/v1/chain/id/identities/${ID}`) return ok({ read: {}, data: { kind: "person", handle: "samplealice" } });
    if (p === "/api/v1/chain") return ok(CHAIN);
    bad({ status: 404 });
  };
  E.explorerReads(S, get);
  E.explorerReads(S, get);
  assert.deepEqual(asked.filter((u) => u.includes("/chain/id/")).slice(0, 1), [`/api/v1/chain/id/identities/${ID}?at=head`]);
  const v = E.explorerPage(S, actions());
  const tr = all(v.main, "section.exsec").find((x) => /^Transfers/.test(textOf(all(x, "h2")[0])));
  const recs = all(tr, "span.exrec").map((x) => x.textContent);
  // newest first
  assert.deepEqual(recs, [`${short(T[0].counterparty)} sent ${amountOf(T[0])} $fake6529 to ${short(a)}.`, `${short(a)} added ${amountOf(rows[0])} $fake6529 to identity ${ALICE}.`]);
  assert.deepEqual(all(tr, "th").map(textOf), ["When (UTC)", "What happened", "Block", "Fee", "State"]);
  assert.doesNotMatch(textOf(tr), RAW);
});

// ---------------------------------------------------------------- rule version 7
// Money only into wallets from rule version 7: a transfer to any 64-digit
// account is refused before any block (BAD_ENUM on its recipient kind, body
// field 3). One into an identity from before stays as it was.
test("rule version 7: a transfer into a 64-digit account refused in plain words; one from before as it was", () => {
  const T = X.account_transfers.transfers, C = ctx(NAMED);
  const refusal = { code: "0x010A", detail: 3 << 16, words: "The chain refused the recipient kind." };
  const refused = { ...T[1], counterparty: ID, state: "refused", height: null, fee: null, error: refusal };
  const r = R.transferRecord(refused, WALLET, C);
  assert.deepEqual([R.sentence(r, C), r.refusal, r.state.words, r.fee.words], [`${short(WALLET)} asked to add ${amountOf(T[1])} $fake6529 to identity ${ALICE}.`, "Identities don't hold money; send to one of its wallets.", "Not sent", "None"]);
  // the ruled sentence, word for word, for an identity; another for any other 64-digit account
  assert.equal(R.INTO_IDENTITY_WORDS, "Identities don't hold money; send to one of its wallets.");
  assert.equal(R.INTO_SHARED_WORDS, "A shared wallet can't take money now. Send to a person's wallet.");
  assert.equal(R.INTO_ACCOUNT_WORDS, "This ID can't take money now. Send to a wallet address instead.");
  // only that refusal, only to a 64-digit account: another field, another code, an address keep the node's words
  assert.equal(R.transferRecord({ ...refused, error: { ...refusal, detail: 4 << 16 } }, WALLET, C).refusal, refusal.words);
  assert.equal(R.transferRecord({ ...refused, error: { ...refusal, code: "0x0109" } }, WALLET, C).refusal, refusal.words);
  assert.equal(R.transferRecord({ ...refused, counterparty: OTHER }, WALLET, C).refusal, refusal.words);
  assert.equal(R.refusedIntoIdentity(refusal, ID), true);
  assert.equal(R.refusedIntoIdentity({ code: "0x010a", detail: (3 << 16) | 1 }, ID), true, "lowercase, an item of the field");
  assert.equal(R.refusedIntoIdentity(null, ID), false);
  // a transfer into an identity from before: as it was
  const before = { ...T[1], counterparty: ID };
  const rb = R.transferRecord(before, WALLET, C);
  assert.deepEqual([R.sentence(rb, C), rb.refusal, rb.state.words], [`${short(WALLET)} added ${amountOf(T[1])} $fake6529 to identity ${ALICE}.`, null, "Done"]);
  // on the account page, the words under the row (the node named nothing: a neutral account)
  const a = X.account.validator.account;
  const S = { path: `/chain/account/${a}`, search: "", chain: CHAIN, awards: STORY.awards, chainMe: STORY.me };
  const get = (name, url, ms, ok, bad) => {
    const p = new URL(url, "http://x").pathname;
    if (p === `/api/v1/chain/account/${a}/transfers`) return ok({ transfers: [{ ...refused, time: T[0].time }], more: false });
    if (p === `/api/v1/chain/account/${a}`) return ok(clone(X.account.validator));
    if (p === "/api/v1/chain") return ok(CHAIN);
    bad({ status: 404 });
  };
  E.explorerReads(S, get);
  E.explorerReads(S, get);
  const tr = all(E.explorerPage(S, actions()).main, "section.exsec").find((x) => /^Transfers/.test(textOf(all(x, "h2")[0])));
  assert.equal(plainText(all(tr, "span.exrec")[0]), `${short(a)} asked to send ${amountOf(T[1])} $fake6529 to ID ${short(ID)}.This ID can't take money now. Send to a wallet address instead.`);
  // a shared wallet, and an account the node doesn't name: no wallets to send to
  assert.equal(R.transferRecord(refused, WALLET, ctx(named(null, "shared"))).refusal, "A shared wallet can't take money now. Send to a person's wallet.");
  assert.equal(R.transferRecord(refused, WALLET, {}).refusal, "This ID can't take money now. Send to a wallet address instead.");
  // who paid a fee: the node's transaction JSON names no payer, so no record says one
  assert.equal(R.feePayerWords, undefined);
  assert.doesNotMatch(SRC, /Fee paid/);
});

// ---------------------------------------------------------------- the words
test("plain words: no filler, no exclamation, no jargon", () => {
  const BANNED = /\b(seamlessly|effortlessly|robust|leverage|unlock|empower|elevate|journey|dive in|simply|just|easily|nonce|principal|body|coming soon)\b|!/i;
  const all_ = [...Object.keys(DONE).flatMap((k) => {
    const t = txv(k, fromOf(k));
    return [t, { ...t, own: "out" }].flatMap((x) => [said(x), said(x, NAMED), said({ ...x, state: "failed", result: { ok: false } }), said({ ...x, state: "waiting_for_block", block: null, result: null })]);
  }), R.UNKNOWN];
  for (const w of all_) {
    assert.doesNotMatch(w, BANNED, w);
    assert.match(w, /^[A-Z@0]/, `starts as a sentence: ${w}`);
    assert.match(w, /\.$/, `ends as one: ${w}`);
    assert.doesNotMatch(w, /\byou (?:its|was)\b|\bof you\b|\bleft you\b/i, `a "you" that doesn't read: ${w}`);
  }
  // the words in the module itself, comments aside
  assert.doesNotMatch(SRC.replace(/\/\/.*$/gm, ""), /\b(seamlessly|effortlessly|robust|leverage|unlock|empower|elevate|simply|just|easily)\b/);
});

test("Main Stage votes and delayed proposals carry no payment or outcome claim", () => {
  for (const [kind, type, expected] of [
    ["0x0108", "proposal_create", "proposed a change to the Main Stage"],
    ["0x0109", "proposal_approve", "submitted votes for a Main Stage proposal"],
    ["0x010c", "proposal_execute", "asked the network to apply a Main Stage proposal"],
  ]) {
    const op = { type, action: { type: "main_stage_set", opVersion: 1 } };
    assert.equal(said(txv(kind, ID, { op }), KNOWN), `${IDW} ${expected}.`);
  }
});

test("an outbound request names the proposal without claiming delivery", () => {
  const sentence = (opVersion) => said(txv("0x0108", ID, {
    op: { type: "proposal_create", action: { type: "outboundAuthorize", opVersion } },
  }), KNOWN);
  assert.equal(sentence(1), IDW + " proposed an action on another chain.");
  for (const other of [undefined, 2]) assert.doesNotMatch(sentence(other), /another chain/);
});

test("Network votes and executions do not infer the action from a proposal ID", () => {
  for (const [kind, type, action, expected] of [
    ["0x0108", "proposal_create", "freezeApply", "submitted a network proposal"],
    ["0x0108", "proposal_create", "bridgeLineSet", "submitted a network proposal"],
    ["0x0109", "proposal_approve", "network_proposal", "submitted votes for a network proposal"],
    ["0x010c", "proposal_execute", "network_proposal", "asked to apply a network proposal"],
  ]) {
    const op = { type, action: { type: action } };
    assert.equal(said(txv(kind, ID, { op }), KNOWN), IDW + " " + expected + ".");
  }
});
