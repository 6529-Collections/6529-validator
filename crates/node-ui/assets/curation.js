import { tr } from "./language.js";
// Curation (P61 "Curation"): a wave's curations, each an ordered list of
// the wave's submissions that its curators keep. A wave's admins make,
// change and close a curation; a curator adds a submission, moves it to
// a new place, or takes it out, one transaction each. A submission
// withdrawn, disqualified or edited (replaced by its author) after it was
// added stays in place until a curator moves or removes it, and the list
// shows its status.
//
// On the Transactions page this file is the curation family
// (txfamilies.js): the operations' record sentences. Where the node
// read the transaction's own fields (GET /chain/tx/{id}'s `op`, chain-api
// tx_ops.rs), a curator's change says whether it added, moved or removed
// a submission; else the plain words stand. A wave, a curation and a
// submission are named by what they are, never by their IDs; the details
// list (txdetails.js) shows each ID.

const opNamed = (t, name) => (t && t.op && typeof t.op === "object" && t.op.type === name ? t.op : null);
const vb = (done, past, now) => (done ? past : now);
const row = (label, did, ask) => ({ label, did: () => [did], ask: () => [ask] });
// A type whose words come from its fields: `words(o, done, t)` the parts
// after the subject, or null where the fields don't say; then `did` and
// `ask`.
function fielded(label, type, words, did, ask) {
  const of = (t, done) => { const o = opNamed(t, type); return (o && words(o, done, t)) || [done ? did : ask]; };
  return { label, did: (t) => of(t, true), ask: (t) => of(t, false) };
}
// Whether `t` ran and failed, as records.js's outcome "tried" reads it.
const failed = (t) => !(t.block && t.state === "waiting_for_block") && (t.state === "failed" || !!(t.result && t.result.ok === false));
// CURATION_ENTRY_SET: "set" with no place before (its version 0) adds the
// submission; "set" with one moves it; "remove" takes it out. A "set" that
// named a version and failed may have been an add: on a submission the
// curation didn't hold, it is an add whose version check failed.
const UINT = /^\d+$/;
function entryWords(o, done, t) {
  const item = o.type === "curation_post_set" ? "post reference" : "submission";
  if (o.act === "remove") return [tr`${vb(done, "removed", "remove")} a ${item} from a curation`];
  if (o.act !== "set" || !UINT.test(String(o.version))) return null;
  if (String(o.version) === "0") return [tr`${vb(done, "added", "add")} a ${item} to a curation`];
  if (failed(t)) return [tr`add or move a ${item} in a curation`];
  return [tr`${vb(done, "moved", "move")} a ${item} in a curation`];
}

export const txRecords = {
  "0x0505": row("Curation", "created a curation in a wave", "create a curation in a wave"),
  "0x0506": row("Curation", "changed a curation", "change a curation"),
  "0x0507": row("Curation", "closed a curation", "close a curation"),
  "0x0508": fielded("Curation", "curation_entry_set", entryWords, "added, moved or removed a submission in a curation", "add, move or remove a submission in a curation"),
  "0x0509": fielded("Curation", "curation_post_set", entryWords, "added, moved or removed a post reference in a curation", "add, move or remove a post reference in a curation"),
};
