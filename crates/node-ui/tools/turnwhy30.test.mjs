// This computer's turns to make a 6529 chain block that made none
// (node-api chain_off.rs turns_missed, 0.31.1): one alert, CHAIN_TURNS_MISSED,
// in the node's own words, which say how many of its turns in the last day
// made no block, the most common reason and what to do. Its first sentence,
// how many of how many, leads the row in bold. A note at AL3 (grey, nothing
// counted as needing the holder); at AL2 the node says it needs them.
//
//   node --test crates/node-ui/tools/turnwhy30.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";

installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const T = V.MAINNET_FIRST_DAY + 12;
const NOW = T * DAY + 15 * 3600;

// node_api::chain_off::turns_missed for 5 of 40 turns, 4 of them too late
// after other work ran to 0.65 s (validator status.rs's test has the same
// words).
const words =
  "Your validator missed 5 of its 40 turns to make a block in the last day. Why, for 4 of them: other work kept your validator busy until 0.65 seconds into the turn, past the 0.5 seconds a block has to be sent within. These times are from the most recent one. What to do: keep this computer awake and free of other heavy work, and report it if that doesn't help. Daily TDH signing goes on while this release still reads Ethereum. validator status shows the reasons and the recent turns.";
const lead = "Your validator missed 5 of its 40 turns to make a block in the last day.";

const alert = (level, o = {}) => ({ id: "CHAIN_TURNS_MISSED", code: "CHAIN_TURNS_MISSED", level, cycle_day: null, message: o.message ?? words, raised_unix: NOW - 600, acknowledged: false, ...(o.needs !== undefined ? { needs_you: o.needs } : {}) });
function signer(alerts) {
  const st = status({ today: T, now: NOW, grantedFor: ACCOUNT, lastSigned: T - 1, cycles: [rec(T, "OPEN")], alerts });
  return state(st, { grants: [grant({ from: T - 5, state: "EFFECTIVE" })], alerts: st.alerts });
}

test("the alert is the node's words, how many of how many in bold, then why and what to do", () => {
  const al = alert("AL3", { needs: false });
  assert.equal(P.alertText(al, null), `**${lead}**${words.slice(lead.length)}`);
  assert.equal(V.needsYou([al]), 0, "a note");
  // The words a node before 0.31.1 sends: their first sentence leads too.
  const old = "Two or more of this computer's turns in a row to make a 6529 chain block put no block of its own on the chain. Daily TDH signing goes on while this release still reads Ethereum. validator status and the log (search for \"own turn\") say why for each.";
  assert.match(P.alertText(alert("AL3", { message: old }), null), /^\*\*Two or more of this computer's turns in a row to make a 6529 chain block put no block of its own on the chain\.\*\* Daily TDH/);
  // Words with no full stop inside stay as they are.
  assert.equal(P.turnsMissedText("A turn made no block"), "A turn made no block");
});

test("History shows it once, bold lead then why and what to do, grey at AL3 and needing the holder at AL2", () => {
  const S = signer([alert("AL3", { needs: false })]);
  const v = P.history(S, actions());
  const text = textOf([v.banner, v.main].filter(Boolean));
  assert.ok(text.includes(lead), text);
  assert.ok(text.includes("What to do: keep this computer awake"), text);
  assert.ok(!text.includes("if this is rare"), "the alert shows only when misses aren't rare");
  assert.equal(text.split(lead).length, 2, "said once");
  assert.ok(all(v.main, "b").some((b) => textOf(b) === lead), "the lead is bold");
  assert.doesNotMatch(text, /needs? you\./, "a note needs nothing");
  // At AL2, three in a row across the node's wait: the node says it needs the holder.
  const S2 = signer([alert("AL2", { needs: true })]);
  assert.equal(V.needsYou(S2.status.alerts), 1);
  assert.match(textOf([P.history(S2, actions()).main]), /1 needs you\./);
  // The copy rules: no jargon, no filler, no exclamation mark.
  for (const w of ["slot", "epoch", "finaliz", "fork choice", "simply", "just ", "seamless", "!"]) assert.ok(!words.toLowerCase().includes(w), w);
});

test("History dates the alert, even when the count changes on a later day", () => {
  const first = (T - 1) * DAY + DAY - 30;
  const render = (message, acknowledged = false) => {
    const al = { ...alert("AL3", { needs: false, message }), raised_unix: first, acknowledged };
    return P.history(signer([al]), actions()).main;
  };
  const newer = "Your validator missed 4 of its 9 turns to make a block since it started.";
  const date = (v) => textOf(v).match(/Alert first raised [A-Z][a-z]{2} [0-9]+ [A-Z][a-z]{2}/)?.[0];
  const before = render(words);
  const after = render(newer + " The chain kept the backup block.");
  const stamp = new Date(first * 1000), parts = stamp.toUTCString().split(" ");
  assert.equal(date(before), `Alert first raised ${parts[0].slice(0, 3)} ${stamp.getUTCDate()} ${parts[2]}`);
  assert.equal(date(after), date(before));
  for (const v of [before, after]) {
    assert.equal(textOf(v).split("This count can change while the alert keeps its original date.").length, 2);
  }
  assert.ok(all(after, "b").some((n) => textOf(n) === newer));
  assert.doesNotMatch(textOf(after), /missed 5 of its 40/);
  const old = render("Two or more turns were missed in a row. Daily TDH signing goes on.");
  assert.equal(date(old), date(before));
  assert.doesNotMatch(textOf(old), /This count can change/);
  assert.match(textOf(render(words, true)), /Alert first raised this day/);
});
