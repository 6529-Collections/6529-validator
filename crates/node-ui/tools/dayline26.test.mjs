// rc.26: the day's line drawn from what a node answered. chaindays-smoke.json
// holds GET /api/v1/chain/days as two nodes of chain-block's rule version
// 5 test chain answered it (chain-api tests/days_smoke.rs, which checks
// the file is current): signed and sent; one half of the keys in a block,
// short of the bar, from the node that made the block and from the other;
// and the day applied. Today and Chain draw each.
//
//   node --test crates/node-ui/tools/dayline26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

installDom();
const D = await import("../assets/dayline.js");
const V = await import("../assets/views.js");
const P = await import("../assets/chainpage.js");
const F = JSON.parse(readFileSync(new URL("./chaindays-smoke.json", import.meta.url), "utf8"));
const FC = JSON.parse(readFileSync(new URL("./fakechain.json", import.meta.url), "utf8"));
const T = F.day;
const live = FC.stories.awards;
// an hour into the day: before the hour a day usually applies by
const NOW = T * DAY + 3600;

function todayMain(chainDays) {
  const signed = rec(T, "CERTIFIED", { computed: true, keys: [outcome({ outcome: "SIGNED", inCert: true, published: T * DAY + 900 })], cert: cert(T, { final: true, acc: 5, signed: 5 }) });
  const S = state(status({ today: T, grantedFor: ACCOUNT, lastSigned: T, now: NOW, cycles: [signed] }), { grants: [grant({ from: T - 10, state: "EFFECTIVE" })] });
  S.chainDays = chainDays;
  return V.today(S, actions()).main;
}

function chainMain(chainDays) {
  const S = {
    chain: live.chain, awards: live.awards, chainMe: live.me, chainAuth: live.auth.holder,
    status: { today: T, keys: [{ key: { pubkey: live.me.keys[0].pubkey }, granted_for: FC.account }] },
    now: () => NOW, chainDays,
  };
  return P.chainPage(S, { rerender() {} }).main;
}

const sayOf = (line) => String(all(line, ".dl-say")[0].firstChild.textContent).replace(/ /g, " ").trim();
const subs = (line) => all(line, "li.ds").map((li) => textOf(all(li, ".ds-sub")[0]).replace(/ /g, "").trim());
const lines = (v) => [todayMain(v), chainMain(v)].map((m) => all(m, ".dayline")[0]);

test("the node's answers are the shape the pages read", () => {
  for (const v of [F.signed, F.half.maker, F.half.other, F.applied]) {
    assert.equal(v.active, true);
    assert.equal(v.catching_up, false);
    assert.ok(v.days.some((d) => d.day === T), "the day listed");
  }
});

test("signed and sent: this validator's steps under way, nothing on the chain yet", () => {
  for (const line of lines(F.signed)) {
    assert.equal(line.getAttribute("data-step"), "done now wait wait");
    assert.deepEqual(subs(line), ["Done", "Sending", "", ""]);
    assert.match(sayOf(line), /^(?:Your validator|This computer)'s signature counts once it's in a block\.$/);
  }
});

test("one half in a block: the maker's signature in it, the other's on its way, short of 2/3", () => {
  const maker = F.half.maker.days.find((d) => d.day === T);
  const missing = maker.withholding.length;
  const words = missing === 1 ? "One identity hasn't signed yet." : `${missing} identities haven't signed yet.`;
  for (const line of lines(F.half.maker)) {
    assert.equal(line.getAttribute("data-step"), "done done now wait");
    assert.equal(subs(line)[1], `Block ${maker.attest.block}`);
    assert.equal(sayOf(line), words);
  }
  for (const line of lines(F.half.other)) {
    assert.equal(line.getAttribute("data-step"), "done now now wait");
    assert.equal(subs(line)[1], "Sending");
    assert.equal(sayOf(line), words);
  }
  // Chain draws the share signed so far, under 2/3
  const share = Number(String(subs(lines(F.half.maker)[1])[2]).replace(/% signed$/, ""));
  assert.ok(share > 0 && share < 67, String(share));
  assert.equal(all(lines(F.half.maker)[1], "svg.ds-share").length, 1);
});

test("applied: the block that applied it, this validator's result matching", () => {
  const d = F.applied.days.find((x) => x.day === T);
  const fin = d.final ? "done" : "now";
  for (const line of lines(F.applied)) {
    assert.equal(line.getAttribute("data-step"), `done done done ${fin}`);
    const s = subs(line);
    assert.equal(s[0], "Matches");
    assert.equal(s[2], `Block ${Number(d.applied.height).toLocaleString("en-US")}`);
    assert.equal(sayOf(line), d.final ? "The day's TDH is final on the chain." : "Usually final in about 10 minutes.");
  }
  assert.equal(D.ownAgrees(d), true);
});
