// The identity page's wallet rows and its Collection section read the same
// answers (GET assets/by-wallet/{wallet}): for each wallet, the assets its
// row shows are that wallet's share of what Collection counts, so the two
// never disagree. Against the merged fixtures the page renders with
// (tools/idpageshots.mjs's ROUTES).
//
//   node --test crates/node-ui/tools/idassets-agree.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

installDom();
const SH = await import("./idpageshots.mjs");
const WAL = await import("../assets/idwallets.js");
const COL = await import("../assets/idcollection.js");
const MORE = await import("./idfix-more.mjs");

const URL_OF = (w) => Object.keys(SH.ROUTES).find((u) => u.includes(`/chain/id/assets/by-wallet/${w}?`) || u.includes(`/chain/id/assets/by-wallet/${w.toLowerCase()}?`));
const rowsOf = (ans) => (ans && Array.isArray(ans.data) ? ans.data : []);

test("each wallet's row shows that wallet's share of the assets Collection counts", () => {
  let all = [];
  for (const w of MORE.WALLETS) {
    const u = URL_OF(w);
    assert.ok(u, `assets/by-wallet answered for ${w}`);
    const ans = SH.ROUTES[u];
    const rows = rowsOf(ans);
    all = all.concat(rows);
    // what Collection counts from this wallet, in the row's own words
    const counted = COL.heldAssets(rows).map((a) => `${WAL.assetShown(a.amount.toString(), a.decimals)} ${a.symbol}`).sort();
    const shown = WAL.assetsOf(ans);
    assert.ok(shown, `the row reads ${w}'s assets`);
    assert.equal(shown.rest, 0, "every asset on the row, none folded into more");
    assert.deepEqual([...shown.shown].sort(), counted, `${w}: the row shows what Collection counts`);
  }
  // and the identity's assets are the sum of its wallets'
  const total = COL.heldAssets(all);
  assert.ok(total.length > 0, "the fixtures hold assets besides the currency");
  for (const a of total) {
    const sum = MORE.WALLETS.reduce((s, w) => s + COL.heldAssets(rowsOf(SH.ROUTES[URL_OF(w)])).filter((x) => x.assetId === a.assetId).reduce((t, x) => t + x.amount, 0n), 0n);
    assert.equal(sum, a.amount, a.symbol);
  }
});
