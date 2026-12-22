// One computer per render (tools/idpageshots.mjs): for every render state,
// the system the node's setup answer names and the one the browser reports
// are the same, so the footer's place for the app's logo (views.js
// backgroundWords) and a wallet card's approval (wallet-words.js helloName)
// name the same system.
//
//   node --test crates/node-ui/tools/idplatform.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

installDom();
const SH = await import("./idpageshots.mjs");
const V = await import("../assets/views.js");
const WW = await import("../assets/wallet-words.js");

// the headless browser's own user agent on this kind of machine
const BASE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/158.0.8127.108 Safari/537.36";
const same = { mac: "mac", win: "windows", linux: "other", pi: "other" };

test("every render state: the footer and the wallet card name the node's system", () => {
  const list = SH.scenarioList();
  assert.ok(list.length >= 5);
  try {
    for (const [name, sc] of list) {
      SH.useScenario(sc);
      const [, setup] = SH.answer("/api/v1/setup");
      const O = V.machine({ setup, status: null });
      const ua = SH.uaFor(SH.osOf(sc), BASE);
      const pf = WW.platformOf(ua.userAgent);
      assert.equal(same[O.os], pf, `${name}: the node says ${setup.os}, the browser reports ${pf}`);
      const said = SH.platformWords(`${V.backgroundWords(O)} Made on this computer, opens with ${WW.helloName(pf)}`);
      assert.equal(said.footer, said.wallet, `${name}: footer ${said.footer}, wallet ${said.wallet}`);
      assert.equal(said.footer, SH.platformOfOs(SH.osOf(sc)), name);
    }
  } finally { SH.useScenario({}); }
});

test("the render's own check finds words that disagree", () => {
  assert.deepEqual(SH.platformWords("The 6529 Validator logo in the menu bar opens it again. Made on this computer, opens with Windows Hello"), { footer: "mac", wallet: "windows" });
  assert.deepEqual(SH.platformWords("The 6529 Validator logo in the menu bar opens it again. Made on this computer, opens with Touch ID"), { footer: "mac", wallet: "mac" });
});
