// Tor's folders (p2p tor/storage.rs): a folder Tor refused is an alert in
// the node's own words, which name the folder, what is wrong and the
// command (a Mac tester's world-writable ~/Library stopped rc.8 at every
// start, with no folder named); Tor's unreadable saved state, set aside by
// the validator itself (a Windows tester's damaged guard file), is a calm
// notice.
//
//   node --test crates/node-ui/tools/torfolders.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

installDom();
const P = await import("../assets/pages.js");

test("a refused folder is said in the node's words, with the command", () => {
  const message = "Tor can't use ~/Library: other users can change it. To fix it, run this in Terminal: chmod go-w ~/Library. Then restart the validator service.";
  assert.equal(P.alertText({ code: "TOR_FOLDER", level: "AL2", message }, null), message);
});

test("Tor's unreadable state set aside is a notice with nothing to do", () => {
  const t = P.alertText({ code: "TOR_STATE", level: "AL4", message: "Tor's saved state on this computer couldn't be read, so the validator moved it to /var/lib/6529-validator/tor/state-unreadable-20261106T080413Z and started Tor fresh." }, null);
  assert.equal(t, "Tor's saved state on this computer couldn't be read, so the validator set it aside and started Tor fresh. You don't need to do anything.");
  assert.doesNotMatch(t, /unreadable-/, "no folder on the page for a notice");
});
