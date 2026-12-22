// rc.5's known issues fixed for rc.6, each held by a test: a Mac set up
// in Terminal as a system service gets its own Update steps (B81), and
// no screen says what B85 and B86 struck.
//
//   node --test crates/node-ui/tools/known6.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const E = await import("../assets/explain.js");

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..");
const read = (...p) => readFileSync(join(ROOT, ...p), "utf8");
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 13;

const MAC = { detected_mode: "home", reason: "", os: "macos", device: "Mac mini", headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", own_node_found: false, configurable: [], settings: null };
const SERVICE_DIR = "/Library/Application Support/6529-validator";
const APP_DIR = "/Users/sam/Library/Application Support/6529-validator";

// B81: rc.5's Update page told a Mac set up as a system service to drag
// the app over the old one, which never restarts that setup's program
// (launchd's io.6529.validator, from /usr/local/6529-validator).
test("Update gives a Mac system service the Upgrade steps of docs/install/macos.md, and the app keeps its own", () => {
  store.clear();
  const st = status({ today: T, now: T * DAY + 19 * 3600, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] });
  const now = st.now_unix;
  const files = [
    { name: "6529-Validator-0.1.1.dmg", size: 4e7, sha256: "a".repeat(64) },
    { name: "validator-0.1.1-aarch64-apple-darwin.tar.gz", size: 2e7, sha256: "b".repeat(64) },
    { name: "validator-0.1.1-x86_64-apple-darwin.tar.gz", size: 2e7, sha256: "c".repeat(64) },
    { name: "release.json", size: 2e3, sha256: "d".repeat(64) },
  ];
  const current = { state: "CURRENT", check: true, current: "0.1.0-rc.6", latest: "0.1.0-rc.6", newer: false, severity: null, download_url: "https://6529.io/validator", files: [], source: "6529.io", checked_unix: now - 60, attempted_unix: now - 60, error: null };
  const available = { ...current, state: "AVAILABLE", latest: "0.1.1", newer: true, severity: "normal", files };
  const at = (dir, u) => {
    st.update = u;
    return P.update(state(st, { grants: [grant({ from: D1, state: "EFFECTIVE" })], setup: { ...MAC, places: { data_dir: dir, program: "/usr/local/bin/validator" } } }), actions());
  };
  for (const [u, where] of [[available, "Installing it"], [current, "When the next one is out"], [undefined, "When it's out"]]) {
    const v = at(SERVICE_DIR, u);
    assert.match(textOf(v.main), new RegExp(where), where);
    const lists = all(v.main, "ol.plainsteps.numbered");
    assert.equal(lists.length, 1, where);
    assert.deepEqual(all(lists[0], "li").map(textOf), P.MAC_SERVICE_STEPS, where);
    assert.doesNotMatch(textOf(v.main), /Quit app|drag the app/, where);
  }
  assert.deepEqual(P.MAC_SERVICE_STEPS, [
    "Download the Mac archive for this Mac's chip, the .tar.gz file, not the app.",
    "In Terminal, unpack it, copy it and link it as the Upgrade section of docs/install/macos.md in the archive shows.",
    "Run sudo launchctl kickstart -k system/io.6529.validator. It restarts the validator service on the new version.",
  ]);
  // The file to check is the archive, never the app's .dmg.
  const svc = textOf(at(SERVICE_DIR, available).main);
  assert.match(svc, /validator-0\.1\.1-aarch64-apple-darwin\.tar\.gz/);
  assert.doesNotMatch(svc, /6529-Validator-0\.1\.1\.dmg/);
  // The app, its folder in the holder's own Library, keeps the app's steps
  // and its .dmg.
  const app = at(APP_DIR, available);
  assert.match(all(all(app.main, "ol.plainsteps.numbered")[0], "li").map(textOf)[0], /Choose Quit for an update/);
  assert.match(textOf(app.main), /6529-Validator-0\.1\.1\.dmg/);
  assert.equal(P.macService(state(st, { setup: { ...MAC, places: { data_dir: APP_DIR } } }), { os: "mac" }), false);
  assert.equal(P.macService(state(st, { setup: { ...MAC, places: { data_dir: SERVICE_DIR } } }), { os: "mac" }), true);

  // Each step against the guide it follows: the archive's folder copied to
  // /usr/local/6529-validator, the link, and the daemon restarted.
  const up = read("crates", "node-ui", "tests", "fixtures", "help", "INSTALL.md").split("## Upgrade")[1].split("\n## ")[0];
  assert.match(up, /tar -xzf "validator-\$VERSION-\$TARGET\.tar\.gz"/);
  assert.match(up, /sudo cp -R "validator-\$VERSION-\$TARGET" \/usr\/local\/6529-validator\//);
  assert.match(up, /sudo ln -sfn .*\/usr\/local\/bin\/validator/);
  assert.match(up, /sudo launchctl kickstart -k system\/io\.6529\.validator/);
  // The daemon's label is the one `validator service install` writes.
  assert.match(read("crates", "validator", "src", "service.rs"), /pub const LAUNCHD_LABEL: &str = "io\.6529\.validator";/);
});

// B85, B86: "nothing is staked" is false (TDH is a form of
// staking) and was never needed, nor "you need no ETH" or that nobody is
// paid; and no page says who signs or how many. The one fact that stays is
// at the signing step: the signature sends no transaction and costs nothing.
test("no screen, Help page or document says nothing is staked, nobody is paid, or that no ETH is needed", () => {
  store.clear();
  const st = status({ today: T, cycles: [rec(T, "OPEN")], noKey: true });
  const welcome = textOf(U.welcome(state(st), actions()).main);
  assert.doesNotMatch(welcome, /no ETH|pay no fee/i);
  assert.match(welcome, /It can't move NFTs or funds\./);
  const struck = /nothing is staked|nobody is paid|no one is paid|needs? no ETH|pays? no (gas|fee)|ETH at all|only signer|few holders run/i;
  for (const f of ["setup.js", "explain.js", "pages.js", "views.js", "grant.js", "network.js"]) {
    assert.doesNotMatch(readFileSync(join(HERE, "..", "assets", f), "utf8"), struck, f);
  }
  const publicPages = readdirSync(join(ROOT, "docs"), { recursive: true })
    .filter((name) => name.endsWith(".md"))
    .map((name) => ["docs", name]);
  for (const f of [["README.md"], ["SECURITY.md"], ...publicPages]) {
    assert.doesNotMatch(read(...f), struck, f.join("/"));
  }
  // Help's reads: what is true stays.
  assert.match(readFileSync(join(HERE, "..", "assets", "explain.js"), "utf8"), /Every call is a read\. The validator holds no Ethereum wallet and sends no transaction\./);
  // The install guide's grant: at the signing step, the fact that may stay.
  assert.match(read("docs", "operating.md"), /It sends no transaction and costs\s+nothing\./);
  assert.ok(E);
});
