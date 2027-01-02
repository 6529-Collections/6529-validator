// rc.10: update notices never tell people to pause unless the
// release can sign wrong. "Unsafe" says what's wrong and asks to update;
// Pause signing shows only when the list's reason says the release signs
// wrong (views.js signsWrong); an urgent update with a deadline from the
// list says that date in its own clear line.
//
//   node --test crates/node-ui/tools/update10.test.mjs

process.env.TZ = "America/New_York";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { installDom, textOf, all } = await import("./dom.mjs");
const { DAY, ACCOUNT, rec, grant, status, state, actions } = await import("./fixtures.mjs");

const { store } = installDom();
const L = await import("../assets/lib.js");
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");

const T = V.MAINNET_FIRST_DAY + 6;
const SWITCH = 20765 * DAY;
const SWITCH_WORDS = "It can't follow the chain switch on Sun 8 Nov, so it stops counting from then.";

function scene(u) {
  const st = status({ today: T, grantedFor: ACCOUNT, now: T * DAY + 15 * 3600, cycles: [rec(T, "OPEN")] });
  st.release = "0.1.0-rc.8";
  st.update = { check: true, current: "0.1.0-rc.8", listed: true, latest: "0.1.0-rc.10", newer: true, severity: "urgent", reason: null, download_url: "https://6529.io/validator", files: [], notes: "", checked_unix: T * DAY, source: "6529.io", deadline_unix: null, deadline_reason: null, unsafe_reason: null, ...u };
  st.alerts = [
    ...(u.unsafe_reason ? [{ id: 1, code: "UNSAFE_RELEASE", level: "AL1", severity: "AL1", cycle_day: null, message: "0.1.0-rc.8 is listed as unsafe", raised_unix: T * DAY, acknowledged: false }] : []),
    { id: 2, code: "UPDATE_URGENT", level: "AL1", severity: "AL1", cycle_day: null, message: "0.1.0-rc.10 is an urgent update", raised_unix: T * DAY, acknowledged: false },
  ];
  const S = state(st, { grants: [grant({ from: T - 5, state: "EFFECTIVE" })] });
  S.alerts = st.alerts;
  return S;
}
const pauses = (el) => all(el, "button").filter((b) => /Pause signing/.test(textOf(b))).length;
const surfaces = (S) => {
  const A = actions();
  return { strip: V.updateBanner(S), today: V.updateAct(S), update: P.update(S, A).main, history: P.history(S, A).main };
};

test("which reasons sign wrong: a wrong day, result or root, a day signed twice; nothing else", () => {
  const wrong = ["It can sign the wrong day.", "After some restarts it can sign one day twice, and then the network stops counting your identity.", "It can send a vote for the wrong day after a restart near midnight UTC.", "Its votes carry an incorrect root."];
  const other = [SWITCH_WORDS, "It stops working after Sunday's switch.", "It can't read Ethereum's blocks after the next upgrade.", "A bad Tor connection can stop it."];
  for (const r of wrong) assert.equal(V.signsWrong(scene({ unsafe_reason: r, state: "URGENT" })), true, r);
  for (const r of other) assert.equal(V.signsWrong(scene({ unsafe_reason: r, state: "URGENT" })), false, r);
  assert.equal(V.signsWrong(scene({ state: "URGENT" })), false, "not unsafe at all");
});

test("unsafe for another reason: what's wrong and the update, and never Pause, on every surface", () => {
  store.clear();
  L.setLocalTime(false);
  const S = scene({ state: "URGENT", unsafe_reason: SWITCH_WORDS, deadline_unix: SWITCH, deadline_reason: "Releases before 0.1.0-rc.9 can't follow the chain switch." });
  const s = surfaces(S);
  assert.match(textOf(s.strip), /^0\.1\.0-rc\.8 is listed as unsafe\. Install 0\.1\.0-rc\.10 before Sun 8 Nov, 00:00 UTC\. It can't follow the chain switch on Sun 8 Nov, so it stops counting from then\./);
  assert.equal(V.updateStep(S, true), "Install 0.1.0-rc.10 before Sun 8 Nov, 00:00 UTC.");
  assert.match(textOf(all(s.update, ".lede")[0]), /^Install 0\.1\.0-rc\.10 before Sun 8 Nov, 00:00 UTC\. It can't follow the chain switch/);
  for (const [k, el] of Object.entries(s)) {
    assert.equal(pauses(el), 0, `no Pause button: ${k}`);
    assert.doesNotMatch(textOf(el), /\bpause/i, `never asks to pause: ${k}`);
  }
  // the download is the page's one primary button
  const get = all(s.update, "a").find((a) => /^Get 0\.1\.0-rc\.10 on/.test(textOf(a)));
  assert.ok(get && get.classList.contains("btn-primary"), "Get is primary");
  // History's row asks to update, says why, and nothing installs by itself
  assert.match(textOf(s.history), /0\.1\.0-rc\.8 is listed as unsafe\. Install 0\.1\.0-rc\.10 before Sun 8 Nov, 00:00 UTC\. It can't follow the chain switch on Sun 8 Nov, so it stops counting from then\. Nothing installs by itself\./);
  // without a fixed release yet: check for one, never pause
  const none = scene({ state: "URGENT", unsafe_reason: SWITCH_WORDS, newer: false, latest: "0.1.0-rc.8" });
  assert.equal(V.updateStep(none), "Install a fixed release once it's out.");
  assert.match(textOf(all(P.update(none, actions()).main, ".lede")[0]), /^Check 6529\.io\/validator for a fixed release, and install it once it's out\. It can't follow/);
});

test("unsafe because it can sign wrong: Pause signing, as before", () => {
  store.clear();
  const S = scene({ state: "URGENT", unsafe_reason: "It can sign the wrong day." });
  const s = surfaces(S);
  assert.match(textOf(s.strip), /^0\.1\.0-rc\.8 is listed as unsafe\. Press Pause signing now, then install 0\.1\.0-rc\.10\./);
  assert.equal(pauses(s.strip), 1);
  assert.equal(pauses(s.today), 1);
  assert.equal(pauses(s.update), 1);
  assert.equal(pauses(s.history), 1, "History's row");
  assert.match(textOf(s.update), /Why it's unsafe It can sign the wrong day\. Nothing installs or pauses by itself\./);
});

test("urgent with a deadline: the date in its own clear line; without one, as soon as you can", () => {
  store.clear();
  L.setLocalTime(false);
  const due = scene({ state: "URGENT", reason: "It follows the chain switch on Sun 8 Nov.", deadline_unix: SWITCH, deadline_reason: "Releases before 0.1.0-rc.9 can't follow the chain switch." });
  const s = surfaces(due);
  assert.match(textOf(s.strip), /^0\.1\.0-rc\.10 is an urgent update\. It follows the chain switch on Sun 8 Nov\. Install it before Sun 8 Nov, 00:00 UTC\./);
  assert.equal(V.updateStep(due, true), "Install 0.1.0-rc.10 before Sun 8 Nov, 00:00 UTC.");
  // said once on Update: the lede, not again beside the facts
  assert.doesNotMatch(textOf(s.update), /The release list asks you to install a newer release before/);
  assert.equal(textOf(all(s.update, ".lede")[0]), "It follows the chain switch on Sun 8 Nov. Install it before Sun 8 Nov, 00:00 UTC.");
  for (const [k, el] of Object.entries(s)) assert.equal(pauses(el), 0, `no Pause: ${k}`);
  // no deadline in the list: as before
  const plain = scene({ state: "URGENT", reason: "Fixes a slow start." });
  assert.equal(V.updateStep(plain), "Install it as soon as you can. Meanwhile this release keeps signing.");
  assert.equal(textOf(all(P.update(plain, actions()).main, ".lede")[0]), "Fixes a slow start. Install it as soon as you can.");
  // the date in this computer's time when the holder chose it (B134)
  L.setLocalTime(true);
  assert.equal(V.updateStep(due), "Install it before Sat 7 Nov, 19:00 your time (Sun 00:00 UTC).");
  L.setLocalTime(false);
});
