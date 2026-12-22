// The answer on /setup/done (peak) within its 70 words (docs/ui-words.md:
// setup screens, whose promises come before their button), on every
// branch, at every hour of the day, with Show this computer's time off and
// on (local times add words through here()), west of UTC: New York
// (peakwords26-tokyo.test.mjs is east). rc.26: a review counted 69 to 73
// on the later path with today's share and tomorrow's growth both said, and
// a later sweep found exactly 70 in New York at 00:30 UTC, authorized at
// 01:00 UTC the day before, the key from the day after tomorrow, with
// today's share. The sweep is tools/peakwords.mjs.
//
//   node --test crates/node-ui/tools/peakwords26.test.mjs

process.env.TZ = "America/New_York";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const P = await import("./peakwords.mjs");
const { L, U, T, textOf, all, actions, answerWords, scene, sweep, SETUP_ANSWER } = P;

test("the zone is New York", () => {
  assert.equal(L.timeZone, "America/New_York");
});

test("every branch of the setup's last screen, at every hour, keeps its answer within 70 words, local time off and on", () => {
  const { over, seen, worst } = sweep();
  for (const k of ["off", "on"]) console.log(`peak answer, New York, local time ${k}, worst case: ${worst[k].n} words, ${JSON.stringify(worst[k].c)}: ${worst[k].text}`);
  // the branches with each sentence of the founding line were drawn
  assert.ok(seen.has("share") && seen.has("growth") && seen.has("plain"), [...seen].join(","));
  assert.deepEqual(over, [], `over ${SETUP_ANSWER}`);
  // that case is among them, at the limit
  L.setLocalTime(true);
  const judged = answerWords(U.peak(scene({ hour: 0, from: 2, authorized: "yesterday", share: true, growth: false, paused: false }), actions()));
  L.setLocalTime(false);
  assert.ok(judged.n <= SETUP_ANSWER, `${judged.n}: ${judged.text}`);
});

test("tomorrow's growth is said only for a key that counts from tomorrow, ready to sign, and never beside today's share", () => {
  L.setLocalTime(false);
  const from2 = U.peak(scene({ from: 2, authorized: "now", share: false, growth: true, paused: false }), actions());
  assert.doesNotMatch(answerWords(from2).text, /Yours is one of/);
  const from1 = U.peak(scene({ from: 1, authorized: "now", share: false, growth: true, paused: false }), actions());
  assert.match(answerWords(from1).text, new RegExp(`Yours is one of 9 identities known here for ${L.dayDate(T + 1)}\\.`));
  const both = answerWords(U.peak(scene({ from: 1, authorized: "now", share: true, growth: true, paused: false }), actions())).text;
  assert.doesNotMatch(both, /Yours is one of/);
  // textOf of the whole view agrees with the walk on what the answer says
  assert.ok(textOf(from1.main).includes("known here"));
  assert.ok(all(from1.main, "[data-answer]").length >= 1);
});
