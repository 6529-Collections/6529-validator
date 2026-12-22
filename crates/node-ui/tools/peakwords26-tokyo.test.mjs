// The setup's last screen within its 70 words east of UTC: Tokyo, every
// branch at every hour, local time off and on (peakwords26.test.mjs is New
// York's; the sweep is tools/peakwords.mjs).
//
//   node --test crates/node-ui/tools/peakwords26-tokyo.test.mjs

process.env.TZ = "Asia/Tokyo";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { L, sweep, SETUP_ANSWER } = await import("./peakwords.mjs");

test("the zone is Tokyo", () => {
  assert.equal(L.timeZone, "Asia/Tokyo");
});

test("every branch of the setup's last screen, at every hour, keeps its answer within 70 words in Tokyo, local time off and on", () => {
  const { over, seen, worst } = sweep();
  for (const k of ["off", "on"]) console.log(`peak answer, Tokyo, local time ${k}, worst case: ${worst[k].n} words, ${JSON.stringify(worst[k].c)}: ${worst[k].text}`);
  assert.ok(seen.has("share") && seen.has("growth") && seen.has("plain"), [...seen].join(","));
  assert.deepEqual(over, [], `over ${SETUP_ANSWER}`);
});
