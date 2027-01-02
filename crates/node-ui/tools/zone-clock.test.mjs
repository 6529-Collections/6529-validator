// Run the page against a synthetic node, with the clock tick and the
// status refresh under separate control. A tick must resize the clock
// without a new answer or a redraw of the page.
process.env.TZ = "Europe/London";

const { test } = await import("node:test");
const assert = (await import("node:assert/strict")).default;
const { setImmediate: settle } = await import("node:timers/promises");
const { installDom, textOf } = await import("./dom.mjs");
const { DAY, state, status } = await import("./fixtures.mjs");

async function page(t, iso, local = true, nodeIso = iso) {
  const now = Date.parse(iso);
  const nodeNow = Date.parse(nodeIso);
  t.mock.timers.enable({ apis: ["Date"], now });
  const { win } = installDom();
  const root = document.createElement("div");
  document.getElementById = (id) => id === "app" ? root : root.querySelector("#" + id);
  document.addEventListener = () => {};
  document.querySelector = () => null;
  win.scrollTo = () => {};
  globalThis.history = { replaceState() {}, pushState() {} };
  const intervals = [], frames = [];
  win.setInterval = (fn) => intervals.push(fn);
  globalThis.requestAnimationFrame = (fn) => frames.push(fn);

  const node = state(status({ today: Math.floor(nodeNow / 1000 / DAY), now: nodeNow / 1000 }));
  const replies = {
    "/api/v1/session": node.session,
    "/api/v1/setup": { settings: { local_time: local } },
    "/api/v1/status": node.status,
    "/api/v1/keys": node.keys,
  };
  t.mock.method(globalThis, "fetch", async (path) => {
    const body = replies[path];
    return { ok: !!body, status: body ? 200 : 404, json: async () => body || {} };
  });

  // A fresh page per case, with its own last successful status read.
  await import(`../assets/app.js?case=${encodeURIComponent(t.name)}`);
  await settle();
  const [tick, refresh] = intervals;
  const time = root.querySelector("#clocktime");
  time.closest = (selector) => time.parentNode.matches(selector) ? time.parentNode : null;
  return {
    clock: () => root.querySelector(".clock"),
    main: () => root.querySelector("main"),
    refresh,
    tick,
    frames,
    async disconnect() {
      delete replies["/api/v1/status"];
      refresh();
      await settle();
    },
  };
}

for (const [date, before, after] of [
  ["2027-03-28", "00:59 UTC", "02:00 your time (01:00 UTC)"],
  ["2027-10-31", "01:59 your time (00:59 UTC)", "01:00 UTC"],
]) {
  test(`the live clock changes width on ${date} without a status refresh`, async (t) => {
    const { clock, tick, frames } = await page(t, date + "T00:59:59Z");
    const box = clock();
    assert.equal(textOf(box.querySelector("#clocktime")), before);
    assert.equal(box.classList.contains("local"), before.includes("your time"));
    t.mock.timers.tick(1000);
    tick();
    assert.equal(textOf(box.querySelector("#clocktime")), after);
    assert.equal(box.classList.contains("local"), after.includes("your time"));
    assert.equal(frames.length, 1, "measure the bar again when the width changes");
    frames.shift()();
    t.mock.timers.tick(1000);
    tick();
    assert.equal(frames.length, 0, "no need to measure on an ordinary tick");
  });
}

test("Last heard keeps the last answer's date, time and width across midnight and fall-back", async (t) => {
  const { clock, disconnect } = await page(t, "2027-10-30T22:59:00Z");
  t.mock.timers.setTime(Date.parse("2027-10-31T01:10:00Z"));
  await disconnect();
  assert.equal(textOf(clock()), "Sat 30 Oct Last heard 23:59 your time (22:59 UTC)");
  assert.ok(clock().classList.contains("local"));
});

test("Last heard keeps the UTC date across midnight when local time is off", async (t) => {
  const { clock, disconnect } = await page(t, "2027-10-30T23:59:00Z", false);
  t.mock.timers.tick(120000);
  await disconnect();
  assert.equal(textOf(clock()), "Sat 30 Oct Last heard 23:59 UTC");
  assert.ok(!clock().classList.contains("local"));
});

test("Last heard stays on the validator's clock when the browser clock differs", async (t) => {
  const { clock, disconnect } = await page(t, "2027-10-31T00:01:00Z", false, "2027-10-30T23:59:00Z");
  await disconnect();
  assert.equal(textOf(clock()), "Sat 30 Oct Last heard 23:59 UTC");
  assert.ok(!clock().classList.contains("local"));
});

test("the authorization time follows the top bar after a zone change with no new status", async (t) => {
  t.after(() => { process.env.TZ = "Europe/London"; });
  process.env.TZ = "Europe/Paris";
  const { clock, main, tick, refresh } = await page(t, "2026-12-24T00:30:00Z");
  assert.match(textOf(main()), /01:00 your time \(00:00 UTC\)/);
  process.env.TZ = "America/New_York";
  t.mock.timers.tick(6000);
  tick();
  refresh();
  await settle();
  assert.equal(textOf(clock()), "Wed 23 Dec 19:30 your time (00:30 UTC)");
  assert.match(textOf(main()), /19:00 your time \(Fri 00:00 UTC\)/);
});
