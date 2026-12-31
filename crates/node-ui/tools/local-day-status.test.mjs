import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf, all } from "./dom.mjs";
import { DAY, ACCOUNT, cert, outcome, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const day = 20760;

function fixture({ waiting = null, missing = false, failed = false, agreed = false, age = 72000 } = {}) {
  store.clear();
  const now = day * DAY + age;
  const previous = rec(day - 1, "CERTIFIED", {
    computed: true,
    keys: [outcome({ outcome: "SIGNED", inCert: true, published: (day - 1) * DAY + 900 })],
    cert: cert(day - 1, { final: true, acc: 5, signed: 5 }),
  });
  const cycles = missing ? [previous] : [rec(day, "OPEN", { waiting }), previous];
  const st = status({ today: day, grantedFor: ACCOUNT, lastSigned: day - 1, now, cycles });
  if (failed) st.data.failing = { words: "No newer final block has passed the checks yet.", since_unix: now - 3200 };
  const S = state(st, { grants: [grant({ from: day - 10, state: "EFFECTIVE" })] });
  if (agreed) {
    S.network.newest_agreed = cert(day, { final: true, ours: false });
    S.network.newest_agreed_checkpoint = 12345;
    S.network.recent = [S.network.newest_agreed];
  }
  return S;
}

function inspect(S) {
  const out = V.today(S, actions());
  return { pill: out.top.status, heading: textOf(all(out.main, "h1")[0]), words: textOf(out.main) };
}

for (const waiting of [null, "WAITING_FINALITY", "WAITING_SOURCE"]) {
  test("A local wait and a verified network result can coexist, " + (waiting ?? "WAITING"), () => {
    const S = fixture({ waiting, failed: true, agreed: true });
    assert.equal(V.newestAgreed(S), day);
    assert.equal(V.ethState(S).failing, true);
    const x = inspect(S);
    assert.equal(x.pill, "wait");
    assert.match(x.heading, /network agreed/i);
    assert.match(x.words, /Ethereum checks/);
    assert.doesNotMatch(x.words, /no validator can sign|usually by|This computer signed|missed|will sign/);
  });
}

test("A verified result alone leaves the local signing status open", () => {
  const x = inspect(fixture({ agreed: true }));
  assert.equal(x.pill, "wait");
  assert.match(x.heading, /network agreed/i);
  assert.match(x.words, /signing result/);
  assert.doesNotMatch(x.words, /no validator can sign|usually by|This computer signed|missed|retrying/);
});

test("A local error says nothing about other validators or missed votes", () => {
  const x = inspect(fixture({ failed: true }));
  assert.equal(x.pill, "wait");
  assert.match(x.words, /Ethereum checks/);
  assert.doesNotMatch(x.words, /no validator can sign|usually by|signed for|network agreed|missed/);
});

for (const exclude of ["wrong day", "not verified", "not final", "weak"]) {
  test("Exclude a certificate as evidence of today's agreement when " + exclude, () => {
    const S = fixture({ failed: true, agreed: true });
    const c = S.network.newest_agreed;
    if (exclude === "wrong day") c.cycle_day = day - 1;
    if (exclude === "not verified") c.verified_here = false;
    if (exclude === "not final") c.flags = [];
    if (exclude === "weak") c.level = "WEAK";
    assert.notEqual(V.newestAgreed(S), day);
    const x = inspect(S);
    assert.equal(x.pill, "wait");
    assert.doesNotMatch(x.words, /network agreed|signed for|usually by/);
  });
}

test("The initial wait without an error retains its ordinary timing", () => {
  const x = inspect(fixture({ age: 420 }));
  assert.match(x.words, /usually by/);
  assert.doesNotMatch(x.words, /network agreed|retrying/);
});

test("Yesterday's signature stays in History when today's local record is missing", () => {
  const S = fixture({ missing: true, failed: true, agreed: true });
  assert.equal(S.status.day.signed, false);
  assert.equal(S.status.day.state, "WAITING");
  assert.equal(S.status.cycles[0].day, day - 1);
  assert.equal(V.recordOf(S, day), null);
  const x = inspect(S);
  assert.equal(x.pill, "wait");
  assert.match(x.heading, /network agreed/i);
  assert.doesNotMatch(x.words, /This computer signed|usually by|missed/);
});

test("A missing record by itself gives no reason for the delay", () => {
  const x = inspect(fixture({ missing: true }));
  assert.equal(x.pill, "wait");
  assert.match(x.heading, /today's record/i);
  assert.doesNotMatch(x.words, /This computer signed|network agreed|usually by|missed|retrying|Waiting for Ethereum/);
});

test("The initial estimate goes away when the expected time has passed", () => {
  const x = inspect(fixture({ age: 20 * 60 }));
  assert.equal(x.pill, "wait");
  assert.doesNotMatch(x.words, /usually by|This computer signed|network agreed|missed|retrying/);
});

function mixed() {
  const S = fixture();
  const roles = ["execution", "execution", "execution", "execution", "beacon", "beacon", "archive"];
  const servers = roles.map((role, i) => ({ role, name: "server" + i, url: "https://server" + i + ".example" }));
  S.setup.settings = { server_list: servers };
  S.status.data.servers = servers.map(({ name, role }) => ({
    name, role, healthy: role !== "execution", state: role === "execution" ? "FAILING" : "OK",
  }));
  return S;
}

test("Answering beacon and archive servers do not count as current data servers", () => {
  const S = mixed();
  const rows = P.serverRows(S);
  assert.match(rows.summary, /3 answering, 4 failing/);
  assert.match(textOf(rows.list), /Every server for current Ethereum data/);
  assert.doesNotMatch(textOf(rows.list), /missed|no validator can sign|network is down/);
});

test("An answering own node or a data server with an unknown result prevents a blanket failure report", () => {
  for (const status of ["OK", "SLOW", "NOT_ASKED", "OWN", "MISSING"]) {
    const S = mixed();
    if (status === "OWN") {
      S.setup.settings.own_node = "https://node.example";
      S.status.data.servers.push({ role: "own-execution", state: "OK", healthy: true });
    } else if (status === "MISSING") S.status.data.servers.shift();
    else S.status.data.servers[0].state = status;
    assert.doesNotMatch(textOf(P.serverRows(S).list), /Every server for current Ethereum data/, status);
  }
});
