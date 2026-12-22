// The sweep behind peakwords26*.test.mjs: the answer on /setup/done (peak)
// counted on every branch, at every hour of the day, with Show this
// computer's time off and on, in the zone the importing test set
// (process.env.TZ before importing this). The words are counted as
// shots.mjs WORDS_OF counts them: runs with a letter or a digit in every
// [data-answer], none behind a closed How?, in rows of data, or heard only
// by a screen reader (.vh). shots.mjs --words can't run in this release's
// checks, so this stands in for it (rc.26).

import { installDom, textOf, all } from "./dom.mjs";
import { DAY, rec, cert, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
export const L = await import("../assets/lib.js");
export const V = await import("../assets/views.js");
export const U = await import("../assets/setup.js");
export { textOf, all, actions };

export const D1 = V.MAINNET_FIRST_DAY;
export const T = D1 + 13;
/// docs/ui-words.md: a setup screen's answer, its promises before its button.
export const SETUP_ANSWER = 70;

// The words of every [data-answer] in a view.
export function answerWords(view) {
  let n = 0;
  const texts = [];
  const walk = (el, inAnswer) => {
    for (const c of el.childNodes || []) {
      if (c instanceof Text) {
        if (!inAnswer) continue;
        const w = (c.data.match(/[^\s ]+/g) || []).filter((x) => /[\p{L}\p{N}]/u.test(x));
        n += w.length;
        if (w.length) texts.push(c.data.trim().replace(/ /g, " "));
        continue;
      }
      if (!(c instanceof Element)) continue;
      if (c.getAttribute("data-words") === "data" || c.classList.contains("vh")) continue;
      if (c.tagName === "DETAILS" && !c.hasAttribute("open")) {
        const s = [...c.childNodes].find((x) => x instanceof Element && x.tagName === "SUMMARY");
        if (s) walk({ childNodes: [s] }, inAnswer);
        continue;
      }
      walk(c, inAnswer || c.hasAttribute("data-answer"));
    }
  };
  walk({ childNodes: [view.main] }, false);
  return { n, text: texts.join(" ") };
}

// When the key was authorized: ten minutes ago, at 01:00 UTC the day
// before, or at 20:00 UTC three days before.
const AUTHORIZED = {
  now: (now) => now - 600,
  yesterday: () => (T - 1) * DAY + 3600,
  earlier: () => (T - 3) * DAY + 20 * 3600,
};

// A holder whose key counts from tomorrow or the day after (`from`), at
// `hour`:30 UTC, authorized as `authorized` says, with today's share signed
// so far or none, tomorrow's accounts more than today's or not, signing
// paused or not, the history held or not.
export function scene(o) {
  store.clear();
  const now = T * DAY + (o.hour ?? 15) * 3600 + 1800;
  // today's share on the ring, account by account (views.js dayMeterModel's
  // accounts mode): 40 of 100 signed so far
  const share = { ...cert(T, { acc: 2, keys: 3, signed: 2, sw: 40 }), signer_weights: [25, 15], unsigned_weights: [60], own_weight: 0, own_signed: 0 };
  const today = o.share ? rec(T, "SIGNED", { computed: true, cert: share }) : rec(T, "OPEN");
  const st = status({ today: T, now, history: o.history || "NETWORK_AGREED", peers: 4, cycles: [today, rec(T - 1, "CERTIFIED", { computed: true, cert: cert(T - 1, { final: true }) })] });
  st.signing_paused = !!o.paused;
  const at = AUTHORIZED[o.authorized || "earlier"](now);
  return state(st, {
    grants: [grant({ from: T + o.from, received: at })],
    lastGrant: o.authorized === "now" ? { effective_from_day: T + o.from, version: 1, at } : null,
    nextAccounts: o.growth ? 9 : 4,
    recent: [today.certificate, cert(T - 1, { final: true })].filter(Boolean),
  });
}

// Every branch at every hour.
export function cases() {
  const out = [];
  for (let hour = 0; hour < 24; hour++)
    for (const from of [1, 2]) for (const authorized of Object.keys(AUTHORIZED)) for (const share of [true, false])
      for (const growth of [true, false]) for (const paused of [false, true]) for (const history of ["NETWORK_AGREED", "NONE"])
        out.push({ hour, from, authorized, share, growth, paused, history });
  return out;
}

// The sweep: for local time off and on, the worst case; every case over the
// budget; which founding-line sentences were drawn.
export function sweep() {
  const over = [];
  const seen = new Set();
  const worst = {};
  for (const local of [false, true]) {
    L.setLocalTime(local);
    let w = { n: 0 };
    for (const c of cases()) {
      const { n, text } = answerWords(U.peak(scene(c), actions()));
      seen.add(/So far/.test(text) ? "share" : /Yours is one of/.test(text) ? "growth" : "plain");
      if (n > w.n) w = { n, c, text };
      if (n > SETUP_ANSWER) over.push(`${n} words: ${JSON.stringify({ ...c, local })}\n${text}`);
    }
    worst[local ? "on" : "off"] = w;
  }
  L.setLocalTime(false);
  return { over, seen, worst };
}
