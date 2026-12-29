// 6529.io's look: one button system and one top bar (README, "Look").
// The wallet's button is the same primary button on every page, stopping
// keys included (black on the first authorization, red on "Stop
// every key"); rose is only for an action that ends something; the
// controls take 6529.io's tokens; every screen has the same bar.
//
//   node --test crates/node-ui/tools/style.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDom, textOf, all } from "./dom.mjs";
import { ACCOUNT, PUB, KEY_ID, rec, grant, status, state, actions } from "./fixtures.mjs";

const { store } = installDom();
const V = await import("../assets/views.js");
const P = await import("../assets/pages.js");
const U = await import("../assets/setup.js");
const G = await import("../assets/grant.js");

const ASSETS = join(dirname(fileURLToPath(import.meta.url)), "..", "assets");
const CSS = readFileSync(join(ASSETS, "app.css"), "utf8");
const APP = readFileSync(join(ASSETS, "app.js"), "utf8");
const SCRIPTS = readdirSync(ASSETS).filter((f) => f.endsWith(".js")).map((f) => [f, readFileSync(join(ASSETS, f), "utf8")]);
const D1 = V.MAINNET_FIRST_DAY;
const T = D1 + 5;
// The last rule for a selector, and one custom property in a block.
const lastRule = (sel) => { const re = new RegExp(`(^|\\n)${sel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} \\{([^}]*)\\}`, "g"); let m, out = null; while ((m = re.exec(CSS))) out = m[2]; return out; };
const block = (sel) => lastRule(sel) || "";
const prop = (body, name) => (body.match(new RegExp(`${name}:\\s*([^;]+);`)) || [])[1];

// The wallet step, ready to sign, for any plan (round5.test.mjs's review()).
function review(plan) {
  store.clear();
  const st = status({ today: T, grantedFor: plan ? ACCOUNT : undefined, cycles: [rec(T, "OPEN")] });
  const S = state(st, plan ? { grants: [grant({ from: D1, state: "EFFECTIVE" })] } : { setup: undefined });
  S.session.mode = "node";
  S.grantPlan = plan;
  const keys = plan && plan.variant === "revoke" ? [] : [{ pubkey: PUB, share: "1" }];
  S.gf = { phase: "review", wallet: { info: { name: "MetaMask", uuid: "mm" }, provider: { request: async () => [] } }, account: ACCOUNT,
    acct: { address: ACCOUNT, wallets: [ACCOUNT], tdh: 100, tdh_source: "own", tdh_state: "COUNTED", latest_grant: null }, verdict: "ok",
    draft: { typed: { message: { keys, authVersion: plan ? "2" : "1", refBlockNumber: "26315346" } }, text: "{}", digest: "0x" + "11".repeat(32), problems: [] }, others: 0, reply: null };
  return S;
}
const signButton = (v) => all(v.main, "button").find((b) => /to sign/.test(textOf(b)));

test("the wallet's button is the primary button on every page, stopping every key included", () => {
  const pages = [
    ["first authorization", null],
    ["add a computer", { variant: "add", account: ACCOUNT, keys: [[KEY_ID, 1]], keep_current: true }],
    ["stop every key", { variant: "revoke", account: ACCOUNT, keys: [] }],
    ["stop a lost computer's key", { variant: "drop", account: ACCOUNT, keys: [[KEY_ID, 1]] }],
  ];
  for (const [name, plan] of pages) {
    const S = review(plan);
    const v = plan ? G.grantPage(S, actions()) : U.authorize(S, actions());
    const b = signButton(v);
    assert.ok(b, `${name}: a wallet button`);
    assert.ok(b.classList.contains("btn") && b.classList.contains("btn-primary"), `${name}: ${b.className}`);
    assert.ok(!b.classList.contains("btn-danger"), name);
  }
});

test("Stop your keys: the way to the wallet is primary; Keys' Stop is the destructive one", () => {
  store.clear();
  const S = state(status({ today: T, grantedFor: ACCOUNT, cycles: [rec(T, "OPEN")] }), { grants: [grant({ from: D1, state: "EFFECTIVE" })] });
  const go = all(P.keys(S, actions(), "stop").main, "button").find((b) => /Continue to your wallet/.test(textOf(b)));
  assert.ok(go && go.classList.contains("btn-primary") && !go.classList.contains("btn-danger"), go && go.className);
  const stop = all(P.keys(S, actions(), "").main, "a").find((a) => textOf(a) === "Stop");
  assert.ok(stop.classList.contains("btn-danger"));
});

test("rose buttons only end something, and no wallet button is ever rose or secondary", () => {
  const danger = [];
  let wallets = 0;
  for (const [f, src] of SCRIPTS) {
    // each wallet button: its call from "btn(" to the icon
    for (const m of src.matchAll(/icon: "wallet"/g)) {
      const call = src.slice(src.lastIndexOf("btn(", m.index), m.index);
      assert.ok(call.length < 200, `${f}: a wallet icon outside a btn() call`);
      assert.doesNotMatch(call, /btn-(danger|ghost|quiet)/, `${f}: ${call}`);
      wallets++;
    }
    for (const m of src.matchAll(/btn\((?:tr\(?)?("[^"]*"|`[^`]*`)\)?, \{[^{}]*?cls: "[^"]*btn-danger/g)) danger.push(m[1]);
    assert.doesNotMatch(src, /\? "btn-danger"/, `${f}: a button rose on some pages only`);
  }
  assert.ok(wallets >= 9, `${wallets} wallet buttons`);
  // Stop, and leaving the other computers out of an authorization, which
  // ends their signing (language round 4: a warning button, never a quiet
  // link); and the confirm step that retires a key for good (rc.26).
  assert.deepEqual([...new Set(danger)].sort(), ['"Stop"', "`Remove ${them}`", "`Retire key ${code}`"].sort());
});

test("the controls are 6529.io's: Button, CommonInput, CommonSwitch, rounded-xl cards", () => {
  const root = CSS.slice(CSS.indexOf(":root {"), CSS.indexOf("}", CSS.indexOf(":root {")));
  assert.equal(prop(root, "--cta"), "#ececee", "primary: iron-200");
  assert.equal(prop(root, "--cta-ink"), "#131316", "primary text: iron-950");
  assert.equal(prop(root, "--cta-hover"), "#cecfd4", "primary hover: iron-300");
  assert.equal(prop(root, "--btn2-bg"), "rgba(255, 255, 255, 0.07)", "secondary: white 7%");
  assert.equal(prop(root, "--danger-edge"), "rgba(249, 112, 102, 0.20)", "destructiveOutline: red 20%");
  assert.equal(prop(root, "--action"), "#3f69fc", "switch on: primary-500");
  assert.match(root, /--r-lens: 12px; --r-xl: 12px; --r-lg: 8px; --r-md: 6px;/);
  const btn = block(".btn");
  assert.equal(prop(btn, "border-radius"), "var(--r-lg)");
  assert.equal(prop(btn, "height"), "44px");
  assert.equal(prop(btn, "font-size"), "14px");
  assert.equal(prop(btn, "font-weight"), "600");
  assert.match(block(".btn-primary"), /background: var\(--cta\)/);
  assert.match(block(".btn-ghost"), /background: var\(--btn2-bg\)/);
  assert.match(block(".btn-danger"), /background: var\(--danger-bg\); border-color: var\(--danger-edge\); color: var\(--fails\)/);
  assert.equal(prop(block(".input"), "height"), "44px");
  assert.equal(prop(block(".input"), "border-radius"), "var(--r-lg)");
  assert.equal(prop(block(".sw"), "width"), "44px");
  assert.match(block(".sw.on"), /var\(--action\)/);
  assert.equal(prop(block(".card"), "border-radius"), "var(--r-lens)");
  // the light theme names every token the controls use
  const light = CSS.slice(CSS.indexOf(':root[data-theme="light"] {'), CSS.indexOf("}", CSS.indexOf(':root[data-theme="light"] {')));
  for (const t of ["--cta", "--cta-ink", "--cta-hover", "--cta-active", "--btn2-bg", "--btn2-edge", "--btn2-ink", "--danger-bg", "--danger-edge", "--field", "--field-edge", "--action"]) assert.ok(prop(light, t), t);
});

test("one top bar: built once, its right end always the time, the state, this machine, ≡", () => {
  assert.equal(APP.match(/function topbar\(/g).length, 1);
  assert.equal((APP.match(/h\("header/g) || []).length, 1, "no page builds a header");
  // the machine chip links to This computer, with the state's dot (B59)
  assert.match(APP, /h\("div\.topend", clock, pill, machinePill\(O, "", st \? status : null\), picker, h\("div\.menuwrap", menuBtn, panel\)\)/);
  // its name the tooltip and the accessible name, also where it shows as its glyph alone
  assert.match(APP, /href: "\/this", "data-nav": "", title: O\.device, "aria-label": `\$\{O\.device\}: status`/);
  // 0.31.7: the account switch right after the mark, where there are two or
  // more accounts (family.js)
  assert.match(APP, /h\("div\.wrap", brand\(\), sw, h\("div\.topmid", mid\)/);
  for (const [f, src] of SCRIPTS) if (f !== "app.js") assert.doesNotMatch(src, /h\("header/, f);
});

// B71, on the Keys page: "the introduction is oversized while the
// information you actually manage is too small and crowded". One scale, as
// tokens, for every page.
const lum = (hex) => { const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
const contrast = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

test("one type scale: a 40 px heading, a 17 px lede, 14 px metadata, 12 px labels", () => {
  const root = CSS.slice(CSS.indexOf(":root {"), CSS.indexOf("}", CSS.indexOf(":root {")));
  // 2 Dec: a two-line headline at 1.2, body lines on 22 px
  const want = { "--fs-h1": "40px", "--lh-h1": "48px", "--fs-h2": "24px", "--lh-h2": "30px", "--fs-lede": "17px", "--lh-lede": "26px", "--w-lede": "660px", "--fs-meta": "14px", "--lh-meta": "22px",
    "--fs-label": "12px", "--sp-top": "40px", "--sp-intro": "32px", "--gap-col": "24px", "--pad-card": "24px" };
  for (const [k, v] of Object.entries(want)) assert.equal(prop(root, k), v, k);
  const head = block(".display, .display-xl, .h1");
  assert.equal(prop(head, "font-size"), "var(--fs-h1)");
  assert.equal(prop(head, "line-height"), "var(--lh-h1)");
  assert.equal(prop(head, "font-weight"), "600");
  // no page sets its own heading or lede size
  assert.doesNotMatch(CSS, /(^|\n)\s*[^{}\n]*\.(display|display-xl|h1|lede|lede-s)\b[^{}\n]*\{[^}]*font-size:\s*\d/, "a heading or lede sized outside the tokens");
  assert.equal(prop(block(".lede, .lede-s"), "font-size"), "var(--fs-lede)");
  assert.equal(prop(block(".lede, .lede-s"), "max-width"), "var(--w-lede)");
  const label = block(".label");
  assert.equal(prop(label, "font-size"), "var(--fs-label)");
  assert.equal(prop(label, "font-weight"), "500");
  assert.equal(prop(label, "letter-spacing"), "var(--ls-label)");
  for (const c of [".small", ".cap"]) assert.equal(prop(block(c), "font-size"), "var(--fs-meta)", c);
  assert.equal(prop(block("main"), "padding"), "var(--sp-top) 0 96px");
  assert.match(block(".pagehead"), /margin-bottom: var\(--sp-intro\)/);
  assert.equal(prop(block(".card"), "padding"), "var(--pad-card)");
  // 13 px is left only in the top bar (0.31.7: its account list too) and the wallet's own window
  for (const line of CSS.split("\n").filter((l) => /font-size: 13px/.test(l))) assert.match(line, /^\s*\.(clock|machine|stepper|status|wwin|acctmenu)\b/, line);
});

test("labels: small caps only over a page or a group; inside a card, a title in sentence case", () => {
  const inCard = block(".card .label, .facts .label, .shows .label, .record > .label, .realstrip .label, .seatcard .label");
  assert.equal(prop(inCard, "text-transform"), "none");
  assert.equal(prop(inCard, "letter-spacing"), "0");
  assert.doesNotMatch(block(".table th"), /uppercase/);
  assert.doesNotMatch(lastRule(".tag") || "", /uppercase/);
});

test("the muted grey is brighter than iron-400 and keeps AA on every surface", () => {
  const root = CSS.slice(CSS.indexOf(":root {"), CSS.indexOf("}", CSS.indexOf(":root {")));
  const ink3 = prop(root, "--ink-3");
  assert.ok(lum(ink3) > lum("#93939f"), `${ink3} brighter than iron-400`);
  for (const bg of ["--surface", "--panel", "--raised"]) assert.ok(contrast(ink3, prop(root, bg)) >= 4.5, bg);
  const light = CSS.slice(CSS.indexOf(':root[data-theme="light"] {'), CSS.indexOf("}", CSS.indexOf(':root[data-theme="light"] {')));
  for (const bg of ["--surface", "--panel", "--raised"]) assert.ok(contrast(prop(light, "--ink-3"), prop(light, bg)) >= 4.5, `light ${bg}`);
});

test("a key shows one way everywhere: 14 px mono, its chip, the 8 characters", () => {
  assert.doesNotMatch(CSS, /\.keycode\.big/);
  assert.equal(prop(block(".keycode"), "font-size"), "var(--fs-key)");
  for (const [f, src] of SCRIPTS) assert.doesNotMatch(src, /\bkeycode\([^()]*(\([^()]*\))?[^()]*,/, `${f}: keycode() takes only the key`);
  for (const [f, src] of SCRIPTS) assert.doesNotMatch(src, /h\("b\.mono", keyCode\(/, `${f}: a key code in bold mono instead of keycode()`);
});
