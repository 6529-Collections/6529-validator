// These tests use only the page's files and the made-up validator.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { installDom, textOf, all } from "./dom.mjs";
import { state, status, actions, ACCOUNT } from "./fixtures.mjs";
import { languages } from "../assets/language-list.js";
import { languagePicker, languageWarning, language, chooseLanguage, useLanguage, tr, parts } from "../assets/language.js";

installDom();
const { h, s, phoneTabs, plural, dayDate, monthName, fmt } = await import("../assets/lib.js");
const { TABS } = await import("../assets/nav.js");
const { topic } = await import("../assets/explain.js");
const { accountPage } = await import("../assets/account.js");
const { VOTE_AWARDS } = await import("../assets/awards.js");
const { grantCommands } = await import("../assets/grant.js");
const { welcome, copyDoes } = await import("../assets/setup.js");
const { KEY_FAQ, keysHow } = await import("../assets/pages.js");
const { meterWords } = await import("../assets/shield.js");
const { parseAmount } = await import("../assets/chain.js");
const { hasNoExpiry, expiryWords } = await import("../assets/identity.js");
const read = (path) => readFileSync(new URL(".." + path, import.meta.url), "utf8");
const catalog = (path) => JSON.parse(read(path));
const english = catalog("/assets/languages/en-US.json");
const slots = (line) => (line.match(/\{\d+\}/g) || []).sort().join("");

test("the device's language on first use and after a reset, or the language the holder chose", () => {
  assert.equal(chooseLanguage(null, []), "en-US");
  assert.equal(chooseLanguage(null, ["unknown", "eu"]), "eu-ES");
  assert.equal(chooseLanguage("auto", ["zh-TW"]), "zh-Hant");
  assert.equal(chooseLanguage("auto", ["zh-Hans-CN"]), "zh-Hans");
  assert.equal(chooseLanguage("auto", ["en-gb"]), "en-GB");
  assert.equal(chooseLanguage("en-US", ["ar"]), "en-US");
  assert.equal(chooseLanguage("../not-a-language", ["ar-EG"]), "ar");
  assert.equal(chooseLanguage("de-DE", ["fr-FR"]), "de-DE");
});

test("one complete dictionary and flag per choice, with the same placeholders in every translation", () => {
  const flags = read("/assets/language-flags.svg");
  const assets = read("/src/assets.rs");
  assert.equal(Object.keys(languages).length, 76);
  assert.equal(new Set(english.words).size, english.words.length);
  assert.equal(createHash("sha256").update(JSON.stringify(english.words)).digest("hex"), english.revision);
  const expected = english.words.map(slots);
  for (const [tag, labels] of Object.entries(languages)) {
    const file = "languages/" + tag + ".json";
    assert.ok(assets.includes('"' + file + '" => "application/json"'), file);
    assert.equal(flags.split('<symbol id="' + tag + '"').length, 2, tag);
    const target = catalog("/assets/" + file);
    assert.equal(target.locale, tag);
    assert.equal(target.revision, english.revision);
    assert.equal(target.words.length, english.words.length);
    assert.equal(labels.dir, /^(?:ar|ur|he|fa)\b/.test(tag) ? "rtl" : "ltr");
    assert.ok(labels.name && labels.automatic && labels.label && labels.title && labels.warning && labels.english);
    target.words.forEach((word, i) => {
      assert.ok(typeof word === "string" && word.trim(), tag + " #" + i);
      assert.equal(slots(word), expected[i], tag + " #" + i);
      assert.doesNotMatch(word, /[\u0000-\u001F\u202A-\u202E\u2066-\u2069\uFFFD]|https?:\/\//i);
    });
  }
});

test("every language shows the key's duties, signing rules and warnings in the guide and setup", async () => {
  const answer = (title) => KEY_FAQ.find(([heading]) => heading === title)[1][0];
  const risk = answer("If someone gets your key");
  const rows = [answer("What the key is"), answer("How much it matters"),
    answer("Why it lives on your computer"), answer("How you authorize it"), risk[1], risk[4],
    answer("If someone gets a wallet in your identity")];
  const location = (line) => {
    const at = english.words.indexOf(line.replace("6529.io", "{0}"));
    assert.notEqual(at, -1, line);
    return at;
  };
  const guide = rows.map(location);
  const copy = location("Running the same key on two computers can make it sign two different results for one day. This can happen if you copy the validator's folder to another computer or someone who can use {0} copies the key.");
  const onMac = location("If you restore from Time Machine, keep the validator on the old computer off.");
  const onWindows = location("If you restore from File History or OneDrive, keep the validator on the old computer off.");
  const name = "Machine {1} #27";
  try {
    for (const tag of Object.keys(languages)) {
      await useLanguage(tag, [], catalog);
      assert.equal(language().locale, tag);
      const { words } = catalog("/assets/languages/" + tag + ".json");
      const visible = textOf(keysHow(state(status())).main);
      for (const at of guide) assert.ok(visible.includes(words[at].replace("{0}", "6529.io")), tag + " #" + at);
      for (const [os, at] of [["win", onWindows], ["mac", onMac]]) {
        assert.equal(copyDoes({ os, this: name })[0], words[copy].replace("{0}", name) + " " + words[at], tag);
      }
    }
  } finally {
    await useLanguage("en-US", [], catalog);
  }
});

test("Balance and Help explain voting, the daily budget and the TDH deadline in every language", async () => {
  const { chain, awards, days, transfers } = catalog("/tools/fakechain.json").stories.awardslinear;
  const S = { ...state(status()), chain: { ...chain, rule_version: 20 }, awards, awardsDays: days, transfers };
  const normalized = (line) => line.replace(/\s+/g, " ").trim();
  const daily = "The network’s daily award budget";
  const signature = "To earn either share, a key must sign a TDH result for that day. The chain must record the signature before it applies the next day’s result.";
  const next = "Each day's award starts vesting at 00:04 UTC the next morning.";
  try {
    for (const tag of Object.keys(languages)) {
      await useLanguage(tag, [], catalog);
      assert.equal(language().locale, tag);
      const fromFile = (line) => {
        assert.ok(english.words.includes(line), line);
        const word = tr(line);
        if (!tag.startsWith("en-")) assert.notEqual(word, line, tag + " " + line);
        return normalized(word);
      };
      const page = accountPage(S, null).main;
      const help = textOf(topic(S, actions(), "awards").main);
      assert.ok(textOf(page).includes(fromFile(VOTE_AWARDS)), tag);
      assert.ok(help.includes(fromFile(VOTE_AWARDS)), tag);
      assert.ok(help.includes(fromFile(daily)), tag);
      assert.ok(help.includes(fromFile(signature)), tag);
      assert.ok(help.includes(fromFile("Your daily award is the sum of both shares. Missed votes and empty slots leave part of the budget unpaid.")), tag);
      assert.ok(textOf(all(page, ".dayhead")[0]).includes(fromFile(next)), tag);
      const split = textOf(all(page, ".award-budget")[0]);
      assert.ok(split.includes(fromFile(daily)), tag);
      assert.equal(split.match(/50%/g)?.length, 2, tag);
      const amounts = textOf(all(page, ".award-detail")[0]);
      assert.ok(amounts.includes(normalized(tr("For votes")) + " 13,608.07"), tag);
      assert.ok(amounts.includes(normalized(tr("For blocks")) + " 0.00"), tag);
      assert.ok(amounts.includes(normalized(tr("Total")) + " 13,608.07"), tag);
      const estimate = all(page, ".tl-today")[0];
      const prefix = tag.startsWith("en-") ? "About" : "≈";
      assert.ok(textOf(estimate).includes(prefix + " 8,200"), tag);
      assert.equal(all(estimate, "bdi")[0].getAttribute("dir"), "ltr", tag);
      assert.ok(textOf(all(page, ".tl-settle")[0]).includes(fromFile("Earliest settlement {0}").replace("{0}", "").trim()), tag);
      for (const item of ["Fees paid", "Earned", "Released"]) assert.ok(textOf(all(page, ".acshort")[0]).includes(normalized(tr(item))), tag);
    }
  } finally {
    await useLanguage("en-US", [], catalog);
  }
});

test("counts and day names follow the language while the validator's day stays in UTC", async () => {
  try {
    const n = Date.UTC(2026, 0, 1) / 86400000;
    const unchanged = fmt(12345);
    for (const locale of ["de-DE", "ja-JP", "ar"]) {
      await useLanguage(locale, [], catalog);
      const count = new Intl.NumberFormat(locale).format(12345);
      assert.equal(plural(12345, "validator"), count + " " + tr("validators"));
      assert.equal(fmt(12345), unchanged);
      const date = new Date(Date.UTC(2026, 0, 1));
      const options = { timeZone: "UTC", calendar: "gregory", year: "numeric" };
      assert.equal(dayDate(n, true), new Intl.DateTimeFormat(locale,
        { ...options, month: "short", day: "numeric", weekday: "short" }).format(date));
      assert.equal(monthName(n), new Intl.DateTimeFormat(locale, { ...options, month: "long" }).format(date));
    }
  } finally {
    await useLanguage("en-US", [], catalog);
  }
});

test("every language preserves commands, filenames and the local address in instructions", async () => {
  try {
    for (const tag of Object.keys(languages)) {
      await useLanguage(tag, [], catalog);
      assert.equal(language().locale, tag);
      const sign = tr`Each link works once. For a new one, run ${"validator grant sign-page"} again on this computer.`;
      const here = tr("Sign a “6529 Validator” or “6529 Network” request only on a page your own validator opened. Your wallet shows the page's address, and 127.0.0.1 means this computer.");
      const files = tr`${"grant.json"} and ${"sig.txt"} stay in your own folder. Your shell writes and reads them, because the validator's account can't.`;
      const command = h("span.mono", "validator open --print");
      const hint = parts`Run ${command} on the validator for one.`;
      assert.equal(sign.split("validator grant sign-page").length, 2, tag);
      assert.equal(here.split("127.0.0.1").length, 2, tag);
      assert.equal(files.split("grant.json").length, 2, tag);
      assert.equal(files.split("sig.txt").length, 2, tag);
      assert.deepEqual(hint.filter((part) => typeof part !== "string"), [command]);
    }
  } finally {
    await useLanguage("en-US", [], catalog);
  }
});

test("the native picker, flag, warning, language switch and the English fallback", async () => {
  const S = state(status());
  const A = actions();
  const codes = { account: ACCOUNT, codes: ["9f3a2c71"] };
  const commands = grantCommands(S, codes);
  const ids = () => all(topic(S, A, "glossary").main, "dt").map((e) => e.id).sort();
  const englishIds = ids();
  const device = "Help";
  S.status.name = device;
  for (const tag of ["en-US", "en-GB", "de-DE", "ar", "he-IL", "ur-PK", "fa-IR", "eu-ES"]) {
    const requested = [];
    await useLanguage(tag, [], (path) => { requested.push(path); return catalog(path); });
    assert.equal(language().locale, tag);
    assert.deepEqual(requested, tag === "en-US" ? [] : ["/assets/languages/en-US.json", "/assets/languages/" + tag + ".json"]);
    const picker = languagePicker(h, s, () => {});
    assert.equal(all(picker, "option").length, 77);
    assert.equal(all(picker, "use")[0].getAttribute("href"), "/assets/language-flags.svg#" + tag);
    assert.equal(all(picker, "select")[0].getAttribute("aria-label"), languages[tag].label);
    const picked = [];
    const warning = languageWarning(h, (to) => picked.push(to));
    if (tag.startsWith("en-")) assert.equal(warning, null);
    else {
      assert.ok(textOf(warning).length > 40);
      all(warning, "button")[0].click();
      assert.deepEqual(picked, ["en-US"]);
      assert.notEqual(tr("Settings"), "Settings");
    }
    const nav = phoneTabs({ tabs: TABS, here: "chain" });
    assert.equal(textOf(all(nav, "a.on")[0]), tr("Chain"));
    assert.equal(all(nav, "a.on")[0].getAttribute("href"), "/chain");
    assert.ok(welcome(S, A).main);
    assert.equal(S.status.name, device);
    assert.deepEqual(ids(), englishIds);
    assert.deepEqual(grantCommands(S, codes), commands);
    assert.equal(meterWords({ mode: "accounts", signed: [8], other: [], unsigned: [2], level: "STRONG" }).big, "Agreed");
    assert.equal(parseAmount("1.0000000000000000001").problem, "At most 18 decimal places.");
    assert.ok(hasNoExpiry({ expiry: "0" }));
    assert.equal(expiryWords({ expiry: "0" }), tr("No end"));
    assert.equal(hasNoExpiry({ expiry: "1798761600" }), false);
  }
  await useLanguage("fr-FR", [], () => { throw new Error("missing file"); });
  assert.equal(language().locale, "en-US");
  assert.equal(tr("Settings"), "Settings");
});

test("late or mismatched files and broken placeholders never replace a newer choice or change a value", async () => {
  let unblock;
  const delayed = new Promise((resolve) => { unblock = resolve; });
  const old = useLanguage("de-DE", [], async (path) => { await delayed; return catalog(path); });
  await useLanguage("ar", [], catalog);
  unblock();
  assert.equal(await old, false);
  assert.equal(language().locale, "ar");
  await useLanguage("ar", [], (path) => ({ ...catalog(path), revision: path }));
  assert.equal(language().locale, "en-US");
  const pair = ["A {0} B {1}", "Bad {0}", "Only {0}"];
  await useLanguage("de-DE", [], (path) => path.endsWith("en-US.json")
    ? { locale: "en-US", revision: "one", words: pair }
    : { locale: "de-DE", revision: "one", words: ["B {1} A {0}", "X {1}", "X {0}{0}"] });
  const value = "{1}$&";
  assert.equal(tr` A ${value} B ${ACCOUNT} `, " B " + ACCOUNT + " A " + value + " ");
  assert.equal(tr`Bad ${value}`, "Bad " + value);
  assert.equal(tr`Only ${value}`, "Only " + value);
  const values = ["A", "B"];
  assert.equal(tr(values), values);
  const code = h("code", "validator open --print");
  assert.deepEqual(parts`A ${code} B ${ACCOUNT}`, ["B ", ACCOUNT, " A ", code, ""]);
  await useLanguage("en-US", [], catalog);
});
