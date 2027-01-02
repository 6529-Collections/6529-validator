import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { language, tr, useLanguage } from "../assets/language.js";

process.env.TZ = "Europe/Paris";
const L = await import("../assets/lib.js");
const catalog = (path) => JSON.parse(readFileSync(new URL(".." + path, import.meta.url), "utf8"));

test("changing between two local zones updates the same record without reloading", (t) => {
  t.after(() => { process.env.TZ = "Europe/Paris"; L.setLocalTime(false); });
  const at = Date.UTC(2026, 11, 24, 0, 30) / 1000;
  L.setLocalTime(true);
  assert.equal(L.whenHere(at), "Thu 24 Dec, 01:30 your time (00:30 UTC)");
  process.env.TZ = "America/New_York";
  assert.equal(L.whenHere(at), "Wed 23 Dec, 19:30 your time (Thu 00:30 UTC)");
  assert.equal(L.shortTime(at), "19:30");
  assert.equal(L.signingHours(Math.floor(at / L.DAY)), "19:00 to Thu 14:00 your time (00:00 to 19:00 UTC)");
  process.env.TZ = "Asia/Kolkata";
  assert.equal(L.whenHere(at), "Thu 24 Dec, 06:00 your time (00:30 UTC)");
  L.setLocalTime(false);
  assert.equal(L.whenHere(at), "Thu 24 Dec, 00:30 UTC");
});

test("a half-hour clock change gives two local 01:45s their own UTC times", (t) => {
  t.after(() => { process.env.TZ = "Europe/Paris"; L.setLocalTime(false); });
  process.env.TZ = "Australia/Lord_Howe";
  const at = Date.UTC(2027, 3, 3, 14, 45) / 1000;
  L.setLocalTime(true);
  assert.equal(L.spanHere(at, at + 1800), "01:45 to 01:45 your time (14:45 to 15:15 UTC)");
  assert.equal(L.whenFull(at), "Sun 4 Apr, 01:45 your time (Sat 14:45 UTC)");
  assert.equal(L.whenFull(at + 1800), "Sun 4 Apr, 01:45 your time (Sat 15:15 UTC)");
});

test("at local midnight the translated date advances while the network day stays in December", async (t) => {
  t.after(async () => { L.setLocalTime(false); await useLanguage("en-US", [], catalog); });
  const midnight = Date.UTC(2026, 11, 31, 23) / 1000;
  for (const locale of ["fr-FR", "ja-JP", "ar"]) {
    await useLanguage(locale, [], catalog);
    assert.equal(language().locale, locale);
    const date = (timeZone) => new Intl.DateTimeFormat(locale, {
      timeZone, calendar: "gregory", weekday: "short", day: "numeric", month: "short",
    });
    const utc = date("UTC").format(midnight * 1000);
    const local = date("Europe/Paris").format(midnight * 1000);
    assert.notEqual(local, utc);
    L.setLocalTime(true);
    assert.equal(L.localDate(midnight - 1), utc);
    assert.equal(L.localDate(midnight), local);
    assert.equal(L.dayDate(Math.floor(midnight / L.DAY)), utc);
    assert.equal(L.clockText(midnight), tr`${"00:00"} your time (${"23:00"} UTC)`);
    assert.doesNotMatch(L.clockText(midnight), /your time/);
    L.setLocalTime(false);
    assert.equal(L.localDate(midnight), utc);
    assert.equal(L.clockText(midnight), tr`${"23:00"} UTC`);
  }
});
