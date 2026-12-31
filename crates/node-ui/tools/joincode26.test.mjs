// The join code `validator keygen --account` prints goes into the page's
// Keys › Add a computer, on a computer that already signs for the account.
// joincode26.txt is keygen's output word for word (keygen.rs's test
// the_join_code_is_the_one_the_page_takes checks it): the words before the
// code, then the code, one line of JSON. The page must take that line as it
// is, and the whole of it pasted too, and the labels keygen names must be
// the page's own.
//
//   node --test crates/node-ui/tools/joincode26.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseKeyCode } from "../assets/grant.js";

const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const PRINTED = read("./joincode26.txt");
const LINES = PRINTED.trimEnd().split("\n");
const LINE = LINES[LINES.length - 1];
const CODE = JSON.parse(LINE);

test("keygen prints the code alone on its last line, with KeyCode's three fields", () => {
  assert.equal(LINES.length, 3, PRINTED);
  assert.deepEqual(Object.keys(CODE), ["pubkey", "pop", "account"]);
  assert.match(CODE.pubkey, /^0x[0-9a-f]{96}$/);
  assert.match(CODE.pop, /^0x[0-9a-f]{192}$/);
  assert.match(CODE.account, /^0x[0-9a-fA-F]{40}$/);
});

test("the Keys page takes that line as it is, and keeps it byte for byte", () => {
  const r = parseKeyCode(LINE, CODE.account, []);
  assert.equal(r.err, undefined, r.err);
  assert.equal(r.pubkey, CODE.pubkey);
  assert.equal(r.code, LINE);
  // Without an account to match, as well.
  assert.equal(parseKeyCode(LINE, null, []).code, LINE);
});

test("all of keygen's lines pasted, words and code, read as the code", () => {
  const r = parseKeyCode(PRINTED, CODE.account, []);
  assert.equal(r.err, undefined, r.err);
  assert.equal(r.code, LINE);
});

test("the page still says when the code is for another identity, or listed already", () => {
  const other = "0x" + "22".repeat(20);
  assert.match(parseKeyCode(LINE, other, []).err, /This join code is for 0x1111…1111\./);
  assert.match(parseKeyCode(LINE, CODE.account, [CODE.pubkey]).err, /already listed/);
});

test("the place keygen names is the page's: Keys, Add a computer, the Join code box", () => {
  const lead = LINES.slice(0, -1).join(" ");
  assert.match(lead, /On a computer that already signs for this account, paste it in Keys › Add a computer/);
  assert.match(lead, /`validator grant draft --account 0x[0-9a-fA-F]{40} --key YOUR_KEY_ID --key-code FILE`/);
  assert.match(read("../assets/nav.js"), /\{ route: "\/keys", key: "keys", label: "Keys" \}/);
  assert.match(read("../assets/pages.js"), /btn\(tr\("Add a computer"\), \{ href: "\/keys\/add"/);
  assert.match(read("../assets/grant.js"), /h\("span", tr\("Join code"\)\), ta\)/);
});
