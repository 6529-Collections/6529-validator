// The made-up accounts in tools/netawards.json, derived from public labels
// as the fake node's are (src/fake/chain.rs `label`): each address is "0x"
// and the last 20 bytes of keccak256("fake 6529 chain: " + its label).
//
//   this computer's account (the file's `account`)  "netawards account me"
//   the account holding the most keys (six)          "netawards account big"
//   every other account, N from 1 in roster order    "netawards account N"
//
// Roster order is the order of Fri 11 Dec's roster (the file's settled day,
// `day[20798].keys`) by key_id, ascending, as the roster lists its keys;
// an account's place is its first key's. Key IDs (64 hex) and block roots
// are left as they are.
//
//   node crates/node-ui/tools/netawards-gen.mjs           rewrite netawards.json
//   node crates/node-ui/tools/netawards-gen.mjs --check   exit 1 unless it already is
//
// netawards18.test.mjs checks the file against this rule on every run.

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { keccak256 } from "../assets/chain.js";

export const FILE = new URL("./netawards.json", import.meta.url);
export const SETTLED = "20798";
export const labelText = (name) => `fake 6529 chain: netawards account ${name}`;
// "0x" and the last 20 bytes of the label's keccak256
export const addressOf = (name) => "0x" + keccak256([...Buffer.from(labelText(name), "utf8")]).slice(-40);

// Every account's label, by the rule above, from the file's own structure.
export function labelsOf(F) {
  const keys = F.day[SETTLED].keys.filter((k) => k.key_id != null).slice().sort((a, b) => (a.key_id < b.key_id ? -1 : a.key_id > b.key_id ? 1 : 0));
  const me = F.account.toLowerCase();
  const count = new Map();
  for (const k of keys) count.set(k.account.toLowerCase(), (count.get(k.account.toLowerCase()) || 0) + 1);
  const most = Math.max(...[...count].filter(([a]) => a !== me).map(([, n]) => n));
  const big = [...count].filter(([a, n]) => a !== me && n === most);
  if (big.length !== 1) throw new Error(`"big" must be one account, the one with the most keys; found ${big.length}`);
  const out = new Map([[me, "me"], [big[0][0], "big"]]);
  let n = 0;
  for (const k of keys) { const a = k.account.toLowerCase(); if (!out.has(a)) out.set(a, String(++n)); }
  return out;
}

// The file with every account replaced by its label's address; throws on a
// 40-hex value the rule doesn't cover.
export function rename(F) {
  const labels = labelsOf(F);
  const text = JSON.stringify(F);
  const seen = new Set();
  const out = text.replace(/"0x([0-9a-fA-F]{40})"/g, (m, hex) => {
    const a = "0x" + hex.toLowerCase();
    if (!labels.has(a)) throw new Error(`an address no account of the roster has: ${a}`);
    seen.add(a);
    return `"${addressOf(labels.get(a))}"`;
  });
  return { text: out, labels, seen };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const text = readFileSync(FILE, "utf8");
  const { text: next, labels } = rename(JSON.parse(text));
  if (process.argv.includes("--check")) {
    if (next !== text) { console.error("netawards.json's accounts aren't the labels' addresses: run netawards-gen.mjs"); process.exit(1); }
    console.log(`netawards.json: ${labels.size} accounts, each its label's address`);
  } else {
    writeFileSync(FILE, next);
    console.log(`netawards.json: ${labels.size} accounts written from their labels`);
  }
}
