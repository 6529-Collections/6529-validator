// Every page module parses as a module: a duplicate declaration (two
// branches each adding the same name to one file), or any other syntax
// error, stops the whole page from loading, and here it fails one test
// that names the file, rather than every test that happens to import it.
// Each file is checked on its own, as a module, without running it
// (node --check, module syntax, its source on stdin).
//
//   node --test crates/node-ui/tools/modules312.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const DIR = new URL("../assets/", import.meta.url);
const files = readdirSync(DIR).filter((f) => f.endsWith(".js")).sort();

test("every page module in assets parses as a module: no duplicate declaration, no syntax error", () => {
  assert.ok(files.length > 20, "the page's modules are there");
  const bad = [];
  for (const f of files) {
    const r = spawnSync(process.execPath, ["--input-type=module", "--check"], { input: readFileSync(new URL(f, DIR)), encoding: "utf8" });
    if (r.status !== 0) {
      const why = String(r.stderr || "").split("\n").find((l) => /Error/.test(l)) || `exit ${r.status}`;
      const at = /\[stdin\]:(\d+)/.exec(String(r.stderr || ""));
      bad.push(`${f}${at ? `:${at[1]}` : ""}: ${why.trim()}`);
    }
  }
  assert.deepEqual(bad, [], `modules that don't parse:\n${bad.join("\n")}`);
});
