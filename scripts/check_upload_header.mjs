// Verify the test-only transaction independently of the Rust reader.
// --new creates a different fixture in a separate directory. It never exports
// a private key, contacts a service or signs an arbitrary input.
import assert from "node:assert/strict";
import {
  constants, createHash, createPublicKey, generateKeyPairSync, sign, verify,
} from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const defaultRoot = fileURLToPath(new URL("../crates/compare/tests/fixtures/", import.meta.url));
const args = process.argv.slice(2);
const make = args.length === 2 && args[0] === "--new";
assert(make || args.length === 0, "Use no options or --new DIRECTORY");
const root = make ? args[1] : defaultRoot;
const wallet = readFileSync(join(root, "wallet-20261014.csv"));
const header = join(root, "arweave", "synthetic-tx-wallet-20261014.json");

const b64 = bytes => bytes.toString("base64url");
const bytes = text => Buffer.from(text, "base64url");
function hash(name, ...parts) {
  const digest = createHash(name);
  for (const part of parts) digest.update(part);
  return digest.digest();
}
const h = (...parts) => hash("sha256", ...parts);
const deep = value => {
  if (Array.isArray(value)) {
    let state = hash("sha384", "list" + value.length);
    for (const item of value) state = hash("sha384", state, deep(item));
    return state;
  }
  return hash("sha384", hash("sha384", "blob" + value.length), hash("sha384", value));
};

// This particular file has two chunks. Neither needs rebalancing.
assert.equal(wallet.length, 397912);
assert.equal(h(wallet).toString("hex"), "ce0f40bd083ae7b648b72d5f4f3bcc8a47d94f696fa3095043306b26c1327a01");
const split = 256 * 1024;
function note(offset) {
  const encoded = Buffer.alloc(32);
  encoded.writeUInt32BE(offset, 28);
  return encoded;
}
const leaf = (start, end) => h(h(h(wallet.subarray(start, end))), h(note(end)));
const dataRoot = h(h(leaf(0, split)), h(leaf(split, wallet.length)), h(note(split)));
const tags = [[Buffer.from("Content-Type"), Buffer.from("text/csv")]];
const anchor = hash("sha384", "6529 Validator offline comparison example");
const options = { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
function fields(owner) {
  return {
    format: 2, last_tx: b64(anchor), owner,
    tags: tags.map(([name, value]) => ({ name: b64(name), value: b64(value) })),
    target: "", quantity: "0", data: "", data_size: String(wallet.length), data_tree: [],
    data_root: b64(dataRoot), reward: "12345",
  };
}
function payload(owner) {
  const f = fields(owner);
  return deep([
    Buffer.from(String(f.format)), bytes(owner), bytes(f.target), Buffer.from(f.quantity),
    Buffer.from(f.reward), anchor, tags, Buffer.from(f.data_size), dataRoot,
  ]);
}
function generate() {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const owner = publicKey.export({ format: "jwk" }).n;
  const sig = sign("sha256", payload(owner), { key: privateKey, ...options });
  return { ...fields(owner), id: b64(h(sig)), signature: b64(sig) };
}

const fixture = make ? generate() : JSON.parse(readFileSync(header, "utf8"));
const signature = bytes(fixture.signature);
assert.equal(signature.length, 256);
assert.equal(bytes(fixture.owner).length, 256);
assert.deepEqual(fixture, { ...fields(fixture.owner), id: b64(h(signature)), signature: b64(signature) });
const key = createPublicKey({ key: { kty: "RSA", n: fixture.owner, e: "AQAB" }, format: "jwk" });
assert(verify("sha256", payload(fixture.owner), { key, ...options }, signature));
if (make) writeFileSync(header, JSON.stringify(fixture, null, 2) + "\n", { flag: "wx" });
console.log("Verified the offline wallet fixture, both chunks and the synthetic header.");
