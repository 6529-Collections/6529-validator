// The IDs of the objects a transaction creates (P28 2.4, P40 3.5), worked
// out from its transaction ID as chain-tx's ids.rs does, so a page can link
// an escrow or a sponsorship straight from the transaction that set it up:
//   ObjectId = keccak256(TAG("6529.ObjectId.v1") || bytes32 txId
//                        || uint32 subIndex as a word || uint16 kind as a word)
// TAG(name) is keccak256 of the name's ASCII bytes; each word is 32 bytes,
// big-endian, zero-extended. No packing, no lengths.

import { keccak256 } from "./chain.js";

const bytesOf = (hex) => {
  const out = [];
  for (let i = 2; i < hex.length; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16));
  return out;
};
const wordOf = (n) => {
  const out = new Array(32).fill(0);
  let v = BigInt(n);
  for (let i = 31; i >= 0 && v > 0n; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
};
const TAG = bytesOf("0x" + keccak256([..."6529.ObjectId.v1"].map((c) => c.charCodeAt(0))));

// Object kinds (chain-tx ids.rs `kind`).
export const KIND_ESCROW = 0x0b01;
export const KIND_ALLOWANCE = 0x0a01;

// ObjectId(txId, subIndex, kind), or null for a txId that isn't 0x and 64
// hex digits.
export function objectId(txId, subIndex, kind) {
  const t = String(txId == null ? "" : txId).toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(t)) return null;
  return "0x" + keccak256([...TAG, ...bytesOf(t), ...wordOf(subIndex), ...wordOf(kind)]);
}
// An ESCROW_CREATE's escrow: ObjectId(txId, 0, 0x0B01).
export const escrowIdOf = (txId) => objectId(txId, 0, KIND_ESCROW);
// A FEE_SPONSOR_SET's allowance: ObjectId(txId, 0, 0x0A01).
export const allowanceIdOf = (txId) => objectId(txId, 0, KIND_ALLOWANCE);

// Currency IDs use DerivedId with a zero parent. A later currency switch
// cannot change the units of a special that already opened.
const currencyTag = bytesOf("0x" + keccak256([..."6529.DerivedId.v1"].map((c) => c.charCodeAt(0))));
const currencyId = (index) => "0x" + keccak256([...currencyTag, ...wordOf(0), ...wordOf(index), ...wordOf(0x0902)]);
const currencies = new Map([[currencyId(0), "$6529"], [currencyId(1), "$fake6529"]]);
export function currencyOfId(id) {
  return typeof id === "string" ? currencies.get(id.toLowerCase()) : undefined;
}
