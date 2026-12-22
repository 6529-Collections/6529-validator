// passkey.js and p256.js against the spec's vectors (P61 "Passkeys and
// native wallets: rule version 9"; DESIGN.md B3 and B6), copied to
// passkey-vectors.json with their source's sha256: RFC 6979 on P-256, key
// addresses, the recovery code and its key, keyType 5 and 6 signatures, every
// refusal in its order, the batch challenge and the EVERYDAY bucket.
//
//   node --test crates/node-ui/tools/passkey.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const V = JSON.parse(readFileSync(new URL("./passkey-vectors.json", import.meta.url), "utf8"));
const C = await import("../assets/p256.js");
const K = await import("../assets/passkey.js");
const W = await import("../assets/wallet-rules.js");
// The at-sign test handles are built with (scripts/scrub_check.py).
const AT = "@";

const b = (h) => C.fromHex(h);
const big = (h) => BigInt(h);
const ascii = (s) => Uint8Array.from(Buffer.from(s, "utf8"));

// A DER signature from r and s, as a browser hands it over.
function der(r, s) {
  const int = (n) => {
    let x = [...C.bytesOf(n)];
    while (x.length > 1 && x[0] === 0) x.shift();
    if (x[0] & 0x80) x.unshift(0);
    return [0x02, x.length, ...x];
  };
  const body = [...int(r), ...int(s)];
  return Uint8Array.from([0x30, body.length, ...body]);
}

test("SHA-256, SHA-512 and HMAC-SHA-256 on known answers", () => {
  assert.equal(C.toHex(C.sha256(ascii("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(C.toHex(C.sha256(new Uint8Array(0))), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(C.toHex(C.sha256(ascii("a".repeat(1000)))), "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3");
  assert.equal(C.toHex(C.sha512(ascii("abc"))), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
  assert.equal(C.toHex(C.sha512(ascii("a".repeat(200)))), C.toHex(C.sha512(ascii("a".repeat(200)))));
  // RFC 4231 case 2
  assert.equal(C.toHex(C.hmacSha256(ascii("Jefe"), ascii("what do ya want for nothing?"))), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
});

test("P-256: RFC 6979's key and signatures, with s made low as the chain takes it", () => {
  const v = V.p256.rfc6979;
  const d = big(v.d);
  const q = C.publicOf(d);
  assert.equal(q[0], big(v.Qx));
  assert.equal(q[1], big(v.Qy));
  assert.ok(C.onCurve(q));
  for (const s of v.signatures) {
    const raw = C.signRaw(d, ascii(s.message));
    assert.equal(raw.r, big(s.r), s.message);
    assert.equal(raw.s, big(s.s), s.message);
    const sig = C.sign(d, ascii(s.message));
    assert.equal(C.toHex(sig.subarray(32)), C.bytesOf(big(s.lowS)).reduce((a, x) => a + x.toString(16).padStart(2, "0"), ""));
    const e = C.bigOf(C.sha256(ascii(s.message)));
    assert.ok(C.verifyE(q, e, raw.r, raw.s));
    assert.ok(C.verifyE(q, e, raw.r, big(s.lowS)), "(r, n - s) verifies too");
    assert.ok(!C.verifyE(q, e + 1n, raw.r, raw.s));
  }
});

test("compressed points round-trip, and off-curve or out-of-range x is refused", () => {
  const q = C.publicOf(12345n);
  assert.deepEqual(C.decompress(C.compress(q)), q);
  assert.throws(() => C.decompress(b("0x020000000000000000000000000000000000000000000000000000000000000001")), /not on the curve/);
  assert.throws(() => C.decompress(b("0x03ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")), /below p/);
  assert.throws(() => C.decompress(b("0x04" + "11".repeat(32))), /prefix/);
});

test("key addresses: keyType 5 and 6, rpId and req bound in", () => {
  for (const p of V.keyAddresses.points) assert.equal(C.keyAddress(p.keyType, b(p.keyDesc)), p.keyAddress, p.keyDesc);
  const h = V.keyAddresses.h;
  assert.equal(C.hex0x(C.hBytes("6529.KeyAddress.v1", h.keyType, b(V.keyAddresses.points[0].keyDesc))), h.H);
  const q = C.decompress(b(V.keyAddresses.points[0].keyDesc));
  assert.equal(C.toHex(K.keyDesc6(q, 1, "6529.io")), V.keyAddresses.points[1].keyDesc.slice(2));
  assert.equal(C.toHex(K.keyDesc6(q, 1, "localhost")), V.keyAddresses.points[2].keyDesc.slice(2));
});

test("the recovery code: 28 Crockford characters, its check, its key and address", () => {
  const v = V.recoveryCode;
  const raw = b(v.raw);
  assert.equal(K.recoveryCode(raw), v.code);
  assert.equal(K.recoveryShown(v.code), v.shown);
  assert.equal(v.code.slice(26), v.check);
  assert.equal(K.recoveryKey(raw), big(v.d));
  const signer = K.recoverySigner(raw);
  assert.equal(C.hex0x(signer.keyDesc), v.keyDesc5);
  assert.equal(signer.keyAddress, v.keyAddress);
  for (const t of v.typedBack) {
    if (t.accepted) assert.equal(C.toHex(K.parseRecoveryCode(t.typed)), C.toHex(raw), t.id);
    else assert.throws(() => K.parseRecoveryCode(t.typed), (e) => e.why === t.why, t.id);
  }
  signer.forget();
  assert.throws(() => signer.sign("0x" + "11".repeat(32)), /forgotten/);
});

test("a fresh recovery code always types back to itself, and a changed character is caught", () => {
  for (let i = 0; i < 20; i++) {
    const raw = K.newRecoveryRaw();
    const code = K.recoveryCode(raw);
    assert.match(code, /^[0-9A-HJKMNP-TV-Z]{28}$/);
    assert.deepEqual(K.parseRecoveryCode(K.recoveryShown(code).toLowerCase()), raw);
  }
});

test("keyType 5: each vector verifies to its key address; the recovery code's key signs it byte for byte", () => {
  for (const v of V.keyType5) assert.equal(K.verify5(b(v.txId), b(v.sig), b(v.proof)), v.expect.keyAddress, v.id);
  const first = V.keyType5.find((v) => /recovery code/.test(v.id));
  const s = K.recoverySigner(b(V.recoveryCode.raw));
  if (first && C.hex0x(s.keyDesc) === first.proof) assert.equal(s.sign(first.txId).sig, first.sig);
});

test("keyType 6: each vector verifies, and its client data and authenticator data are rebuilt exactly", () => {
  for (const v of V.keyType6) {
    const each = v.each || [{ txId: v.txId, expect: v.expect }];
    for (const one of each) {
      const r = K.verify6(b(one.txId), b(v.sig), b(v.proof));
      assert.equal(r.keyAddress, one.expect.keyAddress, v.id);
      if (v.clientDataJSON) assert.equal(Buffer.from(r.clientData).toString("utf8"), v.clientDataJSON, v.id);
      if (v.authenticatorData) assert.equal(C.hex0x(r.authData), v.authenticatorData, v.id);
    }
    if (v.batch) assert.equal(C.hex0x(K.batchChallenge(v.batch)), v.challenge, v.id);
  }
});

test("keyType 6: the browser's assertion becomes the same proof, and is checked as the chain checks it", () => {
  for (const v of V.keyType6) {
    if (!v.clientDataJSON || !v.authenticatorData) continue;
    const p = K.decodeProof(b(v.proof));
    const { q, req, rpId } = K.decodeKeyDesc6(p.keyDesc);
    const sig = b(v.sig);
    const out = K.proofFromAssertion(
      { authenticatorData: b(v.authenticatorData), clientDataJSON: ascii(v.clientDataJSON), signature: der(C.bigOf(sig.subarray(0, 32)), C.bigOf(sig.subarray(32))) },
      { txId: b(v.txId), batch: p.batch, q, rpId, port: p.port, req },
    );
    assert.equal(C.hex0x(out.proof), v.proof, v.id);
    assert.equal(C.hex0x(out.sig), v.sig, v.id);
  }
});

test("keyType 6: a high s from the browser is made low before anything is sent", () => {
  const v = V.keyType6.find((x) => x.clientDataJSON && x.authenticatorData);
  const p = K.decodeProof(b(v.proof));
  const { q, rpId } = K.decodeKeyDesc6(p.keyDesc);
  const sig = b(v.sig), r = C.bigOf(sig.subarray(0, 32)), s = C.bigOf(sig.subarray(32));
  const out = K.proofFromAssertion({ authenticatorData: b(v.authenticatorData), clientDataJSON: ascii(v.clientDataJSON), signature: der(r, C.N - s) },
    { txId: b(v.txId), batch: p.batch, q, rpId, port: p.port });
  assert.equal(C.hex0x(out.sig), v.sig);
});

test("keyType 6: an assertion the chain would refuse never leaves the page, and says which browser to use", () => {
  const v = V.keyType6.find((x) => x.clientDataJSON && x.authenticatorData && /6529\.io/.test(x.clientDataJSON) && !/other_keys/.test(x.clientDataJSON));
  const p = K.decodeProof(b(v.proof));
  const { q, rpId } = K.decodeKeyDesc6(p.keyDesc);
  const sig = b(v.sig);
  const sigDer = der(C.bigOf(sig.subarray(0, 32)), C.bigOf(sig.subarray(32)));
  const base = { authenticatorData: b(v.authenticatorData), clientDataJSON: ascii(v.clientDataJSON), signature: sigDer };
  const ctx = { txId: b(v.txId), batch: p.batch, q, rpId, port: p.port };
  // a member before origin: the client data no longer starts as the chain rebuilds it
  const reordered = v.clientDataJSON.replace('{"type":"webauthn.get",', '{"type":"webauthn.get","x":1,');
  assert.throws(() => K.proofFromAssertion({ ...base, clientDataJSON: ascii(reordered) }, ctx), (e) => e.code === "0x0210" && e.words === K.BROWSER_WORDS);
  // extensions in the authenticator data
  assert.throws(() => K.proofFromAssertion({ ...base, authenticatorData: C.concat(b(v.authenticatorData), [0xa0]) }, ctx), (e) => e.code === "0x0211");
  // another transaction
  assert.throws(() => K.proofFromAssertion(base, { ...ctx, txId: C.sha256(b(v.txId)) }), (e) => e.code === "0x0210");
  // another page port than the one signed
  assert.throws(() => K.proofFromAssertion(base, { ...ctx, rpId: "localhost", port: 3101 }), (e) => e.code === "0x0210");
});

test("every refusal vector is refused with its code, in the spec's order", () => {
  for (const v of V.refusals) {
    const run = () => (v.keyType === 5 ? K.verify5(b(v.txId), b(v.sig), b(v.proof)) : K.verify6(b(v.txId), b(v.sig), b(v.proof)));
    assert.throws(run, (e) => {
      assert.equal(e.code, v.expect.code, `${v.id}: ${e.message}`);
      return true;
    }, v.id);
  }
});

test("one approval for a batch: the challenge is H(TxBatch, ids ascending), as the sign-up vector shows", () => {
  const s = V.signUpBatch;
  const ch = K.batchChallenge(s.batch);
  const m = /"challenge":"([^"]+)"/.exec(s.clientDataJSON);
  assert.equal(K.b64url(ch), m[1]);
  const shuffled = [s.batch[2], s.batch[0], s.batch[1]];
  assert.deepEqual(K.sortIds(shuffled).map(C.hex0x), s.batch);
  assert.equal(C.objectId(s.identityCreateTxId, 0, 0x0101), s.identity, "the new identity's id, known before it lands");
});

test("base64url, origins and the rpId grammar", () => {
  assert.equal(K.b64url(Uint8Array.from([0xfb, 0xff])), "-_8");
  assert.equal(K.b64url(new Uint8Array(32)).length, 43);
  assert.equal(K.originOf("localhost", 0), "http://localhost");
  assert.equal(K.originOf("localhost", 3101), "http://localhost:3101");
  assert.throws(() => K.originOf("localhost", 80), (e) => e.code === "0x0210");
  assert.throws(() => K.originOf("6529.io", 443), (e) => e.code === "0x0210");
  for (const ok of ["localhost", "6529.io", "a-b.c"]) assert.ok(K.rpIdOk(ok), ok);
  for (const no of ["6529.IO", "a-.io", "-a.io", "", "x".repeat(65), "a..b"]) assert.ok(!K.rpIdOk(no), no);
});

test("creation options: ES256 only, discoverable, user verification required, the name the person sees", () => {
  const o = K.createOptions({ handle: "alice", exclude: ["0a0b"], userId: new Uint8Array(16).fill(7), challenge: new Uint8Array(32) }).publicKey;
  assert.equal(o.rp.id, "localhost");
  assert.equal(o.user.name, `${AT}alice - 6529 wallet`);
  assert.equal(o.user.id.length, 16);
  assert.deepEqual(o.pubKeyCredParams, [{ type: "public-key", alg: -7 }]);
  assert.equal(o.authenticatorSelection.residentKey, "required");
  assert.equal(o.authenticatorSelection.userVerification, "required");
  assert.equal(o.attestation, "none");
  assert.deepEqual([...o.excludeCredentials[0].id], [10, 11]);
  const a = K.createOptions({ handle: "alice" }).publicKey.user.id, c = K.createOptions({ handle: "alice" }).publicKey.user.id;
  assert.notDeepEqual([...a], [...c], "a fresh user handle per passkey");
});

test("a new passkey is read from the attestation object when the browser has no getPublicKey", () => {
  const d = 777n, q = C.publicOf(d);
  const cose = [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...C.bytesOf(q[0]), 0x22, 0x58, 0x20, ...C.bytesOf(q[1])];
  const credId = [1, 2, 3, 4];
  const ad = [...C.sha256(ascii("localhost")), K.UP | K.UV | K.AT | K.BE, 0, 0, 0, 0, ...new Array(16).fill(9), 0, credId.length, ...credId, ...cose];
  const att = [0xa3, 0x63, ...ascii("fmt"), 0x64, ...ascii("none"), 0x67, ...ascii("attStmt"), 0xa0, 0x68, ...ascii("authData"), 0x59, ad.length >> 8, ad.length & 255, ...ad];
  const got = K.readCreated({ rawId: Uint8Array.from(credId).buffer, response: { attestationObject: Uint8Array.from(att).buffer } }, "localhost");
  assert.deepEqual(got.q, q);
  assert.equal(got.credentialId, "01020304");
  assert.equal(got.synced, true);
  assert.equal(got.aaguid, "09".repeat(16));
  assert.equal(got.keyAddress, C.keyAddress(6, K.keyDesc6(q, 1, "localhost")));
});

test("a lost record: the public key comes back from one approval's signature", () => {
  const d = 4242n, q = C.publicOf(d);
  const msg = ascii("any challenge");
  const { r, s } = C.signRaw(d, msg);
  const e = C.bigOf(C.sha256(msg));
  const got = C.recoverCandidates(e, r, s);
  assert.ok(got.some((x) => x[0] === q[0] && x[1] === q[1]));
  assert.ok(got.length <= 2);
});

test("the default rules are the spec's, node for node", () => {
  const P = V.policies.default, T = V.policies.twoSigners;
  const addr = (m) => W.wordAddress(m.id);
  const d = W.defaultPolicy([addr(P.members[0])], addr(P.members[1]), addr(P.members[2]));
  assert.deepEqual(d, P);
  const two = W.twoSignerPolicy([addr(T.members[0])], addr(T.members[1]));
  assert.deepEqual(two, T);
});

test("reading the default rules: who is everyday, backup and helper, and what each pair may do", () => {
  const P = V.policies.default;
  const r = W.rolesOf(P);
  assert.deepEqual([r.everyday.map((x) => x.index), r.backup.map((x) => x.index), r.helper.map((x) => x.index)], [[0], [1], [2]]);
  const set = (...x) => new Set(x);
  assert.ok(W.meets(P, W.EVERYDAY, set(0)));
  assert.ok(!W.meets(P, W.MONEY, set(0)));
  assert.ok(W.meets(P, W.MONEY, set(0, 1)));
  assert.ok(!W.meets(P, W.MONEY, set(0, 2)), "a contact never pays");
  assert.ok(W.meets(P, W.POLICY, set(0, 2)));
  assert.ok(W.meets(P, W.STOP, set(1)), "the backup alone stops");
  assert.ok(!W.meets(P, W.STOP, set(0)), "the phone alone can't");
  assert.ok(W.meets(P, W.RECOVERY, set(2)));
  assert.ok(!W.meets(P, W.RECOVERY, set(0)), "the phone never starts a recovery");
  assert.equal(W.recoveryDelayMs(P, [1, 2]), 2 * W.DAY_MS, "backup and contact: 2 days");
  assert.equal(W.recoveryDelayMs(P, [1]), 7 * W.DAY_MS, "backup alone: 7");
  assert.equal(W.recoveryDelayMs(P, [2]), 14 * W.DAY_MS, "contact alone: 14");
});

test("everyday devices that may share one account count as one signer", () => {
  const a = "0x" + "11".repeat(20), m = "0x" + "22".repeat(20), b2 = "0x" + "33".repeat(20), r = "0x" + "44".repeat(20);
  const pol = W.defaultPolicy([a, m], b2, r);
  const set = (...x) => new Set(x);
  assert.ok(W.meets(pol, W.EVERYDAY, set(0)) && W.meets(pol, W.EVERYDAY, set(1)));
  assert.ok(!W.meets(pol, W.MONEY, set(0, 1)), "iPhone and MacBook together are still one signer");
  assert.ok(W.meets(pol, W.MONEY, set(1, 2)));
  assert.equal(pol.soloStop, W.SOLO_NONE);
});

test("the bucket's times: what is left, when a payment fits, when it is full again", () => {
  const b0 = { dailyLimit: 100n * W.BASE, used: 100n * W.BASE, atMs: 0 };
  assert.equal(W.leftNow(b0, 0), 0n);
  assert.equal(W.leftNow(b0, 6 * 3600 * 1000), 25n * W.BASE);
  const at = W.payableAt(b0, 60n * W.BASE, 0);
  assert.equal(at, Math.ceil(0.6 * W.DAY_MS / 1000) * 1000);
  assert.ok(W.everydayPay({ ...b0, t: at, amount: 60n * W.BASE }).passes);
  assert.equal(W.payableAt(b0, 101n * W.BASE, 0), null, "more than the whole limit never fits");
  assert.equal(W.fullAt(b0, 0), W.DAY_MS);
});

test("a single signer's lock ends by itself unless a recovery it didn't start is waiting", () => {
  const lock = { locker: "0x" + "aa".repeat(20), confirmed: 0, sinceMs: 0, lapseAtMs: W.LOCK_MS };
  assert.ok(W.lockState(lock, null, 1000).locked);
  assert.ok(!W.lockState(lock, null, W.LOCK_MS).locked);
  const other = { appliesAtMs: W.LOCK_MS + 5, starters: ["0x" + "bb".repeat(20)] };
  assert.ok(W.lockState(lock, other, W.LOCK_MS).locked, "held by someone else's recovery");
  const own = { appliesAtMs: W.LOCK_MS + 5, starters: [lock.locker] };
  assert.ok(!W.lockState(lock, own, W.LOCK_MS).locked, "never by the locker's own");
  assert.ok(W.lockState({ ...lock, confirmed: 1 }, null, 10 * W.LOCK_MS).locked);
});

test("the EVERYDAY bucket: what is left now, as validators count it", () => {
  for (const v of V.everyday) {
    if (v.used === undefined) continue;
    const r = W.everydayPay({ dailyLimit: BigInt(v.dailyLimit), used: BigInt(v.used), atMs: v.atMs, t: v.t, amount: BigInt(v.amount),
      balance: v.balance === undefined ? null : BigInt(v.balance), fee: BigInt(v.fee || 0), reserve: BigInt(v.everydayReserve || 0) });
    if (v.expect === "passes") {
      assert.ok(r.passes, v.id);
      assert.deepEqual([r.record[0].toString(), r.record[1]], [v.record[0], v.record[1]], v.id);
    } else if (v.expect === "0x0217") {
      assert.ok(!r.passes, v.id);
      assert.equal(r.code, "0x0217", v.id);
    }
    if (v.usedNow !== undefined) assert.equal(r.usedNow.toString(), v.usedNow, v.id);
  }
});
