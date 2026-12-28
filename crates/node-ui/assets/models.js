import { tr } from "./language.js";
// The model list (6529 AI's part A; its chain transactions at 6731c26): a
// wallet lists an AI model or an agent image by its files' IDs and
// fingerprints (MODEL_REGISTER), and the wallet that listed it last
// withdraws it (MODEL_WITHDRAW). One input screen a type, in providers.js's
// pattern: the page checks what the chain checks (its step 6 on the body,
// and its handler's checks against this node's state of the entry), shows
// the fee, who pays it and what the chain holds after, has the node draft
// it, checks the draft (identity.js checkIdentityDraft), and only then asks
// the wallet.
//
// An entry's ID is the hash of the whole listing, so the page works it out
// as the chain does (`modelIdOf`) and reads that entry before anything is
// signed: the same listing can't be added twice, and one that was
// withdrawn is listed again under its old number.
//
// Money: both are wallet-only, with no identity, so the fee comes from the
// signing wallet's own balance. Neither moves any other money: a listing
// takes no deposit. The screens open only when this node's rule set runs
// both operations (GET ops lists them), never by a date or a version.

import { h, icon, btn, postJson, appTalks, lostAnswer, short, whenHere, opsOpen } from "./lib.js";
import { discover, foundWallets, sessionLink, linkButton } from "./grant.js";
import { amount, feeAmount, isAddress, keccak256 } from "./chain.js";
import { checkIdentityDraft, normalizeSig, ID_API } from "./identity.js";
import { layout, nodeNow } from "./send.js";
import * as K from "./aikeys.js";
import { WAITING, FINAL_SOON, afterBlock, afterWords as blockAfter, memo } from "./txstate.js";

// ---------------------------------------------------------------- paths and the gate
export const MD = { list: "/models/list", withdraw: "/models/withdraw" };
export const isModelPath = (p) => p === "/models" || p.startsWith("/models/");
const TX_PATH = /^\/models\/tx\/(0x[0-9a-fA-F]{64})$/;
export const txPath = (id) => `/models/tx/${String(id).toLowerCase()}`;
// The two operations by the names GET ops lists, and the EIP-712 types of
// their bodies (chain-tx schema.rs), so a draft whose types differ never
// reaches a wallet. A listing names AuditRef, a struct its list holds no
// item of while the chain refuses them.
export const MODEL_OPS = ["MODEL_REGISTER", "MODEL_WITHDRAW"];
const AUDIT_REF = [["intFilesRoot", "bytes32"], ["intSpecSha256", "bytes32"], ["intrefBuild", "bytes32"], ["commitScheme", "uint16"], ["proverConfigRoot", "bytes32"], ["maxContext", "uint32"], ["decodeModes", "uint8"], ["proofKinds", "uint16[]"]];
export const SPECS = {
  REGISTER: {
    op: "MODEL_REGISTER", primary: "ModelRegister", structs: { AuditRef: AUDIT_REF },
    fields: [["kind", "uint8"], ["inputs", "uint8"], ["outputs", "uint16"], ["filesCid", "bytes"], ["cidProfile", "uint8"], ["filesRoot", "bytes32"], ["totalBytes", "uint64"], ["licenseId", "uint16"], ["licenseClass", "uint8"], ["conditions", "uint32"], ["engines", "uint16"], ["manifestCid", "bytes"], ["manifestSha256", "bytes32"], ["baseModelId", "bytes32"], ["relation", "uint8"], ["auditRef", "AuditRef[]"]],
  },
  WITHDRAW: { op: "MODEL_WITHDRAW", primary: "ModelWithdraw", fields: [["modelId", "bytes32"]] },
};
export const modelsOpen = (ops) => !!(ops && Array.isArray(ops.ops) && MODEL_OPS.every((n) => ops.ops.some((o) => o && o.name === n)));
export const mdOps = (S) => (S.md ? S.md.ops : undefined);

const ZERO32 = "0x" + "0".repeat(64);
const lc = (x) => String(x == null ? "" : x).toLowerCase();
const same = (a, b) => lc(a) === lc(b) && a != null && b != null;
const mono = (a) => h("span.mono", short(a));
const curOf = (S) => (S.chain && S.chain.currency ? S.chain.currency.symbol : "$fake6529");
const sec = (ms) => Math.floor(Number(ms) / 1000);
const digits = (x) => typeof x === "string" && /^\d+$/.test(x);
const upFirst = (t) => t.charAt(0).toUpperCase() + t.slice(1);
const isWord = (x) => /^0x[0-9a-f]{64}$/.test(lc(x));
const listWords = (xs) => (xs.length <= 1 ? xs.join("") : tr`${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);

// ---------------------------------------------------------------- the list's words
// Each table in the order the chain numbers its bits or values (6529 AI's
// specification, 3.2): [bit or value, its name on a chip, its name inside a
// sentence].
export const KINDS = [[1, "An AI model", "an AI model"], [2, "An agent image", "an agent image"]];
export const INPUTS = [[1, "Text", "text"], [2, "Images", "images"], [4, "Audio", "audio"], [8, "Video", "video"]];
export const OUTPUTS = [[1, "Text", "text"], [2, "Embeddings", "embeddings"], [4, "Relevance scores", "relevance scores"], [8, "Images", "images"], [16, "Speech", "speech"], [32, "Music or other audio", "music or other audio"], [64, "Video", "video"], [128, "3D objects", "3D objects"], [256, "Robot actions", "robot actions"], [512, "Labels", "labels"]];
// Engines: bit 7, another company's service, stands alone (an upstream
// entry, with no files here).
export const UPSTREAM = 128;
export const ENGINES = [[1, "llama.cpp"], [2, "MLX"], [4, "vLLM"], [8, "SGLang"], [16, "stable-diffusion.cpp"], [32, "whisper.cpp"], [64, "6529 AI's reference engine"], [256, "PyTorch, offline"]];
// The license table of the chain's rule version (chain-tx ai_models.rs
// LICENSES), with "Another license" for 0, OTHER.
export const LICENSES = [[1, "Apache-2.0"], [2, "MIT"], [3, "BSD-3-Clause"], [4, "CC-BY-4.0"], [5, "CC-BY-NC-4.0"], [0, "Another license"]];
// licenseClass: 4, closed, only for another company's service.
export const LICENSE_KINDS = [[1, "Permissive", "permissive"], [2, "With conditions", "with conditions"], [3, "Non-commercial", "non-commercial"], [4, "Closed", "closed"]];
const KIND_OF_LICENSE = { 1: 1, 2: 1, 3: 1, 4: 1, 5: 3, 0: 2 };
// What a license asks of whoever serves the model, bits 0 to 14; a
// permissive license asks the first alone.
export const CONDITIONS = [
  "Every copy carries the license or a notice",
  "Use limits pass on to its users",
  "A name or \"Built with\" line is shown",
  "Selling it as a service needs the publisher's license",
  "Selling it as a service above a revenue limit needs an agreement",
  "No rights, or no commercial rights, above a revenue limit",
  "No commercial rights above a funding limit",
  "A separate license above a number of monthly users",
  "Places where the license doesn't apply",
  "Commercial use needs a notice to the publisher, or its consent",
  "Non-commercial, with separate terms for commercial use",
  "No use by a competing product",
  "Rights end if its safety limits are removed",
  "A list of uses it may not be put to",
  "The publisher can change the terms later",
];
export const RELATIONS = [[1, "Quantized", "a quantized copy"], [2, "Converted", "a converted copy"], [3, "Fine-tuned", "a fine-tuned version"], [4, "Distilled", "a distilled version"], [5, "An adapter", "an adapter"]];
// cidProfile: how the files' ID was made (6529 AI's specification, 3.2):
// 2, the usual tool's default, the files cut into 1 MiB pieces; 1, the 2025
// standard layout.
export const PROFILES = [[2, "The usual way, in 1 MiB pieces"], [1, "The 2025 standard way"]];
const MAX_U64 = (1n << 64n) - 1n;
const bitsWords = (table, bits) => listWords(table.filter(([b]) => bits & b).map((r) => r[2] || r[1]));
export const engineWords = (bits) => (bits === UPSTREAM ? "another company's service" : listWords(ENGINES.filter(([b]) => bits & b).map(([, n]) => n)));
const licenseName = (id) => { const l = LICENSES.find(([i]) => i === Number(id)); return l ? (l[0] === 0 ? "another license" : l[1]) : "a license the chain doesn't list"; };

// ---------------------------------------------------------------- an entry's ID
// The listing's bytes as the chain encodes its body (canonical encoding:
// integers big-endian at their width, bytes and lists after a 4-byte
// count), then its ID, `DerivedId(keccak256 of those bytes, 0, 0x1201)`
// (chain-tx ai_models.rs model_id). Null for a body that doesn't encode.
const be = (v, n) => { let x = BigInt(v); const o = new Array(n).fill(0); for (let i = n - 1; i >= 0; i--) { o[i] = Number(x & 0xffn); x >>= 8n; } return x === 0n ? o : null; };
const sized = (b) => (b ? [...be(b.length, 4), ...b] : null);
export function bodyCe(b) {
  try {
    const u = (v, n) => { const x = be(String(v), n); if (!x) throw new Error("width"); return x; };
    const bytes = (x) => { const v = K.hexBytes(x); if (!v) throw new Error("hex"); return v; };
    const w32 = (x) => { const v = bytes(x); if (v.length !== 32) throw new Error("word"); return v; };
    const ref = (a) => [...w32(a.intFilesRoot), ...w32(a.intSpecSha256), ...w32(a.intrefBuild), ...u(a.commitScheme, 2), ...w32(a.proverConfigRoot), ...u(a.maxContext, 4), ...u(a.decodeModes, 1), ...be(a.proofKinds.length, 4), ...a.proofKinds.flatMap((k) => u(k, 2))];
    return [...u(b.kind, 1), ...u(b.inputs, 1), ...u(b.outputs, 2), ...sized(bytes(b.filesCid)), ...u(b.cidProfile, 1), ...w32(b.filesRoot), ...u(b.totalBytes, 8),
      ...u(b.licenseId, 2), ...u(b.licenseClass, 1), ...u(b.conditions, 4), ...u(b.engines, 2), ...sized(bytes(b.manifestCid)), ...w32(b.manifestSha256),
      ...w32(b.baseModelId), ...u(b.relation, 1), ...be(b.auditRef.length, 4), ...b.auditRef.flatMap(ref)];
  } catch (_) { return null; }
}
const word = (n) => be(n, 32);
export function modelIdOf(b) {
  const ce = bodyCe(b);
  return ce ? K.toHex(K.tagged("6529.DerivedId.v1", K.hexBytes(keccak256(ce)), word(0), word(0x1201))) : null;
}

// ---------------------------------------------------------------- the listing, from the form
// The form's fields as the listing's body, each checked as the chain's
// step 6 checks it: { body, id, problems, problem (the first, in words),
// ok }. The first is the form's first, top to bottom, which asks what runs
// a model before its files, since a model another company serves has none
// here; step 6 checks the files first. A field left empty says nothing
// until it is touched.
export function listingOf(f) {
  const kind = Number(f.kind) === 2 ? 2 : 1, model = kind === 1;
  const engines = model ? Number(f.engines) || 0 : 0;
  const upstream = engines === UPSTREAM;
  const inputs = model ? Number(f.inputs) || 0 : 0, outputs = model ? Number(f.outputs) || 0 : 0;
  const files = upstream ? { bytes: [] } : K.cidBytes(f.files);
  const manifest = K.cidBytes(f.manifest);
  const manifestHash = manifest.bytes && manifest.bytes.length ? K.rawCidHash(manifest.bytes) : null;
  const root = lc(String(f.root || "").trim());
  const size = String(f.size == null ? "" : f.size).trim().replace(/[ ,_]/g, "");
  const license = Number(f.license) || 0;
  const licenseClass = upstream ? 4 : [1, 2, 3].includes(Number(f.licenseClass)) ? Number(f.licenseClass) : KIND_OF_LICENSE[license];
  const conditions = Number(f.conditions) || 0;
  const relation = Number(f.relation) || 0;
  const base = lc(String(f.base || "").trim());
  const p = {};
  if (model && !inputs) p.inputs = "Choose at least one thing it reads.";
  if (model && !outputs) p.outputs = "Choose at least one thing it makes.";
  if (model && !engines) p.engines = "Choose at least one engine, or another company's service.";
  if (!upstream) {
    if (!String(f.files || "").trim()) p.files = "Add the files' ID.";
    else if (files.problem) p.files = "That isn't a files ID the chain takes. Copy it again from your 6529 AI app.";
    if (!/^0x[0-9a-f]{64}$/.test(root)) p.root = root ? "A fingerprint is 0x and 64 characters, digits and a to f." : "Add the files' fingerprint.";
    else if (root === ZERO32) p.root = "A fingerprint of all zeros names no files.";
    if (!/^\d+$/.test(size)) p.size = size ? "Write the size as a whole number of bytes." : "Add the files' total size.";
    else if (BigInt(size) === 0n) p.size = "The size is at least 1 byte.";
    else if (BigInt(size) > MAX_U64) p.size = "That size is too large for the chain to hold.";
  }
  if (licenseClass === 1 && conditions & ~1) p.conditions = "A permissive license asks only for its notice. Choose another kind of license, or clear the rest.";
  if (!String(f.manifest || "").trim()) p.manifest = "Add the manifest's ID.";
  else if (manifest.problem) p.manifest = "That isn't a manifest ID the chain takes. Copy it again from your 6529 AI app.";
  else if (!manifestHash) p.manifest = "A manifest ID starts bafkrei. Copy it again from your 6529 AI app.";
  if (base && !isWord(base)) p.base = "A model ID is 0x and 64 characters, digits and a to f.";
  else if (base === ZERO32) p.base = "A model ID of all zeros names no model.";
  else if (base && !relation) p.relation = "Choose how it comes from that model.";
  if (!base && relation) p.base = "Add the ID of the model it comes from.";
  const body = {
    kind, inputs, outputs, filesCid: upstream || !files.bytes ? "0x" : K.toHex(files.bytes), cidProfile: upstream ? 0 : Number(f.profile) === 1 ? 1 : 2,
    filesRoot: upstream || !/^0x[0-9a-f]{64}$/.test(root) ? ZERO32 : root, totalBytes: upstream || !/^\d+$/.test(size) ? "0" : BigInt(size).toString(),
    licenseId: license, licenseClass, conditions: licenseClass === 1 ? conditions & 1 : conditions, engines, manifestCid: manifest.bytes && manifest.bytes.length ? K.toHex(manifest.bytes) : "0x",
    manifestSha256: manifestHash || ZERO32, baseModelId: base && isWord(base) ? base : ZERO32, relation: base ? relation : 0, auditRef: [],
  };
  const order = ["inputs", "outputs", "engines", "files", "root", "size", "conditions", "manifest", "base", "relation"];
  const first = order.find((k) => p[k]);
  const ok = !first;
  return { body, id: ok ? modelIdOf(body) : null, problems: p, problem: first ? p[first] : null, ok, upstream, model };
}

// ---------------------------------------------------------------- what the page reads
const md = (S) => S.md || (S.md = { ops: undefined, tx: {}, ex: {} });
// app.js's reads: the chain and GET ops (the gate), on Transactions and on
// these screens; on a change's own page, where it is (GET tx, every 3 s)
// and, once a block holds it, its record (the explorer's GET chain/tx).
export function modelReads(S, get, changed) {
  const V = md(S);
  const gate = () => (V.ops === undefined ? "u" : modelsOpen(V.ops) ? "open" : "shut");
  const was = gate();
  get("md:ops", `${ID_API}/ops`, V.ops === undefined ? 10000 : 60000, (v) => { V.ops = (v && v.data) || null; V.opsFailed = false; if (gate() !== was) changed(); },
    (e) => { if (e && e.status === 404) { V.ops = null; if (was !== "shut") changed(); } else if (V.ops === undefined && !V.opsFailed) { V.opsFailed = true; changed(); } });
  if (S.path === "/transactions") return;
  get("chain", "/api/v1/chain", 10000, (v) => { S.chain = v; }, (e) => { if (e && e.status === 404) S.chain = null; });
  const m = TX_PATH.exec(S.path);
  if (!m) return;
  const id = lc(m[1]);
  const t = V.tx[id];
  const done = t && (t.status === "final" || t.status === "failed");
  get(`md:tx:${id}`, `${ID_API}/tx/${id}`, done ? 60000 : 3000, (v) => { V.tx[id] = (v && v.data) || null; changed(); }, (e) => { if (e && e.status === 404) { V.tx[id] = null; changed(); } });
  if (t && t.status && t.status !== "pending") get(`md:ex:${id}`, `/api/v1/chain/tx/${id}`, done ? 60000 : 5000, (v) => { V.ex[id] = v; changed(); }, () => {});
}

// The screen the reads add up to, a word for each, so the tests can hold
// each one.
export function screenOf(S) {
  const c = S.chain, ops = mdOps(S);
  if (c === undefined) return "loading";
  if (c === null) return "no-chain";
  if (c.state === "off" || c.state === "stopped") return "chain-off";
  if (c.state === "before_start") return "chain-soon";
  if (c.state === "catching_up") return "catching-up";
  if (ops === undefined) return S.md && S.md.opsFailed ? "no-answer" : "loading";
  if (ops === null) return "no-routes";
  if (!modelsOpen(ops)) return "not-open";
  return "open";
}

// ---------------------------------------------------------------- the flow
const flow = (S) => S.mdf || (S.mdf = { wallet: null, account: null, phase: "idle", msg: null, req: 0, form: {}, ask: {}, pre: null, draft: null });
export function resetModelFlow(S) { if (S.mdf) Object.assign(S.mdf, { phase: "idle", msg: null, form: {}, pre: null, draft: null }); }

// ---------------------------------------------------------------- Transactions
// The two screens, in Transactions' 6529 AI group (key "ai", txfamilies.js
// txEntries), after the providers' entries, only while GET ops lists both
// of the list's operations, as the screens themselves open; the page lists
// each while the chain runs the operation it sends, and each opens empty,
// with no unsigned choice from an earlier visit. Never by a date or a rule
// version number. The group's heading is the page's own (transactions.js
// GROUP_LABELS.ai), whichever family's entries come first.
export function txEntries(S) {
  if (!opsOpen(S, ...MODEL_OPS)) return null;
  const e = (route, glyph, name, line, op) => ({ route, glyph, name, line, op, start: resetModelFlow });
  return { key: "ai", label: "6529 AI", entries: [
    e(MD.list, "chip", tr("List a model"), tr("Adds an AI model or an agent image to the chain's list. Your wallet signs and pays the fee."), "MODEL_REGISTER"),
    e(MD.withdraw, "stop", tr("Withdraw a listing"), tr("Takes a model you listed off the list for new payments. The wallet that listed it signs."), "MODEL_WITHDRAW"),
  ] };
}
const isBusy = (F) => ["connecting", "drafting", "signing", "sending"].includes(F.phase);

// Small reads a form needs, asked once and kept a while (providers.js's
// pattern): undefined while asked, "?" when the node didn't say, which is
// asked again after 15 s at most.
const UNSAID_MS = 15000;
function asked(S, A, key, load, ttl) {
  const F = flow(S), now = Date.now();
  const v = F.ask[key];
  if (v && "at" in v && now - v.at < (v.value === "?" ? Math.min(ttl, UNSAID_MS) : ttl)) return v.value;
  if (v && v.busy) return v.value;
  F.ask[key] = { busy: true, value: v && "value" in v ? v.value : undefined };
  load().then((value) => { F.ask[key] = { at: Date.now(), value }; A.rerender(); }, () => { F.ask[key] = { at: Date.now(), value: "?" }; A.rerender(); });
  return v && "value" in v ? v.value : undefined;
}
const answerOf = (path) => fetch(path, { credentials: "same-origin", cache: "no-store" }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) }));
const dataOr404 = (r) => (r.status === 404 ? false : r.status === 200 && r.body && r.body.data ? r.body.data : "?");
// An entry by its ID (GET models/{id} at the head): its JSON, false for none.
export const entryOf = (S, A, id) => asked(S, A, `m:${lc(id)}`, () => answerOf(`${ID_API}/models/${lc(id)}?at=head`).then(dataOr404), 15000);
// Whether a wallet has signing rules (GET wallets/{address}, 1.29):
// "none" when the node answers that it has none (404 no_rules), "rules"
// when it has, "?" when it didn't say, as a node without the route doesn't.
const rulesOf = (S, A, a) => asked(S, A, `r:${lc(a)}`, () => answerOf(`${ID_API}/wallets/${lc(a)}?at=head`).then((r) => {
  const code = r.body && r.body.error && typeof r.body.error === "object" ? r.body.error.code : null;
  if (r.status === 404 && code === "no_rules") return "none";
  return r.status === 200 && r.body && r.body.data && r.body.data.policy ? "rules" : "?";
}), 15000);
// The connected wallet's line. This page signs with the wallet's own key
// alone, which a wallet with signing rules may not take (step 9's 0x0205
// or 0x0212, which the page could only word as a refusal), so such a
// wallet can't sign here.
const whoOf = (rules, words, doing) =>
  rules === "rules" ? { ok: false, words: tr`This wallet has signing rules, and this page can only sign with the wallet's own key. It can't ${doing} from this wallet yet. Connect a wallet without signing rules.` }
    : rules === "none" ? { ok: true, words }
      : { ok: true, words: rules === "?" ? tr("This validator didn't say whether this wallet has signing rules. It asks again in a moment.") : tr("Checking this wallet's signing rules…") };
// A wallet's balance in base units, "0" for none on the chain.
const balanceOf = (S, A, a) => asked(S, A, `b:${lc(a)}`, () => answerOf(`/api/v1/chain/account/${lc(a)}`).then((r) => (r.status === 404 ? "0" : r.status === 200 && r.body && digits(String(r.body.available)) ? String(r.body.available) : "?")), 15000);

// ---------------------------------------------------------------- the page
const TITLES = { [MD.list]: "List a model.", [MD.withdraw]: "Withdraw a listing." };
const LEDES = {
  [MD.list]: "Adds an AI model or an agent image to the chain's list, by its files' IDs and fingerprints, so providers and apps can name it. The list keeps every entry for good.",
  [MD.withdraw]: "Takes a model you listed off the list for new payments. Payments already open go on, and the entry stays on the chain.",
};
export function modelsPage(S, A) {
  const p = S.path;
  const tx = TX_PATH.exec(p);
  const top = { on: "transactions", crumb: tr("AI models") };
  const wrap = (...kids) => ({ top, main: h("main#main.anim", { tabindex: "-1" }, h("div.wrap.idpage", kids)), tab: "transactions", title: tr("AI models") });
  const sc = screenOf(S);
  if (sc === "loading") return wrap(h("p.loading", tr("Reading the 6529 chain…")));
  if (sc === "no-answer") return wrap(answer(tr("AI models"), tr("This validator didn't answer. This page asks it again every few seconds.")));
  if (sc === "no-chain") return wrap(answer(tr("The model list isn't here yet."), tr("This release of the validator doesn't run the 6529 chain.")));
  if (sc === "chain-off") return wrap(answer(tr("AI models"), tr("The 6529 chain isn't running on this computer now.")));
  if (sc === "chain-soon") return wrap(answer(tr("AI models"), tr("The model list opens once the 6529 chain starts and its rules take it.")));
  if (sc === "catching-up") return wrap(answer(tr("AI models"), tr("This computer is catching up with the 6529 chain. These screens open once it has the latest blocks.")));
  if (sc === "no-routes") return wrap(answer(tr("The model list isn't here yet."), tr("This release of the validator doesn't read the model list. It comes with an update.")));
  if (sc === "not-open") return wrap(answer(tr("The model list isn't open yet."), tr("It opens with a chain update. This page shows it once the chain's rules take it.")));
  if (tx) return wrap(changePage(S, A, lc(tx[1])));
  if (!TITLES[p]) return wrap(answer(tr("AI models"), tr("Choose what to do on Transactions."), h("div.btns", btn(tr("Open Transactions"), { href: "/transactions" }))));
  return wrap(screen(S, A, p));
}
function answer(title, lede, extra) {
  return h("div.idanswer", { "data-answer": "" }, h("h1.h1.mb12", title), h("p.lede", lede), extra ? h("div.mt24", extra) : null);
}

// One input screen: its headline and line, the form, what it does, the fee
// and who pays, the wallet and what to check in it, then Sign.
function screen(S, A, path) {
  const F = flow(S);
  const head = [h("h1.h1", TITLES[path]), h("p.lede", LEDES[path])];
  const lay = (body, side) => layout(".idflow", head, body, side);
  if (S.session && S.session.admin === false) return lay([h("p.cap.mt16", tr("This page was opened without the validator's one-time link, so it can only show things. Open it from 6529 Validator to make changes."))], []);
  if (appTalks(S)) return lay(appWindow(S, A, path), []);
  discover(() => A.rerender());
  if (!F.wallet) return lay(chooseWallet(S, A), otherWays(S, A, path));
  listen(S, A, F.wallet);
  const form = path === MD.list ? listForm(S, A) : withdrawForm(S, A);
  const busy = isBusy(F);
  const ready = form.ready && form.who.ok;
  // a complete transaction is drafted in the background, so the fee and the
  // check card show the draft's own limit before anything is signed
  if (!busy) preDraft(S, A, ready ? draftReq(form.spec()) : null);
  const fee = ready ? feeLine(S, A) : null;
  const can = ready && !(fee && fee.short);
  const msg = F.msg ? h("div.card.bad-card.mt16", h("p.statehead.bad", icon("alert", "g"), h("span", F.msg))) : null;
  const what = form.what && ready ? h("div.idfee.idwhat", { "data-what": "" }, form.what) : null;
  const check = () => ((can || busy) && form.check ? form.check() : null);
  const action = () => actionRow(S, A, form, can);
  const body = busy
    ? [h("div.phone-only.waitfirst", action(), check()), form.fields, what, fee && fee.node, msg, h("div.wide-only", action())]
    : [form.fields, what, fee && fee.node, msg, h("div.phone-only.idcards", walletCard(S, A, form), check()), action()];
  return lay(body, [h("div.wide-only.idcards", walletCard(S, A, form), check())]);
}

// ---------------------------------------------------------------- the wallet
// The wallets this page listens to, kept here: a wallet's announcement may
// be frozen, and no page script writes to a wallet, its info or its provider.
const LISTENING = new WeakSet();
function listen(S, A, w) {
  if (!w || !w.provider || typeof w.provider.on !== "function" || LISTENING.has(w.provider)) return;
  LISTENING.add(w.provider);
  try {
    w.provider.on("accountsChanged", (accounts) => {
      const F = flow(S);
      if (F.wallet !== w) return;
      const a = accounts && accounts[0] ? String(accounts[0]) : "";
      if (isAddress(a)) { F.account = a; F.msg = null; F.pre = null; A.rerender(); }
    });
  } catch (_) { /* a wallet without events: the next press asks again */ }
}
function chooseWallet(S, A) {
  const F = flow(S), wallets = foundWallets();
  return [wallets.length ? h("div.card", h("span.label", tr("Wallets in this browser")), h("div.wallets", wallets.map((w) => h("button.wallet", { type: "button", onclick: () => connect(S, A, w) },
      w.info.icon && /^data:image\/(png|svg\+xml|webp|jpeg|gif);/i.test(w.info.icon) ? h("img", { src: w.info.icon, alt: "" }) : h("span.wl.other", (w.info.name || "?").slice(0, 1).toUpperCase()),
      h("span", w.info.name || tr("Browser wallet"), h("small", F.phase === "connecting" && F.wallet === w ? tr("Connecting…") : "found"))))))
    : h("div.card.dashed", h("p.statehead", icon("info", "g"), tr("No wallet in this browser.")), h("p.small.m0", tr("Use the browser where your wallet is, or one of the other ways."))),
  F.msg ? h("p.fielderr", icon("alert", "g"), F.msg) : null,
  h("div.btns.mt20", btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet" }))];
}
function otherWays(S, A, path) {
  return h("div.card", h("span.label", tr("Other ways to sign")), h("ul.list.tight",
    h("li", icon("globe", "g"), h("span", h("b", tr("Another browser on this computer. ")), tr("Copy a one-time link, then paste it into the address bar of the browser with your wallet."), h("br"), linkButton(S, A, false, path))),
    h("li", icon("key", "g"), h("span", h("b", tr("A hardware wallet. ")), "Connect it through MetaMask or Rabby in your browser."))));
}
function appWindow(S, A, path) {
  const url = sessionLink(S, A, path);
  return [h("div.btns", h("a", { class: "btn btn-primary", href: url || "#", target: url ? "_blank" : null, rel: "noopener noreferrer", "aria-disabled": url ? null : "true", onclick: (e) => { if (!url) { e.preventDefault(); A.flash(tr("The link is on its way. Press again in a moment.")); } } }, icon("globe", ""), h("span", tr("Sign in your browser")))),
    h("p.cap.mt12", tr("This opens the step in your default browser, signed in. Your wallet signs there."))];
}
async function connect(S, A, w) {
  const F = flow(S);
  const req = ++F.req;
  Object.assign(F, { wallet: w, phase: "connecting", msg: null });
  A.rerender();
  try {
    const accounts = await w.provider.request({ method: "eth_requestAccounts" });
    if (F.req !== req) return;
    const acct = accounts && accounts[0] ? String(accounts[0]) : "";
    if (!isAddress(acct)) throw Object.assign(new Error("no wallet"), { code: -1 });
    Object.assign(F, { account: acct, phase: "idle" });
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { wallet: null, phase: "idle", msg: e && e.code === 4001 ? tr`You cancelled in ${w.info.name || "your wallet"}. Nothing was connected.` : tr`${w.info.name || "Your wallet"} didn't answer. Try again.` });
  }
  A.rerender();
}
function walletCard(S, A, form) {
  const F = flow(S), name = F.wallet.info.name || "Your wallet";
  const who = form.who || { ok: true, words: "" };
  const line = h(who.ok ? "div.wline" : "div.wline.bad", icon(who.ok ? "checkc" : "alert", "g"), h("span", who.words));
  return h("div.card.walletcard", h("div.wname", h("span.wl.mm.sm", (name || "?").slice(0, 1)), name), h("div.waddr", short(F.account)), line,
    !who.ok ? h("div.btns.mt16", btn(tr("Connect again"), { cls: "btn-sm btn-ghost", on: () => connect(S, A, F.wallet) })) : null);
}

// ---------------------------------------------------------------- the fee
const draftReq = (spec) => (spec ? { opType: spec.op, principal: null, signer: lc(spec.signer), body: spec.body } : null);
// A complete transaction is drafted once the holder stops typing (600 ms),
// and again when a field changes: a draft changes nothing on the chain.
const PRE_MS = 600;
function preDraft(S, A, req) {
  const F = flow(S);
  let key = null;
  try { key = req ? JSON.stringify(req) : null; } catch (_) { key = null; }
  if (!key) { if (F.preT) clearTimeout(F.preT); F.preT = null; F.pre = null; return; }
  if (F.pre && F.pre.key === key) return;
  if (F.preT) clearTimeout(F.preT);
  F.pre = { key, state: "wait" };
  F.preT = setTimeout(() => {
    F.preT = null;
    if (!F.pre || F.pre.key !== key) return;
    postJson(`${ID_API}/draft`, req).then((r) => {
      if (!F.pre || F.pre.key !== key) return;
      const fee = r && r.data && r.data.fee;
      F.pre = fee && digits(String(fee.maxFee)) ? { key, state: "ok", maxFee: String(fee.maxFee), worst: digits(String(fee.worst)) ? String(fee.worst) : null } : { key, state: "fail" };
      A.rerender();
    }, (e) => { if (F.pre && F.pre.key === key) { F.pre = { key, state: "fail", words: refusalWords(e) }; A.rerender(); } });
  }, S.mdPreMs != null ? S.mdPreMs : PRE_MS);
}
// What the payer must hold (chain-exec fees.rs `cover`, no tip): the lower
// of the signed limit and the worst case at the draft's terms.
const reserveOf = (maxFee, worst) => { const m = BigInt(maxFee); return worst != null && BigInt(worst) < m ? BigInt(worst) : m; };
// The fee line: the most it can cost, and the wallet that pays it, always
// the signing wallet's own balance (these transactions carry no identity).
function feeLine(S, A) {
  const F = flow(S), cur = curOf(S), payer = lc(F.account);
  const pre = F.draft && F.draft.fee ? { maxFee: String(F.draft.fee.maxFee), worst: F.draft.fee.worst != null ? String(F.draft.fee.worst) : null } : F.pre && F.pre.state === "ok" ? F.pre : null;
  F.shownMost = pre ? pre.maxFee : null;
  if (!pre) return { node: F.pre && F.pre.state === "fail" ? h("div.fnote.bad", icon("alert", "g"), h("span", F.pre.words || tr("This validator couldn't work out the fee. Sign tries again."))) : h("p.idfee", tr("Fee: working it out…")), short: !!(F.pre && F.pre.words) };
  const bal = balanceOf(S, A, payer);
  const line = h("p.idfee", tr`Fee: up to ${feeAmount(pre.maxFee, true)} ${cur}. Paid by this wallet, `, mono(payer), digits(bal) ? `, which holds ${amount(bal)}.` : ".", tr(" There's no deposit."));
  const need = reserveOf(pre.maxFee, pre.worst);
  if (!digits(bal) || BigInt(bal) >= need) return { node: line, short: false };
  return { node: h("div.idfeewrap", line, h("div.fnote.bad", icon("alert", "g"), h("span", tr`This wallet holds ${amount(bal)} ${cur}, less than the fee. Send it a little ${cur} from another wallet.`))), short: true };
}

// ---------------------------------------------------------------- the forms
// Each form: { fields, ready, who ({ ok, words }: the connected wallet),
// spec() (the transaction: op, signer, body, compare: the body as the
// draft must carry it), check() (what the wallet shows), what (what the
// chain holds after), record (what the change's page says it was) }.
const note = (n) => (n ? h("div", { class: `fnote ${n[0]}` }, icon(n[0] === "ok" ? "checkc" : n[0] === "bad" ? "alert" : "info", "g"), h("span", n[1])) : null);
function fieldOf(busy) {
  return (label, extra, input, ...notes) => h("div.fld", h("span.fl", h("span.flname", label, busy ? icon("lock", "g lockmark") : null), extra || null), input, notes.map((n) => n || null));
}
// A chip that toggles: aria-pressed says its state.
const chip = (busy, on, label, click) => h("button", { type: "button", class: `idchip${on ? " on" : ""}`, "aria-pressed": on ? "true" : "false", disabled: busy, onclick: click }, label);
const lineBox = (C, key, label, placeholder) => h("span", { class: `inp${C.busy ? " locked" : ""}` }, h("input.v.mono", { type: "text", "aria-label": label, autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder, value: C.f[key] || "", disabled: C.busy, oninput: (e) => { C.f[key] = e.target.value.trim(); C.f.touched = true; C.A.rerender(); } }));
const bad = (C, key) => (C.f.touched || String(C.f[key] || "").trim() ? C.L.problems[key] : null);

// MODEL_REGISTER.
function listForm(S, A) {
  const F = flow(S), f = F.form || (F.form = {}), busy = isBusy(F), acct = lc(F.account);
  const field = fieldOf(busy);
  const L = listingOf(f);
  const C = { S, A, F, f, busy, L };
  const toggle = (key, bit, only) => () => { f[key] = only ? bit : (Number(f[key]) || 0) ^ bit; f.touched = true; A.rerender(); };
  const chips = (table, key) => h("div.idchips", table.map(([bit, label]) => chip(busy, !!((Number(f[key]) || 0) & bit), label, toggle(key, bit))));
  const kind = h("div.idchips", KINDS.map(([v, label]) => chip(busy, L.body.kind === v, label, () => { f.kind = v; A.rerender(); })));
  const engines = h("div.idchips", ENGINES.map(([bit, label]) => chip(busy, !L.upstream && !!(L.body.engines & bit), label, () => { f.engines = (L.upstream ? 0 : Number(f.engines) || 0) ^ bit; f.touched = true; A.rerender(); })),
    chip(busy, L.upstream, tr("Another company's service"), () => { f.engines = L.upstream ? 0 : UPSTREAM; f.touched = true; A.rerender(); }));
  const licenses = h("div.idchips", LICENSES.map(([v, label]) => chip(busy, L.body.licenseId === v, label, () => { f.license = v; f.licenseClass = null; A.rerender(); })));
  const kinds = L.upstream ? null : h("div.idchips", LICENSE_KINDS.filter(([v]) => v !== 4).map(([v, label]) => chip(busy, L.body.licenseClass === v, label, () => { f.licenseClass = v; A.rerender(); })));
  const conditions = h("div.idchips", CONDITIONS.map((label, i) => chip(busy, !!((Number(f.conditions) || 0) & (1 << i)), label, toggle("conditions", 1 << i))));
  const relations = h("div.idchips", RELATIONS.map(([v, label]) => chip(busy, Number(f.relation) === v, label, () => { f.relation = Number(f.relation) === v ? 0 : v; A.rerender(); })));
  const base = isWord(L.body.baseModelId) && L.body.baseModelId !== ZERO32 ? entryOf(S, A, L.body.baseModelId) : null;
  const baseNote = base === undefined ? ["dim", "Looking it up…"] : base === "?" ? ["dim", "This validator didn't say. It asks again in a moment."] : base === false ? ["bad", "No model on the list has that ID."] : base && base.status !== "listed" ? ["bad", "That model was withdrawn. An entry can come only from one that's listed."] : base ? ["ok", `Model number ${base.number}, ${entryWords(base)}.`] : null;
  const entry = L.ok && L.id ? entryOf(S, A, L.id) : null;
  const entryNote = entry === undefined ? ["dim", "Checking the list…"] : entry === "?" ? ["dim", "This validator didn't say whether it's listed. It asks again in a moment."] : entry && entry.status === "listed" ? ["bad", `This exact listing is on the list already, model number ${entry.number}. Change a field to list another.`] : entry ? ["dim", `This listing was withdrawn. Listing it again makes this wallet its lister, under its number, ${entry.number}.`] : L.ok ? ["ok", "It's new to the list. It takes the next model number."] : null;
  const fields = h("div.card.sendcard",
    field(tr("What you're listing"), null, kind, h("p.cap.m0", L.model ? tr("A model providers run for requests.") : tr("An image AI sessions run in, such as an agent's computer."))),
    L.model ? field(tr("It reads"), null, chips(INPUTS, "inputs"), note(bad(C, "inputs") ? ["bad", L.problems.inputs] : null)) : null,
    L.model ? field(tr("It makes"), null, chips(OUTPUTS, "outputs"), note(bad(C, "outputs") ? ["bad", L.problems.outputs] : null)) : null,
    L.model ? field(tr("What runs it"), null, engines, note(bad(C, "engines") ? ["bad", L.problems.engines] : null), h("p.cap.m0", L.upstream ? tr("A model another company serves behind its own service, with no files here.") : tr("The engines that run its files."))) : null,
    L.upstream ? null : field(tr("Files"), null, lineBox(C, "files", tr("The files' ID"), "bafy…"), note(bad(C, "files") ? ["bad", L.problems.files] : null),
      h("div.idchips", PROFILES.map(([v, label]) => chip(busy, L.body.cidProfile === v, label, () => { f.profile = v; A.rerender(); }))), h("p.cap.m0", tr("Its ID and how it was made, as your 6529 AI app shows them."))),
    L.upstream ? null : field(tr("Files' fingerprint"), null, lineBox(C, "root", tr("The files' fingerprint"), "0x…"), note(bad(C, "root") ? ["bad", L.problems.root] : null)),
    L.upstream ? null : field(tr("Total size"), h("span", tr("Bytes")), lineBox(C, "size", tr("The files' total size in bytes"), "2497281344"), note(bad(C, "size") ? ["bad", L.problems.size] : null)),
    field(tr("License"), null, licenses, kinds, note(L.upstream ? ["dim", tr("Another company's service is listed as closed.")] : null)),
    field(tr("What the license asks of providers"), h("span", tr("Choose all that apply")), conditions, note(L.problems.conditions ? ["bad", L.problems.conditions] : null)),
    field(tr("Manifest"), null, lineBox(C, "manifest", tr("The manifest's ID"), "bafkrei…"), note(bad(C, "manifest") ? ["bad", L.problems.manifest] : null), h("p.cap.m0", tr("The manifest describes the files. Your 6529 AI app makes it and shows its ID."))),
    field(tr("Comes from"), h("span", tr("Optional")), lineBox(C, "base", tr("The model ID it comes from"), "0x…"), note(bad(C, "base") ? ["bad", L.problems.base] : baseNote), L.body.baseModelId !== ZERO32 || f.relation ? [relations, note(L.problems.relation ? ["bad", L.problems.relation] : null)] : null),
    note(entryNote));
  const blocked = (base !== null && !(base && base.status === "listed")) || entry === undefined || entry === "?" || (entry && entry.status === "listed");
  const rules = rulesOf(S, A, acct);
  const ready = L.ok && !blocked && rules === "none";
  const body = L.body;
  const describe = `${L.model ? "an AI model" : "an agent image"}${L.model ? ` that reads ${bitsWords(INPUTS, body.inputs)} and makes ${bitsWords(OUTPUTS, body.outputs)}` : ""}`;
  const what = ready ? [h("p.m0", tr("This wallet lists "), describe, `, under ${licenseName(body.licenseId)}.`, L.upstream ? tr(" Another company serves it.") : tr` Its files are ${sizeWords(body.totalBytes)}.`),
    h("p.cap.m0", tr("It's public for good: anyone can read it, and no one can delete it. Providers and apps check the files against these fingerprints before they use them."))] : null;
  return {
    fields, ready, what,
    who: whoOf(rules, "This wallet lists it, signs and pays the fee. Only it can withdraw it.", "list a model"),
    spec: () => ({ ...SPECS.REGISTER, signer: acct, body, compare: body }),
    check: () => checkCard(S, [
      ["kind", String(body.kind), L.model ? "an AI model" : "an agent image"],
      ["inputs", String(body.inputs), body.inputs ? `reads ${bitsWords(INPUTS, body.inputs)}` : "nothing: an image"],
      ["outputs", String(body.outputs), body.outputs ? `makes ${bitsWords(OUTPUTS, body.outputs)}` : "nothing: an image"],
      ["filesCid", body.filesCid === "0x" ? "0x" : body.filesCid.slice(-4), body.filesCid === "0x" ? "no files: another company's service" : "the files' ID", body.filesCid !== "0x"],
      ["filesRoot", body.filesRoot === ZERO32 ? "" : body.filesRoot.slice(-4), body.filesRoot === ZERO32 ? "all zeros: no files" : "the files' fingerprint", body.filesRoot !== ZERO32],
      ["totalBytes", String(body.totalBytes), sizeWords(body.totalBytes)],
      ["licenseId", String(body.licenseId), licenseName(body.licenseId)],
      ["licenseClass", String(body.licenseClass), LICENSE_KINDS.find(([v]) => v === body.licenseClass)[2]],
      ["conditions", String(body.conditions), body.conditions ? tr`${CONDITIONS.filter((_, i) => body.conditions & (1 << i)).length} of the license's conditions` : tr("none")],
      ["engines", String(body.engines), engineWords(body.engines) || "none: an image"],
      ["manifestCid", body.manifestCid.slice(-4), "the manifest's ID", true],
      ["manifestSha256", body.manifestSha256.slice(-4), "the manifest's fingerprint", true],
      ["baseModelId", body.baseModelId === ZERO32 ? "" : body.baseModelId.slice(-4), body.baseModelId === ZERO32 ? "all zeros: it comes from no model" : "the model it comes from", body.baseModelId !== ZERO32],
      ["relation", String(body.relation), body.relation ? RELATIONS.find(([v]) => v === body.relation)[2] : tr("none")],
      ["auditRef", "", "empty"],
    ]),
    record: { op: "REGISTER" },
  };
}
const sizeWords = (n) => { const b = BigInt(String(n || "0")); if (b === 0n) return tr("none"); const gb = Number(b) / 1e9; return gb >= 1 ? `${gb.toFixed(gb >= 100 ? 0 : 1)} GB` : tr`${Number(b).toLocaleString("en-US")} bytes`; };
// An entry in a few words, from its record (GET models).
export const entryWords = (e) => (Number(e.kind) === 2 ? "an agent image" : `an AI model that reads ${bitsWords(INPUTS, Number(e.inputs))} and makes ${bitsWords(OUTPUTS, Number(e.outputs))}`) + `, under ${licenseName(e.licenseId)}`;

// MODEL_WITHDRAW.
function withdrawForm(S, A) {
  const F = flow(S), f = F.form || (F.form = {}), busy = isBusy(F), acct = lc(F.account);
  const field = fieldOf(busy);
  const id = lc(String(f.id || "").trim());
  const C = { S, A, F, f, busy, L: { problems: {} } };
  const shape = !id ? null : !isWord(id) ? "A model ID is 0x and 64 characters, digits and a to f." : id === ZERO32 ? "A model ID of all zeros names no model." : null;
  const e = id && !shape ? entryOf(S, A, id) : null;
  let n = null, who = { ok: true, words: tr("The wallet that listed it, so it can withdraw it. It pays the fee.") };
  if (shape) n = ["bad", shape];
  else if (e === undefined) n = ["dim", "Looking it up…"];
  else if (e === "?") n = ["dim", "This validator didn't say. It asks again in a moment."];
  else if (e === false) n = ["bad", "No model on the list has that ID."];
  else if (e && !same(e.registrant, acct)) { n = ["bad", ["Only the wallet that listed it last can withdraw it: ", mono(e.registrant), "."]]; who = { ok: false, words: [tr("Not its lister. Switch in "), F.wallet.info.name || tr("your wallet"), " to ", mono(e.registrant), "."] }; }
  else if (e && e.status !== "listed") n = ["bad", "It's withdrawn already."];
  else if (e) n = ["ok", `Model number ${e.number}, ${entryWords(e)}.`];
  const fields = h("div.card.sendcard", field(tr("Model"), null, lineBox(C, "id", tr("The model's ID"), "0x…"), note(n), id ? null : h("p.cap.m0", tr("Its ID, as Chain shows it on the listing's transaction."))));
  const rules = rulesOf(S, A, acct);
  if (who.ok) who = whoOf(rules, who.words, "withdraw a listing");
  const ready = !!e && typeof e === "object" && same(e.registrant, acct) && e.status === "listed" && rules === "none";
  const body = { modelId: id };
  return {
    fields, ready, who,
    what: ready ? [h("p.m0", tr`Model number ${e.number} comes off the list. New payments can't name it; payments already open go on.`), h("p.cap.m0", tr("The entry stays on the chain. Anyone can list it again, and that wallet becomes its lister."))] : null,
    spec: () => ({ ...SPECS.WITHDRAW, signer: acct, body, compare: body }),
    check: () => checkCard(S, [["modelId", id.slice(-4), tr`model number ${e.number}`, true]]),
    record: { op: "WITHDRAW" },
  };
}

// What to check in the wallet for a transaction: its lines, then the fee
// limit, the draft's own figure once it's back.
const checkTable = (rows) => h("table.idchecktab", h("thead", h("tr", h("th", tr("Your wallet shows")), h("th", tr("Means")))),
  h("tbody", rows.map(([k, v, meaning, ends]) => h("tr", h("td", h("span.idfield", k), v ? [" ", ends ? h("span.idends", "ends ", h("span.tail", v)) : h("span.tail", v)] : null), h("td", meaning || "–")))));
function checkCard(S, lines) {
  const F = flow(S), name = (F.wallet && F.wallet.info.name) || "your wallet", cur = curOf(S);
  const most = F.draft && F.draft.fee ? String(F.draft.fee.maxFee) : F.shownMost;
  const pretty = (x) => `${amount(x, { dp: 18 }).replace(/\.?0+$/, "")} ${cur}`;
  const fee = most ? [["maxFee", most, `at most ${pretty(most)}, written with 18 decimal places`]] : [];
  return h("div.card.you.checkcard.idcheck", h("h3", tr`Check this in ${name}`),
    h("p.small.idwallet", tr`${name} opens a Signature request from this page. Under Message, find these lines.`), checkTable([...lines, ...fee]));
}

// ---------------------------------------------------------------- signing
function actionRow(S, A, form, can) {
  const F = flow(S), name = F.wallet.info.name || "your wallet";
  if (isBusy(F)) {
    const words = F.phase === "signing" ? tr`Waiting for ${name}…` : F.phase === "drafting" ? tr("Getting it ready…") : F.phase === "connecting" ? tr("Connecting…") : tr("Sending…");
    return h("div.card.tight.row.waitcard", { role: "status" }, icon("busy", "g you"), h("div.grow", h("b", words),
      h("p.small.dim.m0", F.phase === "signing" ? tr`Check the table, then sign in ${name}.` : tr("Nothing changes until you sign."))),
      F.phase === "signing" ? btn(tr("Cancel"), { cls: "btn-ghost btn-sm", on: () => { F.req++; Object.assign(F, { phase: "idle", draft: null }); A.rerender(); } }) : null);
  }
  return h("div.signrow", h("div.btns", btn(tr`Sign with ${name}`, { on: () => start(S, A, form), disabled: !can }), btn(tr("Cancel"), { href: "/transactions", cls: "btn-quiet" })),
    can ? h("p.cap", tr("Nothing changes until you sign.")) : null);
}

// The node's refusal as the page says it: the chain's words for a code it
// knows, else its own.
const WORDS = {
  ALREADY_EXISTS: "This exact listing is on the list already.",
  NOT_FOUND: "No model on the list has that ID.",
  TARGET_INACTIVE: "That model was withdrawn.",
  NOT_AUTHORIZED_FOR_OBJECT: "Only the wallet that listed it last can withdraw it.",
  NONCE: "Another transaction from this wallet went first. Try again.",
  EXPIRED: "It expired before it reached a block.",
  FEE_UNCOVERED: "The wallet's balance can't pay the fee.",
  BAD_SIGNATURE: "A signature doesn't match its wallet.",
};
// A listing refused for the entry it comes from: MODEL_REGISTER's 0x1002
// and 0x100F name its field 14, baseModelId, never the listing itself.
const BASE_WORDS = {
  NOT_FOUND: "The model it comes from isn't on the list.",
  TARGET_INACTIVE: "The model it comes from was withdrawn.",
};
const whyWords = (register, name) => (register && BASE_WORDS[name]) || WORDS[name] || null;
export function refusalWords(e) {
  const err = e && e.data && e.data.error && typeof e.data.error === "object" ? e.data.error : null;
  if (err && err.code === "not_admitted") return tr("The chain's rules don't take this yet, so nothing was changed.");
  const m = /^0x[0-9a-fA-F]{4} ([A-Z0-9_]+)/.exec(err ? String(err.message || "") : "");
  if (m && WORDS[m[1]]) return tr`${WORDS[m[1]]} Nothing was changed.`;
  if (e && e.status === 404) return tr("This validator doesn't run the model list, so nothing was changed.");
  if (e && (e.status === 503 || e.status === 504)) return tr("This validator didn't answer in time. Nothing was changed. Try again in a minute.");
  if (m) return tr`The chain refused it (${m[1].toLowerCase().replace(/_/g, " ")}). Nothing was changed.`;
  return tr("This validator couldn't prepare it. Nothing was changed. Try again in a moment.");
}

async function start(S, A, form) {
  const F = flow(S);
  const spec = form.spec();
  if (!spec || !form.ready || !form.who.ok) return;
  const req = ++F.req;
  const name = F.wallet.info.name || "your wallet";
  const shown = F.shownMost;
  const ask = draftReq(spec);
  Object.assign(F, { phase: "drafting", msg: null, draft: null });
  A.rerender();
  let d;
  try {
    const r = await postJson(`${ID_API}/draft`, ask);
    d = r && r.data;
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", msg: refusalWords(e) });
    return A.rerender();
  }
  if (F.req !== req) return;
  const problems = d && d.typedData ? checkIdentityDraft(d.typedData, { spec: { primary: spec.primary, body: spec.fields, structs: spec.structs }, body: spec.compare, principal: null, signer: spec.signer, networkId: S.chain.network_id, txId: d.txId, maxFee: d.fee && d.fee.maxFee, now: nodeNow(S), mainnet: !!(S.session && S.session.network === "mainnet") }) : ["it isn't a draft"];
  if (problems.length) {
    Object.assign(F, { phase: "idle", msg: tr`This validator prepared a different transaction from the one you asked for, so it never reached ${name}: ${problems[0]}. Nothing was changed.` });
    return A.rerender();
  }
  // fees rose since the page showed its limit: show the new one first
  if (shown != null && d.fee && BigInt(String(d.fee.maxFee)) > BigInt(shown)) {
    F.pre = { key: JSON.stringify(ask), state: "ok", maxFee: String(d.fee.maxFee), worst: d.fee.worst != null ? String(d.fee.worst) : null };
    Object.assign(F, { phase: "idle", msg: tr`Fees went up while you filled this in. The fee can now be as much as ${feeAmount(String(d.fee.maxFee), true)} ${curOf(S)}. Check it, then sign again.` });
    return A.rerender();
  }
  // the signing wallet pays: checked again at the draft's own figures
  const bal = (F.ask[`b:${lc(spec.signer)}`] || {}).value;
  if (digits(bal) && BigInt(bal) < reserveOf(String(d.fee.maxFee), d.fee.worst != null ? String(d.fee.worst) : null)) {
    Object.assign(F, { phase: "idle", msg: tr`This wallet holds ${amount(bal)} ${curOf(S)}, less than the fee. Send it a little ${curOf(S)} from another wallet. Nothing was changed.` });
    return A.rerender();
  }
  // the wallet still connected is the one the draft names
  if (!same(F.account, spec.signer)) {
    Object.assign(F, { phase: "idle", msg: tr`${name} is on ${short(F.account)} now. Switch back to ${short(spec.signer)}, then sign again. Nothing was changed.` });
    return A.rerender();
  }
  F.draft = d;
  F.phase = "signing";
  A.rerender();
  let sig;
  try {
    sig = normalizeSig(await F.wallet.provider.request({ method: "eth_signTypedData_v4", params: [F.account, JSON.stringify(d.typedData)] }));
  } catch (e) {
    if (F.req !== req) return;
    Object.assign(F, { phase: "idle", draft: null, msg: e && e.code === 4001 ? tr`You cancelled in ${name}. Nothing was changed.` : tr`${name} didn't sign. Nothing was changed.` });
    return A.rerender();
  }
  if (F.req !== req) return;
  if (!sig) { Object.assign(F, { phase: "idle", draft: null, msg: tr`${name} gave a signature the chain can't use. Nothing was changed.` }); return A.rerender(); }
  F.phase = "sending";
  A.rerender();
  const until = Number(d.typedData.message.header.expiresAt);
  const rec = { ...form.record, at: nodeNow(S), until };
  try {
    const r = await postJson(`${ID_API}/submit`, { unsigned: d.unsigned, signatures: [{ role: 0, keyType: 1, sig }] });
    const id = lc((r && r.data && r.data.txId) || d.txId);
    remember(S, id, rec);
    done(S);
    A.go(txPath(id));
  } catch (e) {
    if (F.req !== req) return;
    // the answer didn't arrive: it may have gone out, and its page follows it
    if (lostAnswer(e)) { remember(S, lc(d.txId), rec); done(S); return A.go(txPath(d.txId)); }
    Object.assign(F, { phase: "idle", draft: null, msg: refusalWords(e) });
    A.rerender();
  }
}
const done = (S) => { const F = flow(S); Object.assign(F, { phase: "idle", msg: null, form: {}, pre: null, draft: null }); for (const k of Object.keys(F.ask)) if (k.startsWith("m:") || k.startsWith("b:") || k.startsWith("r:")) delete F.ask[k]; };

// ---------------------------------------------------------------- after sending
// The changes sent from this tab, so a change's own page can say what it
// was after a reload. Storage can be off: this tab's memory then.
const SENT_KEY = "validator.models.sent";
function remember(S, id, rec) {
  (S.mdSent || (S.mdSent = {}))[lc(id)] = rec;
  try {
    const all = JSON.parse(window.sessionStorage.getItem(SENT_KEY) || "{}") || {};
    all[lc(id)] = rec;
    window.sessionStorage.setItem(SENT_KEY, JSON.stringify(all));
  } catch (_) { /* storage off */ }
}
function recalled(S, id) {
  const m = (S.mdSent || {})[lc(id)];
  if (m) return m;
  try { return (JSON.parse(window.sessionStorage.getItem(SENT_KEY) || "{}") || {})[lc(id)] || null; } catch (_) { return null; }
}
const HEADS = {
  REGISTER: ["Your model is listed.", "Your listing is on its way.", "The model wasn't listed."],
  WITHDRAW: ["Your listing is withdrawn.", "Your withdrawal is on its way.", "The listing wasn't withdrawn."],
};
const STEP = (cls, title, when) => h("div", { class: `step ${cls}` }, h("span.dot", cls === "done" || cls === "ok-final" ? icon("check", "") : null), h("b", title), h("span", when));
// A change's own page: where it is (Signed, In a block, Final), what it
// was, and once a block holds it, its record, as Chain's page shows it.
function changePage(S, A, id) {
  const V = md(S), t = V.tx[id], rec = recalled(S, id), cur = curOf(S);
  const [doneW, goingW, failW] = (rec && HEADS[rec.op]) || [tr("Done."), tr("It's on its way."), tr("It didn't go through.")];
  const link = h("dl.kv", h("dt", tr("Change ID")), h("dd", h("a.mono", { href: `/chain/tx/${id}`, "data-nav": "" }, short(id))));
  if (t === undefined) return h("p.loading", tr("Reading the change…"));
  // Seen in a block that wasn't kept (txstate.js): waiting for a later
  // block; past its expiry, to look for it first. A 503 or no answer
  // leaves the page as it was.
  const m = memo(S), fin = S.chain && S.chain.finalized ? S.chain.finalized.time : null;
  const after = blockAfter(m, afterBlock(m, id, t, { finalTime: fin, until: rec && rec.until, redraw: A && A.rerender ? () => A.rerender() : null }), id, { now: nodeNow(S), at: (ms) => whenHere(sec(ms)) });
  if (after && t === null) return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", after.label ? `${after.label}.` : tr("It hasn't shown up yet.")), h("p.lede", after.note)), h("div.card.txcard", link));
  if (t === null) {
    const until = rec && Number(rec.until);
    if (until && nodeNow(S) < until + 180000) return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("It hasn't shown up yet.")), h("p.lede", tr`It can still go out until ${whenHere(sec(until))}. Don't sign it again before then. This page checks every few seconds.`)), h("div.card.txcard", link));
    return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", tr("No such change here.")), h("p.lede", tr("This validator has no change with that ID."))));
  }
  const rv = V.ex[id] || null;
  const mid = rv ? modelIdOfTx(rv) : null;
  const record = rv ? modelRecord(S, A, rv, mid ? entryOf(S, A, mid) : null) : null;
  if (t.status === "failed") {
    const paid = t.result && digits(String(t.result.feePaid)) ? `${feeAmount(String(t.result.feePaid))} ${cur}` : null;
    const register = rv ? lc(rv.kind) === "0x1001" : !!(rec && rec.op === "REGISTER");
    const words = (t.result && whyWords(register, t.result.name)) || tr("The chain refused it in its block.");
    return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", failW), h("p.lede", words)),
      h("div.card.bad-card.failcard", h("p.statehead.bad", icon("alert", "g"), h("span", tr`Only the fee was paid${paid ? `: ${paid}, from the signing wallet` : ""}, in block ${Number(t.height).toLocaleString("en-US")}. Nothing else changed.`))),
      h("div.card.txcard", link));
  }
  // done as soon as it is in a block with its result, with the note until
  // it is final; one with no result recorded says only where it is
  const final = t.status === "final", inBlock = final || t.status === "in_block";
  const done = final || (inBlock && !!t.result);
  return h("div.idresult", h("div", { "data-answer": "" }, h("h1.h1.mb12", after ? `${after.label || WAITING}.` : done ? doneW : goingW),
    h("p.lede", after ? after.note : final ? afterWords(rec) : done ? `${FINAL_SOON}. ${afterWords(rec)}` : inBlock ? tr`It's in a block. ${FINAL_SOON}. You can close this page.` : tr("It's waiting for a block, which usually takes under a minute."))),
  h("div.card.txcard", h("div.steps.txsteps", STEP("done", tr("Signed"), ""), STEP(inBlock ? "done" : "now", tr("In a block"), t.height != null ? tr`Block ${Number(t.height).toLocaleString("en-US")}` : tr("Waiting")), STEP(final ? "ok-final" : inBlock ? "now" : "", tr("Final"), "")), link),
  record);
}
const afterWords = (rec) => (!rec ? tr("It's on the chain.") : rec.op === "REGISTER" ? tr("Providers and apps can name it now. Only this wallet can withdraw it.") : tr("New payments can't name it. Anyone can list it again."));

// ---------------------------------------------------------------- the record
// A listing's record from the explorer's transaction JSON (node-api TxView,
// with `op`: its type and its fields, chain-api tx_ops): what it listed or
// withdrew, who signed and who paid. Chain's transaction page and a
// change's own page draw it. `entry`: the entry at the head (GET models),
// for its number and whether it is listed now; optional.
// The codes their handlers refuse with (chain-tx codes.rs), by the names
// WORDS says them by; a result gives the code alone.
const CODES = { "0x1002": "NOT_FOUND", "0x1003": "ALREADY_EXISTS", "0x1004": "NOT_AUTHORIZED_FOR_OBJECT", "0x100f": "TARGET_INACTIVE" };
// The `op` type the node names each kind's fields by (chain-api tx_ops:
// its type and snake_case fields).
const OP_TYPES = { "0x1001": "model_register", "0x1002": "model_withdraw" };
// A listing's `op`, only when its type is its kind's; else null.
const opOf = (t) => {
  const op = t && t.op, type = t ? OP_TYPES[lc(t.kind)] : null;
  return type && op && typeof op === "object" && op.type === type ? op : null;
};
// The words the node gives a listing's kind, license class and relation,
// as the chain's numbers.
const KIND_OF = { model: 1, agent_image: 2 };
const CLASS_OF = { permissive: 1, conditional: 2, non_commercial: 3, closed: 4 };
const RELATION_OF = { none: 0, quantized: 1, converted: 2, fine_tuned: 3, distilled: 4, adapter: 5 };
// The entry a listing's transaction names, as the node gives it: a
// withdrawal's `model`, and a listing's, worked out from its body. Null for
// any other.
export function modelIdOfTx(t) {
  const op = opOf(t);
  return op && isWord(op.model) ? lc(op.model) : null;
}
export function modelRecord(S, A, t, entry) {
  const op = opOf(t);
  const id = modelIdOfTx(t);
  if (!op || !id) return null;
  const went = !!(t.result && t.result.ok), from = lc(t.from);
  const e = entry && typeof entry === "object" ? entry : null;
  const who = (a) => h("a.mono", { href: `/chain/account/${a}`, "data-nav": "" }, short(a));
  const idRow = ["Model ID", h("span.mono", { title: id }, short(id, 6, 6))];
  const rows = [];
  if (op.type === "model_register") {
    const model = KIND_OF[op.kind] === 1, engines = Number(op.engines) || 0, upstream = engines === UPSTREAM;
    rows.push([tr("Model"), e && went ? tr`Number ${e.number}${e.status === "listed" ? "" : ", withdrawn since"}` : went ? tr("On the list") : tr("Not listed")]);
    rows.push(idRow);
    rows.push([tr("What it is"), model ? upFirst(`an AI model that reads ${bitsWords(INPUTS, Number(op.inputs))} and makes ${bitsWords(OUTPUTS, Number(op.outputs))}`) : tr("An agent image")]);
    // an engine's own name keeps its case: llama.cpp, never Llama.cpp
    if (model) rows.push([tr("What runs it"), upstream ? tr("Another company's service") : engineWords(engines)]);
    rows.push([tr("License"), `${upFirst(licenseName(op.license_id))}, ${(LICENSE_KINDS.find(([v]) => v === CLASS_OF[op.license_class]) || [0, "", "a kind the chain doesn't list"])[2]}`]);
    const asks = CONDITIONS.filter((_, i) => Number(op.conditions) & (1 << i));
    rows.push([tr("It asks providers"), asks.length ? h("span", asks.map((c, i) => [i ? h("br") : null, c])) : tr("Nothing")]);
    const cid = (x) => K.cidText(String(x || "0x"));
    rows.push([tr("Files"), upstream ? tr("None here: another company serves it") : [h("span.mono", { title: cid(op.files_cid) }, `${cid(op.files_cid).slice(0, 10)}…${cid(op.files_cid).slice(-6)}`), `, ${sizeWords(op.total_bytes)}`]]);
    rows.push([tr("Manifest"), h("span.mono", { title: cid(op.manifest_cid) }, `${cid(op.manifest_cid).slice(0, 10)}…${cid(op.manifest_cid).slice(-6)}`)]);
    if (isWord(op.base_model) && lc(op.base_model) !== ZERO32) rows.push([tr("Comes from"), [upFirst((RELATIONS.find(([v]) => v === RELATION_OF[op.relation]) || [0, "", "a copy"])[2]), " of ", h("span.mono", { title: lc(op.base_model) }, short(op.base_model, 6, 6))]]);
    rows.push([tr("Listed by"), who(from)]);
  } else {
    rows.push([tr("Model"), e ? tr`Number ${e.number}, ${entryWords(e)}` : tr("On the list")]);
    rows.push(idRow);
    rows.push([tr("Withdrawn by"), who(from)]);
    if (went && e) rows.push([tr("Now"), e.status === "listed" ? tr("Listed again since, by another wallet or this one") : tr("Off the list for new payments")]);
  }
  // refused in its block: why, in the chain's words for its code
  const why = t.result && !t.result.ok ? whyWords(op.type === "model_register", CODES[lc(t.result.code)]) : null;
  if (why) rows.push([tr("Why it failed"), tr`${why} Only the fee was paid.`]);
  rows.push([tr("Paid by"), [who(from), ", the signing wallet"]]);
  const head = op.type === "model_register" ? (went ? tr("What it listed") : tr("What it asked to list")) : went ? tr("What it withdrew") : tr("What it asked to withdraw");
  return h("section.section.pvrecord", h("h2.sechead", head), h("div.card.exdlcard", h("dl.exdl.wide", rows.map(([k, v]) => h("div", h("dt", k), h("dd", v))))));
}
