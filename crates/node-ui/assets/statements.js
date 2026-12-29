import { tr } from "./language.js";
// Details on an identity (rule version 10, Fri 4 Dec 2026): what 6529.io
// keeps as an identity's statements, its About text, its links and its
// accounts, kept here as the chain's profile statements
// (PROFILE_STATEMENT_SET and PROFILE_STATEMENT_REMOVE, D192). The chain
// keeps one of an identity's 64 slots for each: a type number, a version
// and a commitment to the words. The words themselves stay in this
// computer's document store (POST /api/v1/chain/id/docs/statement), and a
// detail is shown only when the words this computer has match the chain's
// commitment.
//
// The type numbers are a client convention: the chain reads only a type's
// class, 0x0001 to 0x7FFF for profile content and 0x8000 up for claims only
// a wallet can make. This page offers profile content only. The table
// follows what 6529.io holds (its statement groups and types, and the
// import's `statement.<group>.<type>.<n>` keys); verification posts, which
// claim an account, wait for the claim class.
//
// A detail's document is UTF-8 JSON, its keys in this order:
// {"schema":"6529.StatementDoc.v1","type":<number>,"value":"<the words>"},
// and "label" after "value" for another link. Its commitment is
// H("6529.OffchainDoc.v1", 2, nonce, keccak256(document)), a fresh 32-byte
// nonce each time (P40 5.2, docClass 2).

import { keccak256 } from "./chain.js";

// ---------------------------------------------------------------- the types
export const GROUPS = [
  { key: "about", label: "About" },
  { key: "social", label: "Social media" },
  { key: "contact", label: "Contact" },
  { key: "nft", label: "NFT accounts" },
];
// kind: "about" (free text), "link" (a secure web address), "web" (a web
// address, secure or not), "text" (a name), "phone", "email". `noun` names
// it in a sentence, `from` is the import's key (statement.<group>.<type>),
// `hint` the field's example, an address as a holder types it, without its
// scheme (no asset names a web address: node-ui's assets test), its name
// NAME (no profile link written out: the content check).
const NAME = "username";
const T = (code, group, from, name, kind, noun, hint, more = {}) => ({ code, group, from, name, kind, noun, hint, ...more });
export const TYPES = [
  T(0x0001, "about", "GENERAL.BIO", "About", "about", "About text", "A few words about you"),
  T(0x0101, "social", "SOCIAL_MEDIA_ACCOUNT.X", "X", "link", "X account", `x.com/${NAME}`),
  T(0x0102, "social", "SOCIAL_MEDIA_ACCOUNT.FACEBOOK", "Facebook", "link", "Facebook account", `www.facebook.com/${NAME}`),
  T(0x0103, "social", "SOCIAL_MEDIA_ACCOUNT.LINKED_IN", "LinkedIn", "link", "LinkedIn account", `www.linkedin.com/in/${NAME}`),
  T(0x0104, "social", "SOCIAL_MEDIA_ACCOUNT.INSTAGRAM", "Instagram", "link", "Instagram account", `www.instagram.com/${NAME}`),
  T(0x0105, "social", "SOCIAL_MEDIA_ACCOUNT.TIK_TOK", "TikTok", "link", "TikTok account", `www.tiktok.com/@${NAME}`),
  T(0x0106, "social", "SOCIAL_MEDIA_ACCOUNT.GITHUB", "GitHub", "link", "GitHub account", `github.com/${NAME}`),
  T(0x0107, "social", "SOCIAL_MEDIA_ACCOUNT.REDDIT", "Reddit", "link", "Reddit account", `www.reddit.com/u/${NAME}`),
  T(0x0108, "social", "SOCIAL_MEDIA_ACCOUNT.WEIBO", "Weibo", "link", "Weibo account", `weibo.com/${NAME}`),
  T(0x0109, "social", "SOCIAL_MEDIA_ACCOUNT.SUBSTACK", "Substack", "link", "Substack", `${NAME}.substack.com`),
  T(0x010a, "social", "SOCIAL_MEDIA_ACCOUNT.MEDIUM", "Medium", "link", "Medium account", `medium.com/@${NAME}`),
  T(0x010b, "social", "SOCIAL_MEDIA_ACCOUNT.MIRROR_XYZ", "Mirror.xyz", "link", "Mirror.xyz page", `mirror.xyz/${NAME}`),
  T(0x010c, "social", "SOCIAL_MEDIA_ACCOUNT.YOUTUBE", "YouTube", "link", "YouTube channel", `www.youtube.com/@${NAME}`),
  T(0x010d, "social", "SOCIAL_MEDIA_ACCOUNT.LINKTREE", "Linktree", "link", "Linktree", `linktr.ee/${NAME}`),
  T(0x0201, "contact", "CONTACT.DISCORD", "Discord", "text", "Discord name", "Your Discord name"),
  T(0x0202, "contact", "CONTACT.TELEGRAM", "Telegram", "text", "Telegram name", "Your Telegram name"),
  T(0x0203, "contact", "CONTACT.WECHAT", "WeChat", "text", "WeChat name", "Your WeChat name"),
  T(0x0204, "contact", "CONTACT.PHONE", "Phone", "phone", "phone number", "+1 555 0100"),
  T(0x0205, "contact", "CONTACT.EMAIL", "Email", "email", "email address", "name@example.com"),
  T(0x0206, "contact", "CONTACT.WEBSITE", "Website", "web", "website", "example.com"),
  T(0x0301, "nft", "NFT_ACCOUNTS.SUPER_RARE", "SuperRare", "link", "SuperRare page", `superrare.com/${NAME}`),
  T(0x0302, "nft", "NFT_ACCOUNTS.FOUNDATION", "Foundation", "link", "Foundation page", `foundation.app/@${NAME}`),
  T(0x0303, "nft", "NFT_ACCOUNTS.MAKERS_PLACE", "MakersPlace", "link", "MakersPlace page", `makersplace.com/${NAME}`),
  T(0x0304, "nft", "NFT_ACCOUNTS.KNOWN_ORIGIN", "KnownOrigin", "link", "KnownOrigin page", `knownorigin.io/${NAME}`),
  T(0x0305, "nft", "NFT_ACCOUNTS.PEPE_WTF", "Pepe.wtf", "link", "Pepe.wtf page", `pepe.wtf/${NAME}`),
  T(0x0306, "nft", "NFT_ACCOUNTS.OPENSEA", "OpenSea", "link", "OpenSea page", `opensea.io/${NAME}`),
  T(0x0307, "nft", "NFT_ACCOUNTS.ART_BLOCKS", "Art Blocks", "link", "Art Blocks page", `www.artblocks.io/user/${NAME}`),
  T(0x0308, "nft", "NFT_ACCOUNTS.DECA_ART", "Deca Art", "link", "Deca Art page", `deca.art/${NAME}`),
  T(0x0309, "nft", "NFT_ACCOUNTS.ON_CYBER", "OnCyber", "link", "OnCyber page", `oncyber.io/${NAME}`),
  T(0x030a, "nft", "NFT_ACCOUNTS.THE_LINE", "The Line", "link", "The Line page", `oncyber.io/line/${NAME}`),
  T(0x030b, "nft", "NFT_ACCOUNTS.MANIFOLD", "Manifold", "link", "Manifold page", `manifold.xyz/@${NAME}`),
  T(0x030c, "nft", "NFT_ACCOUNTS.TRANSIENT", "Transient", "link", "Transient page", `transient.xyz/${NAME}`),
  T(0x030d, "nft", "NFT_ACCOUNTS.NINFA", "Ninfa", "link", "Ninfa page", "ninfa.io/user/@artist", { host: "ninfa.io" }),
  T(0x030e, "nft", "NFT_ACCOUNTS.LINK", "Another link", "link", "link", "shop.example/you", { label: true }),
];
export const typeOf = (code) => TYPES.find((t) => t.code === Number(code)) || null;
// The first number of the claim class: only a wallet sets, changes or
// removes one, and this page offers none yet.
export const CLAIMS_FROM = 0x8000;
export const isClaim = (code) => Number(code) >= CLAIMS_FROM;
// An identity's slots: 1 to 64, one detail each.
export const SLOTS = 64;
// The most characters of each kind; 6529.io's limit for a link.
export const MOST = { about: 2000, link: 2048, web: 2048, text: 200, phone: 32, email: 254, label: 40 };

// ---------------------------------------------------------------- what the holder types
// Control characters, and the ones that turn text around, which can make a
// link read as another (6529.io's rule for a link's label).
const SNEAKY = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f؜‎‏‪-‮⁦-⁩]/;
const NEWLINE = /[\n\t]/;
// A web address's two schemes, as URL's protocol names them.
const SECURE = "https:";
const PLAIN = "http:";
const chars = (s) => Array.from(s).length;
// The platform names 6529.io keeps for its own link types: another link's
// label can't be one.
const BUILT_IN = new Set(["art blocks", "deca art", "foundation", "knownorigin", "link", "makersplace", "manifold", "ninfa", "oncyber", "opensea", "other", "pepe.wtf", "superrare", "the line", "transient"]);
// What the value of a detail of type `t` is, as it is kept: trimmed, a
// link in its normal written form. { value } or { problem } (words for the
// holder); null for nothing typed.
export function valueOf(t, raw) {
  const v = String(raw == null ? "" : raw).trim();
  if (!t) return { problem: tr("Choose what to add.") };
  if (!v) return null;
  const most = MOST[t.kind] || MOST.text;
  if (chars(v) > most) return { problem: tr`At most ${most.toLocaleString("en-US")} characters.` };
  if (SNEAKY.test(v) || (t.kind !== "about" && NEWLINE.test(v))) return { problem: tr("Remove the hidden or special characters.") };
  if (t.kind === "link" || t.kind === "web") {
    // typed without its scheme (the site, then the name): the secure one
    const typed = /^[a-z][a-z0-9+.-]*:/i.test(v) ? v : `${SECURE}//${v}`;
    let u;
    try { u = new URL(typed); } catch (_) { u = null; }
    if (!u || !u.hostname || !/\./.test(u.hostname) || !(u.protocol === SECURE || u.protocol === PLAIN)) return { problem: tr`A web address, such as ${t.hint}.` };
    if (u.protocol === PLAIN && t.kind === "link") return { problem: "Use the secure address, the one that starts with https." };
    if (u.username || u.password) return { problem: tr("A web address can't hold a name or password.") };
    if (t.host && !(u.hostname === t.host || u.hostname.endsWith(`.${t.host}`))) return { problem: tr`A ${t.name} address is on ${t.host}.` };
    const out = u.toString();
    if (chars(out) > most) return { problem: tr`At most ${most.toLocaleString("en-US")} characters.` };
    return { value: out };
  }
  if (t.kind === "email" && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return { problem: "An email address, such as name@example.com." };
  if (t.kind === "phone" && !/^\+?[0-9][0-9 ()\-.]{3,30}$/.test(v)) return { problem: tr("Digits, with a + in front for the country if you like.") };
  return { value: v };
}
// Another link's label: 1 to 40 characters, no hidden ones, not one of the
// built-in names. { value } or { problem }; null for nothing typed.
export function labelOf(raw) {
  const v = String(raw == null ? "" : raw).normalize("NFKC").trim();
  if (!v) return null;
  if (chars(v) > MOST.label) return { problem: tr`At most ${MOST.label} characters.` };
  if (SNEAKY.test(v) || /[<>\n\t]/.test(v)) return { problem: tr("Remove the hidden or special characters.") };
  if (BUILT_IN.has(v.toLowerCase())) return { problem: tr("That's the name of one of the choices above. Pick it there.") };
  return { value: v };
}

// ---------------------------------------------------------------- the document
const utf8 = (s) => new TextEncoder().encode(String(s));
const hexOf = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const bytesOf = (hex) => (String(hex).replace(/^0x/i, "").match(/../g) || []).map((b) => parseInt(b, 16));
export const SCHEMA = "6529.StatementDoc.v1";
// A detail's document, its bytes: the keys always in this order.
export function docBytes(type, value, label) {
  const o = { schema: SCHEMA, type: Number(type), value: String(value) };
  if (label != null && label !== "") o.label = String(label);
  return utf8(JSON.stringify(o));
}
// A document's words, read back: { type, value, label } or null when it
// isn't a detail's document.
export function readDoc(bytes) {
  let o;
  try { o = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch (_) { return null; }
  if (!o || typeof o !== "object" || o.schema !== SCHEMA || !Number.isInteger(o.type) || typeof o.value !== "string") return null;
  if (o.label != null && typeof o.label !== "string") return null;
  return { type: o.type, value: o.value, label: o.label || null };
}
// H("6529.OffchainDoc.v1", 2, nonce, keccak256(doc)): P40 5.2's commitment,
// docClass 2, as the chain's record and the document store compute it.
export function commitment(nonce, bytes) {
  const tag = bytesOf(keccak256(utf8("6529.OffchainDoc.v1")));
  const two = new Array(31).fill(0).concat([2]);
  return "0x" + keccak256([...tag, ...two, ...bytesOf(nonce), ...bytesOf(keccak256(Array.from(bytes)))]);
}
// 32 fresh random bytes, never all zero (P37 DR2): a new one for every
// document, so the chain's record says nothing about the words.
export function freshNonce(rand = (b) => globalThis.crypto.getRandomValues(b)) {
  for (;;) {
    const b = rand(new Uint8Array(32));
    if (b.some((x) => x !== 0)) return "0x" + hexOf(b);
  }
}
// Bytes as the document routes carry them: base64, padded.
export function toBase64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
export function fromBase64(text) {
  try { return Uint8Array.from(atob(String(text)), (c) => c.charCodeAt(0)); } catch (_) { return null; }
}

// ---------------------------------------------------------------- what the chain holds
// A slot's record as the node lists it (GET identities/{p}/statements):
// { slot, type, walletOnly, version, contentHash, setBy }. The lowest slot
// no record holds, or null when all 64 do.
export function freeSlot(rows, pending = []) {
  const used = new Set([...(rows || []).map((r) => Number(r.slot)), ...pending.map(Number)]);
  for (let s = 1; s <= SLOTS; s++) if (!used.has(s)) return s;
  return null;
}
// What this computer can show of a record, given the document route's
// answer (GET docs/{contentHash}: { kind, doc, nonce }; null for none):
// { state: "ok", value, label }, or { state: "missing" } when this
// computer doesn't have the words, or { state: "mismatch" } when the words
// it has don't make the chain's commitment, or aren't a document of the
// record's type. A mismatch is never shown.
export function checkStored(row, got) {
  if (!got) return { state: "missing" };
  const bytes = fromBase64(got.doc);
  if (!bytes || !/^0x[0-9a-fA-F]{64}$/.test(String(got.nonce || ""))) return { state: "mismatch" };
  if (commitment(got.nonce, bytes).toLowerCase() !== String(row.contentHash).toLowerCase()) return { state: "mismatch" };
  const d = readDoc(bytes);
  if (!d || d.type !== Number(row.type)) return { state: "mismatch" };
  return { state: "ok", value: d.value, label: d.label };
}
// A detail as one line of words: its kind's name, another link by its
// label when the label passes the checks a new one does (another app may
// have written it), and a kind this page doesn't know by its number, as
// the spec's client conventions say ("Detail type 1234").
export function detailName(t, label, code) {
  if (!t) return `Detail type ${Number(code)}`;
  if (t.label && label) {
    const l = labelOf(label);
    if (l && l.value === label) return label;
  }
  return t.name;
}
