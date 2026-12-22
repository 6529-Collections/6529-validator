// The families' modules, in one list, for the Transactions page. Each
// family's file exports what it adds to the page's shared parts:
// - txEntries(S, o): its group and entries on Transactions, each naming
//   the operation it sends and the route of its screen;
// - txRecords: a sentence for each operation code it adds, for records.js;
// - txWaiting(S, reads): its items for Waiting for you;
// - txReads(S): the node reads its entries and waiting items need.
// transactions.js, records.js and waiting.js read this list, so adding a
// family is one line here. An entry shows only when the chain runs its
// operation now (GET ops, lib.js opsOpen), never by a rule version number.
//
// The shapes, which tools/txfamilies312.test.mjs holds every module here to:
// - txEntries(S, o) gives null or { key, label, entries: [{ route, glyph,
//   name, line, op, start? }] }. A group whose key the page or an earlier
//   family already has adds its entries to that group. `op` is the
//   operation the screen sends, by the name GET ops lists; `start(S)`, if
//   any, runs as the entry is opened, so its screen opens empty. `o`:
//   { identity, has, cur, startIdentity, reads } (transactions.js).
// - txRecords is { "0x0130": { label, did(t, ctx), ask(t, ctx), subject?,
//   refused? } }, records.js TYPES' shape. A code is defined once, in TYPES
//   or by one family.
// - txWaiting(S, reads) gives [{ key, count, words, route }]; [] when there
//   are none.
// - txReads(S) gives [{ key, url, every? }]: each node read the family
//   needs, its key unique among every family's ("ethereum.lines").
//   Transactions asks them through app.js's get as it opens and once a
//   minute after, or less often (transactions.js familyReads), and the
//   family gets the answers back by key, as `o.reads` and `reads`: null
//   for a route the node hasn't, the last answer when a read fails, no key
//   until one answered.
// - A txRecords type may add `link(t, ctx)`: { label, href, words }, a page
//   of this app a record of it opens ("Open this escrow"), drawn once the
//   transaction went through (records.js pageLink).
//
// Only transactions.js and waiting.js import this file, so a family never
// imports it: records.js takes the families' records from here
// (useFamilyRecords) and imports no family list itself.

import { useFamilyRecords } from "./records.js";
import * as identity from "./identity.js";
import * as idextras from "./idextras.js";
import * as models from "./models.js";
import * as providers from "./providers.js";
import * as ptdh from "./ptdh.js";
import * as rules from "./rules.js";
import * as wallet from "./wallet.js";
import * as assets from "./assets.js";
import * as nft from "./nft.js";
import * as market from "./market.js";
import * as curation from "./curation.js";
import * as settle from "./settle.js";
import * as txcancel from "./txcancel.js";

// settle last, as its family's own test holds; Cancel is the only family
// entry in Money, so it stays last there
export const FAMILIES = [identity, idextras, providers, models, ptdh, rules, wallet, txcancel, assets, nft, market, curation, settle];

useFamilyRecords(FAMILIES);
