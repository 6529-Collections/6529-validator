// The identity's document and pictures as this node gives them
// (chain-api's docs/ipfs.rs), on the identity page (idwho.js): the read
// names the identity, a checked picture is drawn from this node's picture
// route, the colours stand in otherwise (the spec's table), and the page
// says when the document isn't here yet or is kept out. The node's answers
// are tools/idfix-shell.mjs's and the made-up ones below: every handle,
// wallet, picture and figure here is made up.
//
//   node --test crates/node-ui/tools/idipfs.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom, textOf as rawText, all } from "./dom.mjs";

const textOf = (n) => rawText(n).replace(/ ([,.])/g, "$1");
installDom();
const X = await import("../assets/idpage.js");
const WHO = await import("../assets/idwho.js");
const F = await import("./idfix-shell.mjs");
const I = await import("./idfix-ipfs.mjs");
await X.loaded;
X.useSections({ wallets: null, validators: null, collection: null, control: null, history: null });

const ID = "/api/v1/chain/id";
const DOC_URL = `${ID}/docs/${F.DOC_CID}?principal=${F.P}`;
// a made-up picture's and banner's CIDs
const PIC = "0x01551220" + "ab".repeat(32);
const BAN = "0x01551220" + "cd".repeat(32);
const CHAIN = { state: "live", rule_version: 12, network_id: "0x" + "4e".repeat(32), currency: { symbol: "$fake6529", asset_id: "0x" + "80".repeat(32), decimals: 18, test: true } };

// The page's state with the document read answering `doc`: an answer, or a
// failure `{ status, code }` as the page keeps it.
function state(doc) {
  const answers = {};
  for (const [url, v] of Object.entries(F.routes)) answers[url] = v.__status ? { error: "Not on this validator.", status: v.__status } : v;
  if (doc !== undefined) answers[DOC_URL] = doc && doc.status ? { error: "Not on this validator.", ...doc } : doc;
  else delete answers[DOC_URL];
  const r = F.routes;
  return {
    path: "/identity", session: { admin: true, mode: "node", reads: true }, chain: CHAIN,
    chainMe: { wallet: F.VALIDATOR }, awards: { account: F.VALIDATOR }, now: () => F.NOW / 1000,
    idv: { ops: r[`${ID}/ops`].data, membership: r[`${ID}/membership?at=head`].data, mine: F.MINE, mineFor: F.VALIDATOR, totals: r[`${ID}/ratings/totals/${F.P}?at=head`].data,
      stmts: r[`${ID}/identities/${F.P}/statements?at=head`].data, docs: {}, tx: {} },
    idp: { answers, ownAt: {}, seq: 0, visit: null, since: 0 },
  };
}
const actions = () => ({ went: null, rerender() {}, go() {}, flash() {} });
const who = (S) => all(X.idPage(S, actions()).main, "section#idp-who")[0];
// the document's answer with `images`
const withImages = (images) => ({ ...F.routes[DOC_URL], data: { ...F.routes[DOC_URL].data, images } });
const image = (cid, state) => ({ cid, state, source: "document" });

test("the document read names the identity, in lower case, and asks again soon only while something is on its way", () => {
  assert.equal(WHO.docUrl(F.DOC_CID.toUpperCase().replace("0X", "0x"), F.P.toUpperCase().replace("0X", "0x")), DOC_URL);
  const ctx = { identity: F.MINE, principalId: F.P, mine: true };
  const doc = (data) => WHO.reads(ctx, data).find((r) => r.key === "doc");
  assert.equal(doc({}).url, DOC_URL);
  assert.equal(doc({}).own, true);
  assert.equal(doc({}).every, 600_000);
  assert.equal(doc({ doc: { error: "x", status: 404, code: "fetching" } }).every, 5000);
  assert.equal(doc({ doc: { error: "x", status: 404, code: "not_yet" } }).every, 600_000);
  assert.equal(doc({ doc: withImages({ picture: image(PIC, "fetching"), banner: null }) }).every, 5000);
  assert.equal(doc({ doc: withImages({ picture: image(PIC, "ready"), banner: null }) }).every, 600_000);
});

test("the picture and banner, by the spec's table, in one function", () => {
  const f = { banner1: "#1f3a8a", banner2: "#0f766e" };
  // no checked picture: the ID's colours; the banner the document's
  let l = WHO.looks(F.P, f, null);
  assert.deepEqual(l.picture, { src: null, colours: WHO.idColours(F.P), blocked: false });
  assert.deepEqual(l.banner, { src: null, colours: ["#1f3a8a", "#0f766e"], blocked: false });
  // a checked picture and banner image, from this node's picture route
  l = WHO.looks(F.P, { banner1: "bafkreiexample", banner2: "#0f766e" }, { picture: image(PIC, "ready"), banner: image(BAN, "ready") });
  assert.equal(l.picture.src, `${ID}/media/${PIC}`);
  assert.equal(l.banner.src, `${ID}/media/${BAN}`);
  // under the banner image, the ID's colours: banner1 isn't a colour
  assert.deepEqual(l.banner.colours, WHO.idColours(F.P));
  // fetching, not yet, kept out, or no list yet: the colours
  for (const s of ["fetching", "not_yet", "blocked", "no_list", "off"]) assert.equal(WHO.looks(F.P, f, { picture: image(PIC, s) }).picture.src, null, s);
  assert.equal(WHO.looks(F.P, f, { picture: image(PIC, "blocked") }).picture.blocked, true);
});

// Must fail: a page that builds a picture's address from whatever the
// answer says.
test("only a CID of the form the node checks becomes a picture's address", () => {
  for (const cid of ["https://pictures.example/p.png", "//pictures.example/p.png", "0x01551220", `${PIC}/../x`, "bafkreiexample", null]) {
    assert.equal(WHO.looks(F.P, null, { picture: image(cid, "ready") }).picture.src, null, String(cid));
  }
});

test("what the page says while the document isn't here, when it is kept out, and when its picture is", () => {
  const look = (images) => WHO.looks(F.P, null, images);
  assert.equal(WHO.docLine(F.MINE, undefined, look(null)), null);
  for (const code of ["fetching", "not_yet", "not_named"]) assert.equal(WHO.docLine(F.MINE, { error: "x", status: 404, code }, look(null)), WHO.DOC_NOT_YET);
  // Must fail: "yet" where nothing is coming (fetching off, or no gateway)
  assert.equal(WHO.docLine(F.MINE, { error: "x", status: 404, code: "off" }, look(null)), WHO.DOC_NOT_FETCHED);
  assert.equal(WHO.DOC_NOT_FETCHED, "This computer doesn't fetch identities' details.");
  assert.equal(WHO.docLine(F.MINE, { error: "x", status: 410, code: "blocked" }, look(null)), WHO.DOC_NOT_SHOWN);
  // a document that fails a check reads as none, with no line
  assert.equal(WHO.docLine(F.MINE, { error: "x", status: 422, code: "wrong" }, look(null)), null);
  const blocked = { picture: image(PIC, "blocked") };
  assert.equal(WHO.docLine(F.MINE, withImages(blocked), look(blocked)), WHO.PICTURE_NOT_SHOWN);
  assert.equal(WHO.docLine({ ...F.MINE, profile: null }, { error: "x", status: 404 }, look(null)), null);
  assert.equal(WHO.DOC_NOT_YET, "These details aren't on this computer yet.");
  assert.equal(WHO.PICTURE_NOT_SHOWN, "This picture isn't shown.");
});

test("on the page: a checked picture as an image from this node, the document's banner colours, no style attribute", () => {
  const w = who(state(withImages({ picture: image(PIC, "ready"), banner: null })));
  const img = all(w, "img.idp-pfpimg")[0];
  assert.ok(img, "the picture");
  assert.equal(img.getAttribute("src"), `${ID}/media/${PIC}`);
  assert.equal(img.getAttribute("alt"), "");
  assert.equal(all(w, "svg.idp-pfpsvg").length, 0);
  assert.equal(all(w, "img.idp-bannerimg").length, 0);
  const stops = [...new Set(all(all(w, "svg.idp-bannersvg")[0], "stop").map((x) => x.getAttribute("stop-color")))];
  assert.deepEqual(stops, ["#1f3a8a", "#0f766e"]);
  assert.equal(all(w, "[style]").length, 0);
  assert.doesNotMatch(textOf(w), /aren't|isn't shown/);
});

test("on the page: the document on its way, kept out, or its picture kept out, each said once in plain words", () => {
  const line = (doc) => { const l = all(who(state(doc)), "p.idp-docline"); return l.length ? textOf(l[0]) : null; };
  assert.equal(line({ status: 404, code: "fetching" }), WHO.DOC_NOT_YET);
  assert.equal(line({ status: 410, code: "blocked" }), WHO.DOC_NOT_SHOWN);
  assert.equal(line(withImages({ picture: image(PIC, "blocked"), banner: null })), WHO.PICTURE_NOT_SHOWN);
  assert.equal(line(withImages({ picture: image(PIC, "ready"), banner: null })), null);
  // without the document: the ID's colours on both, no About
  const w = who(state({ status: 404, code: "not_yet" }));
  const stops = [...new Set(all(w, "stop").map((x) => x.getAttribute("stop-color")))];
  assert.deepEqual(stops, WHO.idColours(F.P));
  assert.equal(all(w, "img").length, 0);
});

test("the document's statements as details, named as the chain's, without one the chain's list says already", () => {
  const f = {
    "statement.CONTACT.DISCORD.0": "northlight",
    "statement.NFT_ACCOUNTS.LINK.0": "https://shop.example/northlight",
    "statement.NFT_ACCOUNTS.LINK.0.comment": "My shop",
    "statement.SOCIAL_MEDIA_ACCOUNT.BLUESKY.0": "northlight.example",
    "statement.SOCIAL_MEDIA_ACCOUNT.X.0": "https://posts.example/northlight",
    "statement.SOCIAL_MEDIA_ACCOUNT.X.0.comment": "the old one",
    "statement.SOCIAL_MEDIA_ACCOUNT.X.1": " ",
    bio: "plain words",
  };
  const rows = WHO.docRows(f);
  assert.deepEqual(rows.map((r) => [r.from, r.shown.value]), [
    ["CONTACT.DISCORD", "northlight"],
    ["NFT_ACCOUNTS.LINK", "https://shop.example/northlight"],
    ["SOCIAL_MEDIA_ACCOUNT.BLUESKY", "northlight.example"],
    ["SOCIAL_MEDIA_ACCOUNT.X", "https://posts.example/northlight"],
  ]);
  assert.equal(rows[0].t.name, "Discord");
  assert.equal(rows[2].t, null, "a type this page has no name for");
  assert.ok(rows.every((r) => r.fromDoc && r.shown.state === "ok"));
  // the chain's Discord detail says the same: left out
  const chain = [{ t: rows[0].t, shown: { state: "ok", value: "northlight" } }];
  assert.deepEqual(WHO.docExtra(chain, f).map((r) => r.from), ["NFT_ACCOUNTS.LINK", "SOCIAL_MEDIA_ACCOUNT.BLUESKY", "SOCIAL_MEDIA_ACCOUNT.X"]);
  assert.deepEqual(WHO.docRows(null), []);
});

// Must fail: a website read from a Website statement.
test("the website: the document's own `website` only, never a Website statement", () => {
  assert.equal(WHO.websiteText({ website: " a.example ", "statement.CONTACT.WEBSITE.0": "b.example" }), "a.example");
  assert.equal(WHO.websiteText({ "statement.CONTACT.WEBSITE.0": "https://b.example/" }), "");
  assert.equal(WHO.websiteOf({ "statement.CONTACT.WEBSITE.0": "https://b.example/" }), null);
  assert.equal(WHO.websiteOf({}), null);
  assert.equal(WHO.websiteText(null), "");
});

test("the import's own document: version 1, written at or below the import's last height, or that height not read yet", () => {
  const at = (version, updatedHeight) => ({ profile: { docCid: F.DOC_CID, version, updatedHeight } });
  assert.equal(WHO.isImported(at(1, 212), 900), true);
  assert.equal(WHO.isImported(at(1, 900), 900), true);
  assert.equal(WHO.isImported(at(1, 212), null), true);
  assert.equal(WHO.isImported(at(1, 901), 900), false);
  assert.equal(WHO.isImported(at(2, 212), 900), false);
  assert.equal(WHO.isImported({ profile: null }, 900), false);
  assert.equal(WHO.doneHeightOf(F.routes[`${ID}/membership?at=head`]), 900);
  assert.equal(WHO.doneHeightOf({ error: "Not on this validator.", status: 503 }), null);
  assert.equal(WHO.doneHeightOf(undefined), null);
  // Must fail: an import still running counts as finished. Its doneHeight
  // is 0 until it completes, so every version 1 document would read as one
  // the holder signed.
  const membership = (im) => ({ read: { at: "head" }, data: { import: im } });
  const running = (count, next, completed) => membership({ count, next, doneHeight: 0, completed });
  assert.equal(WHO.doneHeightOf(running(5, 2, false)), null);
  assert.equal(WHO.isImported(at(1, 212), WHO.doneHeightOf(running(5, 2, false))), true);
  assert.equal(WHO.isImported(at(1, 212), WHO.doneHeightOf(membership({ count: 5, next: 2, doneHeight: 0 }))), true);
  // completed, its height counts; no import at all, every document is signed
  assert.equal(WHO.doneHeightOf(membership({ count: 5, next: 5, doneHeight: 300, completed: true })), 300);
  assert.equal(WHO.isImported(at(1, 212), WHO.doneHeightOf(running(0, 0, false))), false);
  // the page asks for that height only for a version 1 document
  const asks = (id) => WHO.reads({ identity: id, principalId: F.P, mine: true }, {}).find((r) => r.key === "membership");
  assert.equal(asks(F.MINE), undefined);
  assert.equal(asks(I.IMPORTED_MINE).url, `${ID}/membership?at=head`);
});

// Must fail: a header that shows the import's own document's website, its
// Website statement, or any contact statement.
test("on the page: the header's website only from a document the holder signed, and no contact statement in the header", () => {
  const page = (S) => X.idPage(S, actions()).main;
  const head = (S) => all(page(S), "div.idp-head")[0];
  // the holder's own document: its website, linked
  const signed = state(F.routes[DOC_URL]);
  assert.deepEqual(all(all(head(signed), "span.idp-site")[0], "a").map((a) => a.getAttribute("href")), ["https://northlight.example"]);
  // the import's own: none in the header, its statements among the details
  const S = state(undefined);
  Object.assign(S.idp.answers, I.importedRoutes());
  S.idv = { ...S.idv, mine: I.IMPORTED_MINE };
  assert.equal(all(head(S), "span.idp-site").length, 0);
  assert.doesNotMatch(textOf(head(S)), /northlight.example|Discord|Website/);
  assert.match(textOf(page(S)), /northlight.example/);
  // nor a `website` the import's own document held
  const withSite = F.profileDoc(F.P, { website: "https://northlight.example" });
  S.idp.answers[I.IMPORTED_URL] = { ...S.idp.answers[I.IMPORTED_URL], data: { kind: "profile", doc: Buffer.from(withSite).toString("base64") } };
  assert.equal(all(head(S), "span.idp-site").length, 0);
  // a document the holder signed with a Website statement and no `website`:
  // none in the header, the statement among the details
  const stmtOnly = F.profileDoc(F.P, { "statement.CONTACT.WEBSITE.0": "https://northlight.example" }, 2);
  const S2 = state({ ...F.routes[DOC_URL], data: { kind: "profile", doc: Buffer.from(stmtOnly).toString("base64") } });
  assert.equal(all(head(S2), "span.idp-site").length, 0);
  assert.match(textOf(page(S2)), /northlight.example/);
  for (const s of [signed, S]) assert.doesNotMatch(textOf(head(s)), /Discord/);
});

// Must fail: the note under your own details claiming the document's rows,
// its website and statements, which every node now shows.
test("on your own page: the note says only the details you added here stay on this computer", () => {
  assert.equal(WHO.DETAILS_NOTE, "Only this computer shows the details you added here. Other computers show your identity without them.");
  const stmt = F.profileDoc(F.P, { "statement.CONTACT.WEBSITE.0": "https://northlight.example", website: "https://northlight.example" }, 2);
  const S = state({ ...F.routes[DOC_URL], data: { kind: "profile", doc: Buffer.from(stmt).toString("base64") } });
  const t = textOf(X.idPage(S, actions()).main);
  // the chain's rows, then the document's Website statement, then the note
  assert.match(t, /Contact Discord .* Website https:\/\/northlight\.example Only this computer shows the details you added here\. Other computers show your identity without them\./);
  assert.doesNotMatch(t, /shows these details/);
});
