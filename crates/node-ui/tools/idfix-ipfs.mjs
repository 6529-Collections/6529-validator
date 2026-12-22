// The identity's document from IPFS as this node answers for it, made-up
// node answers for the page's renders: northlight's own page while its
// document is on its way to this computer, with the picture its document
// names kept out by the block list, while the chain still names the
// import's own document, and on a computer that fetches none; and
// emberwick's page while the import is still running. Every handle,
// wallet, CID and figure here is made up. tools/idpageshots.mjs adds
// `scenarios`.

import { createHash } from "node:crypto";
import { DOC_CID, MINE, P, PRIMARY, THIRD, VALIDATOR, profileDoc, routes as shell } from "./idfix-shell.mjs";
import { EMBER } from "./idfix-others.mjs";

const ID = "/api/v1/chain/id";
const DOC = `${ID}/docs/${DOC_CID}?principal=${P}`;
// a made-up picture's CID
const PICTURE = "0x01551220" + "5e".repeat(32);

// the import's own document, version 1, written at height 212, before the
// import's last height (900): a Website statement and no `website`
const IMPORTED = profileDoc(P, {
  bio: "Collector and builder. Here for the long run: art, open networks and the people who make them.",
  banner1: "#1f3a8a",
  banner2: "#0f766e",
  classification: "PSEUDONYM",
  "statement.CONTACT.DISCORD.0": "northlight",
  "statement.CONTACT.WEBSITE.0": "https://northlight.example",
});
const IMPORTED_CID = "0x01551220" + createHash("sha256").update(IMPORTED).digest("hex");
// its read, as the page asks for it
export const IMPORTED_URL = `${ID}/docs/${IMPORTED_CID}?principal=${P}`;
export const IMPORTED_MINE = { ...MINE, profile: { docCid: IMPORTED_CID, version: 1, updatedHeight: 212 } };
export const importedRoutes = () => {
  const out = {};
  for (const w of [VALIDATOR, PRIMARY, THIRD]) out[`${ID}/identities/by-wallet/${w}?at=head`] = { ...shell[`${ID}/identities/by-wallet/${w}?at=head`], data: IMPORTED_MINE };
  out[`${ID}/identities/${P}?at=head`] = { ...shell[`${ID}/identities/${P}?at=head`], data: IMPORTED_MINE };
  out[IMPORTED_URL] = { ...shell[DOC], data: { ...shell[DOC].data, doc: Buffer.from(IMPORTED).toString("base64") } };
  return out;
};

// the membership read while the import is still running: its height isn't
// final yet (0)
const importRunning = () => {
  const m = shell[`${ID}/membership?at=head`];
  return { ...m, data: { ...m.data, import: { ...m.data.import, next: 1200, doneHeight: 0, completed: false } } };
};

export const routes = {};

export const scenarios = {
  docwait: {
    path: "/identity",
    expect: { has: "#idp-who" },
    routes: { [DOC]: { __status: 404, body: { error: { code: "fetching", message: "This computer is fetching it." } } } },
    must: ["These details aren't on this computer yet."],
    words: "Your own identity while its document is on its way to this computer: the picture and banner in the ID's colours",
  },
  picblocked: {
    path: "/identity",
    expect: { has: "#idp-who" },
    routes: { [DOC]: { ...shell[DOC], data: { ...shell[DOC].data, images: { picture: { cid: PICTURE, state: "blocked", source: "document" }, banner: null } } } },
    must: ["This picture isn't shown."],
    words: "Your own identity whose document's picture the block list keeps out",
  },
  imported: {
    path: "/identity",
    expect: { has: "#idp-who" },
    routes: importedRoutes(),
    // the statement's name: a row of the details, or on a phone the closed
    // fold's list of them
    must: ["Website"],
    words: "Your own identity while the chain names the import's own document: no website in the header, its Website statement among the details",
  },
  docoff: {
    path: "/identity",
    expect: { has: "#idp-who" },
    routes: { [DOC]: { __status: 404, body: { error: { code: "off", message: "This computer doesn't fetch identities' details." } } } },
    must: ["This computer doesn't fetch identities' details."],
    mustNot: ["aren't on this computer yet"],
    words: "Your own identity on a computer that fetches no identity's details (fetching off, or no gateway): nothing is coming, and the page says so",
  },
  // your own page waits for the import to finish; another identity's page
  // is shown while it runs
  importrunning: {
    path: `/identity/${EMBER}`,
    expect: { has: "#idp-who" },
    routes: { [`${ID}/membership?at=head`]: importRunning() },
    must: ["emberwick"],
    mustNot: ["emberwick.example"],
    words: "Another identity's page while the import is still running: its version 1 document counts as the import's until the import ends, so the website it holds isn't shown (novalidators shows it, the import done)",
  },
};
