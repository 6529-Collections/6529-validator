// The identity page (assets/idpage.js and its sections) rendered from the
// real assets in headless Chrome: a small server serves assets/ and answers
// /api/v1 from every tools/idfix-*.mjs's `routes` (merged in file order; an
// answer with `__status` is that status with `body`), then from the fake
// node's chain story (tools/fakechain.json) and tools/fixtures.mjs for the
// rest of the page. Every handle, wallet and figure is made up.
//
// The fixtures describe one identity (northlight: level 134, REP
// 4,952,507 from 236 raters in 497 ratings, TDH 91,204,330, three
// wallets). Where two give the same route, the one whose section is about
// it wins: Wallets and
// money for a wallet's rules, its money waiting and the identity's account;
// Collection and Control for holdings, assets and delegations. A fixture's
// `missing` URLs answer 404, its `session` joins GET /api/v1/session, and
// a wallet app named Rabby, holding the primary wallet, is announced in the
// page (EIP-6963), as a browser with Rabby would.
//
//   node crates/node-ui/tools/idpageshots.mjs [--out DIR] [--only a,b] [--widths 1440,390] [--port 4517] [--tab-folds a,b]
//
// Writes (DIR defaults to build/renders/<full head sha>, with HEAD.txt) DIR/<scenario>.<theme>.<width>.png, the whole page, and
// <scenario>.<theme>.<width>.fold.png, the first screen; for the scenarios
// named in --tab-folds (identity and seen unless said), each tab's first
// screen, <scenario>.<theme>.<width>.tab-<tab>.png; <scenario>.txt,
// the page's visible words (dark, the widest); INDEX.txt, one line per
// file; and DIR/report.json with each render's checks: no request off the page's
// origin, no console error, no horizontal scroll, no text under 12 px, no
// style attribute. One headless Chrome, no window; it is killed at the end
// or on any failure, and each page has its own time limit; nothing is
// fetched from the internet. A fixture may add scenarios of its own:
// `export const scenarios = { name: { path, expect: { has } } }`. A
// scenario may also name the wallet Rabby holds (`wallet`), what a person
// presses once the page is up (`press`: [selector, words] pairs), and the
// words the page must and mustn't show after (`must`, `mustNot`); a render
// that misses one fails its checks.

import { createServer } from "node:http";
import { spawn, execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname, extname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { installDom } from "./dom.mjs";

installDom();
const F = await import("./fixtures.mjs");
const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = join(HERE, "..", "assets");
const args = process.argv.slice(2);
const arg = (k, d) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
// Each run goes in a folder of its own, named for the commit it renders
// (DIR/<full head sha>), never over an earlier one; a tree with changes
// not yet committed isn't that commit, so it isn't rendered there.
// Only a run from the command line does this; a test that imports the
// fixtures here neither reads git nor makes a folder.
const MAIN = !!process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
const git = (...a) => execFileSync("git", ["-C", HERE, ...a], { encoding: "utf8" }).trim();
const SHA = MAIN ? git("rev-parse", "HEAD") : "";
if (MAIN && !args.includes("--out") && git("status", "--porcelain", "--", join(HERE, ".."))) { console.error("idpageshots: crates/node-ui has changes not committed; commit them first (or pass --out)"); process.exit(1); }
// by default under the checkout's target folder, which git ignores
const OUT = arg("--out", join(HERE, "..", "..", "..", "target", "idpage-renders", SHA));
const ONLY = arg("--only", null);
const WIDTHS = arg("--widths", "1440,390").split(",").map(Number);
const PORT = Number(arg("--port", "4517"));
const TAB_FOLDS = arg("--tab-folds", "identity,seen").split(",").filter(Boolean);
const CHROME = process.env.CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe";
const PAGE_LIMIT_MS = 45000;
if (MAIN) {
  if (existsSync(OUT) && readdirSync(OUT).length) { console.error(`idpageshots: ${OUT} already holds a run; renders never go over an earlier one`); process.exit(1); }
  mkdirSync(OUT, { recursive: true });
  writeFileSync(join(OUT, "HEAD.txt"), SHA + "\n");
}

// ---------------------------------------------------------------- the fixtures
// the shell's first, the rest by name; then each route its own section's
const FIXES = readdirSync(HERE).filter((f) => /^idfix-[a-z0-9-]+\.mjs$/.test(f)).sort((a, b) => (a === "idfix-shell.mjs" ? -1 : b === "idfix-shell.mjs" ? 1 : a.localeCompare(b)));
const OWNS = { "idfix-wallets.mjs": /\/api\/v1\/chain\/account\/|\/chain\/id\/held\/|\/chain\/id\/wallets\//, "idfix-more.mjs": /\/chain\/id\/(holdings|assets)\/by-wallet\/|\/chain\/id\/delegations\// };
export const ROUTES = {};
const EXTRA = {};
export const SESSION = {};
const MODS = {};
for (const f of FIXES) MODS[f] = await import(pathToFileURL(join(HERE, f)).href);
for (const f of FIXES) {
  const m = MODS[f];
  Object.assign(ROUTES, m.routes || {});
  for (const u of m.missing || []) ROUTES[u] = { __status: 404, body: { read: { at: "head" }, error: { code: "not_found", message: "none on the chain" } } };
  Object.assign(EXTRA, m.scenarios || {});
  Object.assign(SESSION, m.session || {});
}
for (const [f, re] of Object.entries(OWNS)) {
  const m = MODS[f];
  if (!m) continue;
  for (const [u, v] of Object.entries(m.routes || {})) if (re.test(u)) ROUTES[u] = v;
}
const SHELL = await import("./idfix-shell.mjs");
const NOW = SHELL.NOW;
const DAYMS = 86400000;
const FAKE = JSON.parse(readFileSync(join(HERE, "fakechain.json"), "utf8"));
const LIVE = FAKE.stories.awards;

// Each state: its page, what it waits for, the answers it changes
// (`routes`), and whether it is the desktop app's window (`app`: the page
// talks to the app, and no wallet app is in the window).
const ID = "/api/v1/chain/id";
const HEAD = "?at=head";
const nothingWaits = () => ({
  ...Object.fromEntries(SHELL.WALLETS.map((w) => [`${ID}/held/${w}${HEAD}`, { read: { at: "head" }, data: { address: w, waitingForYou: [] } }])),
  [`${ID}/proposal/${SHELL.PROPOSAL}${HEAD}`]: { read: { at: "head" }, data: { account: SHELL.SHARED, status: "open", takesApprovals: true, members: [{ address: SHELL.OTHER_W1, approved: true }, { address: SHELL.PRIMARY, approved: true }], approvers: [SHELL.OTHER] } },
});
// this identity with a merge into it under way
const merging = () => {
  // and a handle it gave up, which only it can take back for a few days
  const id = { ...SHELL.MINE, merge: { from: "0x4f8c" + "17d2".repeat(15), steps: 2 }, takeBack: { handle: "northlight_og", reservedUntil: SHELL.NOW + 4 * 86400000 } };
  const at = { read: { at: "head" }, data: id };
  return Object.fromEntries([...SHELL.WALLETS.map((w) => `${ID}/identities/by-wallet/${w}${HEAD}`), `${ID}/identities/${SHELL.P}${HEAD}`].map((u) => [u, at]));
};
// this identity with signing rules: any two of its three wallets sign a
// payment or a change of wallets (chain-api api_mode/policy.rs
// account_rules and policy_json; the identity's own summary, reads.rs
// policy_of), with no wallet named for its validator yet. `o.members`:
// the wallets the rules name (any two of them sign), all three unless
// said; `o.pending`: looser rules waiting over these wallets (`over`),
// as the route answers a waiting change (policy.rs:268-274)
const ruled = (o = {}) => {
  const ws = o.members || SHELL.WALLETS;
  const member = (i) => ({ op: "member", member: i });
  const two = { op: "atLeast", k: 2, of: ws.map((_, i) => member(i)) };
  const word = (a) => "0x" + "0".repeat(24) + a.slice(2);
  // a rule's nodes as POLICY_SET's body holds them: the members, then
  // AT_LEAST (4) two of them; class 1 money, 2 policy
  const nodes = (cls, n) => [...Array(n).keys()].map((i) => ({ class: cls, op: 1, inputs: [], arg: `0x0${i}` })).concat({ class: cls, op: 4, inputs: [...Array(n).keys()], arg: "0x02" });
  const rulesOver = (w) => ({
    version: 1,
    members: w.map((address, index) => ({ index, address, bound: true })),
    rules: ["money", "policy"].map((c) => ({ class: c, tree: { op: "atLeast", k: 2, of: w.map((_, i) => member(i)) }, direct: true, fewest: 2, most: 2, alone: [] })),
    recovery: false,
    body: { version: 1, members: w.map((a) => ({ kind: 1, id: word(a) })), nodes: [...nodes(1, w.length), ...nodes(2, w.length)] },
  });
  // `o.policyTree`: the rule for changing wallets and rules, when not two of them
  const policy = { ...rulesOver(ws), rules: ["money", "policy"].map((c) => ({ class: c, tree: c === "policy" && o.policyTree ? o.policyTree : two, direct: true, fewest: 2, most: 2, alone: [] })) };
  const pending = o.pending ? { kind: o.pending, appliesAtMs: String(SHELL.NOW + 2 * 86400000), policy: rulesOver(o.over || ws) } : null;
  const was = ROUTES[`${ID}/policy/${SHELL.P}${HEAD}`];
  const id = { ...SHELL.MINE, policy: { seq: 3, members: ws, signs: { atLeast: 2, of: ws.map((wallet) => ({ wallet })) } }, hasPolicy: true };
  const at = { read: { at: "head" }, data: id };
  return {
    [`${ID}/policy/${SHELL.P}${HEAD}`]: { ...was, data: { ...was.data, policy, pending, seq: "3", cameDue: false } },
    ...Object.fromEntries([...SHELL.WALLETS.map((w) => `${ID}/identities/by-wallet/${w}${HEAD}`), `${ID}/identities/${SHELL.P}${HEAD}`].map((u) => [u, at])),
  };
};
// this validator's wallet in no identity yet, joining one of the made-up
// identities in idfix-join.mjs, whose wallet J.A is connected: `both`, its
// rules need both its wallets to approve a new one, else either does
const J = MODS["idfix-join.mjs"];
const joining = (p, handle, both) => {
  const id = {
    ...SHELL.OTHER_ID, principalId: p, createdHeight: 41210, handle, anchor: J.A, founder: J.A, primary: J.A, primarySource: "anchor", wallets: [J.A, J.B],
    policy: { seq: 2, members: [J.A, J.B], signs: { [both ? "all" : "any"]: [{ wallet: J.A }, { wallet: J.B }] } }, hasPolicy: true,
  };
  const at = { read: { at: "head" }, data: id };
  return {
    [`${ID}/identities/by-wallet/${SHELL.VALIDATOR}${HEAD}`]: { __status: 404, body: { read: { at: "head" }, error: { code: "not_found", message: "none on the chain" } } },
    [`${ID}/identities/by-wallet/${J.A}${HEAD}`]: at,
    [`${ID}/identities/by-wallet/${J.B}${HEAD}`]: at,
    [`${ID}/identities/${p}${HEAD}`]: at,
  };
};
// the same where the identity joined has no signing rules: its control
// read (idfix-join.mjs control) decides, and the join waits
const joiningFree = (p, handle) => {
  const id = { ...SHELL.OTHER_ID, principalId: p, createdHeight: 41214, handle, anchor: J.A, founder: J.A, primary: J.A, primarySource: "anchor", wallets: [J.A, J.B], policy: null, hasPolicy: false };
  const at = { read: { at: "head" }, data: id };
  return {
    [`${ID}/identities/by-wallet/${SHELL.VALIDATOR}${HEAD}`]: { __status: 404, body: { read: { at: "head" }, error: { code: "not_found", message: "none on the chain" } } },
    [`${ID}/identities/by-wallet/${J.A}${HEAD}`]: at,
    [`${ID}/identities/by-wallet/${J.B}${HEAD}`]: at,
    [`${ID}/identities/${p}${HEAD}`]: at,
  };
};
// the words the page draws from the chain's answers (a scenario's `must`)
const RU = await import("../assets/rules.js");
const CH = await import("../assets/chain.js");
const IDX = await import("../assets/identity.js");
const PG = await import("../assets/pages.js");
const joinWords = (p) => IDX.joinUnderRules(J.routes[`${ID}/policy/${p}${HEAD}`].data.policy, J.A).words;
const down = { __status: 503, body: { read: { at: "head" }, error: { code: "unavailable", message: "try again" } } };
// the node's own 503 for its chain routes (node-ui src/chain_routes.rs answer)
const nodeDown = { __status: 503, body: { error: "the chain engine didn't answer in time" } };
// GET /chain on a chain at rule version 16, as the live one is
const CHAIN16 = { ...MODS["idfix-validators.mjs"].CHAIN, rule_version: 16, pending: [] };
function scenarios() {
  const { historyOf, VALS, OTHER_VALS } = MODS["idfix-validators.mjs"];
  const history = {
    expect: { has: ".idv-days" }, press: [[".idv-days summary", "Signed"]],
    must: ["Unknown days excluded", "Missed ·", "Signed ·"],
  };
  const S = {
    ownhistory: { ...history, path: "/identity", routes: { ...nothingWaits(), ...historyOf(VALS) }, words: "Your validators' signing history" },
    otherhistory: { ...history, path: `/identity/${SHELL.OTHER_W1}`, routes: historyOf(OTHER_VALS), words: "Another identity's signing history" },
    // (a) your own identity, in a browser with Rabby, nothing waiting
    identity: { path: "/identity", expect: { has: "#idp-standing" }, routes: nothingWaits(), must: [RU.RULES_STOLEN, "15,680.50 $fake6529 across 3 wallets", "Manage handle"], mustNot: ["Release your handle"], words: "Your own identity in a browser with Rabby; nothing needs you" },
    // (b) the same in the desktop app's window
    app: { path: "/identity", app: true, expect: { has: "#idp-standing" }, routes: nothingWaits(), words: "Your own identity in the desktop app's window" },
    // (c) another identity, opened by one of its wallets
    other: { path: `/identity/${SHELL.OTHER_W1}`, expect: { has: "#idp-standing" }, words: "Another identity, opened by one of its wallets" },
    // (d) your own, with four items that need you: money to claim, a handle to take back, a merge
    // into it that has steps still to run (Control and safety says the same), and a shared
    // wallet's payment waiting for its approval
    needs: { path: "/identity", expect: { has: "#idp-needs" }, routes: { ...merging() }, words: "Your own identity with four items in Anything that needs you" },
    // (e) your own while reads fail: REP by category, the total across wallets, the recent transactions
    failing: { path: "/identity", expect: { has: "#idp-standing" }, routes: { ...nothingWaits(), [`${ID}/ratings/totals/${SHELL.P}${HEAD}`]: down, [`/api/v1/chain/account/${SHELL.P}`]: nodeDown, [`/api/v1/chain/account/${SHELL.P}/txs?limit=20`]: nodeDown }, words: "Your own identity while three reads fail" },
    // (f) a fresh load of a Wallet subpage (a reload, a bookmark) in a browser that
    // never made a wallet: the identity's wallets from the chain, never sign-up
    walletsub: { path: "/wallet/limit", session: { wallets: null }, expect: { has: "#idp-wallets" }, routes: nothingWaits(), mustNot: "Make a wallet", words: "A Wallet subpage, loaded fresh with no wallet on this computer" },
    // (g) your own with signing rules, on a chain at rule version 16, as
    // the live one is (the other states are two days before 12,
    // idfix-validators.mjs CHAIN): Signing rules says the rules choose which
    // wallet's validator stands for it, and none of the lines for an
    // identity without rules
    withrules: { path: "/identity", expect: { has: "#idp-standing" }, routes: { ...nothingWaits(), ...ruled(), "/api/v1/chain": { ...MODS["idfix-validators.mjs"].CHAIN, rule_version: 16, pending: [] } }, must: [RU.RULES_SEAT], mustNot: [RU.RULES_NONE, RU.RULES_COVER, RU.RULES_STOLEN], words: "Your own identity with signing rules, on a chain at rule version 16" },
    // (h) this validator's wallet joining an identity whose rules let the
    // connected wallet approve a new one by itself: Rabby connected, the
    // rule's words and both signatures' window
    joinalone: { path: "/identity/wallets/add", wallet: J.A, expect: { has: "button.wallet" }, routes: joining(J.ONE, "tidewater", false), press: [["button.wallet", "Rabby"]], must: [joinWords(J.ONE), "It and this validator's wallet must sign by"], words: "This validator's wallet joining an identity whose signing rules let the connected wallet approve alone" },
    // (i) the same where the rules need both its wallets: what they need,
    // where to add the wallet, and nothing to sign here
    joinneeds: { path: "/identity/wallets/add", wallet: J.A, expect: { has: "button.wallet" }, routes: joining(J.BOTH, "stonebridge", true), press: [["button.wallet", "Rabby"]], must: [joinWords(J.BOTH)], mustNot: ["must sign by"], words: "This validator's wallet joining an identity whose signing rules need both its wallets" },
    // (j) the validator's page on the 6529 chain, with what signing rules
    // cover and don't
    // on a chain at rule version 16, where the two-case words hold (chain.js
    // validatorCover; before 12 the page says the auditor's)
    validatornote: { path: "/keys/chain", expect: { has: ".covernote" }, routes: { "/api/v1/chain": CHAIN16 }, must: [CH.VALIDATOR_COVER], words: "The validator's page on the 6529 chain, with the note on signing rules" },
    // (k) How keys work, its answer for a wallet someone else gets open
    keyshow: { path: "/keys/how", expect: { has: "details.faq" }, press: [["details.faq summary", "If someone gets a wallet in your identity"]], must: [PG.KEY_FAQ.find(([q]) => q === "If someone gets a wallet in your identity")[1][0], CH.VALIDATOR_COVER_IN_GUIDE, PG.STEP_WITH_RULES], words: "How keys work, with If someone gets a wallet in your identity open" },
    // (l) this validator's wallet leaving under signing rules of two
    // wallets, both of which must sign, with looser rules waiting: Leave
    // sends it to sign with the other (idextras.js exitForm), and that
    // screen says what its going does to the rules
    leavewaits: { path: "/identity", wallet: SHELL.VALIDATOR, expect: { has: "#idp-standing" }, routes: { ...nothingWaits(), ...ruled({ members: [SHELL.PRIMARY, SHELL.VALIDATOR], pending: "weakening" }) },
      press: [["button.idw-leave", IDX.LEAVE], ["button.wallet", "Rabby"], ["button", "Leave with those signers"]],
      must: ["Leaving changes your signing rules. Until you set new ones, 0x5eed…a1b2 alone signs each change they cover. A rules change or recovery waiting to take effect is dropped."], words: "Leaving under signing rules that need this wallet, with looser rules waiting" },
    // (m) Remove a wallet, the wallet chosen one the rules name
    removenamed: { path: "/identity/rules/remove", wallet: SHELL.PRIMARY, expect: { has: "button.wallet" }, routes: { ...nothingWaits(), ...ruled() }, press: [["button.wallet", "Rabby"], ["button.idchip", "71d4"]],
      must: ["Removing it changes your signing rules. Until you set new ones, each change they cover needs every wallet they name that stays. A rules change or recovery waiting to take effect is dropped."], words: "Remove a wallet, for a wallet the signing rules name" },
    // (n) Remove a wallet, the wallet chosen one only the waiting change names
    removewaiting: { path: "/identity/rules/remove", wallet: SHELL.PRIMARY, expect: { has: "button.wallet" }, routes: { ...nothingWaits(), ...ruled({ members: [SHELL.PRIMARY, SHELL.VALIDATOR], pending: "weakening", over: SHELL.WALLETS }) }, press: [["button.wallet", "Rabby"], ["button.idchip", "71d4"]],
      must: ["Only the waiting change of your signing rules names it. Removing it drops that change, and the rules in force stay."], mustNot: ["Removing it changes your signing rules"], words: "Remove a wallet, for a wallet only the waiting change names" },
    // (o) this validator's wallet joining an identity with no signing rules,
    // whose two wallets are both long-standing: the join waits, and says
    // until when at the earliest
    joinwaits: { path: "/identity/wallets/add", wallet: J.A, expect: { has: "button.wallet" }, routes: joiningFree(J.NONE, "harborview"), press: [["button.wallet", "Rabby"]],
      must: ["The join then waits 3 days, and any long-standing wallet of your identity can cancel it.", "at the earliest, after 00:00 UTC, unless a long-standing wallet cancels it first or it can no longer apply then."], words: "This validator's wallet joining an identity with no signing rules, where the join waits" },
    // (p) the same join while the identity's control read fails: nothing
    // to sign shown, no fee, no steps, and the line that says so
    joinheld: { path: "/identity/wallets/add", wallet: J.A, expect: { has: "button.wallet" }, routes: { ...joiningFree(J.NONE, "harborview"), [`${ID}/identities/${J.NONE}/control${HEAD}`]: down, "/api/v1/chain": CHAIN16 }, press: [["button.wallet", "Rabby"]],
      must: [RU.CONTROL_UNREAD, "A long-standing wallet of your identity signs first, then this validator's wallet."], mustNot: ["Fee:", "Identity wallet signs", "New wallet signs", "must sign by", "at the earliest", "That wallet can join.", "A long-standing wallet of your identity. It signs first"], words: "Joining an identity with no signing rules while its control read fails" },
    // the same join where the read says the connected wallet isn't
    // long-standing yet: the form's stop, and the wallet card's
    joinnotlong: { path: "/identity/wallets/add", wallet: J.A, expect: { has: "button.wallet" }, routes: { ...joiningFree(J.NONE, "harborview"), [`${ID}/identities/${J.NONE}/control${HEAD}`]: J.control(J.NONE, { wallets: [{ wallet: J.A, standing: "probation" }, { wallet: J.B, standing: "senior" }], seniors: 1, atOnceSigners: 1 }), "/api/v1/chain": CHAIN16 }, press: [["button.wallet", "Rabby"]],
      must: ["Only a long-standing wallet of your identity can approve a new wallet, and", "isn't long-standing yet. Connect a long-standing wallet of your identity."], mustNot: ["Fee:", "That wallet can join.", "A long-standing wallet of your identity. It signs first", "must sign by"], words: "Joining an identity with no signing rules from a wallet that isn't long-standing yet" },
    // (q) Set signing rules, the first ones, under the control rule: the
    // lede, the wallets that sign, the caption
    firstrules: { path: "/identity/rules", wallet: SHELL.PRIMARY, expect: { has: "button.wallet" }, routes: firstRules(), press: [["button.wallet", "Rabby"]],
      must: ["Your long-standing wallets set these first rules, and signed by more than half of them they apply at once.", RU.FIRST_NEEDS_ALL_CONTROL, "These wallets sign these first rules:"], mustNot: [RU.CONTROL_UNREAD, "isn't long-standing yet."], words: "Set signing rules, the first ones, where every wallet is long-standing" },
    // (r) the same where one wallet isn't long-standing yet: the stop
    firstrulesstop: { path: "/identity/rules", wallet: SHELL.PRIMARY, expect: { has: "button.wallet" }, routes: firstRules(SHELL.THIRD), press: [["button.wallet", "Rabby"]],
      must: ["isn't long-standing yet.", RU.FIRST_NEEDS_ALL_CONTROL], mustNot: ["These wallets sign these first rules:", "Fee:", "Check this in"], words: "Set signing rules, the first ones, where one wallet isn't long-standing yet" },
    // (t) Identity with no signing rules, How signing rules work open: the
    // note on the validator, ending with the way to How keys work
    rulesfold: { path: "/identity", expect: { has: "#idp-standing" }, routes: { ...nothingWaits(), "/api/v1/chain": CHAIN16 }, press: [["details.how summary", "How signing rules work"]],
      must: [RU.RULES_COVER_SEAT, RU.RULES_FIRST_CONTROL], words: "Your own identity with no signing rules, How signing rules work open" },
    // (u) Help's answer for a stolen wallet: the way with signing rules,
    // the steps from today, and the warning after the leave
    helpwallet: { path: "/help/keys", expect: { has: "#wallet" }, must: [PG.STEP_WITH_RULES, "Today, move the NFTs out of the stolen wallet", PG.LEAVE_TODAY], words: "Help's Keys page, with the answer for someone who has one of your wallets" },
    // (s) Leave from a wallet the rules name but don't count: it goes to
    // Remove a wallet, which says why and whom to switch to
    leaveuncounted: { path: "/identity", wallet: SHELL.VALIDATOR, expect: { has: "#idp-standing" }, routes: { ...nothingWaits(), ...ruled({ policyTree: { op: "atLeast", k: 2, of: [{ op: "member", member: 0 }, { op: "member", member: 2 }] } }) },
      press: [["button.idw-leave", IDX.LEAVE], ["button.wallet", "Rabby"]],
      must: [RU.RULES_UNCOUNTED, "It isn't a member of this rule."], words: "Leave from a wallet the signing rules name but don't count" },
  };
  return { ...S, ...EXTRA };
}
// Set signing rules on this identity, which has none, with its control
// read in (every wallet long-standing but `young`), and the node's draft
// and reading of the first rules, every wallet asked (chain-api
// policy.rs:783-785)
const firstRules = (young) => {
  const ws = SHELL.WALLETS;
  const seniors = ws.filter((w) => w !== young).length;
  const typedData = { primaryType: "PolicySet", message: { header: { principal: SHELL.P, maxFee: "1000000000000000" }, body: {} } };
  return {
    ...nothingWaits(), "/api/v1/chain": CHAIN16,
    [`${ID}/identities/${SHELL.P}/control${HEAD}`]: J.control(SHELL.P, { wallets: ws.map((wallet) => ({ wallet, standing: wallet === young ? "probation" : "senior" })), seniors, atOnceSigners: Math.floor(seniors / 2) + 1 }),
    [`${ID}/draft`]: { read: {}, data: { txId: "0x" + "7d".repeat(32), unsigned: "0x01", typedData, fee: { maxFee: "1000000000000000" }, feePayer: { kind: "identity", account: SHELL.P } } },
    [`${ID}/describe`]: { read: {}, data: { entry0: SHELL.PRIMARY, rule: { kind: "every", wallets: ws.map((address) => ({ address, signed: false })) }, signatures: [], complete: false, effect: null } },
  };
};
let SC = {};

// One computer per render: the node's setup answer names its system, and
// the browser reports that same system (Emulation.setUserAgentOverride), so
// the footer (views.js machine) and a wallet's card (wallet-words.js
// platformOf) say the same place and the same approval: on a Mac the menu
// bar and Touch ID. A scenario may name another system with `os`.
export const NODE_OS = "macos";
const PLATFORMS = {
  macos: { device: "Mac mini", ua: "(Macintosh; Intel Mac OS X 10_15_7)", platform: "MacIntel", name: "macOS", version: "14.6.0", arch: "arm" },
  windows: { device: "PC", ua: "(Windows NT 10.0; Win64; x64)", platform: "Win32", name: "Windows", version: "15.0.0", arch: "x86" },
};
export const osOf = (sc) => (sc && PLATFORMS[sc.os] ? sc.os : NODE_OS);
// The override for Emulation.setUserAgentOverride, from the browser's own
// user agent ("Mozilla/5.0 (…) AppleWebKit/… HeadlessChrome/158.0.… …").
export function uaFor(os, base) {
  const p = PLATFORMS[os] || PLATFORMS[NODE_OS];
  const full = (/Chrome\/([\d.]+)/.exec(base) || [, "158.0.0.0"])[1];
  const major = full.split(".")[0];
  return {
    userAgent: base.replace(/\([^)]*\)/, p.ua).replace("HeadlessChrome", "Chrome"),
    platform: p.platform,
    userAgentMetadata: { brands: [{ brand: "Chromium", version: major }, { brand: "Google Chrome", version: major }], fullVersion: full, platform: p.name, platformVersion: p.version, architecture: p.arch, model: "", mobile: false },
  };
}
// The system a page's words name: the footer's place for the app's logo,
// and the approval a wallet made on this computer opens with. null where a
// page names none.
export function platformWords(text) {
  const s = String(text || "");
  return {
    footer: /logo in the menu bar/.test(s) ? "mac" : /logo by the clock/.test(s) ? "windows" : /logo in the panel/.test(s) ? "other" : null,
    wallet: /Touch ID/.test(s) ? "mac" : /Windows Hello/.test(s) ? "windows" : null,
  };
}
// for a check without Chrome: the scenarios, and the one the answers are for
export const scenarioList = () => Object.entries(scenarios());
export const useScenario = (sc) => { SC = sc || {}; };
export const platformOfOs = (os) => (os === "macos" ? "mac" : os === "windows" ? "windows" : "other");

// ---------------------------------------------------------------- the server
// (answer is exported so a check can ask it without Chrome)
const TYPES = { ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".html": "text/html; charset=utf-8" };
function base(path) {
  const st = F.status({ today: Math.floor(NOW / DAYMS), now: Math.floor(NOW / 1000), grantedFor: SHELL.VALIDATOR });
  const p = path.replace(/\?.*$/, "");
  if (p === "/api/v1/session") return [200, { ...SESSION, ...(SC.session || {}), authenticated: true, csrf: "x", admin: true, reads: true, lan: false, app: !!SC.app, mode: "node", bind: "127.0.0.1:27183", demo: false, network: "mainnet", chain_id: "6529-validator-2", seat_seed: null, moment_seen: Math.floor(NOW / DAYMS), account: null, data_dir: null }];
  if (p === "/api/v1/status") return [200, st];
  if (p === "/api/v1/setup") return [200, { detected_mode: "home", reason: "", os: osOf(SC), device: PLATFORMS[osOf(SC)].device, headless: false, cores: 8, ram_gb: 16, disk_free_gb: 412, tier: "GOOD", continent_guess: "EUROPE", own_node_found: false, key_password: false, forget_password: false, configurable: [], settings: null }];
  if (p === "/api/v1/network") return [200, { cycle_day: Math.floor(NOW / DAYMS), accounts: 29, keys: 31, w: 100, parties: 29, cap_inactive: false, recent: [], continents: [], next_keys: 31, next_accounts: 29 }];
  if (p === "/api/v1/keys") return [200, { keys: st.keys, grants: [] }];
  if (p === "/api/v1/alerts") return [200, { alerts: [] }];
  if (p === "/api/v1/progress") return [200, null];
  if (p === "/api/v1/chain") return [200, { ...LIVE.chain, rule_version: 12 }];
  if (p === "/api/v1/awards") return [200, { ...LIVE.awards, account: SHELL.VALIDATOR }];
  if (p.startsWith("/api/v1/awards/days")) return [200, LIVE.days];
  if (p.startsWith("/api/v1/chain/authorization")) return [200, LIVE.auth.holder];
  if (p.startsWith("/api/v1/cycles")) return [200, []];
  return [404, { read: { at: "head" }, error: { code: "not_found", message: "no such route" } }];
}
// A URL with its query's parameters in one order, so a fixture written
// "?at=head&limit=500" answers a page that asks "?limit=500&at=head".
const sameQuery = (u) => { const [p, q] = String(u).split("?"); return q ? `${p}?${q.split("&").sort().join("&")}` : p; };
export function answer(path) {
  const R = { ...ROUTES, ...(SC.routes || {}) };
  let hit = R[path] !== undefined ? R[path] : undefined;
  if (hit === undefined) { const want = sameQuery(path); for (const [u, v] of Object.entries(R)) if (u.includes("?") && sameQuery(u) === want) { hit = v; break; } }
  if (hit === undefined) hit = R[path.replace(/\?.*$/, "")];
  if (hit && hit.__status) return [hit.__status, hit.body || {}];
  // a failed answer written as the section sees it: { error, status }
  if (hit && typeof hit.error === "string" && typeof hit.status === "number" && !("read" in hit)) return [hit.status, { read: { at: "head" }, error: { code: hit.error, message: hit.error } }];
  if (hit !== undefined) return [200, hit];
  return base(path);
}
const server = createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  const path = url.pathname + (url.search || "");
  if (url.pathname.startsWith("/api/")) {
    req.on("data", () => {});
    req.on("end", () => {
      const [code, v] = answer(path);
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(v));
    });
    return;
  }
  const file = url.pathname.startsWith("/assets/") ? join(ASSETS, url.pathname.slice(8)) : join(ASSETS, "index.html");
  if (!existsSync(file)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { "Content-Type": TYPES[extname(file)] || "application/octet-stream", "Cache-Control": "no-store" });
  res.end(readFileSync(file));
});

// A stand-in for Rabby in this browser: it holds the primary wallet (or
// the scenario's `wallet`) and answers eth_accounts, which asks nothing; it
// never signs.
const rabby = (account) => `(() => { const accounts = ${JSON.stringify([account])}; const provider = { request: async ({ method }) => method === "eth_accounts" || method === "eth_requestAccounts" ? accounts : method === "eth_chainId" ? "0x1" : new Promise(() => {}), on() {}, removeListener() {} };
  const info = { uuid: "rabby-stand-in", name: "Rabby", icon: "data:image/svg+xml;base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#7084ff"/></svg>').toString("base64")}", rdns: "io.rabby" };
  const announce = () => window.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: Object.freeze({ info, provider }) }));
  window.addEventListener("eip6963:requestProvider", announce); announce(); })();`;

// The desktop app's window: the page talks to the app (lib.js appTalks);
// the stand-in takes its words and does nothing.
const APP = "(() => { window.ipc = { postMessage() {} }; })();";

// ---------------------------------------------------------------- Chrome
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) await shoot();

async function shoot() {
  await new Promise((r) => server.listen(PORT, "127.0.0.1", r));
  const ORIGIN = `http://127.0.0.1:${server.address().port}`;
  const profile = mkdtempSync(join(tmpdir(), "idpageshots-"));
  console.log(`server pid ${process.pid} port ${PORT}`);
  const chrome = spawn(CHROME, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--hide-scrollbars", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--disable-extensions", "about:blank"], { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] });
  console.log(`chrome pid ${chrome.pid} profile ${profile}`);
  let finished = false;
  const done = (code) => { if (finished) return; finished = true; try { chrome.kill(); } catch (_) {} server.close(); setTimeout(() => { try { rmSync(profile, { recursive: true, force: true }); } catch (_) {} process.exit(code); }, 500); };
  const hard = setTimeout(() => { console.error("idpageshots: hard limit"); done(2); }, 15 * 60 * 1000);
  const wsUrl = await new Promise((res, rej) => { let b = ""; const t = setTimeout(() => rej(new Error("Chrome did not start")), 30000); chrome.stderr.on("data", (d) => { b += d; const m = b.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { clearTimeout(t); res(m[1]); } }); }).catch((e) => { console.error(e.message); done(2); });
  const ws = new WebSocket(wsUrl);
  await new Promise((r) => ws.addEventListener("open", r, { once: true }));
  let seq = 0; const waiting = new Map(); const events = [];
  ws.addEventListener("message", (ev) => { const m = JSON.parse(ev.data); if (m.id && waiting.has(m.id)) { const { res, rej } = waiting.get(m.id); waiting.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); } else if (m.method) events.push(m); });
  const send = (method, params = {}, sessionId, ms = 30000) => { const id = ++seq; ws.send(JSON.stringify({ id, method, params, sessionId })); return new Promise((res, rej) => { waiting.set(id, { res, rej }); setTimeout(() => { if (waiting.has(id)) { waiting.delete(id); rej(new Error(`${method} timed out`)); } }, ms); }); };
  const evalIn = async (sessionId, expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;
  const report = [];
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    const baseUa = (await send("Browser.getVersion")).userAgent;
    for (const [name, sc] of Object.entries(scenarios())) {
      if (ONLY && !ONLY.split(",").includes(name)) continue;
      SC = sc;
      for (const theme of ["dark", "light"]) for (const w of WIDTHS) {
        const mobile = w < 761, dpr = mobile ? 2 : 1, hgt = mobile ? 844 : 900;
        const { targetId } = await send("Target.createTarget", { url: "about:blank" });
        const one = (async () => {
          const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
          await send("Page.enable", {}, sessionId); await send("Runtime.enable", {}, sessionId); await send("Network.enable", {}, sessionId);
          await send("Emulation.setDeviceMetricsOverride", { width: w, height: hgt, deviceScaleFactor: dpr, mobile }, sessionId);
          await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] }, sessionId);
          await send("Emulation.setTimezoneOverride", { timezoneId: "UTC" }, sessionId);
          await send("Emulation.setUserAgentOverride", uaFor(osOf(sc), baseUa), sessionId);
          await send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => { const off = ${NOW} - Date.now(); const D = Date; class FD extends D { constructor(...a) { super(...(a.length ? a : [D.now() + off])); } static now() { return D.now() + off; } } window.Date = FD; })();` + (sc.app ? APP : rabby(sc.wallet || SHELL.PRIMARY)) }, sessionId);
          const start = events.length;
          await send("Page.navigate", { url: ORIGIN + sc.path }, sessionId);
          await evalIn(sessionId, "new Promise(r => { const go = () => document.fonts.ready.then(() => setTimeout(r, 2200)); if (document.readyState === 'complete') go(); else addEventListener('load', go); })");
          if (sc.expect && sc.expect.has) await evalIn(sessionId, `new Promise(r => { const t0 = Date.now(); const go = () => document.querySelector(${JSON.stringify(sc.expect.has)}) || Date.now() - t0 > 8000 ? setTimeout(r, 1200) : setTimeout(go, 100); go(); })`);
          const wrong = sc.expect ? JSON.parse(await evalIn(sessionId, `JSON.stringify({ has: !!document.querySelector(${JSON.stringify(sc.expect.has || "body")}) })`)) : { has: true };
          // the scenario's presses, in order, as a person would make them:
          // the first element the selector finds whose words hold the text;
          // then the page settles until it shows the words it `must` show
          const unpressed = [];
          for (const [sel, words] of sc.press || []) {
            const hit = await evalIn(sessionId, `(() => { const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find((e) => e.textContent.includes(${JSON.stringify(words)})); if (!el) return false; el.click(); return true; })()`);
            if (!hit) unpressed.push(`${sel} "${words}"`);
            await sleep(400);
          }
          if (sc.must) await evalIn(sessionId, `new Promise(r => { const t0 = Date.now(); const want = ${JSON.stringify([].concat(sc.must))}; const go = () => want.every((x) => document.body.innerText.replace(/\\s+/g, " ").includes(x)) || Date.now() - t0 > 8000 ? setTimeout(r, 1200) : setTimeout(go, 100); go(); })`);
          const checks = JSON.parse(await evalIn(sessionId, `JSON.stringify({ sw: document.documentElement.scrollWidth, styled: document.querySelectorAll('[style]').length,
            wide: [...document.querySelectorAll("body *")].filter(e => e.getClientRects().length && e.getBoundingClientRect().right > ${w} + 1 && ![...e.children].some(c => c.getBoundingClientRect().right > ${w} + 1)).slice(0, 4).map(e => Math.round(e.getBoundingClientRect().right) + " " + e.tagName.toLowerCase() + "." + String(e.className && e.className.baseVal !== undefined ? e.className.baseVal : e.className).replace(/ /g, ".") + " " + (e.textContent || "").slice(0, 24)),
            small: [...document.querySelectorAll('body *')].filter(e => e.childElementCount === 0 && e.textContent.trim() && e.getClientRects().length && parseFloat(getComputedStyle(e).fontSize) * (e.ownerSVGElement ? (e.ownerSVGElement.getBoundingClientRect().width / (e.ownerSVGElement.viewBox.baseVal.width || 1)) : 1) < 11.5).map(e => e.textContent.trim().slice(0, 30)).slice(0, 5) })`));
          const said = platformWords(await evalIn(sessionId, "document.body.innerText"));
          const want = platformOfOs(osOf(sc));
          const osWrong = [said.footer, said.wallet].filter((x) => x && x !== want);
          const offOrigin = events.slice(start).filter((e) => e.method === "Network.requestWillBeSent" && !e.params.request.url.startsWith(ORIGIN) && !e.params.request.url.startsWith("data:")).map((e) => e.params.request.url);
          const errors = events.slice(start).filter((e) => (e.method === "Runtime.exceptionThrown") || (e.method === "Runtime.consoleAPICalled" && e.params.type === "error")).map((e) => JSON.stringify(e.params).slice(0, 300));
          // a section file not there yet answers 404: that is the page's own fallback, not a fault
          const missing = events.slice(start).filter((e) => e.method === "Network.responseReceived" && e.params.response.status === 404 && /\/assets\/id[a-z]+\.(js|css)$/.test(e.params.response.url)).map((e) => e.params.response.url.replace(/^.*\/assets\//, ""));
          if (theme === "dark" && w === Math.max(...WIDTHS)) writeFileSync(join(OUT, `${name}.txt`), `${sc.words || name} (${sc.path})\n\n` + await evalIn(sessionId, "document.body.innerText") + "\n");
          {
            // the screen as it opens, wherever the page put it (a Wallet
            // subpage opens at Wallets and money, not at the top)
            const first = await send("Page.captureScreenshot", { format: "png" }, sessionId, 60000);
            writeFileSync(join(OUT, `${name}.${theme}.${w}.fold.png`), Buffer.from(first.data, "base64"));
          }
          // the tabs: scrolled to each one's part, that tab is the one marked
          // (a part the page can't scroll up to, near its end, is skipped)
          const tabsSaid = JSON.parse(await evalIn(sessionId, `(async () => { const nav = document.querySelector("nav.idp-tabs"); if (!nav) return "null"; const wait = () => new Promise((r) => setTimeout(r, 160)); const out = []; for (const a of nav.querySelectorAll("a[data-tab]")) { const id = a.getAttribute("data-tab"); const t = document.getElementById((a.getAttribute("href") || "").slice(1)); if (!t) { out.push([id, "missing"]); continue; } if (nav.compareDocumentPosition(t) & 2) { out.push([id, id]); continue; } t.scrollIntoView({ block: "start" }); await wait(); const edge = nav.getBoundingClientRect().bottom + 24; if (t.getBoundingClientRect().top > edge) { out.push([id, id]); continue; } const on = nav.querySelector("a.on"); out.push([id, on ? on.getAttribute("data-tab") : null]); } window.scrollTo(0, 0); await wait(); return JSON.stringify(out); })()`));
          var tabsWrong = (tabsSaid || []).filter(([id, on]) => id !== on).map(([id, on]) => `${id} marked ${on}`);
          // each tab's first screen: its part just under the tab bar, as a
          // tap on the tab leaves it
          const tabFiles = [];
          if (TAB_FOLDS.includes(name)) {
            const ids = JSON.parse(await evalIn(sessionId, `JSON.stringify([...document.querySelectorAll("nav.idp-tabs a[data-tab]")].map((a) => [a.getAttribute("data-tab"), a.textContent.trim()]))`));
            for (const [id, label] of ids) {
              await evalIn(sessionId, `(async () => { const nav = document.querySelector("nav.idp-tabs"); const a = nav && nav.querySelector('a[data-tab=' + ${JSON.stringify(JSON.stringify(id))} + ']'); const t = a && document.getElementById((a.getAttribute("href") || "").slice(1)); if (!t) return 0; t.scrollIntoView({ block: "start" }); await new Promise((r) => setTimeout(r, 160)); const gap = nav.getBoundingClientRect().bottom + 12 - t.getBoundingClientRect().top; if (gap > 0) window.scrollBy(0, -gap); await new Promise((r) => setTimeout(r, 360)); return 0; })()`);
              const tab = await send("Page.captureScreenshot", { format: "png" }, sessionId, 60000);
              const f = `${name}.${theme}.${w}.tab-${String(id).replace(/^idp-/, "").replace(/[^a-z0-9-]/gi, "")}.png`;
              writeFileSync(join(OUT, f), Buffer.from(tab.data, "base64"));
              tabFiles.push([f, label]);
            }
            await evalIn(sessionId, "(async () => { window.scrollTo(0, 0); await new Promise((r) => setTimeout(r, 200)); return 0; })()");
          }
          await send("Runtime.evaluate", { expression: "document.head.insertAdjacentHTML('beforeend', '<style>.tabbar{position:static!important}</style>'); 0" }, sessionId);
          const height = Math.max(hgt, await evalIn(sessionId, "Math.ceil(document.documentElement.scrollHeight)"));
          await send("Emulation.setDeviceMetricsOverride", { width: w, height, deviceScaleFactor: dpr, mobile }, sessionId);
          await sleep(200);
          const shot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: w, height, scale: 1 } }, sessionId, 60000);
          const file = join(OUT, `${name}.${theme}.${w}.png`);
          writeFileSync(file, Buffer.from(shot.data, "base64"));
          const said2 = String(await evalIn(sessionId, "document.body.innerText")).replace(/\s+/g, " ");
          const sawNot = [].concat(sc.mustNot || []).filter((x) => said2.includes(x));
          const lacks = [].concat(sc.must || []).filter((x) => !said2.includes(x));
          const problems = [...sawNot.map((x) => `shows "${x}"`), ...lacks.map((x) => `never shows "${x}"`), ...unpressed.map((x) => `nothing to press: ${x}`),...(tabsWrong.length ? [`tabs: ${tabsWrong.join(", ")}`] : []), ...(osWrong.length ? [`platform words disagree: footer ${said.footer}, wallet ${said.wallet}, node ${want}`] : []), ...(!wrong.has ? [`never showed ${sc.expect.has}`] : []), ...(checks.sw > w ? [`${checks.sw} px wide (${checks.wide.join(", ")})`] : []), ...(checks.small.length ? [`under 12 px: ${checks.small.join(" | ")}`] : []), ...(checks.styled ? [`${checks.styled} style attributes`] : []), ...offOrigin.map((x) => `off origin: ${x}`), ...errors.filter((x) => !/Failed to load resource|Failed to fetch dynamically imported module/.test(x) || !missing.length).map((x) => `error: ${x}`)];
          report.push({ name, theme, width: w, file, problems, sectionsMissing: missing, tabFiles });
          console.log(`${problems.length ? "FAIL" : "ok  "} ${file}${problems.length ? "  " + problems.join("; ") : ""}${missing.length ? `  (not there yet: ${missing.join(", ")})` : ""}`);
        })();
        const limit = new Promise((_, rej) => setTimeout(() => rej(new Error(`${name} ${theme} ${w}: over ${PAGE_LIMIT_MS} ms`)), PAGE_LIMIT_MS));
        try { await Promise.race([one, limit]); } catch (e) { report.push({ name, theme, width: w, file: null, problems: [e.message] }); console.log(`FAIL ${name} ${theme} ${w}: ${e.message}`); }
        await send("Target.closeTarget", { targetId }).catch(() => {});
      }
    }
  } catch (e) { console.error("idpageshots failed:", e.message); writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1)); clearTimeout(hard); done(1); }
  writeFileSync(join(OUT, "report.json"), JSON.stringify(report, null, 1));
  // one line per file: the file, its state, its width and theme, its checks
  const all = scenarios();
  const lines = [];
  for (const r of report) {
    if (!r.file) { lines.push(`(none) ${r.name} ${r.theme} ${r.width}: ${r.problems.join("; ")}`); continue; }
    const what = `${all[r.name] ? all[r.name].words : r.name}, ${r.width} px, ${r.theme}`;
    const ok = r.problems.length ? `checks: ${r.problems.join("; ")}` : "checks pass";
    const base = r.file.replace(/^.*[\\/]/, "");
    lines.push(`${base}  whole page. ${what}. ${ok}`);
    lines.push(`${base.replace(/\.png$/, ".fold.png")}  first screen. ${what}.`);
    for (const [f, label] of r.tabFiles || []) lines.push(`${f}  first screen of the ${label} tab. ${what}.`);
  }
  for (const n of Object.keys(all)) if (!ONLY || ONLY.split(",").includes(n)) lines.push(`${n}.txt  the page's visible words. ${all[n].words}, ${Math.max(...WIDTHS)} px, dark.`);
  lines.push("report.json  each render's checks.");
  writeFileSync(join(OUT, "INDEX.txt"), lines.join("\n") + "\n");
  clearTimeout(hard);
  done(report.some((r) => r.problems.length) ? 1 : 0);
}
