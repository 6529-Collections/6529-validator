import { language, tr } from "./language.js";
// Help (rc.18: "Help now needs to cover the chain, not just TDH").
// A short home at /help with the questions holders ask, grouped, and one
// page per group at /help/<group>, each question a section with a short
// answer and a link to the page of the app that shows it. One drawing, on
// the home: a day on your validator. The glossary is its own page.
//
// Every sentence is checked against the code. Every number a page states
// that the node also holds comes from NUM, and tools/explain.test.mjs checks
// NUM against the node's own constants. The pages other screens link to by
// an older name (lib.js HELP_MOVED) land on the section that answers it.

import { h, s, icon, DAY, HELP, helpTitle, helpHref, helpPlace, setHelpQuestions, clockText, localTimeShown } from "./lib.js";
import { machine, reportProblem, torSees, hidePrivacyWords, blocksShown, hideUpload, autoInstalls, dailyGoesOn, updateView } from "./views.js";
import { startWords, TERMINAL_LINE, LEAVE_TODAY, STEP_WITH_RULES } from "./pages.js";
import { chainSigning, selfJoin, joinsWhen, rejoinsLine, tdhApplied, switchWords } from "./chainauth.js";
import { rulesV7, ruleKnown, heldTransfers, MIN_WAITING, WAITING_DAYS } from "./chain.js";
import { VOTE_AWARDS } from "./awards.js";

// ---------------------------------------------------------------- the node's numbers
// Each is the node's own constant (named beside it); explain.test.mjs reads
// the Rust source and fails if one drifts.
export const NUM = {
  keysMax: 16, // protocol::schema::GRANT_KEYS_MAX
  leaseDays: 7, // keys::provisional::LEASE_CYCLES: an account counts 7 days after its last signature
  closeH: 19, // keys::provisional::WINDOW_CLOSE_SECS
  finalAfterMin: 30, // keys::provisional::FINAL_AFTER_CLOSE_SECS: the final certificate at 19:30 UTC
  exclusion: [30, 365, 1_461], // protocol::exclusion::EXCLUSION_LADDER
  repeatDays: 730, // protocol::exclusion::REPEAT_WINDOW_CYCLES: "the past two years"
  slotSecs: 30, // chain_tx::rules Rules::v1 slot_ms
  epochSlots: 8, // chain_tx::rules Rules::v1 slots_per_epoch: a key votes once an epoch, every 4 minutes
  chainLeaseDays: 7, // chain_tx::rules Rules::v1 lease_ms: a week with no vote leaves the list
  listFixH: 22, // chain_tx::rules Rules::v1 roster_fix_ms: the list is fixed at 22:00 UTC
  vestDivisor: 91, // chain_tx::rules Rules::v1 vest_divisor
  vestDays: 90, // chain_tx::schedule::RULE_V3_ENTRY vestDivisor (0x0904)
  finalMin: 10, // chain_api::chain final_after_ms: 30 s x 8 x 5 / 2
  safeMin: 6, // chain_api::chain safe_after_ms: 30 s x 8 x 3 / 2, an epoch before final
  stallMin: 30, // node::chain_engine::start stalled: three times final_after_ms
  noticeH: 6, // chain_node::release_schedule::NOTICE_MS
  payoutMin: 4, // chain_api::awards: a day settles from 00:04 UTC the next morning
};
const VOTE_MIN = (NUM.slotSecs * NUM.epochSlots) / 60;
// A time that comes every day, by the page's one rule (lib.js, B134):
// "00:04 UTC", or with Show this computer's time on, "02:04 your time
// (00:04 UTC)". No weekday: it comes every day.
const daily = (S, hh, mm = 0) => clockText((S && S.status ? S.status.today : Math.floor(Date.now() / 1000 / DAY)) * DAY + hh * 3600 + mm * 60);

// Help's first lines, as Welcome says them (setup.js; the copy sweep).
export const LEDE = "Your validator does two jobs. Each day it computes everyone's TDH from Ethereum and signs it, and all day it makes and votes on blocks of the 6529 chain, earning $fake6529.";

// The anti-scam line, word for word as the footer and P53 §15.4 say it
// (B16: if it changes, all of them change together).
export const SAFE_DM = "6529 never starts a DM with you or asks for a seed phrase.";
// When a transfer arrives, by the chain's rule version (chain `c`, GET
// /chain): at once before rule version 11; from it, money of at least
// MIN_WAITING sent to a wallet that has never used the chain (signed
// anything or taken money in) waits for that wallet to take it in.
export function arrivesWords(c) {
  if (!heldTransfers(c)) return [tr("The address gets it at once, even one that has never used the chain.")];
  const least = (MIN_WAITING / 10n ** 18n).toString();
  return [
    `Less than ${least} $fake6529 arrives at once. ${least} $fake6529 or more, sent to a wallet that has never used the 6529 chain, waits until that wallet takes it in. If it isn't taken in within ${WAITING_DAYS} days, it comes back to you.`,
    tr("A wallet made in this app takes it in when its owner approves."),
  ];
}
// Where a wallet should sign (readers asked which page).
const SIGN_HERE = "Sign a “6529 Validator” or “6529 Network” request only on a page your own validator opened. Your wallet shows the page's address, and 127.0.0.1 means this computer.";

// The app's pages Help links to, by route, in one place.
const PAGE = {
  today: ["/", "Today"],
  certificate: ["/certificate", "Certificate"],
  awards: ["/awards", "Awards"],
  send: ["/transactions/send", "Send $fake6529"],
  netAwards: ["/awards/network", "Network awards"],
  network: ["/network", "Network"],
  keys: ["/keys", "Keys"],
  keysAdd: ["/keys/add", "Keys › Add a computer"],
  history: ["/history", "History"],
  settings: ["/settings", "Settings"],
  privacy: ["/settings#privacy", "Settings › Privacy"],
  peers: ["/settings#peers", "Settings › Peers"],
  ethereum: ["/settings#ethereum", "Settings › Ethereum"],
  about: ["/settings#update-auto", "Settings › About"],
  advanced: ["/settings#advanced", "Settings › Advanced"],
  access: ["/settings/access", "Settings › Access"],
  update: ["/update", "Update"],
  tdh: ["/help/tdh", "How TDH is computed"],
};

// ---------------------------------------------------------------- small parts
const P = (...kids) => h("p", ...kids);
const appImage = (S) => updateView(S)?.install === "appimage";
const IMAGE_STEP = "Once the new AppImage is ready, stop the validator between votes and reopen the file.";
const B = (t) => h("b", t);
const UL = (items) => h("ul.hp-ul", items.map((x) => h("li", ...[].concat(x))));
const OL = (items) => h("ol.hp-ol", items.map((x) => h("li", ...[].concat(x))));
// A link to a page of the app, by its name; How TDH is computed is a page
// of its own, loaded whole (no data-nav).
const navOf = (k) => (k === "tdh" ? null : "");
const to = (k, words) => h("a", { href: PAGE[k][0], "data-nav": navOf(k) }, words || tr(PAGE[k][1]));
// "Awards ›" under an answer: the page that shows it.
const go = (...keys) => h("p.hp-go", keys.map((k) => h("a", { href: PAGE[k][0], "data-nav": navOf(k) }, PAGE[k][1], " ", icon("arrow", "gi"))));
// Another answer on these pages.
const see = (group, id, words) => h("a", { href: `/help/${group}#${id}`, "data-nav": "" }, words);
const seeLine = (group, id, words) => h("p.hp-go", h("a", { href: `/help/${group}#${id}`, "data-nav": "" }, words, " ", icon("arrow", "gi")));
const mainOf = (...kids) => h("main#main.anim", { tabindex: "-1" }, h("div.wrap", kids));

// rc.18 sends no join of its own: a validator authorized after the chain
// started, and one that left the list, come back with the next update. The
// next release sends both by itself (chainauth.js chainSigning, which the
// page tests turn on).
// Under rule version 2's join rules (selfJoin) both come by themselves
// too, as Chain, Account and Keys say. Help
// can't tell this computer is online: the full sentence. Neither comes
// before the chain applies a TDH day (tdhApplied): the next release then.
// From rc.21 the switch's words stand in for "the next release" before a
// day applies (switchWords).
const selfBack = (S) => !!switchWords(S) || (tdhApplied(S) && (chainSigning() || !!selfJoin(S)));
const rejoin = (S) => (selfBack(S) ? rejoinsLine(S, false, true) : tr("It rejoins with the next release of the validator."));
const joinLater = (S) => (selfBack(S) ? `A validator authorized since then joins ${selfJoin(S) || switchWords(S) ? joinsWhen(S) : "by itself"}, with the same authorization. There's nothing more to sign.` : "A validator authorized since then joins with the next release of the validator. Until then it signs daily TDH but earns no awards.");

// How to start a stopped validator: pages.js's words, except on a Windows
// desktop, whose Start-menu entry runs `validator open --wait 60` and so
// opens a running validator's page but starts none (validator.wxs,
// open.rs). The service starts again with Windows.
const startAgain = (O) => (O.os === "win" ? tr("If the validator service isn't running, restart this computer, which starts it again. Once it runs, open 6529 Validator from the Start menu to come back to this page.") : startWords(O));

// ---------------------------------------------------------------- the questions
// Each group: its page's id (lib.js HELP gives its title) and its questions,
// [id, question, (S, O) => the answer]. The ids are the sections other
// screens link to; keep them.
const GROUPS = {
  start: [
    ["what", "What does my validator do?", (S, O) => [
      P(tr`It does two jobs on ${O.this}.`),
      UL([
        [B(tr("Daily TDH. ")), tr`Once a day it computes every holder's TDH from Ethereum and signs the TDH result. When identities holding more than ${"2/3"} of the counted TDH sign the same result, the day is agreed.`],
        [B(tr("The 6529 chain. ")), tr`All day it votes on the chain's blocks, and makes a block when its turn comes. For that it earns awards in ${"$fake6529"}.`],
      ]),
      go("today")]],
    ["daily", "Do I need to do anything each day?", (S, O) => [
      appImage(S) ? P(`Keep ${O.this} on and online with the validator running. ${IMAGE_STEP}`)
        : P(tr`No. Keep ${O.this} on and online, and the validator does the rest. It starts when ${O.this} starts${autoInstalls(S) ? ", and 6529's signed updates install by themselves" : ""}.`),
      P(tr("When something needs you, Today says so and shows the one thing to do."))]],
    ["off", "What if my computer is off or asleep?", (S, O) => [
      P("Running 24/7 earns the most. Time off isn't penalized: nothing you've earned is taken away, and what's vesting keeps being released. While it's off or asleep, your validator doesn't sign or vote, so it doesn't earn."),
      UL([
        [B(tr("Overnight. ")), tr`If it's back early enough to finish the day's TDH before ${daily(S, NUM.closeH)}, it still signs it.`],
        [B(tr`Under ${NUM.chainLeaseDays - 1} days. `), tr`When it's back, it catches up with the chain by itself. Your identity stays in the daily TDH count for ${NUM.leaseDays} days after its last signature.`],
        [B(tr`${NUM.chainLeaseDays - 1} days or more shut down. `), tr`The chain on ${O.this} waits for a newer release before it starts again. Update shows when one is out. Daily TDH signing starts at once.`],
        [B(tr("A week with no vote. ")), tr`Your identity also drops off the chain's validator list at ${daily(S, NUM.listFixH)}. ${rejoin(S)} While it's off the list, payouts come every few days.`],
      ])]],
    ["signing", "How do I start signing?", (S, O) => [
      P(tr`Setup makes a validator key on ${O.this}. Then your wallet signs one authorization that lists the key. It's free, and it moves nothing.`),
      P(tr`The authorization usually counts from the next day. Until then ${O.this} is a Watcher: it follows the network and checks each day's TDH result without signing. From then on it's a Signer.`),
      P(tr`The 6529 chain started with every validator that had signed daily TDH in the week before. ${joinLater(S)}`),
      go("keys")]],
    ["first", "Why does a new validator take a while?", (S, O) => [
      P(tr("First it downloads the record of every card transfer and consolidation since 2021, about 120 MB, from other validators. It keeps it only if it matches a recent agreed day. Then it catches up with the 6529 chain's blocks.")),
      P(tr("Today shows how far it has got."))]],
    ["terminal", "Do I need a terminal?", (S, O) => [
      // word for word: when the app, when a terminal
      P(`No. ${TERMINAL_LINE}`),
      P(tr("A few extra settings, such as the full check of the history, are only in the settings file or a terminal.")),
      go("advanced")]],
    ["pages", "What does each page show?", (S, O) => [
      h("dl.hp-dl",
        ...[["today", "Today's TDH signing, and anything that needs you."],
          ["certificate", "Who signed each day's TDH result, and the TDH behind them."],
          ["network", "Every validator, and the day's TDH result across the network."],
          ["keys", "The keys that sign for your identity, and its place on the chain."],
          ["awards", "What you earned, what's vesting, the next payout and your transfers. Open it from Keys."],
          ["history", "What happened each day, and every alert."],
          ["settings", "Privacy, Tor, peers, Ethereum servers and updates."]].map(([k, d]) => [h("dt", to(k)), h("dd", d)])),
    ]],
  ],

  day: [
    ["signing", "When does it sign?", (S, O) => [
      P(tr`Each day's TDH is taken at ${daily(S, 0)}. About 15 minutes later, once Ethereum has made that moment final, your validator computes every holder's TDH and signs the TDH result.`),
      P(tr`It computes the day twice, with two programs written separately, and signs only if they agree. Signing closes at ${daily(S, NUM.closeH)}, and at ${daily(S, NUM.closeH, NUM.finalAfterMin)} each validator publishes the day's final certificate.`),
      go("today")]],
    ["agreed", "When is a day agreed?", (S, O) => [
      P(tr`When identities holding more than ${"2/3"} of the counted TDH have signed the same result. The counted TDH is the TDH, from the day before, of every identity that signed on the day or in the ${NUM.leaseDays} days before.`),
      P("The certificate calls an agreed day Strong. More than 1/2 is Majority, and half or less is Weak."),
      go("certificate")]],
    ["offline", "What if my computer misses a day?", (S, O) => [
      P(tr`It signs when it's back, if it can finish the day's TDH before ${daily(S, NUM.closeH)}. A day it misses isn't a fault, and your identity stays in the count for ${NUM.leaseDays} days after its last signature.`),
      P(tr("With several computers, each key signs only its own share, so one that's off leaves only its share unsigned that day.")),
      seeLine("start", "off", "Time off and awards")]],
    ["ethereum", "What does it read from Ethereum?", (S, O) => [
      P(tr`Every card transfer and consolidation, from public Ethereum servers or your own node. It checks every answer on ${O.this} against Ethereum's own signatures, so a server can slow it down but can't make it sign a wrong result.`),
      P(tr("Every call is a read. The validator holds no Ethereum wallet and sends no transaction. At home these reads go through Tor.")),
      // D154: 6529's own node in the mix, said once, as Settings › Ethereum says it
      P(tr("By default, four servers provide Ethereum data and two confirm blocks. 6529's own Ethereum node counts once in each group. Its gateway serves only these reads.")),
      P(tr("If you set a checkpoint, two servers must confirm it. If no data server answers, open Settings › Ethereum and select Use my own servers.")),
      go("ethereum")]],
    ["result", "Where do I see the TDH result?", (S, O) => [
      P(tr("Today shows the TDH result and whether your signature is in it. Certificate shows who signed it and the TDH behind them. History lists each day.")),
      go("today", "certificate")]],
    ["two", "What if validators sign two different results?", (S, O) => [
      P(tr("Each validator keeps its own signature and shows an alert. It isn't a fault, and you don't need to do anything. Both results stay public, so the validator's developers can compare them."))]],
    ["until", "Why does each release sign only until a set day?", (S, O) => [
      P(tr("Ethereum changes its rules at upgrades. A release reads blocks only up to the earliest day reported for the next upgrade. From then it makes no daily signatures and stops following the chain. 6529 publishes a new release before that day. If you install it late, it signs again once you do.")),
      go("update")]],
    ["rules", "How is TDH computed?", (S, O) => [
      P(tr("By the TDH v1.4 rules, the same for every validator.")),
      go("tdh")]],
  ],

  chain: [
    ["what", "What is the 6529 chain?", (S, O) => [
      P(tr`A blockchain the validators run together, beside daily TDH signing. It's a test chain for now, and its currency, ${"$fake6529"}, is a test currency. It carries the validators' awards and transfers of ${"$fake6529"}.`),
      seeLine("awards", "switch", tr`What happens to ${"$fake6529"} on 1 January 2027`)]],
    ["blocks", "How are blocks made?", (S, O) => [
      UL([
        tr`Time on the chain runs in ${NUM.slotSecs}-second slots. In each slot one validator key, picked at random, makes the block. Keys with more weight get more turns.`,
        tr`Every key votes once every ${VOTE_MIN} minutes. A vote counts with its key's share of its identity's weight, as in daily signing.`,
        tr`About ${NUM.safeMin} minutes after a block is made, it's safe: more than ${"2/3"} of the weight voted for it or a block built on it. Only validators holding more than a third of the weight voting against the rest, or the network splitting, could still undo it.`,
        tr`About ${NUM.finalMin} minutes after a block is made, votes holding ${"2/3"} of the weight make it final. A final block can't be undone.`,
      ]),
      P(tr("Every validator makes a block when its turn comes, at home over Tor too."))]],
    ["states", "What does the chain's status mean?", (S, O) => [
      h("dl.hp-dl",
        ...[["In step", "It follows the other validators. With a key on the chain's validator list, it votes and makes blocks."],
          ["Catching up", "It's fetching the blocks it missed, and votes again once it has them."],
          ["No other validator connected", "No validator that serves the chain is connected. It keeps trying."],
          ["No block final", `No block has become final for over ${NUM.stallMin} minutes.`],
          ["Stopped", `This release can't follow the chain, because the chain's rules changed or ${O.this} was off for ${NUM.chainLeaseDays - 1} days or more. A newer release fixes it, and Update shows when one is out.`],
          ["Off", "The chain isn't running here. It stopped after an error, or someone turned it off in the validator's settings file."]].map(([a, b]) => [h("dt", a), h("dd", b)])),
      P(tr("Daily TDH signing goes on in every case, while this release still reads Ethereum."))]],
    ["stops", "What if the chain stops on my computer?", (S, O) => [
      P(tr`Daily TDH signing goes on while this release still reads Ethereum, but ${O.this} earns no awards until the chain runs again. An alert on Today says what to do. ${appImage(S) ? IMAGE_STEP : autoInstalls(S) ? tr("Most often a newer release fixes it, and it installs by itself once it's out.") : tr("Most often a newer release fixes it: install it from Update. If none is out yet, Update shows when it is.")}`),
      seeLine("problems", "alerts", "What each alert means")]],
    ["list", "What is the chain's validator list?", (S, O) => [
      P(tr("The identities whose validators vote and make blocks, and so earn awards. Each identity is on it once, through one of its wallets, with the TDH of all its wallets. Its awards go to that wallet.")),
      P(tr`The chain fixes each day's list at ${daily(S, NUM.listFixH)} the day before. An identity drops off after a week with no vote reaching the chain. ${rejoin(S)}`),
      P(tr`The list started with every validator that had signed daily TDH in the week before the chain began. ${joinLater(S)}`),
      go("keys")]],
    ["rules", "What are rule versions?", (S, O) => [
      P(tr`The chain's rules change only on set days. Each change is a new rule version, and a release announces it at least ${NUM.noticeH} hours before it starts. A validator whose release doesn't have it stops following the chain that day until it updates.`),
      UL([
        [B(tr("Rule version 1, ")), `from 13 November 2026: transfers of $fake6529, and awards that vest. Each day 1/${NUM.vestDivisor} of what's still vesting is released.`],
        [B(tr("Rule version 2: ")), "validators join the chain's validator list, and rejoin it after time off, with the authorization they already signed."],
        [B(tr("Rule version 3: ")), tr`each award is released in equal parts over ${NUM.vestDays} days, and only validators that are voting get turns to make blocks.`],
      ]),
      P(tr("Awards says when vesting changes."))]],
  ],

  awards: [
    ["earn", "How do I earn awards?", (S, O) => [
      P(tr(VOTE_AWARDS)),
      P(B(tr("The network’s daily award budget"))),
      UL([tr("Half to the validators whose votes reached the chain, by each vote's weight."),
        tr("Half to the validators that made blocks, by blocks made.")]),
      P(tr("Your daily award is the sum of both shares. Missed votes and empty slots leave part of the budget unpaid.")),
      !ruleKnown(S.chain) || S.chain.rule_version >= 5
        ? P(tr("To earn either share, a key must sign a TDH result for that day. The chain must record the signature before it applies the next day’s result.")) : null,
      P(tr("Your validator also earns part of the fees that transfers pay. Fees don't vest.")),
      go("awards", "netAwards")]],
    ["payout", "When are awards paid out?", (S, O) => [
      P(tr`Every day at ${daily(S, 0, NUM.payoutMin)}. Each award vests first. Each day part of what's vesting is released and paid to your wallet, with the fees you earned.`),
      P(tr("While your identity is off the chain's validator list, payouts come every few days instead, at most a week apart. Nothing is lost.")),
      go("awards")]],
    ["vesting", "How does vesting work?", (S, O) => [
      P(tr`An award doesn't arrive at once. It vests, and a part of it is released every day at ${daily(S, 0, NUM.payoutMin)}. Which rule applies depends on the rule version. Awards shows the one in force, and when each part comes.`),
      UL([
        [B(tr("Rule versions 1 and 2: ")), `each day 1/${NUM.vestDivisor} of what's still vesting is released. About half of an award is released in 9 weeks.`],
        [B(tr("Rule version 3: ")), tr`each award is released in equal parts over ${NUM.vestDays} days. What's still vesting when rule version 3 starts is released the same way, over the ${NUM.vestDays} days after.`],
      ]),
      seeLine("start", "off", "What time off means")]],
    ["send", "How do I send $fake6529?", (S, O) => [
      P(tr`On Awards (open it from Keys), choose Send ${"$fake6529"}. Enter the address and the amount, check what the page shows, then sign in your wallet.`),
      UL([
        tr`No ETH gas. The transfer pays a fee in ${"$fake6529"}, and the page shows it before you sign. It's never more than the limit your wallet signs.`,
        ...arrivesWords(S && S.chain),
        tr`It's final in about ${NUM.finalMin} minutes.`,
      ]),
      P(tr("Send from the wallet your awards go to. Awards names it.")),
      go("send")]],
    ["undo", "Can a transfer be undone?", (S, O) => [
      P(tr("No. Check the address before you sign. A transfer that no block takes within an hour expires, and nothing is sent."))]],
    ["switch", "What happens to $fake6529 on 1 January 2027?", (S, O) => [
      P("The plan is to switch the chain to $6529 on Friday 1 January 2027, in a later release. Then all $fake6529 is deleted, both the balance and what's still vesting. None converts to $6529.")]],
  ],

  keys: [
    ["key", "What is the validator key?", (S, O) => [
      P(tr`A key the validator made on ${O.this} when you set it up. It signs the TDH result and your validator's votes and blocks on the chain. It can't move NFTs or funds, and 6529 never has a copy.`),
      P(tr("Never copy the validator's folder to another computer, and never restore it from a backup. A copy of the key can sign twice, and that gets your identity excluded.")),
      go("keys")]],
    ["authorize", "What does my wallet sign?", (S, O) => [
      UL([
        [B(tr("Once, an authorization. ")), `It lists the validator keys that may sign for your identity, up to ${NUM.keysMax}, each with a share. It's free, moves nothing, and usually counts from the next day. A new one replaces the one before.`],
        [B(tr("Each transfer ")), "you send from Awards."],
      ]),
      P(tr("Your wallet never signs the TDH results or the chain's votes. Use an ordinary wallet in the identity that holds your TDH, not a Safe.")),
      P(tr(SIGN_HERE))]],
    ["more", "Can I run more than one computer?", (S, O) => [
      P(tr`Yes, up to ${NUM.keysMax}, one key each. Each key signs for its own share of your identity's weight, so a computer that's off leaves only its share unsigned. Computers in different places mean one power cut takes only part of your weight.`),
      P(tr("To add one, install the validator there, then paste the join code it shows into Keys › Add a computer on a computer you already run.")),
      go("keysAdd")]],
    ["lost", "I lost a computer. What now?", (S, O) => [
      P(tr("Stop its key on Keys: choose Stop on its row and sign once with your wallet. The other keys keep signing.")),
      P(tr("To replace it, install the validator on another computer. It makes its own key, and your wallet authorizes it.")),
      go("keys")]],
    ["stolen", "What if someone has a copy of my key?", (S, O) => [
      P(tr("Stop the key on Keys. One wallet signature does it. Until the stop counts, someone with a copy can sign for that key's share, but they can't move NFTs or funds, and they can't change which keys count."))]],
    ["wallet", "What if someone has one of my wallets?", (S, O) => [
      // as How keys work (pages.js KEY_FAQ): keys under rules from rule
      // version 12; with rules the stolen wallet goes by Remove a wallet
      // (pages.js STEP_WITH_RULES), and without them the long-standing
      // wallets remove another wallet (chain-tx control.rs:8-21), which
      // this app can't do; the steps start today, and the leave comes with
      // How keys work's warning (LEAVE_TODAY)
      P(`Without signing rules, a thief with one of your wallets can swap in validator keys of their own. With signing rules, they can do that only with the wallet whose validator stands for your identity, or with a wallet that can change your rules by itself. They can't move the NFTs in your other wallets. ${STEP_WITH_RULES} Without signing rules, only your long-standing wallets can remove another wallet, and this app can't do that yet, so take your wallets out and start again:`),
      OL([
        "Today, move the NFTs out of the stolen wallet into a wallet the thief doesn't have.",
        leaveHow(S),
        LEAVE_TODAY,
        "A day later, start a new identity with one of your wallets, and join the others to it.",
        "Make a new key on each of your computers, and authorize the new keys from a wallet in your new identity.",
      ])]],
    ["fault", "What gets my identity excluded?", (S, O) => [
      P(tr("Your identity can lose its vote if one of your keys signs two different TDH results for one day. This can happen if someone copies the key or restores a backup and runs two validators with the same key.")),
      P(tr`Your identity then stops counting in daily TDH: ${NUM.exclusion[0]} days the first time, ${Math.round(NUM.exclusion[1] / 365)} year if it happens again within two years, and ${Math.round(NUM.exclusion[2] / 365.25)} years if it happened twice before within two years. The keys in that authorization never count for it again. Your TDH, NFTs and funds don't change. Once it ends, you come back by authorizing new keys.`),
      P(tr("A copy can also sign twice on the 6529 chain. The chain's current rules record it but don't exclude your identity. If Today says your key signed on another computer, stop the validator there."))]],
  ],

  privacy: [
    ["public", "What leaves my computer?", (S, O) => [
      P(tr("These are public, and name your identity:")),
      UL([
        tr("Your daily TDH signatures, and short daily reports on how your validator got the result."),
        tr("Your authorization: the wallet that signed it, your keys and their shares."),
        tr("Your votes and blocks on the 6529 chain, and the transfers you send."),
      ]),
      // the decisions of 2 Nov (D159): what a report names
      P("Each report names the Ethereum server your validator used most, such as publicnode.com, or your own node's software and version. It also names the kind of place, home or data center, and your continent. Turn off Show my location, in ", to("privacy"), ", to leave both out."),
      // rc.26: the switch that leaves the country out,
      // after the two sentences above, which stay as they are.
      P(tr("Your country stays on this computer unless you turn on Show my country. In a data center your address is public, so your reports name the country. Turn off Show my country to leave it out.")),
      P(tr`At home your internet address stays on ${O.this}, and so does the validator key's secret. Your wallet's keys never reach the validator.`)]],
    ["online", "Who can see when my computer is on?", (S, O) => [
      P(tr("Which keys signed each day is public, so anyone who runs a validator can see the days yours signed. The validators it connects to see when it's on. At home they don't see where it is."))]],
    ["tor", "What does Tor hide?", (S, O) => [
      P(tr("Where your validator runs. At home, Tor is built in and on, so other validators and Ethereum servers don't see your internet address.")),
      P(torSees(S.status)),
      // W10: the setting in one place, easy to drop with it: what it hides
      // from someone watching the connection, or, once blocks went out
      // without padding since it was turned on, views.js's own words.
      P(blocksShown(S.status) ? hidePrivacyWords(S) : tr`With Hide which blocks are mine on, in Settings › Privacy, someone watching your connection can't pick out your blocks, just as they can't pick out your votes. It uploads about ${hideUpload(S)} a day more, and it's off by default.`)]],
    ["blocked", "Tor is blocked on my network. What can I do?", (S, O) => [
      P(tr("The validator tries Tor's built-in bridges by itself, then asks the Tor Project for more, unless that's turned off. If someone gave you bridge lines, add them in "), to("privacy"), "."),
      P(tr`Tor needs ${O.this}'s clock to be right. A firewall, antivirus or VPN can block Tor, and another network may work.`),
      go("privacy")]],
    ["home", "Home or data center?", (S, O) => [
      P(tr("Run it at home or at your office if you can. Validators in many places keep the network spread out. A data center or cloud server is for those who can't. There Tor is off by default and the server's address is public."))]],
    ["sentries", "What are sentries?", (S, O) => [
      P(tr("For advanced data-center setups only. A sentry is a validator with no key that stands in front of one signing validator. That validator reaches the network only through its sentries, which hides its address.")),
      P(tr("A home validator doesn't use them, and won't start with sentries listed. When you update a validator, update its sentries too."))]],
    ["bootstrap", "Should I help new validators find the network?", (S, O) => [
      P(tr("Only on a computer that stays on most of the time. Most holders leave it off. A spare computer without a key is best.")),
      P(tr("It's a switch in "), to("peers"), ". With it on, new validators can reach yours through Tor to find the network. Your internet address stays hidden, but others can recognize your validator across restarts. On a computer with a key, validators that connect can tell which identity it signs for and when it's on.")]],
    ["traffic", "How much does it send?", (S, O) => [
      P("The chain uses the validator's existing connections, and no new port opens. At home its blocks and transfers use at most 250 kbit/s, and its votes under 1 kbit/s.")]],
    ["updates", "What does the update check send?", (S, O) => [
      P(tr`About once an hour the validator reads 6529's signed list of releases. At home the check goes through Tor. A data-center validator checks directly, so ${"6529.io"} sees its address each hour, which is public anyway. To install a release it downloads that release's file, which must match the list.`),
      // what installs by itself, as this validator does it (views.js autoInstalls)
      autoInstalls(S)
        ? P(appImage(S) ? `The validator checks the download and replaces the AppImage. ${IMAGE_STEP} ` : "Only releases 6529 signed install by themselves, after the day's TDH signing. ", "To choose each release yourself, turn off ", h("a", { href: PAGE.about[0], "data-nav": "" }, tr("Settings › About › Install updates automatically")), ".")
        : P(tr("Updates don't install by themselves on this computer now. You install each release from "), to("update"), "."),
      P("6529 can't pause, stop or sign for your validator.")]],
  ],

  problems: [
    ["answering", "The page says the validator isn't answering", (S, O) => [
      P(tr`The validator service stopped, or ${O.this} is asleep. ${startAgain(O)}`),
      seeLine("start", "off", "What time off means")]],
    // rc.27: Settings › Access, and on Windows its firewall rule, which the
    // automatic updater adds (validator firewall.rs; rc.27).
    ["phone", "Why can't my phone open the page?", (S, O) => [
      P(tr("Turn on "), to("access"), `, then open a one-time link on the phone, on the same home network as ${O.this}.`),
      O.os === "win" ? P(tr("Windows lets phones in only on a network it has set to Private. In Windows Settings, under Network & internet, choose your network and set it to Private.")) : null,
      O.os === "win" ? P("If Settings › Access says Windows Firewall still blocks phones, a policy on this computer may forbid rules like the validator's, as on many work computers. Whoever manages it can allow the page's port for validator.exe. The reason is in the automatic updater's log, updater.log, in its folder under ProgramData, which only an administrator can open.") : null]],
    ["alerts", "What does an alert mean?", (S, O) => [
      P(tr("Each alert says what happened and the one thing to do. History lists every alert. The ones you're most likely to see:")),
      h("table.hp-table",
        h("thead", h("tr", h("th", tr("The alert says")), h("th", tr("What to do")))),
        h("tbody", ALERTS(S, O).map(([a, b]) => h("tr", h("td", { "data-th": "The alert says" }, a), h("td", { "data-th": "What to do" }, b))))),
      go("history")]],
    ["updates", "What do the update alerts mean?", (S, O) => [
      UL([
        [B(tr("Available. ")), appImage(S) ? IMAGE_STEP : tr("With automatic updates on, it installs by itself after the day's TDH signing. Otherwise install it from Update when it suits you.")],
        [B(tr("Urgent. ")), appImage(S) ? "Open Update and follow its steps as soon as you can." : tr("Install it soon. With automatic updates on, it installs by itself.")],
        [B(tr("Install before a date. ")), tr("This release isn't supported from that day. Install the newer one before then.")],
        [B(tr("Update to a newer release. ")), "At the time shown, this validator stops reading Ethereum and making daily signatures. It can vote until a block needs missing Ethereum data."],
        [B(tr("Unsafe. ")), "6529 lists your release as unsafe. Install the fix. If the alert shows Pause signing, press it first."],
      ]),
      go("update")]],
    ["report", "How do I report a problem?", (S, O) => [
      P(reportProblem(S))]],
  ],
};

// The alerts a holder is most likely to see, as the page words them
// (pages.js ALERT_WORDS, node-api chain_off.rs), and the one thing to do.
const ALERTS = (S, O) => [
  [tr("The 6529 chain stopped on this computer."), tr`Do the step the alert names. ${appImage(S) ? IMAGE_STEP : autoInstalls(S) ? "Most often a newer release fixes it, and it installs by itself once it's out." : "Most often a newer release fixes it: install it from Update once it's out."} ${dailyGoesOn(S)}`],
  [tr("Tor is blocked on this network."), [tr("Add bridges in "), to("privacy"), "."]],
  [tr("No other validators connected."), [tr("Wait a few minutes: at home, Tor's first connection can take that long. If it lasts an hour, add a validator's address in "), to("peers"), "."]],
  [`${O.This}'s clock is off.`, tr("Turn on automatic time in your system's settings.")],
  [tr`${O.This} stopped signing. Its key also signed on another computer.`, tr("Stop the validator on the other computer. Today says the rest.")],
  [tr("Your identity's authorization changed."), [tr("If it wasn't you, someone has one of your wallets. "), see("keys", "wallet", "What to do")]],
  [tr("Your authorization doesn't count."), tr("Sign again with a wallet in your identity.")],
  [tr("The network doesn't count your identity for now."), [tr("One of your keys signed twice. "), see("keys", "fault", "What gets my identity excluded?")]],
  [tr("Validators signed more than one result."), tr("Nothing. It isn't a fault.")],
  [tr("Waiting for Ethereum to confirm the day's last block."), tr("Nothing. Every validator waits for it.")],
];

// The stolen-wallet answer's second step by the rule in force, as How keys
// work says it (pages.js LEAVE_STEPS): rule version 7's payer once it is in
// force, the identity's balance before it, both, dated, until the chain is read.
const LEAVE_HOW = "On Identity, take each wallet you keep out of the identity, signed by that wallet.";
export const LEAVE_HOW_STEPS = {
  now: `${LEAVE_HOW} The wallet that leaves pays its fee when the identity has too little left in it, so keep a little in that wallet, and send nothing to the stolen wallet.`,
  before: `${LEAVE_HOW} Each leave's fee comes from the identity's balance: if it's empty, add a little first and leave right after, because the thief can take it too.`,
  dated: `${LEAVE_HOW} From Tuesday 1 December, the wallet that leaves pays its fee when the identity has too little left in it, so keep a little in that wallet, and send nothing to the stolen wallet. Before that, each leave's fee comes from the identity's balance: if it's empty, add a little first and leave right after, because the thief can take it too.`,
};
const leaveHow = (S) => {
  const c = S && S.chain;
  return rulesV7(c) ? LEAVE_HOW_STEPS.now : ruleKnown(c) ? LEAVE_HOW_STEPS.before : LEAVE_HOW_STEPS.dated;
};

// ---------------------------------------------------------------- the glossary
// A to Z, one or two sentences each (14 Nov: "Glossary", one card).
const GLOSSARY = (S) => [
  ["Authorization", `One wallet signature that lists the validator keys that may sign for your identity, up to ${NUM.keysMax}, each with its share. It's free, and it moves nothing.`],
  ["Award", tr("What the 6529 chain pays validators each day for making blocks and voting. It vests before it's paid out.")],
  ["Balance", tr`The ${"$fake6529"} your wallet can send now: what was released, fees earned and transfers received, less what you sent and the fees you paid.`],
  ["Block", tr`A batch of the 6529 chain's transactions and votes. Each ${NUM.slotSecs}-second slot has room for one, made by the key whose turn it is, or by the slot's backup key when that key makes none in time.`],
  ["Bootstrap", tr("A validator that new validators reach first to find the network.")],
  ["Bridge", tr("A way into Tor that isn't on Tor's public list, for networks that block Tor.")],
  ["Certificate", tr("A validator's record of which keys signed a day's TDH result, and the TDH behind them.")],
  ["Chain's validator list", tr`The identities whose validators vote and make blocks on the 6529 chain, and earn awards. The chain fixes each day's list at ${daily(S, NUM.listFixH)} the day before.`],
  ["Consolidation", "An earlier way to group wallets for TDH using two-way links. Today the chain groups wallets by identity."],
  ["Counted TDH", tr`The TDH, from the day before, of every identity that signed on the day or in the ${NUM.leaseDays} days before.`],
  ["$fake6529", "The 6529 chain's test currency. The plan is to delete all of it on 1 January 2027, when the chain switches to $6529, and none converts."],
  ["Fee", tr`What a transfer pays, in ${"$fake6529"}. It goes to the validators whose votes reach the chain.`],
  ["Final", tr`Can no longer be undone. A 6529 chain block is final about ${NUM.finalMin} minutes after it's made, and an Ethereum block 13 to 20 minutes after.`],
  ["Identity", tr("Your wallets joined as one on the 6529 chain. It holds what they hold, its TDH counts as one, and any of its wallets can authorize keys for it.")],
  ["Key code", tr("The last 8 characters of a validator key, such as 9f3a2c71, to tell keys apart.")],
  ["Majority", "More than 1/2 of the counted TDH signed one result, short of the 2/3 that makes a day agreed."],
  ["Onion address", tr("An address inside Tor. Two computers that meet through one don't learn each other's internet address.")],
  ["Payout", tr`When released awards and fees reach your wallet: every day at ${daily(S, 0, NUM.payoutMin)}, or every few days while your identity is off the chain's validator list.`],
  ["Released", tr("The part of an award that has finished vesting.")],
  ["Rule version", tr("A numbered set of the 6529 chain's rules. Each starts on a set day, and a release carries the ones it can follow.")],
  ["Safe", tr`A 6529 chain block that more than ${"2/3"} of the weight has voted for, or for a block built on it. It's final about ${NUM.finalMin - NUM.safeMin} minutes later.`],
  ["Sentry", tr("A validator with no key that stands in front of a signing validator in a data center, so its address stays hidden.")],
  ["Share", tr("Each key's part of your identity's weight. A key that doesn't sign leaves its part unsigned that day.")],
  ["Shared wallet", tr("An account on the 6529 chain that several people control together, such as a team. It has an ID, not a wallet address, and a payment from it needs enough of them to approve.")],
  ["Signer", tr("A computer whose key's authorization counts. It signs its share of your identity's weight each day.")],
  ["Slot", tr`${NUM.slotSecs} seconds of 6529 chain time, with one turn to make a block.`],
  ["Snapshot", `${daily(S, 0)}, the moment each day's TDH is taken.`],
  ["Split", tr("Validators signed two different results for one day. It isn't a fault, and you don't need to do anything.")],
  ["Strong", tr`More than ${"2/3"} of the counted TDH signed one result. The day is agreed.`],
  ["TDH", tr("Total days held: how long each wallet has held 6529's NFTs, worked out from Ethereum each day. It weighs every signature and vote.")],
  ["TDH result", tr("One fingerprint of every holder's TDH for the day, shown as a picture with a name. Every validator that computes the same TDH gets the same one.")],
  ["Tor", tr("A network that passes each connection through several relays, so the far end doesn't see your internet address. It's built in, and on at home.")],
  ["Transfer", tr`Sending ${"$fake6529"} to an address. Your wallet signs it, it's final in about ${NUM.finalMin} minutes, and it can't be undone.`],
  ["Validator", tr("The program on this computer, and the computer that runs it.")],
  ["Validator key", tr("A key made on this computer that signs the TDH result and the chain's votes and blocks. It can't move NFTs or funds.")],
  ["Vesting", tr`What's earned but not released yet. A part is released every day at ${daily(S, 0, NUM.payoutMin)}.`],
  ["Vote", tr`A validator key's signature on the 6529 chain's blocks. Each key votes once every ${VOTE_MIN} minutes, with its share of its identity's weight.`],
  ["Wallet", "One address. It holds its own NFTs and $fake6529, and an app such as MetaMask or Rabby signs for it."],
  ["Watcher", tr("A computer whose key isn't in an authorization that counts yet. It follows the network and checks each day's TDH result without signing.")],
  ["Weak", tr("Half or less of the counted TDH signed one result.")],
  ["Weight", "Your identity's TDH from the day before, which your signatures and votes count with. Once 6 or more identities take part, none counts for more than 19.99%, except 6529Research and the 6529 Network Museum, which the 6529 Network holds."],
];
// The words holders ask about most, on Help's home.
const GLOSSARY_FIRST = ["Award", "Chain's validator list", "Counted TDH", "Payout", "Vesting"];
// A word's place on the glossary page: "chains-validator-list".
const termId = (w) => w.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
// A to Z by the word, a leading $ aside.
const sortedGlossary = (S) => GLOSSARY(S).slice().sort((a, b) => tr(a[0]).replace(/^\$/, "").localeCompare(tr(b[0]).replace(/^\$/, ""), language().locale));
export const glossaryTerms = () => sortedGlossary(null).map((x) => x[0]);

// ---------------------------------------------------------------- the routes
const IDS = HELP.map((x) => x[0]);
// A group's page, or an older page's name that lib.js HELP_MOVED sends on.
export const isTopic = (id) => IDS.includes(id) || helpPlace(id)[0] !== id;
// Every question: [group, id, question].
export const questions = () => IDS.filter((g) => GROUPS[g]).flatMap((g) => GROUPS[g].map(([id, q]) => [g, id, q]));
// A How? on another screen names the question its link answers, or the
// glossary's word.
setHelpQuestions([...questions(), ...GLOSSARY(null).map(([w]) => ["glossary", termId(w), w])]);

export function help(S) {
  return home(S);
}

export function topic(S, A, id) {
  if (!IDS.includes(id)) {
    // An older page's address (a bookmark, a link from before rc.18): the
    // section that answers it now, under its own address.
    const [g, sec] = helpPlace(id);
    if (!IDS.includes(g)) return home(S);
    S.path = `/help/${g}`;
    if (typeof history !== "undefined" && history.replaceState) history.replaceState(history.state, "", helpHref(g, sec));
    if (sec && !S.wantHash) S.wantHash = sec;
    id = g;
  }
  return id === "glossary" ? glossaryPage(S) : groupPage(S, id);
}

// ---------------------------------------------------------------- the home
// The questions, grouped, each a link to its answer; above them, the one
// drawing: a day on your validator.
function home(S) {
  const groups = IDS.filter((g) => GROUPS[g]).map((g) => {
    const qs = GROUPS[g];
    return h("section.hp-group", { "aria-labelledby": `hp-${g}` },
      h("h2", { id: `hp-${g}` }, h("a", { href: helpHref(g), "data-nav": "" }, helpTitle(g))),
      h("ul.hp-qlist", qs.map(([id, q]) => h("li", h("a", { href: helpHref(g, id), "data-nav": "" }, tr(q))))));
  });
  // the glossary's card: the words holders ask about most, then all of them
  groups.push(h("section.hp-group", { "aria-labelledby": "hp-glossary" },
    h("h2", { id: "hp-glossary" }, h("a", { href: helpHref("glossary"), "data-nav": "" }, helpTitle("glossary"))),
    h("ul.hp-qlist", GLOSSARY_FIRST.map((w) => h("li", h("a", { href: helpHref("glossary", termId(w)), "data-nav": "" }, tr(w))))),
    h("p.hp-go", h("a", { href: helpHref("glossary"), "data-nav": "" }, tr("See all terms "), icon("arrow", "gi")))));
  const main = mainOf(
    h("div.hp-head",
      h("h1.display", tr("Help")),
      h("p.lede", tr(LEDE))),
    dayFigure(S),
    h("div.hp-groups", groups),
    // The anti-scam line is the footer's, on every page; here, where to sign.
    h("div.hp-foot",
      h("p", icon("lock", "g dim"), h("span", tr(SIGN_HERE))),
      h("p", icon("cert", "g dim"), h("span", tr("The TDH rules in full: "), to("tdh"), "."))));
  return { top: { on: "help", crumb: tr("Help") }, main, tab: "", title: tr("Help") };
}

// ---------------------------------------------------------------- a day on your validator
// The day in UTC, 00:00 to 24:00, on two lanes: the 6529 chain, a block
// every 30 seconds all day, with the payout at 00:04 and the list's change
// at 22:00; daily TDH, signed about 00:15 and open until 19:00. A line
// marks now. Laid out again for the width it has, one unit to one pixel,
// so its words never shrink below 13 px.
const PHONE_AT = 760;
const vw = () => (typeof window !== "undefined" ? window.innerWidth : 1440);
const phone = () => vw() <= PHONE_AT;
function figWidth() {
  const v = vw();
  const gut = v <= PHONE_AT ? 20 : 48, pad = v <= PHONE_AT ? 16 : 24;
  return Math.max(288, Math.min(1056, Math.min(v, 1200) - 2 * gut - 2 * pad - 2));
}
let lastPhone = null;
if (typeof window !== "undefined" && window.addEventListener) {
  window.addEventListener("resize", () => {
    const p = phone();
    if (lastPhone !== null && p !== lastPhone && location.pathname === "/help") window.dispatchEvent(new Event("validator:rerender"));
    lastPhone = p;
  });
}
const n1 = (v) => Math.round(v * 10) / 10;
const T = (x, y, text, cls, anchor) => s("text", { x: n1(x), y: n1(y), class: cls, "text-anchor": anchor || null }, text);
const L = (x1, y1, x2, y2, cls) => s("line", { x1: n1(x1), y1: n1(y1), x2: n1(x2), y2: n1(y2), class: cls });
const R = (x, y, w, hh, cls, rx = 0) => s("rect", { x: n1(x), y: n1(y), width: n1(Math.max(0, w)), height: n1(hh), rx, class: cls });
const C = (cx, cy, r, cls) => s("circle", { cx: n1(cx), cy: n1(cy), r, class: cls });
// Montserrat at 13.5 px runs about 0.6 em a character (shots.mjs S8 checks).
const textW = (t, fs = 13.5) => String(t).length * fs * 0.6;

export function dayFigure(S) {
  const W = figWidth();
  const small = phone();
  const x = (secs) => 1 + (secs / DAY) * (W - 2);
  const out = [];
  // the lanes
  const chainY = 46, tdhY = 92, laneH = 26;
  const closeX = x(NUM.closeH * 3600);
  out.push(R(1, chainY, W - 2, laneH, "hp-lane", 6));
  // a tick a slot would be 2,880; one every few pixels says "all day"
  for (let px = 7; px < W - 4; px += 6) out.push(L(px, chainY + 7, px, chainY + laneH - 7, "hp-slot"));
  out.push(R(1, tdhY, closeX - 1, laneH, "hp-lane", 6));
  out.push(R(closeX, tdhY, W - 1 - closeX, laneH, "hp-shut", 6));
  // now: a line across both lanes, under the lanes' names
  const st = S.status;
  const nowUnix = st ? (S.now ? S.now() : st.now_unix) : null;
  const nowX = nowUnix != null ? x(((nowUnix % DAY) + DAY) % DAY) : null;
  if (nowX != null) out.push(L(nowX, chainY - 4, nowX, tdhY + laneH + 4, "hp-now"));
  // each lane's name in a pill, between its marks: the longest wording
  // that fits
  const pill = (a, b, y, words) => {
    const text = words.map((word) => tr(word)).find((t) => textW(t, 13.5) + 20 <= b - a - 16) || tr(words[words.length - 1]);
    const w = textW(text, 13.5) + 20, cx = (a + b) / 2;
    return [R(cx - w / 2, y + 3, w, laneH - 6, "hp-pill", (laneH - 6) / 2), T(cx, y + laneH / 2 + 4.5, text, "hp-pt", "middle")];
  };
  out.push(...pill(x(NUM.payoutMin * 60) + 6, x(NUM.listFixH * 3600) - 6, chainY, [`6529 chain · a block every ${NUM.slotSecs} seconds, all day`, `6529 chain · a block every ${NUM.slotSecs} s`, "6529 chain"]));
  out.push(...pill(x(15 * 60) + 6, closeX - 6, tdhY, ["Daily TDH · signing open", "Daily TDH"]));
  // after the close, where it fits
  if (textW("Closed", 13.5) + 20 <= W - 1 - closeX - 16) out.push(...pill(closeX, W - 1, tdhY, ["Closed"]));
  // what happens when: a time, a word, a line to its mark
  const marks = [
    { at: NUM.payoutMin * 60, lane: chainY, up: true, t: `00:0${NUM.payoutMin}`, d: "Awards paid out", cls: "hp-m-ok", anchor: "start" },
    { at: NUM.listFixH * 3600, lane: chainY, up: true, t: `${NUM.listFixH}:00`, d: small ? "List fixed" : "Next day's validator list fixed", cls: "hp-m", anchor: "end" },
    { at: 15 * 60, lane: tdhY, up: false, t: tr("About 00:15"), d: small ? "Signs TDH" : "Your validator signs the day's TDH", cls: "hp-m-you", anchor: "start" },
    { at: NUM.closeH * 3600, lane: tdhY, up: false, t: `${NUM.closeH}:00`, d: small ? "Signing closes" : "TDH signing closes", cls: "hp-m", anchor: "end" },
  ];
  const axisY = tdhY + laneH + 22;
  for (const m of marks) {
    const mx = x(m.at);
    const tx = m.anchor === "start" ? Math.max(1, mx - 4) : Math.min(W - 1, mx + 4);
    if (m.up) {
      out.push(L(mx, 38, mx, m.lane + 2, "hp-lead"), T(tx, 14, m.t, "hp-t", m.anchor), T(tx, 31, tr(m.d), "hp-d", m.anchor));
    } else {
      const ty = axisY + 22;
      out.push(L(mx, m.lane + laneH - 2, mx, ty - 14, "hp-lead"), T(tx, ty, m.t, "hp-t", m.anchor), T(tx, ty + 17, tr(m.d), "hp-d", m.anchor));
    }
    out.push(C(mx, m.lane + laneH / 2, 5.5, m.cls));
  }
  // now's word, on the hours' row
  if (nowX != null) out.push(T(nowX, axisY, "Now", "hp-nowt", nowX < 40 ? "start" : nowX > W - 40 ? "end" : "middle"));
  // the hours between, where they don't meet a line or the word "Now"
  const lines = marks.map((m) => x(m.at));
  for (const hr of [6, 12, 18]) {
    const hx = x(hr * 3600), half = textW("00:00", 13.5) / 2 + 6;
    if (lines.some((lx) => Math.abs(lx - hx) < half) || (nowX != null && Math.abs(nowX - hx) < half + 20)) continue;
    out.push(T(hx, axisY, `${String(hr).padStart(2, "0")}:00`, "hp-ax", "middle"));
  }
  const H = axisY + 22 + 17 + 6;
  const label = tr`Each day, in UTC. All day the 6529 chain makes a block every ${NUM.slotSecs} seconds. At 00:0${NUM.payoutMin}, awards are paid out. About 00:15, your validator signs the day's TDH. At ${NUM.closeH}:00, TDH signing closes. At ${NUM.listFixH}:00, the chain fixes the next day's validator list.`;
  const svg = s("svg", { viewBox: `0 0 ${n1(W)} ${n1(H)}`, class: "hp-svg", role: "img", "aria-label": label, focusable: "false" }, out);
  // where to see your own time: the other pages follow the setting
  const own = localTimeShown() ? null : h("p.cap.hp-figfoot", tr("To see your own time on the other pages, turn on Show this computer's time in "), to("settings"), ".");
  return h("figure.hp-fig", h("figcaption.hp-figcap", h("b", tr("Each day, in UTC"))), svg, own);
}

// ---------------------------------------------------------------- a group's page
const nextCard = (g, dir) => g
  ? h(`a.hp-nextcard${dir === "Next" ? ".hp-nextr" : ""}`, { href: helpHref(g), "data-nav": "" }, h("span.hp-meta", tr(dir)), h("b", helpTitle(g)))
  : h(`a.hp-nextcard${dir === "Next" ? ".hp-nextr" : ""}`, { href: "/help", "data-nav": "" }, h("span.hp-meta", tr("Back to")), h("b", tr("Help")));
// "Help", over the title; a phone's top bar names Help already
const crumb = () => h("p.hp-meta.hp-crumb", h("a", { href: "/help", "data-nav": "" }, tr("Help")));

function groupPage(S, id) {
  const O = machine(S);
  const qs = GROUPS[id].map(([qid, q, answer]) => [qid, tr(q), ...answer(S, O)]);
  const i = IDS.indexOf(id);
  const sections = qs.map(([qid, q, ...blocks]) => h("section.hp-q", { id: qid, "aria-labelledby": `${qid}-h` }, h("h2", { id: `${qid}-h` }, q), blocks));
  const toc = h("nav.hp-toc", { "aria-label": tr("On this page") }, h("h2", tr("On this page")), h("ol", qs.map(([qid, q]) => h("li", h("a", { href: `#${qid}`, onclick: (ev) => {
    ev.preventDefault();
    const el = document.getElementById(qid);
    if (el) el.scrollIntoView({ block: "start" });
  } }, q)))));
  const main = mainOf(
    h("div.hp-head", crumb(), h("h1.display.mt8", helpTitle(id))),
    h("div.hp-page", h("div.hp-main", sections), h("aside.hp-side", toc)),
    h("nav.hp-next", { "aria-label": tr("More help") }, nextCard(IDS[i - 1], "Previous"), nextCard(IDS[i + 1], "Next")));
  return { top: { on: "help", crumb: tr("Help") }, main, tab: "", title: helpTitle(id) };
}

// ---------------------------------------------------------------- the glossary page
function glossaryPage(S) {
  const i = IDS.indexOf("glossary");
  const main = mainOf(
    h("div.hp-head", crumb(), h("h1.display.mt8", tr("Glossary"))),
    h("div.card.hp-gloss", h("dl", sortedGlossary(S).map(([a, b]) => [h("dt", { id: termId(a) }, tr(a)), h("dd", b)]))),
    h("nav.hp-next", { "aria-label": tr("More help") }, nextCard(IDS[i - 1], "Previous"), nextCard(IDS[i + 1], "Next")));
  return { top: { on: "help", crumb: tr("Help") }, main, tab: "", title: tr("Glossary") };
}
