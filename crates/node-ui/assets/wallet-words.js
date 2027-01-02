import { tr } from "./language.js";
// The 6529 wallet's words (DESIGN.md Part C): every sentence a wallet screen
// shows, chosen here from the wallet's state, so the tests can read them
// and wallet.js only draws. Words follow WALLET-MODEL.md's table: signer,
// Approve, security delay with its date, recovery contact, recovery code,
// Auto-approve, daily limit, Lock; never a shortened address, never a key
// type or a code number.

import { handleOptions, handleWait, displayHandle, amount, feeAmount, checksummed } from "./chain.js";
import { timeMs } from "./lib.js";
import { nameOk, CUR, feeReserveWords, DRAFT_VALID_MS } from "./wallet-api.js";
import { rolesOf, lockState, leftNow, payableAt, fullAt, isHelper, recoveryDelayMs, DAY_MS, pastItsDate } from "./wallet-rules.js";

const lc = (a) => String(a || "").toLowerCase();
// The at-sign of a handle, built here so no source line holds a literal
// one (scripts/scrub_check.py).
export const AT = "@";
// the currency, defined in wallet-api.js
export { CUR };

// ---------------------------------------------------------------- numbers and times
// An amount without ".00": 100, 12.50, 0.0034.
export function num(u) {
  const v = BigInt(u);
  if (v === 0n) return "0";
  if (v < 10n ** 16n) {
    let dp = 3;
    while (dp < 18 && v < 10n ** BigInt(19 - dp)) dp++;
    return amount(v.toString(), { dp, mode: "round" }).replace(/0+$/, "");
  }
  return amount(v.toString(), { dp: 2 }).replace(/\.00$/, "");
}
// The most a fee can be, as the page shows a fee limit: the signed
// limit, rounded up, so it never reads less than it is.
export const feeMost = (u) => feeAmount(BigInt(u).toString(), true);
// The sign-up's first fees, before the wallet holds enough to pay them:
// nothing arrived yet, or some arrived but not enough. The page can't
// tell where money will come from, so it promises none.
export const WAITING_FIRST = `Waiting for your first ${CUR} to arrive…`;
export const needFirst = (u) => tr`This wallet needs at least ${feeMost(u)} ${CUR} for its first fees. Send some to this address, then approve.`;
export const ANYONE_SENDS = `Anyone who has ${CUR} can send it to this address.`;
// The signed rules kept for when enough arrives.
export const SENT_WHEN_COVERED = `Your approval is kept: your wallet's rules are sent as soon as enough ${CUR} arrives.`;
// A sign-up finished from a new code, its rules never on the chain.
export const FRESH_CODE = "This is your wallet's recovery code from now on. Keep any older recovery sheets until this wallet's page shows its rules; after that they won't work and you can throw them away.";
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const two = (n) => String(n).padStart(2, "0");
// "Sat 5 Dec, 15:00" in the person's own time (utc for tests and UTC pages).
export function when(ms, o = {}) {
  const d = new Date(ms);
  const g = o.utc ? { wd: d.getUTCDay(), day: d.getUTCDate(), mon: d.getUTCMonth(), h: d.getUTCHours(), m: d.getUTCMinutes() } : { wd: d.getDay(), day: d.getDate(), mon: d.getMonth(), h: d.getHours(), m: d.getMinutes() };
  return `${DAYS[g.wd]} ${g.day} ${MONTHS[g.mon]}, ${two(g.h)}:${two(g.m)}`;
}
export function clock(ms, o = {}) {
  const d = new Date(ms);
  return o.utc ? `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}` : `${two(d.getHours())}:${two(d.getMinutes())}`;
}
// "14:20 tomorrow", "16:05", or the full date further away.
export function whenShort(ms, now, o = {}) {
  const day = (t) => Math.floor((o.utc ? t : t - new Date(t).getTimezoneOffset() * 60000) / DAY_MS);
  const dd = day(ms) - day(now);
  return dd === 0 ? clock(ms, o) : dd === 1 ? tr`${clock(ms, o)} tomorrow` : when(ms, o);
}
// The full address in groups of four, never shortened (Part C header).
export const grouped = (a) => lc(a).replace(/^0x/, "").match(/.{1,4}/g).join(" ").replace(/^/, "0x ");
// The same with its check letters (EIP-55 capitals), as the recovery sheet
// and the address card print it, so a typed copy can be checked.
export const groupedCase = (a) => "0x " + checksummed(lc(a)).slice(2).match(/.{1,4}/g).join(" ");
// For a passkey wallet's address (E1): it has no key on any
// other network. Not for a MetaMask wallet, whose address has one.
export const WRONG_NETWORK = "For $fake6529 on 6529 only. Anything sent to this address on Ethereum or another network can never be moved.";
export const SHEET_ADDRESS = "Your wallet's address. You need it to get your wallet back.";
export const ADDRESS_WRONG = "That address doesn't match your sheet. Check each group, and which letters are capitals.";
// A code that isn't one of the wallet's signers (M1:
// a lower-case address carries no check, so the code is checked instead).
export const CODE_NOT_THIS = "That recovery code doesn't belong to this wallet. Check the address and the code against your sheet.";
// Written by hand, the code needs the address beside it (M2).
export const WRITE_ADDRESS = `Write your wallet's address down too. Without an ${AT}name, you need it to get your wallet back.`;
// On every screen that asks for the recovery code: one sentence, shared
// by every page that asks, so the warning reads the same everywhere.
export const NEVER_ASKS = "6529 never asks for your recovery code in a message, an email or another website.";

// ---------------------------------------------------------------- the device
// The approval's name on this computer: Windows Hello on Windows, Touch ID
// on a Mac; the everyday device word is always "this computer" in the app.
export function platformOf(ua = (globalThis.navigator && navigator.userAgent) || "") {
  return /Mac OS X|Macintosh/.test(ua) ? "mac" : /Windows/.test(ua) ? "windows" : "other";
}
export const helloName = (pf) => (pf === "mac" ? "Touch ID" : pf === "windows" ? "Windows Hello" : "Your computer");
const asks = (pf) => (pf === "mac" ? tr("Touch ID will ask for your fingerprint or your Mac's password.") : pf === "windows" ? tr("Windows Hello will ask for your face, fingerprint or PIN.") : tr("Your computer will ask for its password or PIN."));
// The wallet's everyday signer by its name: "this computer" for a passkey
// wallet, "MetaMask" for one protected on 6529 (MUST 4).
export function devOf(mem = {}) {
  const mm = (mem.signers || []).some((s) => s.keyType === 1);
  // a wallet app by the name this computer saved with it, else "your wallet app"
  const k = (mem.signers || []).find((s) => s && s.keyType === 1 && s.label && s.label !== "MetaMask" && nameOk(s.label));
  return mm ? { Dev: k ? k.label : "Your wallet app", dev: k ? k.label : "your wallet app", metamask: true } : { Dev: "This computer", dev: "this computer", metamask: false };
}
const DEV = devOf();
export const passkeyName = (handle) => `@${handle} - 6529 wallet`;
// A wallet's passkey made before it has an at-name: the name its prompt shows.
export const WALLET_PASSKEY = "6529 wallet";
// A new wallet's passkey (S4): "6529 wallet, made 3 Dec 2026".
export function walletPasskeyName(ms, o = {}) {
  const d = new Date(ms);
  return o.utc ? `6529 wallet, made ${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}` : `6529 wallet, made ${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}
// A contact's own passkey (made for helping someone) by the name it was
// saved with, as its prompt shows it.
export const contactPasskeyName = (owner) => (owner ? `${owner}'s recovery contact` : "A recovery contact");
export const cap = (t) => String(t).charAt(0).toUpperCase() + String(t).slice(1);
// An address in a record or a line: whole, in groups of four (should 7).
export const payee = (t) => (/^0x[0-9a-fA-F]{40}$/.test(String(t || "")) ? grouped(t) : t);
// The one sentence every Approve screen shows (the designer, 30 Nov); its
// "Why?" opens the prompt line below.
export const APPROVE_LINE = "Approve only what you started in this app.";
// The prompt line (Part C): what the prompt shows and what it doesn't.
export function promptLine(pf, handle, what = "this payment", name = null) {
  return tr`${asks(pf)} It shows 'localhost' and '${name || (handle ? passkeyName(handle) : "6529 wallet")}', not ${what}. What you approve is what this page says. Any program on this computer can ask this passkey to approve, and the prompt looks the same, so approve only what you started in this app.`;
}

// ---------------------------------------------------------------- sign-up (Part C 1.1)
export const SIGNUP = {
  get headline() { return tr("Your 6529 wallet"); },
  get intro() { return tr("Make a wallet this computer can approve for, with a recovery code you keep at home. About five minutes. You'll need a pen and paper, or a printer."); },
  start: (pf) => tr`Make a wallet with ${pf === "mac" ? "Touch ID" : "Windows Hello"}`,
  get metamask() { return tr("I already use a wallet app: set a daily limit on that wallet instead"); },
  // No at-name at sign-up (rule version 8: a new wallet can't win one), so
  // the words say when one becomes possible; see nameLimitWords.
  get nameLater() { return tr`A new wallet starts without an ${AT}name. People pay you with a payment request or your wallet's address.`; },
  save: (pf, h, name = null) => tr`${pf === "mac" ? "Your Mac" : "Windows"} will ask to save a passkey. It shows 'localhost', which is this app, and '${name || (h ? passkeyName(h) : WALLET_PASSKEY)}'.`,
  get saveButton() { return tr("Save a passkey"); },
  get codeHeadline() { return tr("Your recovery code: keep it on paper, away from this computer."); },
  codeBullets: [
    "With this computer it can do anything; alone it can put a new computer in place after 7 days.",
    "Enter it only in the 6529 app to pay over your limit, change your wallet or get back in. Never photograph it, save it in a note or email it.",
    "No one from 6529 will ever ask for it.",
  ],
  get print() { return tr("Print a recovery sheet"); },
  get written() { return tr("I've written it down"); },
  get typeBack() { return tr("Type your code from the paper, not from memory."); },
  get typedWrong() { return tr("That doesn't match. Check each group against your paper."); },
  firstMoney: "Your wallet needs about 0.01 $fake6529 for its first fees. Send some from a wallet you have, or ask someone to send it to the address below. No one to ask? Your passkey is saved. Come back when someone can send you a little $fake6529; the wallet waits for you.",
  get opensOnArrival() { return tr("Approve opens once it arrives."); },
  approve: (limit) => tr`This computer pays up to ${num(limit)} ${CUR} a day on its own. Anything more, and any change to your wallet, needs this computer and your recovery code. If you lose this computer, your recovery code alone can put a new one in place; that takes 7 days.`,
  fee: (fee) => `Fee at most ${feeMost(fee)} ${CUR}, paid from this wallet.`,
  contactCard: (limit, d = DEV) => tr`Add a recovery contact before you hold more than ${num(limit)} ${CUR}. Until you do: if someone takes your recovery code, they could take this wallet; you'd see it in the app and could stop the first attempt from ${d.dev}, but not a second one, and if you lose the code, you can't change anything.`,
  get noPasskeys() { return tr("This browser can't save a passkey for this app. Open it in Edge or Chrome, or turn on Windows Hello in Windows Settings."); },
  get securityKeyInstead() { return tr("Use a security key instead"); },
  get cancelledSave() { return tr("Nothing was saved. Try again when you're ready."); },
  get cancelledApprove() { return tr("Not approved. Nothing was sent and nothing was charged."); },
  resume: (date) => tr`You started a wallet on ${date}. Finish it. Keep every recovery sheet you made for it until this wallet's page shows its rules.`,
  elsewhere: (date) => tr`You started a wallet on ${date} in another window. Finish it there, or make another here.`,
  get elsewhereHome() { return tr("This wallet is being set up in another window. Finish it there."); },
  otherStarted: (date) => tr`You started another wallet on ${date} and haven't finished it.`,
  // Money sent to the wallet before it signed anything waits for it (rule
  // version 11): the sign-up's one approval takes it in first.
  waiting: (amt, until, o = {}) => tr`${num(amt)} ${CUR} sent to you is waiting for this wallet. Approve takes it in, and this wallet's first fees come out of it. If it isn't taken in by ${when(until, o)}, it goes back to the sender.`,
  approveWhat: "these two steps: your wallet's rules and your identity",
  approveWhatTaking: "these three steps: taking in the money sent to you, your wallet's rules and your identity",
  feeTaken: (fee) => tr`Fees at most ${feeMost(fee)} ${CUR} in all, paid from the money sent to you.`,
  get tooSmall() { return tr("The money sent to you is less than this wallet's first fees can be. Approve opens once more arrives."); },
  get taking() { return tr("Taking in the money sent to you. Your wallet's rules and identity go out once it's in."); },
  get takeFailed() { return tr("The money sent to you wasn't taken in, so your wallet's rules and identity weren't sent. Type your recovery code again to try again."); },
  get notWhole() { return tr("Not every step was approved, so nothing was sent."); },
  get halfDone() { return tr("The money sent to you is in this wallet, but setting up its rules and identity didn't finish. Type your recovery code again to finish."); },
  // the home page, when the rules a sign-up sent after taking money in
  // didn't go through (the node's security review, SHOULD-1)
  get unfinished() { return tr("The money sent to you is in, but your wallet's rules weren't set up. Until they are, this computer alone can spend it. Finish setting up your wallet."); },
  // the same while that try's identity can still go through, when the page
  // offers no Finish yet
  get unfinishedOut() { return tr("The money sent to you is in, but your wallet's rules weren't set up. Until they are, this computer alone can spend it."); },
  get finish() { return tr("Finish setting up"); },
  // the Wallet tab's line above Finish when no record line says why
  get notInPlace() { return tr("Your wallet's rules aren't in place. Finish setting up your wallet."); },
  // A sign-up whose rules reached the chain though the page lost track of
  // them (the review of 3 Dec): no new code, the first try's counts.
  get earlierRules() { return tr("The rules you set up earlier are in place. The recovery code from that try is the one that counts: keep that sheet. Any code shown to you after it doesn't work for this wallet."); },
  get typeEarlier() { return tr("Type the recovery code from that try, from its sheet."); },
  get notOurRules() { return tr("This wallet has rules this computer didn't set up. Use your recovery sheet to get back in, or ask in the testers' wave."); },
  get codeMismatch() { return tr("The rules on the 6529 network name a different recovery code from the one this computer kept for this wallet, so nothing was changed. Use your recovery sheet to get back in, or ask in the testers' wave."); },
  get cantCheck() { return tr("This app couldn't check your wallet on the 6529 network. Try again in a moment."); },
  get identityHead() { return tr("Approve your identity"); },
  // A sign-up's gap: its rules didn't go out, and the identity sent with
  // them waits behind their place, which nothing else can take
  get gapIdentity() { return tr("Your identity is waiting for your wallet's rules, which didn't go out. To send them again, finish setting up: your identity goes through after them."); },
  get resent() { return tr("Your wallet's rules are sent again. Your identity goes through after them."); },
  gapPaper: (time) => tr`Your identity from that try is waiting for these rules, so they need that try's code. If you don't have that paper, come back after ${time}: the waiting identity lapses then, and finishing starts with a new code.`,
  identityOut: (time, about = false) => tr`Your identity from that try can still go through on the 6529 network. You can finish setting up once it does, or once it lapses after ${about ? "about " : ""}${time}.`,
  // past that time, while the validator hasn't answered about it
  get identityOutUnheard() { return tr("Your identity from that try can still go through on the 6529 network. You can finish setting up once your validator says whether it did."); },
  get cantResend() { return tr("This app can't send your wallet's rules again from what it kept. You can finish setting up once your identity from that try has lapsed."); },
  // the steps one approval signs: "this step: X", "these two steps: X and
  // Y", "these three steps: X, Y and Z"
  steps: (parts) => (parts.length === 1 ? tr`this step: ${parts[0]}` : `these ${["two", "three"][parts.length - 2]} steps: ${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`),
};

// ---------------------------------------------------------------- a step the app's window opens in the browser
// The 6529 Validator app's window can't use Windows Hello or Touch ID for
// this page, and has no wallet apps (grant.js inApp). A step that needs
// either opens in the default browser, signed in, and the window follows
// the node until it is done (wallet.js passkeyPlace, handReads). Each
// step's one sentence names the computer's own approval, or the wallet app
// when the window knows which one: `step` is "new" (make a wallet), "find"
// (one made here before), "lost" (get one back with its recovery code),
// "protect" (a wallet app's wallet), "app" (a change its wallet app
// approves), else any other approval.
export const HAND = {
  why: (step, pf, app = null) => {
    if (step === "protect" || step === "app") return app ? tr`${app} runs in your browser, so this step opens there.` : "MetaMask, Rabby and other wallet apps run in your browser, so this step opens there.";
    const what = tr({ new: "make a wallet", find: "find your wallet", lost: "add this computer to your wallet" }[step] || "approve");
    return tr`${helloName(pf)} can't ${what} inside this window, so this step opens in your browser.`;
  },
  get open() { return tr("Open in your browser"); },
  get again() { return tr("Open in your browser again"); },
  get waitHead() { return tr("Finish in your browser."); },
  get waitLine() { return tr("This window moves on when it's done."); },
  // the link works once, for 5 minutes (node-ui auth.rs LOCAL_LOGIN_TTL)
  get expired() { return tr("The link from this window worked for 5 minutes. If the step didn't open in your browser, open it again."); },
  cancel: "Cancel",
  // the page may not make a sign-in link: a browser that isn't signed in
  get noLink() { return tr("This page isn't signed in to your validator, so it can't open this step in your browser. Open the Wallet from the 6529 Validator app."); },
  get linkSlow() { return tr("The link is on its way. Press again in a moment."); },
  get linkFailed() { return tr("This app couldn't make the link. Press again in a moment."); },
  // the step done, as the window shows it once a block has it
  done: { new: "Your new wallet is ready.", find: "Your browser found your wallet. It shows here now.", protect: "This wallet has a daily limit now." },
  doneLost: (date) => tr`Your recovery has started. This computer takes over on ${date}, unless it's stopped. ${RECEIVE_WHILE}`,
  // the done line's detail, on hover
  get inBlock() { return tr("In a block. Final in a few minutes."); },
  get final() { return tr("In a block, and final."); },
  // the browser opened at its "localhost" address finds a wallet made here
  get findHead() { return tr("Find your wallet"); },
  findLede: (pf) => tr`${helloName(pf)} lists the wallets made on this computer. Pick yours, and this page shows it.`,
  get findButton() { return tr("Find my wallet"); },
  get makeInstead() { return tr("Make a new wallet instead"); },
  // a browser open at 127.0.0.1: the same tab goes on at localhost
  here: (pf) => tr`${helloName(pf)} works with this page only at its localhost address. Copy the link, then paste it into this tab's address bar: it opens this step there, signed in.`,
  get hereCopy() { return tr("Copy the link"); },
  get hereCopied() { return tr("Copied. It works once, within 5 minutes."); },
  get hereNoCopy() { return tr("Couldn't copy here. Select the link and copy it."); },
};
// A browser without a wallet app (no window.ethereum).
// A wallet app's wallet's daily limit (wallet.js protectPage, /wallet/protect):
// the first rules of a wallet a wallet app holds. `app` is the wallet app's
// own name when known, else "your wallet app"; `App` the same at the start
// of a sentence. The waits are the rules this page sets: recovery by the
// code alone after DEFAULT_RECOVERY_DAYS, the wallet app's one stop in 30
// days (soloStop), a looser limit after POLICY_DELAY_MS.
const capFirst = (t) => t.charAt(0).toUpperCase() + t.slice(1);
export const LIMIT = {
  appOf: (name) => name || "your wallet app",
  title: (a) => (a ? tr`Daily limit for ${shortAddr(a)}` : tr("Daily limit")),
  today: (app) => tr`Today ${capFirst(app)} can pay any amount of ${CUR} from this wallet.`,
  get withLimit() { return tr("With a daily limit:"); },
  pays: (app, n) => tr`${capFirst(app)} can send up to ${num(n)} ${CUR} a day. Above that, and for any change to this limit, you also need your recovery code (a backup code you keep on paper).`,
  get makes() { return tr("This page makes the code. Print it or write it down, and keep it at home."); },
  notWords: (app) => tr`It isn't ${app}'s secret words. Never type those here.`,
  stays: (a, fee) => tr`Your ${CUR} stays in ${shortAddr(a)}.${fee ? ` The fee is at most ${fee} ${CUR}.` : ""}`,
  get feeWait() { return tr("Working out the fee…"); },
  ethereum: (app) => tr`On Ethereum, ${capFirst(app)} controls this address as before.`,
  get waits() { return tr("Lowering the limit counts at once; raising it waits 2 days."); },
  takeover: (app, days) => tr`Anyone with the code alone can take this wallet over after ${days} days. If you didn't start it, ${capFirst(app)} alone can stop it, once every 30 days.`,
  get set() { return tr("Set a daily limit"); },
  approve: (app) => tr`Approve in ${capFirst(app)}`,
  approving: (app) => tr`${capFirst(app)} will show a request from '6529 Network' as a list of fields, not in words. Check that it names this wallet's full address. What you approve is what this page says.`,
  codeBullets: (app, days) => [tr`With ${app} it can do anything. Alone, it can take this wallet over after ${days} days.`, tr`Keep this code apart from ${app}'s secret words. Anyone with both can move everything in this wallet at once.`],
  otherWallet: (app, want) => tr`${capFirst(app)} is on another address. Switch ${app} to ${grouped(want)}.`,
  noConnect: (app) => tr`${capFirst(app)} didn't connect. Nothing changed.`,
  cancelled: (app) => tr`You cancelled in ${app}. Nothing changed.`,
  get others() { return tr("Your identity's other wallets can each have a daily limit too. Set them next?"); },
  get othersNext() { return tr("They're next"); },
  get othersSet() { return tr("Set them next"); },
  next: (app, a) => tr`Sent. Next, switch ${app} to ${grouped(a)}, then press ${LIMIT_SET}.`,
  get already() { return tr("This wallet already has a daily limit. There's nothing to sign."); },
  get unchecked() { return tr("This app couldn't check whether this wallet has a daily limit. Nothing was signed. Try again in a few seconds."); },
  get again() { return tr("Set a daily limit again"); },
};
const LIMIT_SET = "Set a daily limit";
const shortAddr = (a) => { const t = lc(a); return t.length > 12 ? `${t.slice(0, 6)}…${t.slice(-4)}` : t; };
export const NO_WALLET_APP ="There's no wallet app in this browser. Open this page in the browser where your wallet app is.";

// Money sent to the wallet before it signed anything, still waiting for it
// (rule version 11): the home page's card, for what the sign-up didn't
// take in (it arrived after the sign-up was drafted, or more than one
// approval takes).
export const TAKE = {
  title: (amt) => tr`${num(amt)} ${CUR} sent to you is waiting`,
  words: (until, o = {}) => tr`It was sent before this wallet signed anything, so it waits for you to take it in. The fee comes out of it. If it isn't taken in by ${when(until, o)}, it goes back to the sender.`,
  get button() { return tr("Take it in"); },
  what: "taking in the money sent to you",
  get metamask() { return tr("Take it in on the Claim page, where your wallet app approves."); },
  sent: (amt) => tr`Sent: ${num(amt)} ${CUR} goes into your wallet in the next block or two.`,
  get tooSmall() { return tr("This is less than the fee to take it in, so it goes back to the sender by its date."); },
};

// When an at-name becomes possible, with the chain's own figures: the node's
// handle-rules read ({minTdh, seasonDays, claimWaitDays, shortNamesOpen,
// minLength}, from the head's rules; null before rule version 8). Never a
// figure of its own: without the read's figures, the sentence without any.
const thousands = (x) => String(x).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
export function nameLimitWords(hr) {
  if (hr?.testPrefix === "t-") return `${SIGNUP.nameLater} ${handleOptions(hr)} ${handleWait(hr.claimWaitDays)}.`;
  const tdh = hr && typeof hr === "object" ? String(hr.minTdh == null ? "" : hr.minTdh).split(".")[0] : "";
  const days = hr && typeof hr === "object" ? Number(hr.seasonDays) : NaN;
  if (!/^\d+$/.test(tdh) || !(Number.isInteger(days) && days > 0)) return SIGNUP.nameLater;
  return `Your wallet starts without an ${AT}name. You need ${thousands(tdh)} eligible TDH for a name. You earn TDH by holding 6529 art. A newly linked wallet counts after ${days} daily TDH ${days === 1 ? "update" : "updates"}. People can pay you now with a payment request or your wallet's address.`;
}

// ---------------------------------------------------------------- who is who
// The wallet's signers with their real names: from what this computer
// remembers (its passkeys' labels, the code, the contact's name), never an
// address. `mem`: the wallet as remembered; `pol`: the rules in force.
export function signersOf(pol, mem = {}) {
  const r = rolesOf(pol);
  const known = new Map((mem.signers || []).map((s) => [lc(s.keyAddress), s]));
  const name = (m, fallback) => { const k = known.get(lc(m.address)); return (k && k.label) || fallback; };
  return {
    everyday: r.everyday.map((m) => { const k = known.get(lc(m.address)); return { ...m, name: k && k.keyType === 1 ? (k.label && k.label !== "MetaMask" && nameOk(k.label) ? k.label : "Your wallet app") : k && k.label === "This computer" ? "This computer" : name(m, "Another device") }; }),
    backup: r.backup.map((m) => {
      const k = known.get(lc(m.address));
      return { ...m, name: (k && k.label) || "Your backup", isCode: !!(k && k.keyType === 5) };
    }),
    helper: r.helper.map((m) => ({ ...m, name: name(m, "Your recovery contact") })),
  };
}
// "your recovery code", "your security key", "Ben": a backup by its real name.
export const backupName = (b) => (b ? (b.isCode ? "your recovery code" : b.name) : "your recovery code");

// ---------------------------------------------------------------- the home page (Part C 2)
// w: the wallet read ({balance, policy, lock, pending, everyday}), mem: what
// this computer remembers, now: ms. Returns {headline, line, nodes, cards}.
export const CONTACT_AGAIN = "This computer doesn't know your recovery contact. To change your wallet's rules on this computer, add your recovery contact again.";
export function homeModel(w, mem, now, o = {}) {
  const pol = w.policy;
  const d = devOf(mem);
  const limit = pol ? BigInt(pol.dailyLimit) : null;
  const sig = pol ? signersOf(pol, mem) : { everyday: [], backup: [], helper: [] };
  const code = sig.backup[0];
  const contact = sig.helper[0];
  const bucket = pol ? { dailyLimit: limit, used: BigInt((w.everyday && w.everyday.used) || 0), atMs: (w.everyday && w.everyday.atMs) || 0 } : null;
  const left = bucket ? leftNow(bucket, now) : null;
  const ls = pol ? lockState(w.lock, w.pending && w.pending.kind === "recovery" ? w.pending : null, now) : { locked: false };
  // The person's own recovery (MUST 8; R4): the line says
  // what it means, nothing offers to pay or counts what is left, and the old
  // device is shown as being replaced.
  const own = !!(w.pending && w.pending.kind === "recovery" && ownRecovery(w.pending, mem));
  const staying = own && w.pending.policy ? new Set(rolesOf(w.pending.policy).everyday.map((m) => lc(m.address))) : new Set();
  const nodes = [
    ...sig.everyday.map((s) => (own && !staying.has(lc(s.address))
      ? { name: s.name, caption: "being replaced", ring: null, locked: ls.locked }
      : { name: s.name, caption: "pays every day", ring: bucket && !own ? { left, limit, full: left === limit ? null : fullAt(bucket, now) } : null, locked: ls.locked })),
    ...sig.backup.map((s) => ({ name: s.isCode ? "Recovery code" : s.name, caption: s.isCode ? "at home" : "your backup" })),
    ...sig.helper.map((s) => ({ name: s.name, caption: "recovery contact" })),
  ];
  if (!contact) nodes.push({ empty: true, name: "Add a recovery contact" });
  const ringWords = bucket && !own ? (left === limit ? `${num(left)} left of ${num(limit)}.` : `${num(left)} left of ${num(limit)}. Refills over 24 hours; full again at ${whenShort(fullAt(bucket, now), now, o)}.`) : null;
  const line = !pol ? null : own ? ownRecoveryWords(w.pending, d, { ...o, now }) : tr`${d.Dev} pays up to ${num(limit)} a day. Anything more needs ${d.dev} and ${backupName(code)}.`;
  const cards = [];
  if (own) { /* the line says it, with no Stop */ } else if (w.pending && w.pending.kind === "recovery") cards.push({ key: "waiting", words: waitingWords(w.pending, sig, { ...o, now }, pol, mem), action: "Didn't start this? Stop it", stop: stopWords(!!contact, contact && contact.name, d) });
  else if (w.pending) cards.push({ key: "waiting", words: waitingWords(w.pending, sig, { ...o, now }, pol, mem), action: "Stop this change", stop: stopWords(!!contact, contact && contact.name, d) });
  if (pol) {
    cards.push({
      key: "who",
      words: contact
        ? `${d.Dev} alone: up to ${num(limit)} a day. ${d.Dev} with ${backupName(code)}: anything. ${contact.name} alone: never. ${contact.name} with ${backupName(code)}: could take over in 2 days.`
        : tr`${d.Dev} alone: up to ${num(limit)} a day. ${d.Dev} with ${backupName(code)}: anything.`,
      actions: contact ? ["Replace a signer"] : ["Add a recovery contact", "Replace a signer"],
    });
    cards.push({ key: "limit", words: own || left === limit ? tr`${num(limit)} a day.` : tr`${num(limit)} a day. ${num(left)} left now; it refills over 24 hours.`, actions: ["Change"] });
    cards.push(ls.locked ? { key: "lock", words: lockedWords(ls, d, o), actions: ["Unlock"] } : { key: "lock", words: d.metamask ? tr`If ${d.dev}'s secret words may be in someone else's hands, lock the wallet. Any one signer can, from any 6529 app.` : tr("If this computer is lost or stolen, lock the wallet. Any one signer can, from any 6529 app."), actions: ["Lock"] });
    if (!contact && limit !== null && !own) cards.push({ key: "contact", words: SIGNUP.contactCard(limit, d), actions: ["Add a recovery contact", "Later"] });
    // a contact this computer doesn't know (o.contactUnknown): its rules
    // change only after they are added again here
    if (contact && o.contactUnknown && !own) cards.push({ key: "contact-again", words: CONTACT_AGAIN, actions: ["Add your recovery contact again"] });
    // only what a block has: a record still sent, or refused, shows above as
    // "Sent. Confirming…" or what went wrong (wallet.js homeSaid)
    const last = (mem.activity || []).filter((a) => !a.state || a.state === "in").slice(0, 3).map((a) => recordWords(a, { ...o, dev: d }));
    cards.push({ key: "activity", words: last.length ? last.join(" ") : tr("No payments or changes yet."), lines: last, actions: ["All transactions"] });
    cards.push({ key: "devices", words: tr`${sig.everyday.length + (contact ? 1 : 0) + sig.backup.length} signers.`, actions: ["Manage"] });
    if (d.metamask && !own) cards.push({ key: "pay", words: tr`Pay from this wallet on the Send page, with ${d.dev}.` });
    // no at-name (rule version 8: a new wallet starts without one): when one
    // becomes possible, and the address to be paid at (S2, E3)
    if (!mem.handle) {
      cards.push({ key: "noname", title: tr`No ${AT}name yet`, words: nameLimitWords(o.hr) });
      cards.push({ key: "address", title: tr("Your wallet's address"), address: groupedCase(mem.address || w.address), raw: checksummed(lc(mem.address || w.address)),
        wrongNetwork: d.metamask ? null : WRONG_NETWORK, words: tr("Send a payment request: it carries your address, so no one has to type it."), actions: [tr`Ask for ${CUR}`] });
    }
    cards.push({
      key: "works",
      words: code && code.isCode
        ? "You can use your recovery code in the 6529 app on another computer of yours or on your recovery contact's computer."
        : "Add a recovery code so you can get back in from another computer.",
    });
    const checked = mem.codeCheckedMs || 0;
    if (code && code.isCode && now - checked >= 90 * DAY_MS) cards.push({ key: "check", words: mem.handle ? tr("Check your recovery code still works.") : tr("Check your recovery code still works. Keep your wallet's address with the code."), actions: ["Check"] });
  }
  return { headline: o.name || tr("Your 6529 wallet"), line, nodes, ringWords, locked: ls.locked, cards, canPay: !own && !d.metamask };
}
// Show the first fee only at approval, above the Approve button.
export const FIRST_FEE = SIGNUP.firstMoney;
// For the sponsorship day (rule version 11), off until then.
export const FLAGS = { sponsoredFees: false };
export const LATER = {
  gift: (amt, fee) => tr`Welcome gift: ${num(amt)} ${CUR}. Your first approval costs ${num(fee)} of it.`,
  sponsoredFee: (sponsor) => tr`Fee: free for you, paid by ${sponsor}.`,
};
export const NOT_PUSHED = "You'll see it next time you open the app. Open it at least once a week.";

// With `o.now` (ms), a change past its date names no date while the
// network checks the wallets that signed it.
// A waiting change, with its date: "Ben becomes a signer Sat 5 Dec, 15:00,
// unless it's stopped."
// A waiting change in words, worked out from the rules in force and the
// waiting ones (the route's pending.policy): "Ben becomes a signer Sat 5
// Dec, 15:00, unless it's stopped."
export function waitingWords(p, sig, o = {}, cur = null, mem = {}) {
  const due = o.now !== undefined && pastItsDate(p, o.now);
  if (due && p.kind === "recovery") return tr("A recovery puts new signers in place once the network has checked the wallets that signed it, unless it's stopped.");
  const at = due ? "once the network has checked the wallets that signed the change" : when(p.appliesAtMs, o);
  if (p.kind === "recovery") return tr`A recovery puts new signers in place on ${at}, unless it's stopped.`;
  if (p.words) return tr`${p.words} ${at}, unless it's stopped.`;
  const what = cur && p.policy ? changeWords(cur, p.policy, mem) : null;
  return what ? tr`${what} ${at}, unless it's stopped.` : tr`A change to your wallet happens ${at}, unless it's stopped.`;
}
// The person's own recovery (this computer started it): no Stop, and what
// it means meanwhile (MUST 8). Matched by its date to the record kept when
// it was started.
// The recovery waiting is this browser's own when it sent one (sent, or in a
// block; a record from before this release has no state): by its
// transaction where the read names it, else by its time. One only asked of
// the contact, refused or gone may be someone else's.
export const ownRecovery = (p, mem = {}) => {
  const mine = (mem.activity || []).filter((a) => a.kind === "recovery" && (a.state === undefined || a.state === "in" || a.state === "sent"));
  if (p.txId) return mine.some((a) => a.txId && lc(a.txId) === lc(p.txId));
  return mine.some((a) => Math.abs(a.at - p.appliesAtMs) < 3_600_000);
};
// With `o.now` (ms), past its date while the network checks the wallets
// that signed it, no date.
export const ownRecoveryWords = (p, d = DEV, o = {}) => tr`Your recovery: ${d.dev} takes over ${o.now !== undefined && pastItsDate(p, o.now) ? "once the network has checked the wallets that signed it" : `on ${when(p.appliesAtMs, o)}`}. Until then nothing can be paid from this wallet; you can still receive money.`;
export function changeWords(cur, next, mem = {}) {
  const a = rolesOf(cur), b = rolesOf(next);
  const known = new Map((mem.signers || []).map((s) => [lc(s.keyAddress), s]));
  const has = (list, m) => list.some((x) => lc(x.address) === lc(m.address));
  const newHelper = b.helper.find((m) => !has(a.helper, m));
  if (newHelper) { const k = known.get(lc(newHelper.address)); return tr`${(k && k.label) || "A recovery contact"} becomes a signer`; }
  const newBackup = b.backup.find((m) => !has(a.backup, m));
  if (newBackup) return tr("Your new recovery code takes over");
  const newDevice = b.everyday.find((m) => !has(a.everyday, m));
  if (newDevice) { const k = known.get(lc(newDevice.address)); return tr`${(k && k.label) || "A new device"} starts paying every day`; }
  if (BigInt(next.dailyLimit) > BigInt(cur.dailyLimit)) return tr`Your daily limit rises to ${num(next.dailyLimit)}`;
  return null;
}
// Who can stop it (Part C 4.6).
export function stopWords(hasContact, contactName = "your recovery contact", d = DEV) {
  const stolen = d.metamask ? `someone with ${d.dev}'s secret words` : "a stolen computer";
  return hasContact
    ? tr`Your recovery code alone can stop this, or ${d.dev} with ${contactName}. ${d.Dev} alone can't, so ${stolen} can't block your recovery.`
    : tr`${d.Dev} and your recovery code together can stop this.`;
}

// ---------------------------------------------------------------- lock (Part C 4.5)
export const lockAsk = (untilMs, d = DEV, o = {}) => tr`Lock this wallet? ${d.Dev} won't be able to pay alone until ${when(untilMs, o)}. ${d.Dev} and your recovery code can unlock it sooner.`;
export function lockedWords(ls, d = DEV, o = {}) {
  if (ls.confirmed) return tr`Locked: ${d.dev} can't pay alone until ${d.dev} and your recovery code unlock it.`;
  return tr`Locked until ${when(ls.lapseAtMs, o)}. If a recovery is waiting then, it stays locked until the recovery is done. ${d.Dev} and your recovery code can unlock it sooner.`;
}

// ---------------------------------------------------------------- pay (Part C 3)
// The review of a payment within what is left: three lines.
export function payReview({ amount: a, to, fee, left }) {
  return [tr`Pay ${num(a)} ${CUR} to ${to}.`, tr`Fee at most ${feeMost(fee)} ${CUR}, paid from your wallet.`, tr`This computer approves this alone. You'll have ${num(BigInt(left) - BigInt(a))} left today.`];
}
// More than is left today: the choices in their order (Part C 3.2).
export function overLimit({ amount: a, bucket, now, backup, contactName = "Your recovery contact", o = {} }) {
  const left = leftNow(bucket, now);
  const at = payableAt(bucket, a, now);
  const choices = [];
  if (at !== null) choices.push({ key: "later", label: tr`Pay at ${clock(at, o)} with just this computer`, at, words: tr`Your 6529 app sends this at ${clock(at, o)} while this computer is on.` });
  if (BigInt(a) > BigInt(bucket.dailyLimit)) choices.push({ key: "raise", label: tr("Raise your daily limit (takes 2 days)") });
  if (backup) choices.push({ key: "backup", label: backup.isCode ? "Use your recovery code" : `Use ${backup.name}` });
  return { lead: `You have ${num(left)} left today. This payment is ${num(a)}.`, choices, contact: `${contactName} can't approve payments.` };
}
export const CODE_FOR_PAYMENT = "Type your recovery code. It's used for this payment only and isn't kept. Put the paper back where you keep it.";
export const CODE_NUDGE = (limit) => tr`Do you often pay more than ${num(limit)}? A security key or a device you keep at home means you don't fetch your code each time.`;
// A held payment's words: "Paying ..." while held, "Paid ..." only once
// sent, "Not paid: ..." otherwise (MUST 7). It is signed to run out 15
// minutes after its time (S2), so a cancelled one can never be sent later.
export const HELD_VALID_MS = 15 * 60000;
// When a held transaction stops being valid: a payment 15 minutes after its
// time; the solo stop at its own end, half an hour before the recovery.
export const heldEnd = (x) => x.until || x.sendAt + HELD_VALID_MS;
export function heldWords(x, o = {}) {
  const at = clock(x.sendAt, o), what = x.amount ? `${num(x.amount)} ${CUR} to ${payee(x.to)}` : null;
  const ends = clock(heldEnd(x), o);
  // the solo stop, days ahead (R3): its date, and "sent"
  // only once it was sent
  if (x.kind === "stop") {
    return {
      waiting: `The stop goes on ${when(x.sendAt, o)}. Not sent yet.`,
      // held by this page alone: sent at its time while this computer is on
      waitingHere: tr`The stop goes on ${when(x.sendAt, o)}. Not sent yet. Your 6529 app sends it then, while this computer is on.`,
      // the copy the validator held was cancelled from another place: this
      // app's own copy goes, unless it is cancelled here too
      selfWaiting: `The stop goes on ${when(x.sendAt, o)}. Not sent yet. Another browser or app cancelled the copy that was waiting to be sent. Your 6529 app still has its own copy and sends it then, while this computer is on. Cancel it here too if you meant to cancel it.`,
      missed: tr`Not sent: this computer was off on ${when(x.sendAt, o)}. Send now?`,
      noRoom: tr`Not sent on ${when(x.sendAt, o)}.`,
      refused: tr("Not sent: the stop was refused."),
      // refused (busy, or too early past the node's retry) with its end
      // ahead: the same signed stop again is safe
      refusedAgain: tr("Not sent: the stop was refused. Send it again?"),
      sent: "The stop was sent.",
      // sent, its outcome not known yet: it may still go through
      unconfirmed: tr("The stop was sent. It may still go through; this app is checking."),
      // sent, and past its end with no block seen: it can't go through
      notLanded: tr`The stop didn't go through, and it can't now. The recovery goes through on ${when(stopRecoveryAt(x), o)} unless it's stopped another way.`,
      failed: tr("The stop didn't go through."),
      // the node no longer lists it (it may have sent it, or forgotten it
      // in a restart) and its end is ahead: sending it again is safe
      unknown: tr("This app can't tell whether the stop was sent. Send it now to be sure?"),
      over: "This app can't tell whether the stop went through, and its time is over.",
      // sent and not confirmed, then no longer listed past its end: nothing
      // is checking it any more
      sentOver: "The stop was sent, and this app can't tell whether it went through.",
      cancelled: tr`Cancelled: the stop. Nothing was sent; it stops being valid on ${when(heldEnd(x), o)}.`,
    };
  }
  return {
    waiting: what ? `Paying ${what} at ${at}.` : `Sending at ${at}.`,
    waitingHere: what ? tr`Paying ${what} at ${at}. Your 6529 app sends this then, while this computer is on.` : tr`Sending at ${at}. Your 6529 app sends this then, while this computer is on.`,
    missed: what ? tr`Not paid: this computer was off at ${at}. Send now?` : tr`Not sent: this computer was off at ${at}. Send now?`,
    // refused 0x0217 at its time: over what's left of the daily limit, or
    // more than the wallet can spend above its reserve (one code for both)
    noRoom: what ? tr`Not paid at ${at}: it was more than this wallet could send then. Either its daily limit hadn't refilled enough, or paying would have left less in the wallet than its rules keep back.` : tr`Not sent at ${at}.`,
    refused: what ? tr("Not paid: it was refused.") : tr("Not sent: it was refused."),
    sent: what ? `Paid ${what}.` : "Sent.",
    // sent, its outcome not known yet (or past its window with no block
    // seen): it may still go through
    unconfirmed: what ? tr`Sent: ${what}, at ${at}. It may still go through; this app is checking.` : tr`Sent at ${at}. It may still go through; this app is checking.`,
    failed: what ? tr`Not paid: ${what} didn't go through.` : tr("Not sent: it didn't go through."),
    // a payment's outcome is GET /tx's: it may still go through
    notLanded: what ? tr`Sent: ${what}, at ${at}. It may still go through; this app is checking.` : tr`Sent at ${at}. It may still go through; this app is checking.`,
    // the node no longer lists it and its end is ahead: the same signed
    // payment again is never paid twice
    unknown: what ? tr`This app can't tell whether ${what} was sent. Send it now to be sure?` : tr("This app can't tell whether it was sent. Send it now to be sure?"),
    over: what ? `This app can't tell whether ${what} was sent, and its time is over.` : "This app can't tell whether it was sent, and its time is over.",
    cancelled: what ? tr`Cancelled: ${what}. Nothing was sent; it stops being valid at ${ends}.` : tr`Cancelled. Nothing was sent; it stops being valid at ${ends}.`,
    // cancelled from another place: this app didn't send it
    cancelledThere: what ? tr`Cancelled from another place: ${what}. This app didn't send it.` : tr("Cancelled from another place. This app didn't send it."),
  };
}
// A held transaction's line, from the node's list (null: no route; a
// missing entry after its time: not sent).
// `o.noResend`: its cancel was confirmed, or its payment settled or in a
// block: never offered to send again (a resend would pay a request that is
// open again).
export function heldState(x, list, now, o = {}) {
  const w = heldWords(x, o);
  const again = !o.noResend;
  // A stop refused (by the node: busy, or too early past its retry) with
  // its end ahead: Send now, as the same signed stop can't stop twice.
  // Failed and not landed keep no Send now.
  const refusedStop = (words) => (x.kind === "stop" && again && now <= heldEnd(x) ? { words: w.refusedAgain, again: true } : { words });
  if (x.cancelled) return { words: x.cancelledThere && w.cancelledThere ? w.cancelledThere : w.cancelled };
  // this page sent it at its time and the node refused it
  if (x.refused) return refusedStop(w.refused);
  if (x.sentByPage) return { words: w.sent, sent: true };
  // the node's copy was cancelled from another browser: this page sends its
  // own at its time, as one it holds alone
  if (x.selfSend) {
    if (now < x.sendAt) return { words: w.selfWaiting || w.waitingHere, cancel: true };
    if (now > heldEnd(x)) return { words: w.missed.replace(" Send now?", "") };
    return again ? { words: w.missed, again: true } : { words: w.missed.replace(" Send now?", "") };
  }
  const n = list ? list.find((e) => lc(e.txId) === lc(x.txId)) : undefined;
  if (n && n.state === "waiting") return { words: w.waiting, cancel: now < x.sendAt };
  if (n && n.state === "sent") return { words: w.sent, sent: true };
  if (n && n.state === "refused") return refusedStop(/0x0217/.test(JSON.stringify(n.answer || "")) ? w.noRoom : w.refused);
  // sent, and the node is still asking the chain about it: it may still go
  // through (GET /tx decides for a payment); past its end with no block
  // seen: a stop can't go through, and a payment is GET /tx's
  if (n && n.state === "unconfirmed") return { words: w.unconfirmed, sent: true, why: "lost" };
  if (n && n.state === "not_landed") return { words: w.notLanded, sent: true, why: "lost" };
  if (n && n.state === "failed") return { words: w.failed, sent: true };
  // the node cancelled its own copy of one a page here posted itself
  // (`o.posted`): that copy may still land
  if (n && n.state === "cancelled") return o.posted ? { words: w.sent, sent: true } : { words: w.cancelled };
  if (now < x.sendAt) return { words: x.noRoute && !x.byNode ? w.waitingHere : w.waiting, cancel: true };
  // The node held it and no longer lists it: the last state it listed
  // stands. Didn't go through (failed, refused, not landed) or cancelled:
  // said so, with no Send now (a stop known to have failed is never
  // offered a resend that would read as "may have gone through").
  if (x.byNode && list && !n) {
    const k = x.lastState;
    if (k === "failed") return { words: w.failed, sent: true };
    if (k === "refused") return refusedStop(w.refused);
    if (k === "not_landed") return { words: w.notLanded, sent: true, why: "lost" };
    if (k === "cancelled") return o.posted ? { words: w.sent, sent: true } : { words: w.cancelled };
    // past its end: sent, or sent and not confirmed, says so; else this
    // app can't tell
    // (a stop sent and not confirmed: nothing checks it once the node no
    // longer lists it, and it can't go through past its end)
    if (now > heldEnd(x)) {
      if (k === "sent") return { words: w.sent, sent: true };
      if (k === "unconfirmed") return x.kind === "stop" ? { words: w.sentOver } : { words: w.unconfirmed, sent: true, why: "lost" };
      return { words: w.over };
    }
    // its end ahead, its state unknown or sent: the same signed bytes again
    // are safe
    return again ? { words: w.unknown, again: true } : { words: w.over.replace(", and its time is over", "") };
  }
  if (now > heldEnd(x)) return { words: w.missed.replace(" Send now?", "") };
  return again ? { words: w.missed, again: true } : { words: w.missed.replace(" Send now?", "") };
}
// When a recovery the solo stop was held against goes through: kept with
// the stop, always, since its end may be moved earlier to make a new txId
// (wallet.js soloStop). Only an older stop kept none; its end, never
// moved, was half an hour before it.
export const stopRecoveryAt = (x) => x.recoveryAt || (x.until ? x.until + 30 * 60000 : x.sendAt + DAY_MS);
// Before the solo stop is cancelled: what follows.
export const cancelStopAsk = (x, o = {}) => tr`Cancel the stop? Then the recovery goes through on ${when(stopRecoveryAt(x), o)}, and whoever has your recovery code takes this wallet.`;
export const FIRST_PAY_WAIT = "This waits 10 minutes before it's sent, so you can cancel it.";
// A payment request, in this page's words: never the request's own text
// except the note, quoted as the payee's.
export function requestWords({ owner, amount: a, note, until }, o = {}) {
  const who = owner || "This wallet";
  return `${who} asks for ${num(a)} ${CUR}.${note ? ` Their note: '${note}'.` : ""} Signed by ${owner ? owner + "'s" : "its"} wallet. Open until ${when(until, o)}.`;
}
export const requestPaid = (at, o = {}) => tr`You paid this request on ${when(at, o).replace(",", " at")}.`;
// A payment for the request sent and not yet confirmed, or held for its
// time: not "paid" yet.
export const REQUEST_CONFIRMING = "You sent a payment for this request. It isn't paid until the 6529 network confirms it.";
export const requestHeld = (at, o = {}) => tr`Your payment for this request is set to be sent on ${when(at, o).replace(",", " at")}. It isn't paid yet.`;
export const NEW_ADDRESS = "You haven't paid this address before. Check every group with the person you're paying.";
export const UNKNOWN_SENDER = "From an address you've never dealt with. Don't pay to addresses copied from your history.";

// ---------------------------------------------------------------- contacts (Part C 4.2)
export const contactAsk = (contact, d = DEV) => tr`${contact || "Your recovery contact"} can't pay from your wallet. With your recovery code, ${contact || "they"} could replace ${d.dev} and take over in 2 days. Pick someone who doesn't live with you, and keep the code where they can't reach it.`;
// Part C's copy reads "her" for Alice; the app can't know anyone's pronoun,
// so it names the person and says "their".
export const contactInvite = (owner) => `${owner} asks you to be a recovery contact for their wallet. You can't pay from their wallet. If they lose their phone or computer, they may ask you to help with a recovery: their new one takes over 2 days later if their recovery code approves too, or 14 days later if only you do. Help only when ${owner} asks you, in person or on a call. Anyone can pretend to be ${owner} in a message. Never ask for or keep ${owner}'s recovery code.`;
// A link's name is only a claim (E2): the contact's own name
// for the person, kept on their computer, is what later screens use.
export const contactClaim = (from) => tr`This link says it's from '${from}'. Anyone can type a name, so call ${from} before you approve.`;
export const myNameAsk = (contact) => (contact ? tr`Your name, as ${contact} knows you` : tr("Your name, as they know you"));
export const WHO_IS_THIS = "Who is this?";
export const nameFirst = (contact) => tr`Type your name first, so ${contact || "they"} ${contact ? "knows" : "know"} who's asking.`;
export const WHO_IS_THIS_HINT = "Your own name for them. It stays on this computer.";
// Helping someone: only a wallet this computer agreed to
// help, the name and date it agreed under, and a check another way first.
export const HELP_ONLY_AGREED = "This computer didn't agree to help that wallet, so it can't start its recovery. They can get their wallet back on a computer of their own.";
export const helpAgreed = (label, ms, address, o = {}) => tr`You agreed to help ${label || "with their wallet"}${ms ? ` on ${when(ms, o).split(",")[0]}` : ""}. Their wallet: ${groupedCase(address)}.`;
export const CHECK_FIRST = "Check with them another way first: a call or in person.";
export const HELP_WHICH = `You agreed to help more than one wallet of this ${AT}name. Which one is it?`;
export const helpedName = (hp) => (hp && hp.name) || (hp && hp.handle ? `@${displayHandle(hp.handle)}` : null);
// "Alice's wallet", or "their wallet" with no name (should 4).
export const whoseWallet = (name) => (name ? `${name}'s wallet` : "their wallet");
export const contactSurprise = (owner) => (owner ? tr`A recovery of ${owner}'s wallet started. Call ${owner}; lock their wallet if you can't reach them.` : tr("A recovery of their wallet started. Call them; lock their wallet if you can't reach them."));
export const addSignerReview = (name, at, o = {}) => tr`${name || "Your recovery contact"} becomes a signer on ${when(at, o)}, unless it's stopped. Why the wait: a new signer could later help take over your wallet, so you get 2 days to notice and stop it with your recovery code.`;

// ---------------------------------------------------------------- losing things (Part C 5)
export const LOST_ASK = "Could someone be using it? (stolen, or someone knows its password or PIN)";
export const MAC_COMES_BACK = "Was it a Mac? Sign in to your Apple account on this Mac: your passkey comes back, and nothing needs to change. Then find your wallet here.";
export const STOLEN_MAC = "If the stolen computer was a Mac, first remove it from your Apple account (Find My) and change your Apple account password. Otherwise your new passkey reaches it too.";
export const lockThenRecover = (contact) => tr`Lock now, then recover with ${contact} (2 days)`;
export const LOST_COMPUTER = (hasContact) => (hasContact
  ? tr("With your recovery code and your recovery contact, this computer works in 2 days; with only one of them, 7 (14 if only your contact). You can still receive money while you wait.")
  : tr("With your recovery code, this computer works in 7 days. You can still receive money while you wait."));
export const STOLEN_STEP = "Use your recovery code. It starts putting a new signer in its place and locks your wallet in one step: the lock lasts until the new signer is in, 7 days from now.";
export const RECEIVE_WHILE = "You can still receive money while you wait.";
// A lost computer that may be in someone else's hands: its Auto-approve ends
// too, by the recovery code. The chain doesn't record which computer made a
// grant, so every live one of the identity ends, this computer's too. A
// new grant needs the wallet unlocked and this computer's passkey in its
// rules: once the recovery is done.
export const STOLEN_AUTO = "Your recovery code also turns off Auto-approve on every computer where it's on, including this one if it is, so the lost computer can't keep acting for you. You can turn it on again once your recovery is done.";
export const AUTO_SENT = "Turning off Auto-approve is sent too. It's off once a block on the 6529 network has it.";
export const AUTO_UNREAD = "This computer couldn't check Auto-approve: your validator didn't answer. Your recovery code can still turn it off: try again.";
// an answer about Auto-approve the page couldn't read or make sense of
export const AUTO_UNCHECKED = "This computer couldn't check Auto-approve. Your recovery code can still turn it off: try again.";
// What's still on after a refused or unsent turn-off, and why: `code`, the
// chain's refusal code, or `words`, the page's own; `titles`, the live
// grants' rows (autoApproveRows).
export function autoLeftWords(code, words, titles) {
  const why = {
    "0x0214": "Your wallet has used today's fee allowance. Try again tomorrow.",
    // a safety lane takes signers that could start a recovery or change
    // the rules; under rules where the code alone can't, it waits for the
    // new computer
    "0x0212": "Your recovery code alone can't turn it off under this wallet's rules. Once your recovery is done, turn it off from this computer.",
    "0x0305": `Your wallet can't pay the fee right now. Add some ${CUR} to it, then try again.`,
    // only ever the fee's: a revoke is no payment
    "0x0217": feeReserveWords(),
    "0x1001": "It changed while this was sent. Try again.",
    "0x1002": "It changed while this was sent. Try again.",
    "0x2304": "It changed while this was sent. Try again.",
  }[code] || words || tr("The 6529 network didn't take it. Try again.");
  return tr`Auto-approve couldn't be turned off yet. ${why}${titles.length ? ` Still on: ${titles.join(", ")}.` : ""}`;
}
// The two-signer state's solo stop (DESIGN 12:22; MUST 3): the
// phone stops a code-finder's recovery once in 30 days, on its last day.
// `o.byNode`: the node already holds the signed stop and sends it then,
// while it runs; a restart forgets it.
export function soloStopWords(stopAt, earliestNext, o = {}, d = DEV) {
  const day = when(stopAt, o).split(",")[0];
  const open = o.byNode
    ? ` Your validator sends it at ${when(stopAt, o)}. If it restarts before then, as it does to update, it forgets the stop. So after ${when(stopAt, o)}, open the 6529 app: if the recovery is still waiting, stop it again.`
    : ` Open the 6529 app after ${when(stopAt - DAY_MS, o)} and leave it open on this computer until this record says it was sent.`;
  return `You didn't start this? Someone has your recovery code. ${d.Dev} can stop it alone, once in 30 days. It stops it on ${day}, the last day, so a second try can't finish before ${when(earliestNext, o)}.${open} Meanwhile, move your money to a new wallet: a second try can't be stopped from ${d.dev}.`;
}
export const soloUsed = (d = DEV) => tr`${d.Dev} stopped a recovery alone in the last 30 days, so it can't stop this one alone. ${d.Dev} with your recovery code can.`;

// ---------------------------------------------------------------- helping someone (Part C 4.2)
// A wallet this computer helps: {title, words, owner, canLock}. A recovery
// this computer didn't start is called out (the contact's surprise line).
export function helpCard(hp, r, now, o = {}) {
  const owner = helpedName(hp);
  const title = owner ? tr`You help ${owner}` : tr("A wallet you help");
  const whose = whoseWallet(owner);
  const p = r && r.pending;
  const mine = p && ((p.starters || []).some((s) => lc(s) === lc(hp.keyAddress)) || (hp.approved || []).some((x) => Math.abs(x.appliesAtMs - p.appliesAtMs) < 3_600_000));
  const ls = r && r.policy ? lockState(r.lock, p && p.kind === "recovery" ? p : null, now) : { locked: false };
  const address = /^0x[0-9a-fA-F]{40}$/.test(String(hp.wallet || "")) ? groupedCase(hp.wallet) : null;
  if (p && p.kind === "recovery" && !mine) return { title, owner, whose, address, words: contactSurprise(owner), canLock: !ls.locked };
  if (ls.locked && lc(ls.by) === lc(hp.keyAddress)) return { title, owner, whose, address, words: ls.lapseAtMs ? helperLocked(owner, ls.lapseAtMs, o) : tr`You locked ${whose}.`, canLock: false };
  if (ls.locked) return { title, owner, whose, address, words: tr`${cap(whose)} is locked.`, canLock: false };
  return { title, owner, whose, address, words: tr`You can't pay from ${whose}. If they lose their computer, they start a recovery in their new app and send you a link to approve. If you think someone else has their computer, lock their wallet.`, canLock: true };
}
export const helperLocked = (owner, untilMs, o = {}) => tr`You locked ${whoseWallet(owner)} until ${when(untilMs, o)}. If a recovery is waiting then, it stays locked until the recovery is done.`;
// What a request for this computer's approval asks, in this page's words
// (never the request's own text).
// Worked out from the wallet's rules on the chain (`cur`) and the request's
// own transaction body, never from any text the request carries.
export function cosignWords({ owner, cur, req }) {
  const who = owner ? `${owner} asks you` : "You're asked";
  const ask = (x) => tr`${x} Did ${owner || "they"} ask you, in person or on a call? If not, don't approve.`;
  const op = Number(req && req.opType);
  const body = req && req.body;
  if (cur && body && op === 0x0106 && body.members) {
    const starters = [];
    for (let i = 0; i < 16; i++) if (Number(body.starters) & (1 << i)) starters.push(i);
    if (starters.length && starters.every((i) => i < cur.members.length)) {
      const days = Math.round(recoveryDelayMs(cur, starters) / DAY_MS);
      return ask(`${who} to approve a recovery of their wallet: new signers take the old ones' place ${days} days after you approve, unless it's stopped.`);
    }
  }
  if (cur && body && op === 0x0105 && body.members) {
    const a = rolesOf(cur), b = rolesOf(body);
    const same = (x, y) => x.length === y.length && x.every((m, i) => lc(m.address) === lc(y[i].address));
    if (same(a.everyday, b.everyday) && same(a.helper, b.helper) && a.backup.length === 1 && b.backup.length === 1 && !same(a.backup, b.backup) && String(cur.dailyLimit) === String(body.dailyLimit)) {
      return ask(`${who} to approve a new recovery code for their wallet: it replaces their old one 2 days after you approve, unless it's stopped.`);
    }
  }
  return tr`${who} to approve a change to their wallet. This page can't put it in words, so don't approve it.`;
}

// ---------------------------------------------------------------- devices (Part C 7)
// One row per everyday device: its name, what it may do, each Auto-approve
// it granted with its end date; removable unless it is this computer or the
// only device that pays every day.
export function deviceRows(r, mem, now, o = {}) {
  if (!r || !r.policy) return [];
  const roles = rolesOf(r.policy);
  const known = new Map((mem.signers || []).map((s) => [lc(s.keyAddress), s]));
  return roles.everyday.map((m) => {
    const k = known.get(lc(m.address));
    const here = !!(k && k.keyType === 6 && k.label === "This computer");
    const name = here ? "this computer" : (k && k.label) || "another device";
    const grants = (r.grants || []).filter((g) => lc(g.grantor) === lc(m.address) && (!g.expiresAt || g.expiresAt > now));
    return {
      address: m.address, name, grants,
      title: here ? tr("This computer") : k && k.keyType === 1 ? (k.label && k.label !== "MetaMask" && nameOk(k.label) ? k.label : tr("Your wallet app")) : (k && k.label) || tr("Another device"),
      lines: ["Pays every day", ...grants.map((g) => `${autoApproveUntil(g.expiresAt, o)}: ratings, votes, picture and bio. Never payments.`)],
      removable: !here && roles.everyday.length > 1,
    };
  });
}
// The identity's live Auto-approve keys (the keys route): one row each, with
// its end date. The chain doesn't record which device made a grant, so the
// rows stand apart from the devices unless this computer remembers it.
export function autoApproveRows(keys, now, o = {}) {
  return ((keys && keys.keys) || []).filter((k) => k.status === "active" && k.grant && k.grant.live && (!k.grant.expiresAt || k.grant.expiresAt > now))
    .map((k) => ({ grantId: k.grant.grantId, version: k.grant.version, keyId: k.keyId, title: autoApproveUntil(k.grant.expiresAt, o), words: tr("Ratings, votes, picture and bio. Never payments.") }));
}
// "Auto-approve until Sat 5 Dec", or with no end where the grant names
// none (lib.js timeMs: never "until Thu 1 Jan").
export const autoApproveUntil = (ms, o = {}) => (timeMs(ms) === null ? tr("Auto-approve with no end") : tr`Auto-approve until ${when(ms, o).split(",")[0]}`);
export const removeAsk = (row, d = DEV) => tr`Remove ${row.name}? It stops paying${row.grants.length ? ", and its Auto-approve ends" : ""}. Needs ${d.dev} and your recovery code. Happens at once.`;

// The phone's one stop in 30 days, for a wallet with two signers (DESIGN
// 12:22): when a recovery it didn't start is waiting and the rules name
// this computer as soloStop. The stop goes on the recovery's last day.
export function soloStopOf(r, mem, now) {
  const p = r && r.pending, pol = r && r.policy;
  if (!p || p.kind !== "recovery" || !pol || pol.soloStop === undefined || pol.soloStop === null || pol.soloStop === 255) return null;
  const m = pol.members[pol.soloStop];
  // this computer's passkey, or MetaMask for a wallet protected on 6529
  const mine = (mem.signers || []).some((s) => (s.keyType === 6 || s.keyType === 1) && !s.contact && lc(s.keyAddress) === lc("0x" + String(m.id).slice(-40)));
  if (!mine) return null;
  const stopAt = Math.max(now, p.appliesAtMs - DAY_MS);
  // A flagged recovery can wait past its date. Its stop then still ends
  // a draft's own window, an hour, after it goes.
  const until = p.waitsForItem === true ? Math.max(p.appliesAtMs - 30 * 60000, stopAt + DRAFT_VALID_MS) : p.appliesAtMs - 30 * 60000;
  const can = r.soloStopAgainAtMs ? stopAt >= r.soloStopAgainAtMs : !(r.lastSoloStopMs && stopAt - r.lastSoloStopMs < 30 * DAY_MS);
  return { can, stopAt, until, earliestNext: stopAt + pol.recoveryDelayDays * DAY_MS };
}

// ---------------------------------------------------------------- records (Part C 8)
// The explorer's title for a transaction that isn't a transfer, by its
// operation code (chain-api explorer.rs names it "0x0105"): plain words for
// the wallet's operations, null for others (the page keeps its own words).
const OP_TITLES = { "0x0101": "Identity made", "0x0103": `${AT}name claimed`, "0x0105": "Wallet rules set", "0x0106": "Recovery started", "0x010b": "Waiting change stopped", "0x0140": "Wallet lock", "0x0303": "Auto-approve ended",
  identity_create: "Identity made", handle_claim: `${AT}name claimed`, policy_set: "Wallet rules set", recovery_start: "Recovery started", policy_cancel: "Waiting change stopped", wallet_lock: "Wallet lock", capability_revoke: "Auto-approve ended" };
export const opTitle = (kind) => OP_TITLES[String(kind || "").toLowerCase()] || null;
// The explorer's lines for a transaction's signatures (chain-api tx_ops'
// `signers`: role and key type; the explorer names no device): who
// approved it, and the new signers who proved their keys. Null when the
// node sent no signers or only one Ethereum wallet signed (today's pages
// say that already).
const kindOf = (s) => (s.key_type === 6 ? "a passkey" : s.key_type === 5 ? "a recovery code" : s.key_type === 2 || s.session_key ? "Auto-approve" : "an Ethereum wallet");
const andList = (xs) => (xs.length > 1 ? tr`${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}` : xs[0]);
export function explorerApprovals(signers) {
  if (!Array.isArray(signers) || !signers.length) return null;
  const by = signers.filter((s) => s.role === "signer" || s.role === "cosigner").map(kindOf);
  const added = signers.filter((s) => s.role === "new_signer").map(kindOf);
  if (by.length === 1 && by[0] === "an Ethereum wallet" && !added.length) return null;
  return { approved: by.length ? `Approved with ${andList(by)}` : null, added: added.length ? andList(added) : null };
}
// One line per transaction this wallet made, from what the page sent (kind
// and its facts) or the chain's decoded transaction. Own pages name devices;
// `explorer: true` names kinds.
export function recordWords(r, o = {}) {
  const ex = !!o.explorer;
  const d = o.dev || DEV;
  const at = (ms) => when(ms, o);
  switch (r.kind) {
    case "protect": return ex ? tr`Wallet rules set: an everyday signer up to ${num(r.limit)} a day, and a backup` : tr`Daily limit set to ${num(r.limit)} ${CUR} a day.`;
    case "rules": return ex ? tr`Wallet rules set: an everyday signer up to ${num(r.limit)} a day, and a backup` : tr`Wallet protected. ${d.Dev} pays up to ${num(r.limit)} a day; your recovery code approves the rest.`;
    case "identity": return ex ? tr("Identity made") : r.handle ? `@${displayHandle(r.handle)} is yours.` : tr("Your wallet is ready. Your picture and bio go on your identity.");
    case "name": return ex ? `${AT}name claimed: @${displayHandle(r.handle)}` : `@${displayHandle(r.handle)} is yours.`;
    case "signer-added": return ex ? tr`Signer added, due ${when(r.at, { utc: true })} UTC` : r.done ? tr`${r.name} became a signer` : tr`${r.name} becomes a signer ${at(r.at)}`;
    case "signer-removed": return ex ? tr("Signer removed") : tr`${cap(r.name)} removed: it can't pay, and its Auto-approve ended.`;
    case "limit": return r.raise ? tr`Daily limit rises to ${num(r.limit)} on ${at(r.at)}` : tr`Daily limit lowered to ${num(r.limit)}`;
    case "stopped": return ex ? tr("Waiting change stopped") : r.sendAt ? tr`${d.Dev} stops the recovery on ${at(r.sendAt)}.` : tr`Stopped by ${r.by}.`;
    case "lock": return ex ? tr("Wallet locked") : r.lapseAtMs ? tr`Locked by ${r.by} until ${at(r.lapseAtMs)} (longer if a recovery is waiting then).` : tr`Locked by ${r.by}.`;
    case "unlock": return ex ? tr("Wallet unlocked") : tr`Unlocked by ${r.by}.`;
    case "recovery": return ex ? tr`Recovery started, due ${when(r.at, { utc: true })} UTC` : tr`Recovery started by ${r.by}: ${r.what} on ${at(r.at)}.`;
    case "payment": return `Paid ${num(r.amount)} ${CUR} to ${payee(r.to)}. Fee ${num(r.fee)} ${CUR}.`;
    case "welcome": return tr`Welcome gift: ${num(r.amount)} ${CUR}.`;
    case "taken": return ex ? tr("Money taken in") : tr`Took in ${num(r.amount)} ${CUR} sent to you.`;
    case "autoapprove-ended": return ex ? tr("Auto-approve ended") : tr("You ended an Auto-approve.");
    default: return ex ? tr("Wallet change") : tr("A change to your wallet");
  }
}
// The approvals line: "Approved with this computer's passkey and your recovery code".
export function approvedWith(sigs, mem = {}, o = {}) {
  const known = new Map((mem.signers || []).map((s) => [lc(s.keyAddress), s]));
  const one = (s) => {
    if (o.explorer) {
      if (s.keyType === 5) return "a recovery code";
      if (s.keyType !== 6) return "an Ethereum wallet";
      return s.rpId === "localhost" ? "a computer's passkey" : "a passkey";
    }
    const k = known.get(lc(s.keyAddress));
    if (s.keyType === 5) return "your recovery code";
    if (k && k.label) return k.label === "This computer" ? "this computer's passkey" : tr`${k.label} passkey`;
    return s.keyType === 6 ? "a passkey" : "an Ethereum wallet";
  };
  const parts = sigs.map(one);
  return tr`Approved with ${parts.length > 1 ? parts.slice(0, -1).join(", ") + " and " + parts[parts.length - 1] : parts[0]}`;
}
export { isHelper };
