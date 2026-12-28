import { tr } from "./language.js";
// Settings › Peers: the validators this one connects to first (the
// bootstrap list), and "Add a peer": paste an address, checked by the
// validator as it reads it at start, saved to config.toml and dialed at
// once. GET and POST /api/v1/peers (node-ui src/peers.rs).
//
// /settings#add-peer opens the field (Today's "Add a peer"), and
// /settings#peers brings the card into view.

import { h, icon, btn, getJson, postJson, copyText, switchEl, lostAnswer, CHECKING, NO_ANSWER } from "./lib.js";
import { torStuck, torBlockedHere, torStuckWords, historyNeed, historyPeersConnected } from "./views.js";

const REFRESH_MS = 10000;
// After a peer is added: its row says "Connecting…" this long, unless it
// connects first, and the list is read every few seconds meanwhile (a
// first circuit through Tor takes a while: the new row
// said "Not connected" at once, under a note saying it was connected).
const CONNECTING_MS = 90000;
const WATCH_MS = 3000;

// The start of every address a node dials (src/peers.rs ADDRESS_STARTS).
const STARTS = ["/onion3/", "/ip4/", "/ip6/", "/dns/", "/dns4/", "/dns6/"];

// A local address (src/peers.rs `is_local`, light): this machine or a home
// network, which no one else reaches.
export function isLocal(address) {
  const [, proto, host = ""] = address.split("/");
  if (proto === "ip4") return /^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(host) || /^172\.(1[6-9]|2\d|3[01])\./.test(host) || /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host);
  if (proto === "ip6") return host === "::1" || /^(fd|fc|fe80)/i.test(host);
  return /^dns[46]?$/.test(proto) && host.toLowerCase() === "localhost";
}

// This node's addresses as other operators write them in p2p.bootstrap:
// each announced address with the peer ID, its case kept (libp2p IDs are
// base58: lowercasing one breaks it). The onion address first (any
// validator at home reaches it), then public ones, then local ones.
export function bootstrapLines(st) {
  const id = st && st.net && st.net.peer_id;
  if (!id) return [];
  const rank = (a) => (a.startsWith("/onion3/") ? 0 : isLocal(a) ? 2 : 1);
  return (st.net.announced || []).map((a) => (a.includes("/p2p/") ? a : `${a}/p2p/${id}`))
    .map((a, i) => [rank(a), i, a]).sort((x, y) => x[0] - y[0] || x[1] - y[1]).map((x) => x[2]);
}

// Reads the list when Settings or Network is open: at most every 10 s, and
// the page is redrawn only when the list changed.
export function loadPeers(S, A, force) {
  return load(S, A, force);
}
function load(S, A, force) {
  if (S.peersLoading || (!force && S.peersAt && Date.now() - S.peersAt < REFRESH_MS)) return;
  S.peersLoading = true;
  getJson("/api/v1/peers").then((v) => {
    const changed = JSON.stringify(v) !== JSON.stringify(S.peers);
    S.peers = v;
    return changed;
  }, (e) => {
    const changed = S.peers !== null && e.status === 404;
    if (e.status === 404) S.peers = null;
    return changed;
  }).then((changed) => {
    S.peersLoading = false;
    S.peersAt = Date.now();
    if (changed) A.rerender();
  });
}

// While a peer just added is connecting: read the list every 3 s, until it
// connects or 90 s pass.
function watchAdded(S, A, id) {
  if (!id) return;
  S.peerAdded = { ...(S.peerAdded || {}), [id]: Date.now() };
  const step = () => {
    const at = S.peerAdded && S.peerAdded[id];
    const p = S.peers && (S.peers.peers || []).find((x) => x.peer_id === id);
    if (!at || Date.now() - at > CONNECTING_MS || (p && (p.connected || !p.reachable))) { A.rerender(); return; }
    load(S, A, true);
    window.setTimeout(step, WATCH_MS);
  };
  window.setTimeout(step, WATCH_MS);
}

// "onion h73qpf…iayd:6529", "198.51.100.7:6530", "peer.example:6530 QUIC":
// enough to tell peers apart; Copy gives the whole address.
export function shortAddr(address) {
  const parts = address.replace(/\/p2p\/[^/]+$/, "").split("/").slice(1);
  if (parts[0] === "onion3") {
    const [host, port] = (parts[1] || "").split(":");
    return `onion ${host.slice(0, 6)}…${host.slice(-4)}:${port}`;
  }
  if (["ip4", "ip6", "dns", "dns4", "dns6"].includes(parts[0]) && parts.length >= 4) {
    const host = parts[0] === "ip6" ? `[${parts[1]}]` : parts[1];
    return `${host}:${parts[3]}${parts[2] === "udp" ? " QUIC" : ""}`;
  }
  return parts.join(" ");
}
const shortId = (id) => (id.length > 16 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id);
// A peer ID cut in the middle, long enough to check by eye against what
// another operator reads out: "12D3KooWA14E…gcAnA8r" (the
// whole ID wrapped mid-token over three lines).
export const midId = (id) => (id.length > 22 ? `${id.slice(0, 12)}…${id.slice(-7)}` : id);

// The validator's own words for a refused address (node-ui src/peers.rs,
// `words`; a test keeps the two the same). The page checks what it can
// before sending, so a typo never becomes a failed request.
const W = {
  EMPTY: "Paste the peer's address first.",
  NOT_AN_ADDRESS: "That isn't a validator's address. Ask the other person to copy theirs from Settings › Peers › This validator, and paste it here whole.",
  NO_PEER_ID: "The address must end in /p2p/ and the peer's ID. Whoever runs it can copy the whole address from Settings › Peers, or print it with validator id.",
  BAD_NAME: "Use up to 64 characters, with no = sign, and don't start with /.",
  // The holder pastes what was sent, never
  // multiaddr parts.
  NO_TRANSPORT: "Paste the full address the other validator gave you.",
  BUILT_IN: "That peer is already in the built-in list.",
  ADDED: "That peer is already in your list.",
  ONE_PEER: "Those are two different validators. Add one at a time.",
};
// The name field's own words: the page takes = and a leading / out of the
// name by itself, so only the length is left to say ("no
// = sign, and don't start with /" read like a computer error).
const NAME_WORDS = "Use up to 64 characters.";
// Why a peer is out of reach (src/peers.rs `words::WHY_*`).
const WHY_LOCAL = "Local: not over Tor";

// The home Bootstrap setting (src/peers.rs `words::BOOTSTRAP_*`; a test
// keeps the two the same): p2p.bootstrap_service, on in config.toml,
// active once the validator has restarted with it.
const BOOT = {
  TITLE: "Help new validators find the network",
  WHAT: "When on, new validators can reach this one through Tor to find the network. It needs no change to your router, and this computer's internet address stays hidden.",
  PRIVACY: "Others will be able to recognise this computer's validator across restarts, but not where it is.",
  UPTIME: "Turn it on only on a computer that stays on most of the time.",
  LINK: "On a computer with a key, validators that connect can tell which identity it signs for and when it's on, though not where it is.",
  APART: "If you have a spare computer, run this there, without a key.",
  // rc.18: its own items went out under that address, so the next start
  // without it retires it (node-net hosts.rs retire_linked_identity).
  OFF: "Turned off, it gets a new address at its next start.",
};

// The built-in peers, one per peer ID (Settings shows one row each).
const builtIn = (v) => new Set((v.peers || []).filter((p) => p.built_in).map((p) => p.peer_id || p.address)).size;

// The setting's row: what it does and costs, and a switch like the other
// settings' (an admin's to press), with "On after a restart" while the
// running validator has not taken the change. Its onion address shows
// under "This validator" once it runs as a Bootstrap.
// The row: one sentence and the switch (docs/ui-words.md: 95 words, and every reader would leave it off out of fear). What it
// costs, word for word, behind its How?; on a computer with a
// key, D158's words where the holder acts on them, as a question before
// the switch turns on, and under the row while it is on.
// The title says what it does (14 Nov: the line said it again).
export const BOOT_ROW = "Most holders leave it off.";
function bootstrapRow(S, A, v, admin) {
  const b = v.bootstrap;
  if (!b || !b.available) return null;
  const pending = v.running && b.on !== b.active;
  const ask = !!(S.bootAsk && b.keyed && !b.on);
  const confirm = ask ? h("div.card.tight.mt12", { role: "alertdialog", "aria-label": tr("Turn this on with a key here?"), id: "boot-ask" },
    h("b", tr("Turn this on on a computer with a key?")),
    h("p.small.mt4", `${BOOT.LINK} ${BOOT.APART}`),
    h("div.btns.mt12", btn(tr("Keep it off"), { cls: "btn-sm btn-primary", id: "bootkeep", on: () => { S.bootAsk = false; A.rerender(); } }),
      btn(tr("Turn it on anyway"), { cls: "btn-sm btn-ghost", on: () => { S.bootAsk = false; send(S, A, { bootstrap: true }); } }))) : null;
  if (S.bootFocus) { S.bootFocus = false; window.setTimeout(() => { const k = document.getElementById("bootkeep"); if (k) k.focus({ preventScroll: true }); }, 0); }
  return [h("div.setrow.bootrow.mt12", { id: "bootstrap" },
    h("div", h("b", BOOT.TITLE), h("span", `${BOOT_ROW} ${BOOT.UPTIME}`), h("span", `${BOOT.PRIVACY} ${BOOT.OFF}`)),
    h("div.val",
      pending ? h("span.mark", icon("info", "g dim"), b.on ? tr("On from the next start") : tr("Off from the next start")) : null,
      switchEl(b.on, (on) => {
        // A key here: ask first (D158), as turning Tor off asks.
        if (on && b.keyed) { S.bootAsk = true; S.bootFocus = true; A.rerender(); return; }
        S.bootAsk = false;
        send(S, A, { bootstrap: on });
      }, !admin || !!S.peerBusy, BOOT.TITLE))),
    confirm,
    b.on && b.keyed ? h("p.cap.mt8", `${BOOT.LINK} ${BOOT.APART}`) : null];
}

// The name as the holder wrote it, or null when the validator can't keep
// it (src/peers.rs `operator_name`, node-net's at start): trimmed, each run
// of white space one space, 1 to 64 characters, no = or control character,
// not starting with / or peer:. "a friend's validator" is kept as typed
// (it was refused, and "a friend" became "a-friend").
export function operatorName(raw) {
  const name = String(raw || "").split(/\s+/).filter(Boolean).join(" ");
  const ok = name.length > 0 && [...name].length <= 64 && !name.includes("=")
    && !/[\u0000-\u001f\u007f-\u009f]/.test(name) && !name.startsWith("/") && !name.startsWith("peer:");
  return ok ? name : null;
}

// The addresses in pasted text (src/peers.rs `split_addresses`): one per
// run of non-space text, and two where a one-line field dropped the line
// break between them ("…/p2p/12D3KooW…/ip4/127.0.0.1/…").
export function splitAddresses(text) {
  const out = [];
  for (const token of String(text || "").split(/\s+/).filter(Boolean)) {
    let rest = token;
    for (;;) {
      let cut = -1;
      for (let i = rest.indexOf("/p2p/"); i >= 0 && cut < 0; i = rest.indexOf("/p2p/", i + 1)) {
        const end = rest.indexOf("/", i + 5);
        if (end > 0 && STARTS.some((s) => rest.startsWith(s, end))) cut = end;
      }
      if (cut < 0) { out.push(rest); break; }
      out.push(rest.slice(0, cut));
      rest = rest.slice(cut);
    }
  }
  return out;
}

// One address's check (src/peers.rs `check_address`): the peer ID, or the
// words for what is wrong.
function checkAddress(addr) {
  if (!addr.startsWith("/")) return [null, W.NOT_AN_ADDRESS];
  const at = addr.lastIndexOf("/p2p/");
  if (at < 0) return [null, W.NO_PEER_ID];
  const id = addr.slice(at + 5);
  if (!/^[A-Za-z0-9]+$/.test(id)) return [null, W.NO_PEER_ID];
  const parts = addr.slice(0, at).split("/").slice(1);
  const port = (x) => /^\d+$/.test(x || "") && +x > 0 && +x < 65536;
  const reach = parts[0] === "onion3" ? (parts[1] || "").includes(":")
    : ["ip4", "ip6", "dns", "dns4", "dns6"].includes(parts[0]) && ["tcp", "udp"].includes(parts[2]) && port(parts[3]);
  return reach ? [id, null] : [null, W.NO_TRANSPORT];
}

// What was pasted (src/peers.rs `read_pasted`): [{name, addrs, id}, null],
// or [null, the words for what is wrong]. Words that are no address
// ("mine:") are passed over; every address must reach one peer.
export function readPasted(entry) {
  const e = String(entry || "").trim();
  if (!e) return [null, W.EMPTY];
  const eq = e.indexOf("=");
  const named = eq >= 0 && !e.startsWith("/") && !e.slice(0, eq).startsWith("/");
  const name = named ? operatorName(e.slice(0, eq)) : "";
  if (name === null) return [null, W.BAD_NAME];
  // An address has no space in it, so a word that doesn't start with / is
  // no part of one: "mine:", or `validator id`'s "bootstrap entry for
  // other operators:" before each of its lines.
  const found = splitAddresses(named ? e.slice(eq + 1) : e).filter((a) => a.startsWith("/"));
  if (!found.length) return [null, W.NOT_AN_ADDRESS];
  const addrs = [];
  let id = null;
  for (const a of found) {
    const [pid, wrong] = checkAddress(a);
    if (wrong) return [null, wrong];
    if (id === null) id = pid;
    else if (id !== pid) return [null, W.ONE_PEER];
    if (!addrs.includes(a)) addrs.push(a);
  }
  return [{ name, addrs, id }, null];
}

// As the validator checks it, then against the list as it is shown.
// Returns the words for what is wrong, or null; the validator checks again
// and keeps, of several addresses, the one it reaches.
export function precheck(entry, v) {
  const [p, wrong] = readPasted(entry);
  if (wrong) return wrong;
  // On a test network, where one peer ID may be listed by a local address
  // and pasted with its onion one, refused only when every pasted address
  // is listed already: the validator keeps the one it reaches (a friend's two lines refused as "already in the built-in
  // list" because the loopback line matched).
  const listed = (v && v.peers || []).filter((x) => x.peer_id === p.id);
  const same = !v || !v.devnet ? listed[0] : p.addrs.every((a) => listed.some((x) => x.address === a)) ? listed.find((x) => p.addrs.includes(x.address)) : null;
  if (same) return same.built_in ? W.BUILT_IN : W.ADDED;
  return null;
}

// The entry the page sends: the name field and the pasted text. A pasted
// "name=address" keeps its own name. Returns [entry, error, field].
export function nameOf(raw) {
  return String(raw || "").replace(/=/g, "").trim().replace(/^(?:\/|peer:)+/i, "").trim();
}
export function entryOf(addr, name) {
  const a = String(addr || "").trim();
  const raw = nameOf(name);
  if (String(name || "").trim() && !/^[^/=]+=/.test(a)) {
    const n = operatorName(raw);
    if (n === null) return [null, NAME_WORDS, "name"];
    return [`${n}=${a}`, null, null];
  }
  return [a, null, null];
}

// What the node's join view (status data.history_peers_*) says about peers,
// in the page's words, while the history from the network waits on them.
// With the release's history checkpoint one validator is enough (D156:
// who runs it isn't counted); a node without one needs two that serve the
// same history. The count of connected validators is the list's own
// (`v.connected`) when there is one, so the card never says two numbers.
export function historyWait(st, v) {
  const d = st && st.data;
  if (!d || d.history !== "NONE") return null;
  // The fields while the history waits on peers (views.js
  // historyNeed, historyPeersConnected).
  if (d.history_stage !== "PEERS") return null;
  const two = historyNeed(st) === 2;
  const n = v && v.running ? v.connected : historyPeersConnected(st);
  // Only a test build has no checkpoint; a signed release always has one
  // (D156: "two" where one is enough). In Today's words
  // (views.js: "did I install a development build?").
  if (two) {
    const both = "This test build has no history checkpoint, so it needs two validators to send the same history";
    if (n === 0) return tr`Looking for other validators. ${both}, and it isn't connected to any yet.`;
    if (n === 1) return tr`Waiting for a second validator. ${both}, and it's connected to one so far.`;
    return tr`Waiting for two validators to send the same history. ${both}.`;
  }
  if (n === 0) return tr("Looking for other validators. One is enough to download the history.");
  return tr("Waiting for a validator to send the history. One is enough.");
}

function state(S, p, v) {
  if (!p.reachable) return h("span.mark.calm", icon("info"), p.why || (p.kind === "onion" ? tr("Needs Tor") : tr("Not over Tor")));
  if (!v.running) return null;
  if (p.connected) return h("span.mark.ok", icon("check"), tr("Connected"));
  const at = S.peerAdded && S.peerAdded[p.peer_id];
  if (at && Date.now() - at < CONNECTING_MS) return h("span.mark.calm", icon("ring"), tr("Connecting…"));
  // Calm while another connection holds, said as why (
  // "one what?").
  // A sentence in the status column; the
  // card's count above says it is connected.
  return h("span.mark.calm", icon("ring"), v.connected ? tr("Not connected now") : tr("Not connected"));
}

// After an answer that didn't arrive (lib.js lostAnswer) the change may
// have gone through: the list, read again, says whether it did, the
// Bootstrap switch too.
export async function afterLoss(change) {
  let view;
  try { view = await getJson("/api/v1/peers"); } catch (_) { throw new Error(NO_ANSWER); }
  if (change.bootstrap !== undefined) {
    const on = !!change.bootstrap;
    if (view.bootstrap && view.bootstrap.on === on) return { view, message: on ? tr("Saved. On from the next start.") : tr("Saved. Off from the next start.") };
    throw new Error(`It's still ${on ? "off" : "on"}. Press the switch again.`);
  }
  const [p] = change.add ? readPasted(change.add) : [null];
  const what = change.add ? p && p.id : String(change.remove || "").trim();
  const listed = !!what && view.peers.some((x) => x.peer_id === what || x.address === what);
  if (change.add && listed) return { view, message: tr("The peer is in your list now.") };
  if (change.remove && !listed) return { view, message: tr("The peer is no longer in your list.") };
  throw new Error(change.add ? "The peer isn't in your list. Add it again." : "The peer is still in your list. Remove it again.");
}

async function send(S, A, change) {
  S.peerBusy = true;
  A.rerender();
  try {
    const r = await postJson("/api/v1/peers", change).catch((e) => {
      if (!lostAnswer(e)) throw e;
      S.peerMsg = [false, CHECKING];
      A.rerender();
      return afterLoss(change);
    });
    S.peers = r.view;
    S.peersAt = Date.now();
    S.peerErr = null;
    S.peerNameErr = null;
    if (change.add) {
      S.peerEdit = false; S.peerDraft = ""; S.peerName = "";
      const [p] = readPasted(change.add);
      watchAdded(S, A, p && p.id);
    }
    S.peerBusy = false;
    S.peerMsg = [false, r.message];
    A.rerender();
  } catch (e) {
    S.peerBusy = false;
    if (change.add) S.peerErr = e.message;
    else S.peerMsg = [true, e.message];
    A.rerender();
    if (change.add) { const i = document.getElementById("peeraddr"); if (i) i.focus(); }
  }
}

const focusField = (id) => window.setTimeout(() => {
  const i = document.getElementById(id);
  if (!i) return;
  i.scrollIntoView({ block: "center" });
  i.focus({ preventScroll: true });
}, 0);

function openAdd(S, A) {
  S.peerEdit = true;
  S.peerErr = null;
  S.peerNameErr = null;
  S.peerMsg = null;
  if (A) A.rerender();
  focusField("peeraddr");
}

// Arriving from a link: #add-peer opens the field, #peers shows the card.
// Once per arrival, so a redraw never scrolls the page back.
function fromLink(S, v, admin) {
  const hash = location.hash;
  if (!hash) { S.peerHash = null; return; }
  if (S.peerHash === hash) return;
  S.peerHash = hash;
  if (hash === "#add-peer" && admin && v.editable) openAdd(S, null);
  else if (hash === "#peers" || hash === "#add-peer") window.setTimeout(() => { const c = document.getElementById("peers"); if (c) c.scrollIntoView({ block: "start" }); }, 0);
}

function addBox(S, A, v) {
  // A text box of two lines: a whole onion address shows without
  // scrolling, and two pasted lines stay two (a one-line
  // field joined them and the paste was refused).
  const addr = h("textarea#peeraddr.input.peerin", { rows: 2, spellcheck: "false", autocomplete: "off", autocapitalize: "off", "aria-label": tr("The peer's address"), placeholder: "/onion3/…:6529/p2p/12D3KooW…", "aria-invalid": S.peerErr ? "true" : null, "aria-describedby": S.peerErr ? "peererr" : "peerhelp" });
  addr.value = S.peerDraft || "";
  addr.addEventListener("input", () => { S.peerDraft = addr.value; if (S.peerErr) { S.peerErr = null; const e = document.getElementById("peererr"); if (e) e.remove(); addr.removeAttribute("aria-invalid"); } });
  const name = h("input#peername.input.mt8", { type: "text", spellcheck: "true", autocomplete: "off", "aria-label": tr("Who runs it (optional)"), placeholder: tr("Who runs it (optional), like their name or project"), "aria-invalid": S.peerNameErr ? "true" : null, "aria-describedby": S.peerNameErr ? "peernameerr" : null });
  name.value = S.peerName || "";
  name.addEventListener("input", () => { S.peerName = name.value; if (S.peerNameErr) { S.peerNameErr = null; const e = document.getElementById("peernameerr"); if (e) e.remove(); name.removeAttribute("aria-invalid"); } });
  const submit = () => {
    const [entry, nameErr] = entryOf(addr.value, name.value);
    if (nameErr) { S.peerNameErr = nameErr; S.peerErr = null; A.rerender(); focusField("peername"); return; }
    const wrong = precheck(entry, S.peers);
    if (wrong) { S.peerErr = wrong; S.peerNameErr = null; A.rerender(); focusField("peeraddr"); return; }
    send(S, A, { add: entry });
  };
  // Enter adds; Shift+Enter starts a new line.
  addr.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); } });
  name.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
  return h("div.pastebox", { id: "add-peer" },
    h("p#peerhelp.small", tr("Paste the address you were sent. Whoever runs that validator copies it from Settings › Peers › This validator, or prints it with "), h("code.cmd", "validator id"), ". If they sent two lines, paste both."),
    addr,
    S.peerErr ? h("p#peererr.fielderr", { role: "alert" }, icon("alert", "g bad"), h("span", S.peerErr)) : null,
    name,
    S.peerNameErr ? h("p#peernameerr.fielderr", { role: "alert" }, icon("alert", "g bad"), h("span", S.peerNameErr)) : null,
    h("p.cap.mt8", tr("The name is for you, so you know whose peer it is.")),
    h("div.btns.mt12", btn(S.peerBusy ? tr("Adding…") : tr("Add peer"), { cls: "btn-sm btn-primary", on: submit, disabled: S.peerBusy, busy: S.peerBusy }),
      h("button.btn.btn-sm.btn-quiet", { type: "button", onclick: () => { S.peerEdit = false; S.peerErr = null; S.peerNameErr = null; A.rerender(); } }, tr("Cancel"))));
}

const copyButton = (text, label, what) => h("button.copy", { type: "button", "aria-label": tr`Copy ${what}`, onclick: async (e) => { const b = e.currentTarget; const ok = await copyText(text); b.lastChild.textContent = ok ? tr("Copied") : tr("Select and copy"); } }, icon("copy", ""), h("span", label));

// How to open the page signed in, in this system's words ("the 6529 Validator app" read as something else to install).
function openWords(S) {
  const os = S.setup && S.setup.os;
  return os === "macos" ? tr("Open 6529 Validator from Applications to see it.") : os === "windows" ? tr("Open 6529 Validator from the Start menu to see it.") : "Open the page with validator open --print to see it.";
}

// Where a local address of this validator's works from.
const reachOf = (l) => (/^\/(ip4\/127\.|ip6\/::1\/|dns[46]?\/localhost\/)/i.test(l) ? "this computer only" : "your network only");

// This validator's own entry, for other validators' lists (`validator id`):
// one row and one Copy for a holder, the ID and each address folded under
// it with their own Copy ("ID 12D3KooW…" read as
// gibberish).
function selfBlock(S, v) {
  const net = (S.status && S.status.net) || {};
  if (!net.peer_id) return null;
  const mine = bootstrapLines(S.status);
  // What another validator can reach: every address but a local one,
  // unless a local one is all there is.
  const reach = mine.filter((l) => !isLocal(l));
  const give = (reach.length ? reach : mine).join("\n");
  const row = (shown, whole, label, what) => [h("span.peeraddr", { title: whole }, shown), copyButton(whole, label, what)];
  // The label is the block's heading, Copy beside it (rc.18: the
  // label's words; review: a "This validator" heading over it said it
  // twice).
  return h("div.peerself",
    h("div.selfrows.selfhead", h("b", tr("This validator's address")), mine.length ? copyButton(give, "Copy", "this validator's address") : null),
    // No "onion" (an onion is a vegetable).
    // Good or bad, and how it gets one (a holder asked
    // to send their address found none here). One line, as set
    // (rc.18); the switch by where it is, not its title as a subject.
    h("p.cap.mt4", !mine.length ? tr`It has none, because it only connects out.${v && v.bootstrap && v.bootstrap.available ? " The switch above gives it one." : ""}`
      : tr`Send it to someone whose validator should connect to this one.${mine[0].startsWith("/onion3/") ? " Their validator reaches it over Tor." : ""}`),
    // Each address with its own Copy; no Peer ID row, since Copy above
    // gives the address with the ID in it and validator id prints it
    // ("gibberish, share it or keep it secret?").
    mine.length > 1 ? h("details.ways.mt8", { "data-key": "selfaddr" }, h("summary", tr("Each address on its own")),
      h("div.selfrows.mt8",
        mine.map((l) => row(isLocal(l) ? `${shortAddr(l)} · ${reachOf(l)}` : shortAddr(l), l, "Copy", `this validator's address ${shortAddr(l)}`)))) : null);
}

// The Peers card. Nothing when this server keeps no list (an older node,
// the grant page).
export function peersCard(S, A) {
  if (!S.session || S.session.mode !== "node" || !S.session.reads) return null;
  load(S, A);
  const v = S.peers;
  if (v === null) return null;
  const admin = !!S.session.admin;
  const intro = h("p.small.mt4", tr("The other validators this one connects to first. It finds the rest through them."));
  if (v === undefined) return h("div.card.mt20", { id: "peers" }, h("span.label", tr("Peers")), intro, h("p.cap.mt12", tr("Reading the list…")), selfBlock(S, null));
  fromLink(S, v, admin);
  const canAdd = admin && v.editable && !S.peerEdit;
  const connecting = v.running && !v.connected && v.peers.some((p) => S.peerAdded && Date.now() - (S.peerAdded[p.peer_id] || 0) < CONNECTING_MS);
  // The status's count, as Today and This Mac say it (6
  // here, 19 there), and nothing more: the CLI keeps the detail ("is 6 of 19 good or bad?"). With Tor blocked, none
  // ("Blocked" beside "Connected to 6 validators").
  const net = (S.status && S.status.net) || {};
  const blocked = !!S.status && torStuck(S.status);
  const n = blocked ? 0 : net.peers != null ? net.peers : v.connected;
  const summary = h("div.setrow",
    h("div", h("b", !v.running ? tr("The validator service isn't running") : n ? tr`Connected to ${n} validator${n === 1 ? "" : "s"}` : blocked ? tr("Not connected to any validator now") : connecting ? tr("Connecting…") : tr("Not connected to any validator yet")),
      v.running && !n ? h("span", blocked ? (torBlockedHere(S.status) ? tr("Tor is blocked on this network. Bridges in Settings › Privacy may get through.") : `${torStuckWords(S.status)}. Today says what to do.`) : tr("It keeps trying the peers below. Tor's first connection can take a few minutes.")) : null),
    canAdd ? h("div.val", btn(tr("Add a peer"), { id: "open-add-peer", cls: "btn-sm btn-ghost", icon: "plus", on: () => openAdd(S, A) })) : null);
  // Built-in peers by their place in 6529's list, the address behind
  // Copy (rows of onion addresses and peer IDs). One row
  // per peer, its addresses under it (the same friend
  // twice, each "Not connected now").
  let nb = 0;
  const groups = [];
  const byKey = new Map();
  const bare = (a) => String(a || "").replace(/\/p2p\/[^/]+$/, "");
  for (const p of v.peers) {
    const keys = [p.peer_id ? `id:${p.peer_id}` : null, p.address && !p.built_in ? `at:${bare(p.address)}|${p.operator || ""}` : null].filter(Boolean);
    let g = keys.map((k) => byKey.get(k)).find(Boolean);
    if (!g) { g = []; groups.push(g); }
    g.push(p);
    keys.forEach((k) => { if (!byKey.has(k)) byKey.set(k, g); });
  }
  const rows = groups.map((ps) => {
    const p = ps.find((x) => x.connected) || ps.find((x) => S.peerAdded && S.peerAdded[x.peer_id]) || ps.find((x) => x.reachable) || ps[0];
    const who = p.built_in ? (p.operator ? `${p.operator} · built in` : `6529's built-in peer ${++nb}`) : p.operator ? `${p.operator} · added by you` : "Added by you";
    const addrs = [...new Set(ps.map((x) => x.address).filter(Boolean))];
    const copy = addrs.length ? h("button.copy", { type: "button", "aria-label": p.built_in && !p.operator ? tr("Copy the built-in peer's address") : tr`Copy the address of the peer ${who}`, onclick: async (e) => { const b = e.currentTarget; const ok = await copyText(addrs.join("\n")); b.lastChild.textContent = ok ? tr("Copied") : tr("Select and copy"); } }, icon("copy", ""), h("span", tr("Copy"))) : null;
    const remove = admin && !p.built_in ? h("button.copy.rm", { type: "button", "aria-label": tr`Remove ${who}`, onclick: () => send(S, A, { remove: p.peer_id || p.address }) }, tr("Remove")) : null;
    return h("li.peerrow",
      icon(p.kind === "onion" ? "onion" : "globe", "g dim"),
      // The app by its name ("what app, if this page is
      // the app?").
      h("div.peerwho", h("b", who), addrs.length ? (p.built_in ? null : [...new Set(addrs.map(shortAddr))].map((a) => h("span.peeraddr", h("span.nw", a)))) : h("span.peeraddr", tr`This page wasn't opened from 6529 Validator, so it hides the address. ${openWords(S)}`)),
      h("div.peeract", blocked && p.reachable ? h("span.mark.calm", icon("ring"), tr("Not connected")) : state(S, p, v), remove, copy));
  });
  const notes = [];
  const wait = historyWait(S.status, v);
  if (wait) notes.push(wait);
  if (!v.editable) notes.push("This validator talks only to its own sentries, so it dials no other peer. Add peers to the sentries instead.");
  if (!v.tor && v.peers.some((p) => p.kind === "onion") && !v.peers.some((p) => p.reachable)) notes.push("Tor is off, so this validator can't reach an onion address. Add a peer with an IP address, or turn Tor back on.");
  if (v.peers.some((p) => p.why === WHY_LOCAL)) notes.push("Through Tor this validator reaches only public addresses, so it can't reach a peer on this computer or your home network. Add that peer by its onion address.");
  return h("div.card.mt20", { id: "peers" }, h("span.label", tr("Peers")), intro,
    summary,
    S.peerMsg ? h("p", { class: `peermsg small${S.peerMsg[0] ? " bad" : ""}`, role: S.peerMsg[0] ? "alert" : "status" }, icon(S.peerMsg[0] ? "alert" : "checkc", S.peerMsg[0] ? "g bad" : "g ok"), h("span", S.peerMsg[1])) : null,
    S.peerEdit && admin ? addBox(S, A, v) : null,
    h("ul.list.tight.peerlist.mt12", { "aria-label": tr("Peers this validator connects to first") }, rows),
    // Who runs them and picks them ("what's a peer, who
    // picks them, can I trust them?"), under their list (rc.18: in
    // the fixed wording; the count is the list's own).
    h("p.cap.mt8", v.devnet ? tr("The built-in peers are this test network's first nodes.") : tr`${builtIn(v) === 1 ? "The built-in peer is run by 6529 and set" : `The ${builtIn(v) > 1 ? `${builtIn(v)} ` : ""}built-in peers are run by 6529 and set`} in each release. Later releases may add peers that holders run.`),
    notes.map((n) => h("p.small.peernote.mt12", icon("info", "g dim"), h("span", n))),
    // Its How? links Help › Bootstrap ("the switch never
    // says it makes this a Bootstrap").
    bootstrapRow(S, A, v, admin),
    selfBlock(S, v));
}
