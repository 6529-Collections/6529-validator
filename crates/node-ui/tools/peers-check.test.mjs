// Settings › Peers: the page's own check of a pasted address, before it is
// sent (assets/peers.js `precheck`), against what the validator itself
// takes and refuses (src/peers.rs `check_text` and the list). The words
// are the validator's (src/assets.rs holds the two copies the same).
//
//   node --test crates/node-ui/tools/peers-check.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { precheck, operatorName, entryOf, historyWait, midId, shortAddr, splitAddresses, readPasted, bootstrapLines, isLocal } from "../assets/peers.js";

const ID = "12D3KooWJ3YcdGBJwiTLx8uvYUXyZQCVtusAydXw47Ae3N2NpUWo";
const ONION = `/onion3/${"a".repeat(56)}:6529/p2p/${ID}`;
const TCP = `/ip4/198.51.100.7/tcp/6530/p2p/${ID}`;
const view = (peers, devnet = false) => ({ peers, devnet });

test("addresses a validator dials pass", () => {
  for (const ok of [ONION, TCP, `friend.1=${TCP}`, ` ${TCP} `, `/dns4/peer.example/udp/6530/quic-v1/p2p/${ID}`, `/ip6/2001:db8::1/tcp/1/p2p/${ID}`]) {
    assert.equal(precheck(ok, view([])), null, ok);
  }
});

test("each mistake gets the validator's words for it", () => {
  assert.match(precheck("  ", view([])), /^Paste the peer's address first/);
  // language round 3: what to ask for, in a holder's words
  assert.match(precheck("hello", view([])), /^That isn't a validator's address\. Ask the other person to copy theirs from Settings › Peers › This validator/);
  assert.match(precheck("mine: hello", view([])), /^That isn't a validator's address/);
  // A space inside an address leaves its first half without a peer ID.
  assert.match(precheck(`/ip4/198.51.100.7/tcp/6530 /p2p/${ID}`, view([])), /^The address must end in \/p2p\//);
  assert.match(precheck("/ip4/198.51.100.7/tcp/6530", view([])), /^The address must end in \/p2p\//);
  assert.match(precheck("/ip4/198.51.100.7/tcp/6530/p2p/", view([])), /^The address must end in \/p2p\//);
  assert.match(precheck(`/p2p/${ID}`, view([])), /^Paste the full address the other validator gave you\.$/);
  assert.match(precheck(`/ip4/198.51.100.7/tcp/0/p2p/${ID}`, view([])), /^Paste the full address the other validator gave you\.$/);
  assert.match(precheck(`=${TCP}`, view([])), /^Use up to 64 characters/);
  assert.match(precheck(`peer:x=${TCP}`, view([])), /^Use up to 64 characters/);
  assert.match(precheck(`${"x".repeat(65)}=${TCP}`, view([])), /^Use up to 64 characters/);
});

test("a peer already listed is refused, by its ID", () => {
  const built = { peer_id: ID, address: ONION, built_in: true };
  const added = { peer_id: ID, address: TCP, built_in: false };
  assert.match(precheck(TCP, view([built])), /built-in list/);
  assert.match(precheck(`/ip4/198.51.100.9/tcp/1/p2p/${ID}`, view([added])), /already in your list/);
  // A devnet node may list a genesis peer again by another address.
  assert.equal(precheck(TCP, view([built], true)), null);
  assert.match(precheck(ONION, view([built], true)), /built-in list/);
});

// Subject round 2: "a friend's validator" was refused in config-file
// words, under the address field; "a friend" was saved as "a-friend".
test("a name is kept in the holder's words, as the validator keeps it", () => {
  assert.equal(operatorName("a friend's validator"), "a friend's validator");
  assert.equal(operatorName("  a   friend "), "a friend");
  assert.equal(operatorName("Zoë · Lisboa"), "Zoë · Lisboa");
  assert.equal(operatorName("é".repeat(64)), "é".repeat(64), "characters, not bytes");
  for (const bad of ["", "  ", "a=b", "/x", "peer:x", "bell\u0007", "x".repeat(65)]) assert.equal(operatorName(bad), null, bad);
  assert.equal(precheck(`a friend's validator=${TCP}`, view([])), null);
  assert.deepEqual(entryOf(` ${TCP} `, "  a friend  "), [`a friend=${TCP}`, null, null]);
  assert.deepEqual(entryOf(TCP, ""), [TCP, null, null]);
  // A pasted name=address keeps its own name.
  assert.deepEqual(entryOf(`theirs=${TCP}`, "mine"), [`theirs=${TCP}`, null, null]);
  // Language round 4: = and a leading / come out of the name by themselves.
  assert.deepEqual(entryOf(TCP, "a=b"), [`ab=${TCP}`, null, null]);
  assert.deepEqual(entryOf(TCP, "/friend"), [`friend=${TCP}`, null, null]);
  // A name too long is the name field's error, not the address's, in short words.
  const [entry, err, field] = entryOf(TCP, "x".repeat(65));
  assert.equal(entry, null);
  assert.equal(err, "Use up to 64 characters.");
  assert.equal(field, "name");
});

// Round 2: show the history's wait on peers here, in plain words.
// D156: sources aren't counted. With the release's checkpoint one
// validator is enough; without one (the node's note says "two peers"), two
// must serve the same history. Who runs them is never said.
test("the history's wait on peers, in the page's words", () => {
  // The node's view while the history waits on peers: the peers it
  // needs (2 without a history checkpoint) and those connected, if known.
  const st = (history, need, connected, stage = "PEERS") => ({ data: { history, history_stage: stage, history_peers_needed: need, history_peers_connected: connected } });
  assert.match(historyWait(st("NONE", 2, 1)), /^Waiting for a second validator\. This test build has no history checkpoint, .*connected to one so far\.$/);
  assert.match(historyWait(st("NONE", 2, 0)), /^Looking for other validators\. .*isn't connected to any yet\.$/);
  assert.match(historyWait(st("NONE", 2, null)), /^Waiting for two validators to send the same history\./);
  assert.equal(historyWait(st("NONE", 1, 0)), "Looking for other validators. One is enough to download the history.");
  assert.equal(historyWait(st("NONE", 1, null)), "Waiting for a validator to send the history. One is enough.");
  const sentries = { running: true, connected: 2, peers: [{ operator: "6529", peer_id: "A" }, { operator: "6529", peer_id: "B" }] };
  for (const [need, n] of [[1, 0], [2, 1]]) assert.doesNotMatch(historyWait(st("NONE", need, n), sentries), /operator|someone else|different people|run by/, `${need}`);
  assert.equal(historyWait(st("FULL", 2, 1, null)), null, "once the history is held");
  assert.equal(historyWait(st("NONE", 1, null, "BLOCKS")), null, "another stage");
  assert.equal(historyWait(null), null);
});

// Subject round 3: right after a peer was added, the card said "Not
// connected to any validator yet" above "this validator is connected to
// one". The count is the list's, so the two never disagree.
test("the wait says the list's own count of connected validators", () => {
  const st = { data: { history: "NONE", history_stage: "PEERS", history_peers_needed: 2, history_peers_connected: 1 } };
  assert.match(historyWait(st, { running: true, connected: 0 }), /isn't connected to any yet\.$/);
  assert.match(historyWait(st, { running: true, connected: 1 }), /connected to one so far\.$/);
  assert.match(historyWait(st, { running: true, connected: 3 }), /^Waiting for two validators to send the same history\./);
  assert.match(historyWait(st, { running: false, connected: 0 }), /connected to one so far\.$/, "a list read while stopped: the note's count");
});

// Subject round 3: another validator's Copy address gave two lines (its
// onion address and 127.0.0.1); pasted into a one-line field they ran
// together and were refused. The page reads them as src/peers.rs does.
test("two pasted lines are one peer with two addresses", () => {
  const LO = `/ip4/127.0.0.1/tcp/47001/p2p/${ID}`;
  for (const pasted of [`${ONION}\n${LO}`, `${ONION}\r\n${LO}\n`, `${ONION} ${LO}`, `${ONION}${LO}`, `mine: ${ONION}\n${LO}`,
    // `validator id`'s lines, pasted whole.
    `${ID}\nbootstrap entry for other operators: ${ONION}\nbootstrap entry for other operators: ${LO}\n`]) {
    const [p, wrong] = readPasted(pasted);
    assert.equal(wrong, null, pasted);
    assert.deepEqual(p.addrs, [ONION, LO], pasted);
    assert.equal(p.id, ID);
    assert.equal(precheck(pasted, view([])), null, pasted);
  }
  assert.deepEqual(splitAddresses(`${ONION}${LO}${TCP}`), [ONION, LO, TCP]);
  const relayed = `/ip4/198.51.100.7/tcp/1/p2p/${ID}/p2p-circuit/p2p/${ID}`;
  assert.deepEqual(splitAddresses(relayed), [relayed]);
  const [named] = readPasted(`a friend's validator=${ONION}\n${ONION}\n${LO}`);
  assert.equal(named.name, "a friend's validator");
  assert.equal(named.addrs.length, 2);
  const OTHER = "12D3KooWJMNhzmU4VkutdDjG3xDbQyGE5x6r13ven1yCJmUA4hNH";
  assert.match(precheck(`${ONION}\n/ip4/198.51.100.8/tcp/1/p2p/${OTHER}`, view([])), /^Those are two different validators\. Add one at a time\.$/);
  assert.match(precheck(`${ONION}\n/ip4/198.51.100.8/tcp/1`, view([])), /^The address must end in \/p2p\//);
  // Already listed, by its other line.
  assert.match(precheck(`${LO}\n${ONION}`, view([{ peer_id: ID, address: ONION, built_in: false }])), /already in your list/);
});

// This validator's addresses: the onion one first, a local one last, so
// the first Copy is the one any validator with Tor on reaches.
test("this validator's own addresses, the onion one first", () => {
  const st = { net: { peer_id: ID, announced: ["/ip4/127.0.0.1/tcp/47001", "/ip4/198.51.100.7/tcp/6530", `/onion3/${"a".repeat(56)}:6529`] } };
  assert.deepEqual(bootstrapLines(st), [ONION, TCP, `/ip4/127.0.0.1/tcp/47001/p2p/${ID}`]);
  assert.deepEqual(bootstrapLines({ net: {} }), []);
  for (const l of ["/ip4/127.0.0.1/tcp/1", "/ip4/10.1.2.3/tcp/1", "/ip4/192.168.1.2/tcp/1", "/ip4/172.20.0.1/tcp/1", "/ip4/100.64.0.1/tcp/1", "/ip6/::1/tcp/1", "/ip6/fd00::1/tcp/1", "/dns/localhost/tcp/1"]) assert.ok(isLocal(l), l);
  for (const l of ["/ip4/198.51.100.7/tcp/1", "/ip4/100.128.0.1/tcp/1", "/ip6/2001:db8::1/tcp/1", ONION]) assert.ok(!isLocal(l), l);
});

// Round 2: the peer ID and address wrapped mid-token over three
// lines; they are shown cut in the middle, and copied whole.
test("this validator's ID and address, cut in the middle", () => {
  assert.equal(midId("12D3KooWA14Ebcdefghijklmnopqrstuvwxyz12gcAnA8r"), "12D3KooWA14E…gcAnA8r");
  assert.equal(midId("short"), "short");
  assert.equal(shortAddr(ONION), "onion aaaaaa…aaaa:6529");
  assert.equal(shortAddr(TCP), "198.51.100.7:6530");
  assert.equal(shortAddr(`/ip6/2001:db8::1/udp/1/quic-v1/p2p/${ID}`), "[2001:db8::1]:1 QUIC");
});
