//! The value vectors of the families that open at rule version 18 (P61 1.24
//! "Listed contracts on the Ethereum input", 1.25 "Outbox" and 1.26 "Bridge",
//! the reference, vectors-bridge.json): the roles' signatures and topics,
//! the bodies' EIP-712 types, the events' bytes, leaves, links, root and item,
//! SYSTEM's room, the outbox's entry ids and roots, and the prices. The
//! scenario vectors (lines, delivery, the outbox's ends, the bridge's steps)
//! are chain-exec's (tests/bridge_vectors.rs).

use chain_tx::bridge;
use chain_tx::eth_input::no_events;
use chain_tx::eth_lines::{self as el, EthEvent, EthEvents, EthLineRole, EventKind};
use chain_tx::hash::{hex, unhex, unhex32, B32};
use chain_tx::ops::code;
use chain_tx::outbox::{self, EntryFields};
use chain_tx::rules::{EthStart, Rules};
use chain_tx::work::bridge as w;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/spec/vectors-bridge.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v}"))
}

fn b32(v: &Value) -> B32 {
    unhex32(s(v)).unwrap()
}

fn addr(v: &Value) -> [u8; 20] {
    unhex(s(v)).unwrap().try_into().unwrap()
}

fn kind_of(name: &str) -> EventKind {
    *EventKind::ALL.iter().find(|k| k.signature().starts_with(&format!("{name}("))).unwrap()
}

/// The vectors' accounts of lines 1 to 3: the register, the gateway, the
/// escrow.
fn account(line: u16) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[19] = 0x60 + line as u8;
    a
}

fn event(e: &Value) -> EthEvent {
    EthEvent {
        line: n(&e["line"]) as u16,
        block_number: n(&e["blockNumber"]),
        log_index: n(&e["logIndex"]) as u32,
        topics: e["topics"].as_array().unwrap().iter().map(b32).collect(),
        data_length: n(&e["dataLength"]) as u32,
        data: unhex(s(&e["data"])).unwrap(),
    }
}

#[test]
fn the_roles_signatures_and_topics() {
    let v = vectors();
    let t = &v["rv15Topics"];
    for (name, sig) in t["signatures"].as_object().unwrap() {
        let k = kind_of(name);
        assert_eq!(k.signature(), s(sig), "{name}");
        assert_eq!(k.topic0(), b32(&t["topics"][name]), "{name}");
    }
    for (r, role) in t["roles"].as_object().unwrap() {
        let r: u8 = r.parse().unwrap();
        assert_eq!(EthLineRole::max_data(r), Some(n(&role["maxData"]) as usize), "role {r}");
        let names: Vec<&str> = role["events"].as_array().unwrap().iter().map(s).collect();
        let ours: Vec<EventKind> = EventKind::ALL.iter().copied().filter(|k| k.of_role(r)).collect();
        assert_eq!(ours.len(), names.len(), "role {r}");
        for name in names {
            assert!(kind_of(name).of_role(r), "role {r}: {name}");
        }
        assert_eq!(w::event(r, true) - w::EVENT, n(&t["rolePrice"][&r.to_string()]), "role {r}'s price");
    }
}

#[test]
fn the_events_leaves_links_root_and_item() {
    let v = vectors();
    let e = &v["rv15Events"];
    let evs: Vec<EthEvent> = e["events"].as_array().unwrap().iter().map(event).collect();
    let bytes: Vec<u64> = e["eventBytes"].as_array().unwrap().iter().map(n).collect();
    assert_eq!(evs.iter().map(|x| x.len() as u64).collect::<Vec<_>>(), bytes);
    let leaves: Vec<B32> = evs.iter().map(|x| x.leaf(&account(x.line))).collect();
    let want: Vec<B32> = e["leaves"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(leaves, want);
    let links: Vec<B32> = e["links"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(el::links(&leaves), links);
    assert_eq!(el::events_root(&leaves), b32(&e["eventsRoot"]));
    assert_eq!(no_events(), b32(&e["noEvents"]));
    let it = EthEvents { number: 25_000_096, first: 0, events: evs, rest: no_events() };
    assert_eq!(hex(&it.system_item()), hex(&unhex(s(&e["item"])).unwrap()));
    // Its bytes decode back (after the kind).
    let raw = it.system_item();
    assert_eq!(EthEvents::decode_body(&mut chain_tx::schema::Reader::new(&raw[2..])), Ok(it));
    // The records' sizes: EthLine, EthLineOf, and EthDeliver with the
    // committed head's `root`.
    let sizes = [n(&e["sizes"]["EthLine"]), n(&e["sizes"]["EthLineOf"]), n(&e["sizes"]["EthDeliver"])];
    assert_eq!(sizes, [185, 92, 158]);
}

#[test]
fn systems_room() {
    let v = vectors();
    let b = &v["rv15Bytes"];
    assert_eq!(n(&b["itemFrame"]) as usize, el::ITEM_FRAME);
    for (name, want) in b["eventBytes"].as_object().unwrap() {
        let k = kind_of(name);
        let len = 26 + 32 * k.topics() + k.data_bytes();
        assert_eq!(len as u64, n(want), "{name}");
    }
    // Each row: as many value events (250) and Consumed (186) as fit what
    // is left, with the item's 50.
    for row in b["rows"].as_array().unwrap() {
        let left = n(&row["left"]) as usize;
        let fit = |eb: usize| if left < el::ITEM_FRAME { 0 } else { (left - el::ITEM_FRAME) / eb };
        assert_eq!(fit(250) as u64, n(&row["valueEvents"]), "{}", s(&row["holds"]));
        assert_eq!(fit(186) as u64, n(&row["consumed"]), "{}", s(&row["holds"]));
    }
}

#[test]
fn the_outboxs_entries_and_roots() {
    let v = vectors();
    let o = &v["outboxEntry"];
    let nid = b32(&o["networkId"]);
    let register = account(1);
    let mut ids = Vec::new();
    for (i, e) in o["entries"].as_object().unwrap() {
        let index: u64 = i.parse().unwrap();
        let f = EntryFields {
            issuer_kind: n(&e["issuerKind"]) as u8,
            issuer: b32(&e["issuer"]),
            policy_hash: b32(&e["policyHash"]),
            line: addr(&e["line"]),
            seq: n(&e["seq"]),
            kind: n(&e["kind"]) as u16,
            data_hash: b32(&e["dataHash"]),
            not_before: n(&e["notBefore"]),
            notice_sec: n(&e["noticeSec"]) as u32,
            expires_at: n(&e["expiresAt"]),
            origin: b32(&e["origin"]),
        };
        assert_eq!(f.issuer, bridge::line_id(1), "entry {index}: the line's protocol account");
        assert_eq!(f.policy_hash, bridge::policy_hash(), "entry {index}");
        let id = outbox::entry_id(&nid, 1, index, &f, &register);
        assert_eq!(id, b32(&e["entryId"]), "entry {index}");
        ids.push(id);
    }
    let want: Vec<B32> = o["entryIds"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(ids, want);
    for k in 1..=3 {
        assert_eq!(outbox::outbox_root(&ids[..k]), b32(&o[format!("root{k}").as_str()]), "root over {k}");
    }
    assert_eq!(outbox::outbox_root(&[]), b32(&o["rootEmpty"]));
    let p = &o["proof1"];
    assert_eq!(chain_tx::hash::list_top(&ids), b32(&p["top"]));
    assert_eq!(outbox::root_from_top(n(&p["n"]), &b32(&p["top"])), b32(&o["root3"]));
    let sz = &o["sizes"];
    assert_eq!(
        [n(&sz["OutboxEntry"]), n(&sz["OutboxState"]), n(&sz["OutboxRegister"])],
        [outbox::size::OUTBOX_ENTRY, outbox::size::OUTBOX_STATE, outbox::size::OUTBOX_REGISTER]
    );
    assert_eq!(
        n(&sz["OutboxEntry"])
            + n(&sz["OutboxState"])
            + n(&sz["OutboxRegister"])
            + n(&sz["QueueItem"])
            + n(&sz["QueueBucket"])
            + n(&sz["Queue"]),
        w::APPEND_STATE_BYTES
    );
}

#[test]
fn the_prices() {
    let v = vectors();
    let p = &v["outboxPrices"];
    let read = 3_700;
    assert_eq!(n(&p["append"]), w::APPEND_READS * read);
    assert_eq!((n(&p["onConsumed"]), n(&p["check"]), n(&p["end"])), (w::CONSUMED, w::CHECK, w::END));
    // The hook's reads (P61 1.26, draft A): BridgeTransfer, BridgeLine, the
    // line's lock, and the holder's Balance or the Asset.
    assert_eq!((n(&p["settle"]), n(&p["hook"])), (3 * read, 4 * read));
    assert_eq!(n(&p["appendNewState"]), w::APPEND_STATE_BYTES);
    for (t, want) in p["prepay"].as_object().unwrap() {
        assert_eq!(w::prepay_at(t.parse().unwrap()), n(want), "{t} tries");
    }
    let r = Rules::bridge_preview([1; 32], EthStart { number: 7, hash: [9; 32], timestamp: 11 });
    let b = &v["bridgePrices"];
    for (op, c) in [("lock", code::BRIDGE_LOCK), ("burn", code::BRIDGE_BURN), ("refund", code::BRIDGE_REFUND)] {
        assert_eq!(w::admission(c, &r), Some(n(&b[op]["opWork"])), "{op}");
        assert_eq!(w::state_bytes(c), n(&b[op]["newState"]), "{op}");
        assert_eq!(w::least_max_work(c, &r), Some(n(&b[op]["leastMaxWork"])), "{op}");
    }
    let ev = &b["events"];
    assert_eq!(
        [n(&ev["Burned"]), n(&ev["Deposited"]), n(&ev["DepositRefunded"]), n(&ev["LimitSet"])],
        [w::BURNED, w::DEPOSITED, w::DEPOSIT_REFUNDED, w::LIMIT_SET]
    );
    assert_eq!((n(&b["hook"]["EXECUTED"]), n(&b["hook"]["EXPIRED"])), (w::HOOK, w::HOOK));
    assert_eq!(n(&b["prepay"]), w::prepay(&r));
    let fits = |t: u8| w::fits_max_tx_work(&Rules { outbox_end_tries: t, max_tx_work: 6_000_000, ..r.clone() });
    let max = (0..=16u8).take_while(|t| fits(*t)).last();
    assert_eq!(max, Some(n(&b["maxTries"]) as u8));
    // At the worst signer set a wallet with a policy can carry (1.25), and
    // with one secp256k1 signature.
    for (op, c) in [("lock", code::BRIDGE_LOCK), ("burn", code::BRIDGE_BURN)] {
        assert_eq!(w::worst_least_max_work(c, &r), Some(n(&b[op]["leastMaxWorkWorst"])), "{op}");
    }
    let plain = |t: u8| {
        let x = Rules { outbox_end_tries: t, max_tx_work: 6_000_000, ..r.clone() };
        [code::BRIDGE_LOCK, code::BRIDGE_BURN].iter().all(|&c| w::least_max_work(c, &x).is_some_and(|m| m <= 6_000_000))
    };
    let max_plain = (0..=16u8).take_while(|t| plain(*t)).last();
    assert_eq!(max_plain, Some(n(&b["maxTriesPlainKey"]) as u8));
    let sz = &b["sizes"];
    assert_eq!(
        [
            n(&sz["BridgeLine"]),
            n(&sz["BridgeTransfer"]),
            n(&sz["BridgeContract"]),
            n(&sz["BridgeState"]),
            n(&sz["BridgeSkip"])
        ],
        [
            bridge::size::BRIDGE_LINE_ONE,
            bridge::size::BRIDGE_TRANSFER,
            bridge::size::BRIDGE_CONTRACT,
            bridge::size::BRIDGE_STATE,
            bridge::size::BRIDGE_SKIP
        ]
    );
}

/// `rv15Work`: 1.24's Work table (P61 1.24, 1.31), as work::bridge prices
/// it at rule version 18's prices: an item, an event, a head's commit and
/// its completion, by line and at their most, the handlers' ceilings, a
/// listing's line, the opening, and the two items the section names.
#[test]
fn the_work_table() {
    let v = vectors();
    let x = &v["rv15Work"];
    let r = Rules::bridge_preview([1; 32], EthStart { number: 7, hash: [9; 32], timestamp: 11 });
    let p = r.prices();
    let (read, write) = (p.read(), p.commit());
    assert_eq!((n(&x["item"]), n(&x["event"])), (w::ITEM, w::EVENT));
    let completion = |e: u64, d: u64| w::completion(read, write, e, d);
    assert_eq!(n(&x["completion"]), completion(0, 0));
    assert_eq!(n(&x["completionLine"]), completion(1, 0) - completion(0, 0));
    assert_eq!(n(&x["completionLineDrain"]), completion(1, 1) - completion(1, 0));
    let commit = |e: u64, s: u64| w::commit(read, write, e, s);
    assert_eq!((n(&x["commitAdded"]), n(&x["commitAddedNoLine"])), (commit(0, 0), commit(0, 0)));
    assert_eq!(n(&x["commitLine"]), commit(1, 0) - commit(0, 0));
    assert_eq!(n(&x["commitLineEnd"]), commit(1, 1) - commit(1, 0));
    for (role, h) in x["handler"].as_object().unwrap() {
        assert_eq!(w::event(role.parse().unwrap(), true) - w::EVENT, n(h), "role {role}");
    }
    assert_eq!(n(&x["listingLine"]), w::LISTING_READS * read);
    assert_eq!(n(&x["opening"]), w::OPENING_WRITES * write);
    assert_eq!(n(&x["sevenDeposits"]), w::ITEM + 7 * w::event(EthLineRole::ASSET_ESCROW, true));
    assert_eq!(n(&x["tenConsumptions"]), w::ITEM + 10 * w::event(EthLineRole::CONSUMPTION_REGISTER, true));
    assert_eq!(n(&x["commitAddedMost"]), w::commit_most(read, write));
    assert_eq!(n(&x["completionMost"]), w::completion_most(read, write));
    assert_eq!(n(&x["commitAndCompletionMost"]), w::commit_most(read, write) + w::completion_most(read, write));
}

/// `rv15RuleSets`: every rule of rule version 18's keys refused in its
/// words, from a rule set that holds them all: `Rules::bridge_family_faults_test_only`
/// for the rule set's rules and `schedule::line_faults` for 3.4's between
/// entries, whose words this crate ends with " (3.4)".
#[test]
fn every_rule_set_rule_in_its_words() {
    use chain_tx::eth_lines::EthLineParam;
    use chain_tx::schedule::line_faults;
    let v = vectors();
    let cases = v["rv15RuleSets"].as_array().unwrap();
    let want = |name: &str| -> Vec<String> {
        let c = cases.iter().find(|c| s(&c["case"]) == name).unwrap_or_else(|| panic!("{name}"));
        c["refused"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect()
    };
    let start = EthStart { number: 25_000_000, hash: [0x5a; 32], timestamp: 1_795_999_000 };
    let good = EthLineParam {
        account: account(2),
        code_hash: chain_tx::hash::keccak256(b"gateway code"),
        role: EthLineRole::W6529_GATEWAY,
        rank: 1,
        share: 4,
        last_block: 0,
    };
    let mut base = Rules::bridge_preview([1; 32], start);
    base.eth_line_params[1] = good;
    base.tdh_attest_items_max = 2;
    base.eth_attest_items_max = 2;
    assert_eq!(base.bridge_family_faults_test_only(), Vec::<String>::new());
    let line = |f: &dyn Fn(&mut EthLineParam)| {
        let mut r = base.clone();
        f(&mut r.eth_line_params[1]);
        r
    };
    let b = || base.clone();
    let rule_sets: Vec<(&str, Rules)> = vec![
        ("a set line of role 1", line(&|p| p.role = 1)),
        ("a set line with rank 0", line(&|p| p.rank = 0)),
        ("a set line with a zero code hash", line(&|p| p.code_hash = [0; 32])),
        ("maxEthLines 31", Rules { max_eth_lines: 31, ..b() }),
        ("ethLineProofMs 599,999", Rules { eth_line_proof_ms: 599_999, ..b() }),
        ("ethLineProofMs 86,400,001", Rules { eth_line_proof_ms: 86_400_001, ..b() }),
        ("ethAttestWindow 2", Rules { eth_attest_window: 2, ..b() }),
        ("tdh and eth items 8 and 7", Rules { tdh_attest_items_max: 8, eth_attest_items_max: 7, ..b() }),
        ("ethAttestItemsMax 0", Rules { eth_attest_items_max: 0, ..b() }),
        ("outboxValueRegister names a line of role 5", Rules { outbox_value_register: 2, ..b() }),
        ("outboxEndTries 7: above rule (2)'s bound; rule (3) holds", Rules { outbox_end_tries: 7, ..b() }),
        (
            "outboxEndTries 8: rule (2), and a lock's least maxWork passes maxTxWork",
            Rules { outbox_end_tries: 8, ..b() },
        ),
        (
            "outboxEndTries 8, maxTxWork 6,313,000: rule (2), and rule (3) refuses the lock's 6,314,840 though the burn's \
             6,311,140 fits",
            Rules { outbox_end_tries: 8, max_tx_work: 6_313_000, ..b() },
        ),
        ("bridgeWindowSec 86,399", Rules { bridge_window_sec: 86_399, ..b() }),
        ("bridgeWindowSec 7,776,001", Rules { bridge_window_sec: 7_776_001, ..b() }),
        ("maxBridgeLines 9", Rules { max_bridge_lines: 9, ..b() }),
        ("maxLineContracts 2", Rules { max_line_contracts: 2, ..b() }),
        ("bridgeMinDivisor 999", Rules { bridge_min_divisor: 999, ..b() }),
    ];
    for (name, r) in &rule_sets {
        assert_eq!(r.bridge_family_faults_test_only(), want(name), "{name}");
    }
    // Between entries (3.4).
    let words = |f: Vec<&str>| -> Vec<String> { f.iter().map(|x| x.trim_end_matches(" (3.4)").to_string()).collect() };
    let old = base.eth_line_params;
    let (mut role, mut unset, mut second) = (old, old, old);
    role[1].role = EthLineRole::ASSET_ESCROW;
    unset[1] = EthLineParam::ZERO;
    second[2] = good;
    let (mut nine, mut ten) = (old, old);
    nine[1].last_block = 9;
    ten[1].last_block = 10;
    let between = [
        ("a line's role changes", old, role),
        ("a line is unset", old, unset),
        ("lastBlock changes twice", nine, ten),
        ("a second line names the same account", old, second),
    ];
    for (name, before, after) in &between {
        assert_eq!(words(line_faults(Some(before), after)), want(name), "{name}");
    }
    assert_eq!(rule_sets.len() + between.len(), cases.len(), "every case read");
}

/// `rv15Topics.types`: the three bodies' EIP-712 types and type hashes
/// (appendix B), each under its operation's primary type.
#[test]
fn the_bodies_eip712_types() {
    let v = vectors();
    let r = chain_tx::schema::registry();
    let types = v["rv15Topics"]["types"].as_object().unwrap();
    assert_eq!(types.len(), 3);
    for (name, t) in types {
        assert_eq!(r.encode_type(name), s(&t["type"]), "{name}");
        assert_eq!(hex(&r.type_hash(name)), s(&t["typeHash"]), "{name}");
        let op = r.op(n(&t["opType"]) as u16).unwrap();
        assert_eq!(op.primary.map(|p| format!("{p}Body")).as_deref(), Some(name.as_str()), "{name}");
    }
}
