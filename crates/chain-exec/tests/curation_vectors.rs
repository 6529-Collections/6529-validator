//! P61 "Curation"'s handler log (`vectors-curation.json` in
//! draft A, its `handlers` group, made by the reference's
//! `vectors_curation.py` from `curation.py`), replayed through chain-exec's
//! handlers on one state, and its `counters` group on another.
//!
//! The vectors carry no start records, so `world` writes them as the
//! generator's `log_vectors` does, and the root it reaches must be the
//! log's `startRoot`. Each step then compares its result code and detail,
//! what it returned, the membership reads it made (by family, in order),
//! its opWork (the base and 3,700 RU a membership read), its new state as
//! the engine charges it (`newStateBytes`: a record it created whole, and
//! a record it rewrote by its growth), the tree's root and its record
//! count. Between steps the generator grants two CURATOR roles through
//! ROLE_GRANT, run here through its handler, and writes three records
//! directly (`directWrites`), written here the same way.

use chain_exec::handlers::curation::{self, Did};
use chain_exec::handlers::{self, groups, Cx};
use chain_exec::meter::Meter;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Curation, CurationEntry, Decision, Entry, Group, GroupDef, Principal, Wave};
use chain_exec::waves::Reader;
use chain_exec::{Block, EntryOrdinal, Fail, Params, Signer};
use chain_state::keys;
use chain_state::records;
use chain_state::{Overlay, State};
use chain_tx::codes::{self, Reject};
use chain_tx::curation::{self as cu, CurationClose, CurationCreate, CurationEntrySet, CurationReplace};
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::ops::Op;
use chain_tx::passkeys::KEY_TYPE_WEBAUTHN;
use chain_tx::rules::{Rules, ROW11_MAX_STATE_RU_PER_BYTE};
use chain_tx::wallet_rules::WALLET_POLICY_READ_MAX;
use chain_tx::wave_ops::{self as wo, decision, entry, group, origin, role, wave, GroupRef, Member};
use serde_json::Value as Json;

/// The generator's clock and height (`vectors_curation.py` NOW, HEIGHT).
const NOW: u64 = 1_797_811_200_000;
const HEIGHT: u64 = 5_000;
/// A raw CIDv1's prefix with a sha2-256 multihash (`CID`).
const CID: [u8; 4] = [0x01, 0x55, 0x12, 0x20];
/// Rule version 7's read price, a membership read's charge.
const READ: u64 = 3_700;
const NETWORK: B32 = [0x52; 32];

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-curation.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn handlers_group() -> Json {
    vectors()["handlers"].clone()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn u(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap()
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap()
}

fn key16(j: &Json) -> [u8; 16] {
    bytes(j).try_into().expect("16 bytes")
}

fn int<T: TryFrom<u64>>(j: &Json) -> T {
    T::try_from(u(j)).unwrap_or_else(|_| panic!("{j}: out of range"))
}

/// The generator's ids: keccak256 of "curation vectors " and a label.
fn id(label: &str) -> B32 {
    keccak256(format!("curation vectors {label}").as_bytes())
}

/// The generator's `_cid`: CID's prefix and the id of "cid " and a label.
fn cid(label: &str) -> Vec<u8> {
    [CID.as_slice(), &id(&format!("cid {label}"))].concat()
}

fn rules() -> Rules {
    Rules::curation_over_row_7(NETWORK)
}

fn group_ref(j: &Json) -> GroupRef {
    GroupRef { group_id: b32(&j["groupId"]), version: int(&j["version"]) }
}

/// The operation a step names, its body from the step's `body`.
fn op_of(name: &str, f: &Json) -> Op {
    match name {
        "CURATION_CREATE" => Op::CurationCreate(CurationCreate {
            wave_id: b32(&f["waveId"]),
            expected_version: int(&f["expectedVersion"]),
            curators: group_ref(&f["curators"]),
            metadata_cid: bytes(&f["metadataCid"]),
            order_key: key16(&f["orderKey"]),
        }),
        "CURATION_REPLACE" => Op::CurationReplace(CurationReplace {
            curation_id: b32(&f["curationId"]),
            expected_version: int(&f["expectedVersion"]),
            curators: group_ref(&f["curators"]),
            metadata_cid: bytes(&f["metadataCid"]),
            order_key: key16(&f["orderKey"]),
        }),
        "CURATION_CLOSE" => Op::CurationClose(CurationClose {
            curation_id: b32(&f["curationId"]),
            expected_version: int(&f["expectedVersion"]),
        }),
        "CURATION_ENTRY_SET" => Op::CurationEntrySet(CurationEntrySet {
            curation_id: b32(&f["curationId"]),
            expected_curation_version: int(&f["expectedCurationVersion"]),
            item_id: b32(&f["itemId"]),
            act: int(&f["act"]),
            expected_version: int(&f["expectedVersion"]),
            order_key: key16(&f["orderKey"]),
        }),
        other => panic!("an operation {other}"),
    }
}

// ------------------------------------------------------------ the world

/// The generator's `add_principal`: an ACTIVE identity with no wallet.
fn add_principal(st: &mut State, p: &B32) {
    let r = Principal { kind: 1, status: 1, created_height: 1, ..Principal::default() };
    typed::put(st, &keys::principal(p), &r).unwrap();
}

/// The generator's `put_group`: a LIST_ONLY group listing `includes`.
fn put_group(st: &mut State, g: &B32, version: u32, includes: &[B32], controller: B32) {
    let r = Group { version, controller, visibility: group::PUBLIC, active_from: NOW - 1, origin: origin::NATIVE };
    typed::put(st, &keys::group(g), &r).unwrap();
    let mut listed: Vec<B32> = includes.to_vec();
    listed.sort();
    let d = GroupDef {
        def_hash: ZERO32,
        predicate_mode: group::LIST_ONLY,
        clauses: vec![],
        includes: listed.into_iter().map(|value| Member { kind: group::PRINCIPAL, value }).collect(),
        excludes: vec![],
        stored_includes: 0,
        stored_excludes: 0,
        activation_height: HEIGHT,
    };
    typed::put(st, &keys::group_def(g, version), &d).unwrap();
}

/// The generator's `put_wave`: a CHAT wave with no groups and one decision.
fn put_wave(st: &mut State, w: &B32, controller: B32, status: u8, version: u32) {
    let r = Wave {
        version,
        controller,
        wave_type: wave::CHAT,
        status,
        read_group: GroupRef::default(),
        post_group: GroupRef::default(),
        admin_group: GroupRef::default(),
        policy_version: 1,
        policy_hash: id(&format!("policy {}", hex(w))),
        metadata_cid: vec![],
        decisions: 1,
        origin: origin::NATIVE,
    };
    typed::put(st, &keys::wave(w), &r).unwrap();
}

/// The generator's `put_entry`.
fn put_entry(st: &mut State, e: &B32, d: &B32, author: B32, status: u8) {
    let r = Entry {
        decision_id: *d,
        author,
        version: 1,
        origin: origin::NATIVE,
        manifest_hash: id(&format!("manifest {}", hex(e))),
        content_cid: cid(&format!("entry {}", hex(e))),
        status,
        created_ms: NOW - 10,
        ..Entry::default()
    };
    typed::put(st, &keys::entry(e), &r).unwrap();
}

/// Who and what the log names.
struct Names {
    m: B32,
    a: B32,
    o: B32,
    g: B32,
    w1: B32,
    d1: B32,
    winner: B32,
}

/// The generator's `log_vectors` up to its first step: five identities,
/// the curators' group listing A, three waves (the third CLOSED), a
/// decision in each of the first two, and entries of w1's decision in
/// each status, with one of w2's.
fn world() -> (State, Names) {
    let mut st = State::new();
    let [m, a, b, b2, o] = ["M", "A", "B", "B2", "O"].map(|x| id(&format!("principal {x}")));
    for p in [m, a, b, b2, o] {
        add_principal(&mut st, &p);
    }
    let g = id("curators");
    put_group(&mut st, &g, 1, &[a], m);
    let (w1, w2, w3) = (id("wave 1"), id("wave 2"), id("wave 3 closed"));
    put_wave(&mut st, &w1, m, wave::OPEN, 1);
    put_wave(&mut st, &w2, o, wave::OPEN, 1);
    put_wave(&mut st, &w3, m, wave::CLOSED, 2);
    let (d1, d2) = (id("decision 1"), id("decision 2"));
    for (d, w) in [(d1, w1), (d2, w2)] {
        let r = Decision { wave_id: w, status: decision::PUBLISHED, ..Decision::default() };
        typed::put(&mut st, &keys::decision(&d), &r).unwrap();
    }
    for (label, status) in [
        ("active", entry::ACTIVE),
        ("winner", entry::WINNER),
        ("withdrawn", entry::WITHDRAWN),
        ("disqualified", entry::DISQUALIFIED),
        // Rule version 17's EDITED (P61 "Submission edits: rule version
        // 17").
        ("edited", entry::EDITED),
        ("active 2", entry::ACTIVE),
        ("active 3", entry::ACTIVE),
    ] {
        put_entry(&mut st, &id(&format!("entry {label}")), &d1, a, status);
    }
    put_entry(&mut st, &id("entry of wave 2"), &d2, o, entry::ACTIVE);
    (st, Names { m, a, o, g, w1, d1, winner: id("entry winner") })
}

// ------------------------------------------------------------- one step

/// What one step did, as the log records it.
struct Ran {
    code: [u64; 2],
    did: Option<Did>,
    reads: Vec<String>,
    charged: u64,
    new_state_bytes: u64,
}

/// One transaction's context: principal `who` at time `now`.
fn with_cx<T>(lists: &HeldLists, who: B32, now: u64, tx_id: B32, f: impl FnOnce(&Cx<'_>) -> T) -> T {
    let params = Params::new(rules());
    let header = TxHeader { principal: who, ..TxHeader::default() };
    let signer = Signer::Wallet { address: [0xa9; 20] };
    let block = Block { height: HEIGHT, time_ms: now };
    let meter = Meter::unlimited();
    let ordinal = EntryOrdinal::new();
    let cx = Cx {
        header: &header,
        tx_id: &tx_id,
        signer: &signer,
        block: &block,
        params: &params,
        tdh: lists,
        rosters: &chain_exec::consensus::NoRosters,
        meter: &meter,
        fee: None,
        entry_ordinal: &ordinal,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    f(&cx)
}

fn code_of<T>(r: &Result<T, Fail>) -> [u64; 2] {
    match r {
        Ok(_) => [0, 0],
        Err(Fail::Rule(r)) => [u64::from(r.code), u64::from(r.detail)],
        Err(Fail::Stop(e)) => panic!("the block stopped: {e:?}"),
    }
}

/// One handler run on `st`: a success's writes stay, a failure leaves `st`.
fn run(st: &mut State, lists: &HeldLists, who: B32, now: u64, tx_id: B32, op: &Op) -> Ran {
    with_cx(lists, who, now, tx_id, |cx| {
        let mut o = Overlay::new(&*st);
        let mut r = Reader::new(cx);
        let res = match op {
            Op::CurationCreate(b) => curation::create_by(&mut r, &mut o, &tx_id, b).map(|()| None),
            Op::CurationReplace(b) => curation::replace_by(&mut r, &mut o, b).map(|()| None),
            Op::CurationClose(b) => curation::close_by(&mut r, &mut o, b).map(|()| None),
            Op::CurationEntrySet(b) => curation::entry_set_by(&mut r, &mut o, b).map(Some),
            other => panic!("not curation's: 0x{:04X}", other.code()),
        };
        let reads: Vec<String> = r.reads.iter().map(Vec::as_slice).map(family_name).collect();
        assert_eq!(cx.meter.op_work(), READ * reads.len() as u64, "each membership read charged once");
        let code = code_of(&res);
        let diff = o.into_diff();
        let new_state_bytes = if code == [0, 0] {
            // As the engine charges it (5.4): a new record whole, and a
            // rewritten one's growth against the state before it.
            let grew = chain_exec::work::new_state_bytes(&*st, &diff).unwrap();
            st.apply(&diff).unwrap();
            grew
        } else {
            0
        };
        Ran { code, did: res.unwrap_or(None), reads, charged: cx.meter.op_work(), new_state_bytes }
    })
}

/// ROLE_GRANT through its handler, by `who`.
fn grant(st: &mut State, lists: &HeldLists, who: B32, g: &wo::RoleGrant) {
    with_cx(lists, who, NOW, id("a grant"), |cx| {
        let mut o = Overlay::new(&*st);
        assert_eq!(groups::role_grant(&mut o, cx, g), Ok(()));
        let diff = o.into_diff();
        st.apply(&diff).unwrap();
    });
}

/// The step a direct write follows, from its line ("after step N: ...").
fn after_step(line: &str) -> usize {
    line.strip_prefix("after step ").and_then(|r| r.split(':').next()).and_then(|n| n.parse().ok()).unwrap()
}

/// The time a step ran at: the generator runs two of B2's at its grant's
/// end, `expiresAt` NOW + 1,000, and just before it.
fn now_of(label: &str) -> u64 {
    match label {
        "set: B2, whose grant has ended" => NOW + 1_000,
        "add by B2 before its grant ends" => NOW + 999,
        _ => NOW,
    }
}

/// A key's family, by the name the vectors use.
fn family_name(key: &[u8]) -> String {
    records::family(keys::family_of(key).unwrap()).unwrap().name.to_string()
}

fn root(st: &State) -> String {
    hex(&st.roots().0)
}

/// One logged step `e`, operation `op` as transaction `tx_id` at `now`,
/// replayed on `st` and held to the log: its code and detail, its
/// membership reads, its opWork, its new state, what it returned, the
/// root after it and the record count. Its code and detail.
fn replay(st: &mut State, lists: &HeldLists, e: &Json, op: &Op, now: u64, tx_id: B32) -> [u64; 2] {
    let (i, label) = (u(&e["step"]), s(&e["label"]));
    let ran = run(st, lists, b32(&e["principal"]), now, tx_id, op);
    assert_eq!(ran.code, [u(&e["code"]), u(&e["detail"])], "{i} {label}");
    let want_reads: Vec<&str> = e["membershipReads"].as_array().unwrap().iter().map(s).collect();
    assert_eq!(ran.reads, want_reads, "{i} {label}: the membership reads");
    let base = chain_tx::work::base_op_work_at(op.code(), rules().prices()).unwrap();
    assert_eq!(base + ran.charged, u(&e["opWork"]), "{i} {label}: opWork");
    assert_eq!(ran.new_state_bytes, u(&e["newStateBytes"]), "{i} {label}: newStateBytes");
    let returned = match (op, ran.did) {
        (_, Some(Did::Added)) => Some("added".to_string()),
        (_, Some(Did::Moved)) => Some("moved".to_string()),
        (_, Some(Did::Removed)) => Some("removed".to_string()),
        (Op::CurationCreate(_), None) if ran.code == [0, 0] => Some(hex(&cu::curation_id(&tx_id))),
        _ => None,
    };
    assert_eq!(returned.as_deref(), e["returned"].as_str(), "{i} {label}: returned");
    assert_eq!(root(st), s(&e["appStateRoot"]), "{i} {label}: the root");
    assert_eq!(st.len().0, u(&e["records"]), "{i} {label}: the records");
    ran.code
}

#[test]
fn the_handler_log() {
    let v = handlers_group();
    let (mut st, n) = world();
    let lists = HeldLists::new();
    for (name, p) in [("M", n.m), ("A", n.a), ("O", n.o)] {
        assert_eq!(b32(&v["principals"][name]), p, "{name}");
    }
    assert_eq!(root(&st), s(&v["startRoot"]), "the start");
    assert_eq!(st.len().0, 20);
    let grants = v["grants"].as_array().unwrap();
    let writes: Vec<&str> = v["directWrites"].as_array().unwrap().iter().map(s).collect();
    assert_eq!(writes.len(), 3);
    let log = v["log"].as_array().unwrap();
    assert_eq!(log.len(), 50);
    let mut creates = 0;
    let mut seen = std::collections::BTreeSet::new();
    for (i, e) in log.iter().enumerate() {
        let label = s(&e["label"]);
        assert_eq!(u(&e["step"]), i as u64);
        let op = op_of(s(&e["op"]), &e["body"]);
        // The generator gives CURATION_CREATE the ID of "tx c0" when it
        // fails, and of "tx c1" and "tx c2" for the two it makes.
        let tx_id = match (&op, u(&e["code"])) {
            (Op::CurationCreate(_), 0) => {
                creates += 1;
                id(&format!("tx c{creates}"))
            }
            _ => id("tx c0"),
        };
        seen.insert(replay(&mut st, &lists, e, &op, now_of(label), tx_id));
        // What the generator does after this step.
        for g in grants.iter().filter(|g| u(&g["afterStep"]) == i as u64) {
            let r = &g["roleGrant"];
            let rg = wo::RoleGrant {
                scope_id: b32(&r["scopeId"]),
                role: int(&r["role"]),
                member: b32(&r["member"]),
                expires_at: u(&r["expiresAt"]),
                expected_version: int(&r["expectedVersion"]),
            };
            assert_eq!(rg.role, role::CURATOR);
            grant(&mut st, &lists, b32(&g["by"]), &rg);
            assert_eq!(root(&st), s(&g["appStateRoot"]), "the grant after {i}");
        }
        if label == "add by B2 before its grant ends" {
            the_order_at(&st, &v["order"]);
        }
        match writes.iter().position(|w| after_step(w) == i) {
            Some(0) => put_entry(&mut st, &n.winner, &n.d1, n.a, entry::DISQUALIFIED),
            Some(1) => put_group(&mut st, &n.g, 2, &[n.o], n.m),
            Some(2) => put_wave(&mut st, &n.w1, n.m, wave::CLOSED, 2),
            _ => {}
        }
    }
    // Every refusal the section names occurs in the log.
    for c in [
        codes::NOT_FOUND,
        codes::WAVE_CLOSED,
        codes::NOT_AUTHORIZED_FOR_OBJECT,
        codes::STALE_VERSION,
        codes::GROUP_NOT_FOUND,
        codes::NO_CHANGE,
        codes::SUBJECT_NOT_IN_WAVE,
        codes::ENTRY_NOT_ACTIVE,
        codes::CURATION_CLOSED,
    ] {
        assert!(seen.iter().any(|x| x[0] == u64::from(c)), "0x{c:04X}");
    }
}

/// `counters` (the draft rules): the
/// three counters at their bound, on a tree of their own. M controls wave
/// 1 and is the one member of its curators' group; both items are ACTIVE
/// entries of decision 1 of wave 1; the Curation, at version 2^32 - 1
/// holding entryCount 2^32 - 1, and the held item's CurationEntry, at
/// version 2^32 - 1, are direct writes. The close and the replacement fail
/// 0x1008, field 2; the add 0x1008, detail 0; the held item's move 0x1008,
/// field 5. The held item's removal passes, and the add then fills the
/// count again, so the Curation ends at version and entryCount 2^32 - 1.
#[test]
fn the_counters_group() {
    let spec = vectors();
    let v = &spec["counters"];
    let m = id("principal M");
    let (g, w, d) = (id("curators"), id("wave 1"), id("decision 1"));
    let (held, added) = (id("entry held"), id("entry added"));
    let c = cu::curation_id(&id("tx k1"));
    let named = [&v["principal"], &v["wave"], &v["curation"], &v["items"]["held"], &v["items"]["added"]];
    assert_eq!(named.map(b32), [m, w, c, held, added]);
    let mut st = State::new();
    add_principal(&mut st, &m);
    put_group(&mut st, &g, 1, &[m], m);
    put_wave(&mut st, &w, m, wave::OPEN, 1);
    let r = Decision { wave_id: w, status: decision::PUBLISHED, ..Decision::default() };
    typed::put(&mut st, &keys::decision(&d), &r).unwrap();
    for e in [held, added] {
        put_entry(&mut st, &e, &d, m, entry::ACTIVE);
    }
    let r = &v["curationRecord"];
    let full = Curation {
        wave_id: b32(&r["waveId"]),
        version: int(&r["version"]),
        curators: group_ref(&r["curators"]),
        metadata_cid: bytes(&r["metadataCid"]),
        order_key: key16(&r["orderKey"]),
        status: int(&r["status"]),
        entry_count: int(&r["entryCount"]),
        origin: int(&r["origin"]),
    };
    assert_eq!((full.wave_id, full.curators.group_id, full.version, full.entry_count), (w, g, u32::MAX, u32::MAX));
    typed::put(&mut st, &keys::curation(&c), &full).unwrap();
    let r = &v["heldRecord"];
    let item = CurationEntry { order_key: key16(&r["orderKey"]), version: int(&r["version"]) };
    assert_eq!(item.version, u32::MAX);
    typed::put(&mut st, &keys::curation_entry(&c, &held), &item).unwrap();
    assert_eq!(root(&st), s(&v["startRoot"]), "the start");
    let lists = HeldLists::new();
    let mut got = Vec::new();
    for (i, e) in v["log"].as_array().unwrap().iter().enumerate() {
        assert_eq!(u(&e["step"]), i as u64);
        let op = op_of(s(&e["op"]), &e["body"]);
        got.push(replay(&mut st, &lists, e, &op, NOW, ZERO32));
    }
    let overflow = u64::from(codes::ARITHMETIC);
    assert_eq!(got, [[overflow, 2 << 16], [overflow, 2 << 16], [overflow, 0], [overflow, 5 << 16], [0, 0], [0, 0]]);
    let after: Curation = typed::get(&st, &keys::curation(&c)).unwrap();
    assert_eq!((after.version, after.entry_count), (u32::MAX, u32::MAX));
}

/// The order the generator took after B2's add: c1's items by `orderKey`,
/// then by `itemId`. No consensus rule reads it; `sort_items` is the
/// order apps show.
fn the_order_at(st: &State, o: &Json) {
    let c1 = b32(&o["curationId"]);
    let items: Vec<B32> = o["items"].as_array().unwrap().iter().map(b32).collect();
    let keys16: Vec<[u8; 16]> = o["keys"].as_array().unwrap().iter().map(key16).collect();
    let c: Curation = typed::get(st, &keys::curation(&c1)).unwrap();
    assert_eq!(c.entry_count as usize, items.len());
    for (item, k) in items.iter().zip(&keys16) {
        let r: CurationEntry = typed::get(st, &keys::curation_entry(&c1, item)).unwrap();
        assert_eq!(&r.order_key, k);
    }
    let mut got: Vec<([u8; 16], B32)> = keys16.iter().copied().zip(items.iter().copied()).rev().collect();
    cu::sort_items(&mut got);
    assert_eq!(got.into_iter().map(|(_, i)| i).collect::<Vec<_>>(), items);
}

/// The four run only through `handlers::run`'s arms, and step 9 holds
/// them behind the waves import as it holds 1.15's operations (0x2507).
#[test]
fn the_handlers_and_the_waves_gate() {
    let r = rules();
    let running = Err(Fail::Rule(Reject::new(codes::WAVES_IMPORT_RUNNING)));
    let four = [
        Op::CurationCreate(CurationCreate::default()),
        Op::CurationReplace(CurationReplace::default()),
        Op::CurationClose(CurationClose::default()),
        Op::CurationEntrySet(CurationEntrySet::default()),
    ];
    for op in &four {
        assert!(handlers::supports(op), "0x{:04X}", op.code());
        assert!(chain_exec::waves::gated(&r, op), "0x{:04X}", op.code());
        assert_eq!(chain_exec::waves::gate(&State::new(), &r, op), running, "0x{:04X}", op.code());
        // A rule set with no waves holds nothing.
        assert!(!chain_exec::waves::gated(&Rules::row6_preview(NETWORK), op));
    }
}

/// A version at 2^32 - 1 fails 0x1008 naming the field that carried it;
/// an add to a curation holding 2^32 - 1 items fails 0x1008, 0. Each comes
/// after its operation's other checks (P61 "Curation",
/// the draft rules), so on the same
/// full curation a replacement that changes nothing fails 0x100C, an add of a
/// WITHDRAWN entry 0x2609 naming field 3, an add that names a version
/// 0x1001 naming field 5, and a move to the item's own place 0x100C, none
/// of them 0x1008. No curation reaches either bound.
#[test]
fn the_counters_at_their_bounds() {
    let (mut st, n) = world();
    let lists = HeldLists::new();
    let c = id("a full curation");
    let full = Curation {
        wave_id: n.w1,
        version: u32::MAX,
        curators: GroupRef { group_id: n.g, version: 0 },
        metadata_cid: cid("full"),
        order_key: [1; 16],
        status: cu::status::OPEN,
        entry_count: u32::MAX,
        origin: origin::NATIVE,
    };
    typed::put(&mut st, &keys::curation(&c), &full).unwrap();
    let overflow = u64::from(codes::ARITHMETIC);
    let no_change = [u64::from(codes::NO_CHANGE), 0];
    let close = Op::CurationClose(CurationClose { curation_id: c, expected_version: u32::MAX });
    assert_eq!(run(&mut st, &lists, n.m, NOW, ZERO32, &close).code, [overflow, 2 << 16]);
    let replace = |order_key: [u8; 16]| {
        Op::CurationReplace(CurationReplace {
            curation_id: c,
            expected_version: u32::MAX,
            curators: full.curators,
            metadata_cid: full.metadata_cid.clone(),
            order_key,
        })
    };
    assert_eq!(run(&mut st, &lists, n.m, NOW, ZERO32, &replace([2; 16])).code, [overflow, 2 << 16]);
    let same = run(&mut st, &lists, n.m, NOW, ZERO32, &replace(full.order_key));
    assert_eq!(same.code, no_change, "a replacement that changes nothing");
    let add = |item: B32, expected_version: u32, order_key: [u8; 16]| {
        Op::CurationEntrySet(CurationEntrySet {
            curation_id: c,
            expected_curation_version: u32::MAX,
            item_id: item,
            act: cu::act::SET,
            expected_version,
            order_key,
        })
    };
    let active = id("entry active");
    let added = run(&mut st, &lists, n.a, NOW, ZERO32, &add(active, 0, [3; 16]));
    assert_eq!(added.code, [overflow, 0]);
    let withdrawn = run(&mut st, &lists, n.a, NOW, ZERO32, &add(id("entry withdrawn"), 0, [3; 16]));
    assert_eq!(withdrawn.code, [u64::from(codes::ENTRY_NOT_ACTIVE), 3 << 16], "an add of a WITHDRAWN entry");
    let named = run(&mut st, &lists, n.a, NOW, ZERO32, &add(id("entry active 2"), 1, [3; 16]));
    assert_eq!(named.code, [u64::from(codes::STALE_VERSION), 5 << 16], "an add that names a version");
    let held = CurationEntry { order_key: [3; 16], version: u32::MAX };
    typed::put(&mut st, &keys::curation_entry(&c, &active), &held).unwrap();
    let moved = run(&mut st, &lists, n.a, NOW, ZERO32, &add(active, u32::MAX, [4; 16]));
    assert_eq!(moved.code, [overflow, 5 << 16]);
    let in_place = run(&mut st, &lists, n.a, NOW, ZERO32, &add(active, u32::MAX, [3; 16]));
    assert_eq!(in_place.code, no_change, "a move to the item's own place");
}

/// The most new state each writes (5.4), as the engine charges it: a
/// CURATION_CREATE's Curation whole, 236 bytes with a 36-byte CID and 237
/// with a 37-byte one; a replacement's growth, 1 byte when its CID is one
/// byte longer than the one it replaces, and none when it is shorter; an
/// add's CurationEntry, 154 bytes; a move, a removal and a close none.
/// The vectors' `price.newStateBytes` give the same six figures.
#[test]
fn the_most_new_state_each_writes() {
    let spec = vectors();
    let want = &spec["price"]["newStateBytes"];
    assert_eq!(
        *want,
        serde_json::json!({
            "CURATION_CREATE with a 36-byte CID": 236,
            "CURATION_CREATE with a 37-byte CID": 237,
            "CURATION_REPLACE, a 37-byte CID for a 36-byte one": 1,
            "CURATION_REPLACE, a 36-byte CID for a 37-byte one": 0,
            "CURATION_ENTRY_SET's add": 154,
            "CURATION_CLOSE": 0,
        })
    );
    let (mut st, n) = world();
    let lists = HeldLists::new();
    let short = cid("short");
    // A two-byte codec varint (129) makes the CID 37 bytes.
    let long = [&[0x01, 0x81, 0x01, 0x12, 0x20][..], &id("long cid")].concat();
    assert!(chain_tx::ids::is_cid(&short) && chain_tx::ids::is_cid(&long));
    assert_eq!((short.len(), long.len()), (36, 37));
    let curators = GroupRef { group_id: n.g, version: 0 };
    let create = |metadata_cid: &[u8]| {
        Op::CurationCreate(CurationCreate {
            wave_id: n.w1,
            expected_version: 1,
            curators,
            metadata_cid: metadata_cid.to_vec(),
            order_key: [0x80; 16],
        })
    };
    let (t1, t2) = (id("tx short"), id("tx long"));
    let (c1, c2) = (cu::curation_id(&t1), cu::curation_id(&t2));
    for (tx, metadata_cid) in [(t1, &short), (t2, &long)] {
        let made = run(&mut st, &lists, n.m, NOW, tx, &create(metadata_cid));
        let label = format!("CURATION_CREATE with a {}-byte CID", metadata_cid.len());
        assert_eq!((made.code, made.new_state_bytes), ([0, 0], u(&want[&label])), "{label}");
    }
    let replace = |c: B32, metadata_cid: &[u8]| {
        Op::CurationReplace(CurationReplace {
            curation_id: c,
            expected_version: 1,
            curators,
            metadata_cid: metadata_cid.to_vec(),
            order_key: [0x80; 16],
        })
    };
    let grown = run(&mut st, &lists, n.m, NOW, ZERO32, &replace(c1, &long));
    let label = "CURATION_REPLACE, a 37-byte CID for a 36-byte one";
    assert_eq!((grown.code, grown.new_state_bytes), ([0, 0], u(&want[label])), "{label}");
    let shrunk = run(&mut st, &lists, n.m, NOW, ZERO32, &replace(c2, &short));
    let label = "CURATION_REPLACE, a 36-byte CID for a 37-byte one";
    assert_eq!((shrunk.code, shrunk.new_state_bytes), ([0, 0], u(&want[label])), "{label}: nothing given back");
    let set = |act: u8, expected_version: u32, order_key: [u8; 16]| {
        Op::CurationEntrySet(CurationEntrySet {
            curation_id: c1,
            expected_curation_version: 2,
            item_id: id("entry active"),
            act,
            expected_version,
            order_key,
        })
    };
    for (what, op, bytes) in [
        ("an add", set(cu::act::SET, 0, [0x40; 16]), u(&want["CURATION_ENTRY_SET's add"])),
        ("a move", set(cu::act::SET, 1, [0x20; 16]), 0),
        ("a removal", set(cu::act::REMOVE, 2, cu::ZERO_KEY), 0),
    ] {
        let ran = run(&mut st, &lists, n.a, NOW, ZERO32, &op);
        assert_eq!((ran.code, ran.new_state_bytes), ([0, 0], bytes), "{what}");
    }
    let close = Op::CurationClose(CurationClose { curation_id: c1, expected_version: 2 });
    let closed = run(&mut st, &lists, n.m, NOW, ZERO32, &close);
    assert_eq!((closed.code, closed.new_state_bytes), ([0, 0], u(&want["CURATION_CLOSE"])));
}

/// The first chain's rule set at the requested row, as a schedule's entries
/// raise it (`versions::FIRST_CHAIN`, each row's definition and entry).
/// Curation must open in the schedule itself.
fn row_with_curation(last: u32) -> Rules {
    let mut r = Rules::v1(NETWORK);
    for at in 1..=last {
        r.version = at;
        if let Some(d) = chain_tx::versions::definition(at) {
            r.define(d);
        }
        if let Some(p) = chain_tx::versions::entry_params(at) {
            assert!(r.apply_params(&p).is_ok(), "rule version {at}'s entry applies");
        }
    }
    assert!(r.curation(), "the table opens curation");
    r
}

/// 3.2 [11]'s work fit for the four (P61 "Curation", "Work fit",
/// the draft rules lines 32331-32338, and step 9's
/// least maxWork, lines 32324-32329). Each is
/// fixed-shape: its bound at its signers' most is its admission opWork and
/// its handler's most new state at stateRuPerByte (237, 1, 0 and 154 bytes,
/// the vectors' `price.newStateBytes`, the draft rules lines 32320-32321 at
/// the reference), with what step 9 adds for an identity with a policy
/// whose passkey wallet, with its own, signs with 16 entries (entry 0 and
/// fifteen passkey co-signers: their sigWork, the co-signers' reads, the
/// envelope's 236 bytes, and the identity's AccountPolicy and the wallet's
/// own at their most), and a fee mode 1 sponsor's part. Over the first
/// chain's last row with curation opened, at its stateRuPerByte, 50, and at
/// 51, rule version 11's cap, where the envelope's part is 2,379,540 and
/// the sponsor's 19,056. The largest bound is CURATION_ENTRY_SET's add,
/// 2,718,650 RU at 51; each fits maxTxWork and rule version 11's floor.
#[test]
fn the_four_fit_max_tx_work() {
    assert_eq!(chain_tx::versions::FIRST_CHAIN.len(), 19);
    assert!(!chain_tx::versions::dormant(19));
    for version in [18, 19] {
        let r = row_with_curation(version);
        assert_eq!(r.runs(chain_tx::ops::code::CURATION_POST_SET, 1), version == 19);
        assert!(!r.runs(chain_tx::ops::code::CURATION_POST_SET, 2));
        check_curation_work(version, r);
    }
    let r = Rules::rule19_devnet([7; 32]);
    assert!(r.private_full_19());
    assert!(r.runs(chain_tx::ops::code::CURATION_POST_SET, 1));
    check_curation_work(19, r);
}

fn check_curation_work(version: u32, mut r: Rules) {
    let spec = vectors();
    let state = spec["price"]["newStateBytes"].as_object().unwrap();
    let most = |name: &str| state.iter().filter(|(k, _)| k.starts_with(name)).map(|(_, v)| u(v)).max().unwrap();
    let four = [
        (Op::CurationCreate(CurationCreate::default()), most("CURATION_CREATE")),
        (Op::CurationReplace(CurationReplace::default()), most("CURATION_REPLACE")),
        (Op::CurationClose(CurationClose::default()), most("CURATION_CLOSE")),
        (Op::CurationEntrySet(CurationEntrySet::default()), most("CURATION_ENTRY_SET")),
    ];
    assert_eq!(four.iter().map(|(_, b)| *b).collect::<Vec<_>>(), [237, 1, 0, 154], "the most new state");
    // Recheck the four bounds whenever the schedule advances.
    assert_eq!((r.version, r.max_cosigners, r.state_ru_per_byte, r.max_tx_work), (version, 15, 50, 6_150_000));
    let admission: Vec<u64> = four.iter().map(|(op, _)| chain_tx::work::admission_op_work(op, &r).unwrap()).collect();
    assert_eq!(admission, [304_400, 308_100, 299_400, 312_200], "admission opWork");
    let passkey = |role| SigEntry { role, key_type: KEY_TYPE_WEBAUTHN, sig: vec![0; 64], proof: vec![] };
    let sigs: Vec<SigEntry> =
        std::iter::once(passkey(0)).chain((0..r.max_cosigners).map(|_| passkey(ROLE_COSIGNER))).collect();
    assert_eq!(sigs.len(), 16);
    let rows = [
        (50, 2_379_304, 18_900, [2_714_454, 2_706_354, 2_697_604, 2_718_104]),
        (ROW11_MAX_STATE_RU_PER_BYTE, 2_379_540, 19_056, [2_715_083, 2_706_747, 2_697_996, 2_718_650]),
    ];
    for (s, envelope, sponsor, totals) in rows {
        r.state_ru_per_byte = s;
        assert_eq!(chain_exec::fees::sponsor::bound(1, &r), sponsor, "the sponsor's part at {s}");
        let mut got = Vec::new();
        for ((op, bytes), admission) in four.iter().zip(&admission) {
            let c = op.code();
            let step9 = chain_tx::work::admission_bound(op, &sigs, &r, true).unwrap() + WALLET_POLICY_READ_MAX;
            assert_eq!(step9 - admission, envelope, "0x{c:04X}: the envelope's part at {s}");
            let total = step9 + sponsor + bytes * u64::from(s);
            assert!(total <= r.max_tx_work && total <= r.row11_min_max_tx_work(), "0x{c:04X}: {total} at {s}");
            got.push(total);
        }
        assert_eq!(got, totals, "at {s}");
        assert_eq!(got.iter().max(), got.last(), "CURATION_ENTRY_SET's the largest at {s}");
    }
}
