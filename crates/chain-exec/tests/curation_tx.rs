//! Curation (P61 "Curation", proposed) from signed bytes to state: steps 1
//! to 8 (`tx::admit_at`), then step 9 and the handler through
//! `handlers::run` (`tx::execute`), under rule version 7's rule set with
//! curation opened over it (`Rules::curation_over_row_7`). The wave's
//! controller makes a curation, a curator, a member of its curators'
//! group, adds an entry, moves it and removes it, and the controller
//! replaces and closes the curation. The Curation is at the id of its
//! CURATION_CREATE's own transaction, and each operation's opWork, as the
//! meter counts it, is its base and 3,700 RU for each membership read
//! (5.4, the draft rules): none for
//! the controller, the curators' Group and GroupDef for the curator.

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, BoundAt, Curation, CurationEntry, Decision, Entry, Principal, Wave};
use chain_exec::{tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::{keys, records, State};
use chain_tx::codes;
use chain_tx::curation::{self as cu, CurationClose, CurationCreate, CurationEntrySet, CurationReplace};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{keccak256, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::wave_ops::{decision, entry, group, origin, wave, GroupRef, Member};

const NETWORK: B32 = [0x52; 32];
const T0: u64 = 1_800_000_000_000;
/// Rule version 7's read price, a membership read's charge.
const READ: u64 = 3_700;

fn rules() -> Rules {
    Rules::curation_over_row_7(NETWORK)
}

fn id(label: &str) -> B32 {
    keccak256(format!("curation tx {label}").as_bytes())
}

fn wallet(who: &str) -> Wallet {
    Wallet::from_seed(format!("chain-exec curation wallet {who}").as_bytes())
}

/// Who and what the run names: M controls the wave, A is the one member
/// of the curators' group, E is an ACTIVE entry of the wave's decision.
struct World {
    m: B32,
    a: B32,
    g: B32,
    w: B32,
    e: B32,
}

/// An identity with wallet `w` bound to it.
fn bind(s: &mut State, p: &B32, w: &Wallet) {
    let r = Principal { kind: 1, status: 1, anchor: w.address(), wallets: 1, ..Principal::default() };
    typed::put(s, &keys::principal(p), &r).unwrap();
    let b = AddressBinding { principal_id: *p, via: 7, index: 0, ..Default::default() };
    typed::put(s, &keys::address_binding(&w.address()), &b).unwrap();
    typed::put(s, &keys::bound_at(p, 0), &BoundAt { address: w.address() }).unwrap();
}

/// Both imports completed; M and A, each with a bound wallet; the
/// curators' group listing A, M its controller; an OPEN wave of M's at
/// version 1, its PUBLISHED decision and the decision's ACTIVE entry E.
fn genesis() -> (State, World) {
    let mut s = State::new();
    let done = typed::IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let waves = typed::WavesImport { file_hash: [2; 32], count: 4, next: 4, start_ms: 0, done_height: 3 };
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    let n = World { m: id("M"), a: id("A"), g: id("curators"), w: id("wave"), e: id("entry") };
    bind(&mut s, &n.m, &wallet("M"));
    bind(&mut s, &n.a, &wallet("A"));
    let g =
        typed::Group { version: 1, controller: n.m, visibility: group::PUBLIC, active_from: 0, origin: origin::NATIVE };
    typed::put(&mut s, &keys::group(&n.g), &g).unwrap();
    let d = typed::GroupDef {
        def_hash: ZERO32,
        predicate_mode: group::LIST_ONLY,
        clauses: vec![],
        includes: vec![Member { kind: group::PRINCIPAL, value: n.a }],
        excludes: vec![],
        stored_includes: 0,
        stored_excludes: 0,
        activation_height: 1,
    };
    typed::put(&mut s, &keys::group_def(&n.g, 1), &d).unwrap();
    let w = Wave {
        version: 1,
        controller: n.m,
        wave_type: wave::CHAT,
        status: wave::OPEN,
        read_group: GroupRef::default(),
        post_group: GroupRef::default(),
        admin_group: GroupRef::default(),
        policy_version: 1,
        policy_hash: id("policy"),
        metadata_cid: vec![],
        decisions: 1,
        origin: origin::NATIVE,
    };
    typed::put(&mut s, &keys::wave(&n.w), &w).unwrap();
    let decision_id = id("decision");
    let d = Decision { wave_id: n.w, status: decision::PUBLISHED, ..Decision::default() };
    typed::put(&mut s, &keys::decision(&decision_id), &d).unwrap();
    let e = Entry {
        decision_id,
        author: n.a,
        version: 1,
        origin: origin::NATIVE,
        manifest_hash: id("manifest"),
        status: entry::ACTIVE,
        created_ms: T0 - 10,
        ..Entry::default()
    };
    typed::put(&mut s, &keys::entry(&n.e), &e).unwrap();
    (s, n)
}

/// `op` signed by wallet `w` for principal `p` at `nonce`.
fn signed(p: B32, w: &Wallet, nonce: u64, op: &Op, rules: &Rules) -> Vec<u8> {
    let header = TxHeader {
        rule_version: if matches!(op, Op::CurationPostSet(_)) { rules.version } else { 1 },
        principal: p,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: rules.network_id,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

/// Steps 1 to 10 for `op`, signed by wallet `w` for principal `p` at
/// `nonce`, its writes applied: the transaction's id and what step 10 did.
fn executed(s: &mut State, p: B32, w: &Wallet, nonce: u64, op: &Op) -> (B32, Executed) {
    executed_with(s, p, w, nonce, op, rules())
}

fn executed_with(s: &mut State, p: B32, w: &Wallet, nonce: u64, op: &Op, rules: Rules) -> (B32, Executed) {
    let bytes = signed(p, w, nonce, op, &rules);
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let a = match tx::admit_at(&*s, &bytes, &rules, &block, &Native) {
        Ok(a) => a,
        Err(Fail::Rule(r)) => panic!("refused at admission: {r}"),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(rules);
    let tdh = HeldLists::new();
    let ordinal = EntryOrdinal::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &ordinal };
    match tx::execute(&*s, &env, &a).unwrap() {
        TxOutcome::Executed(e) => {
            s.apply(&e.diff).unwrap();
            (a.tx_id, e)
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
}

#[test]
fn a_curation_from_signed_bytes() {
    let (mut s, n) = genesis();
    let (wm, wa) = (wallet("M"), wallet("A"));
    let curators = GroupRef { group_id: n.g, version: 0 };
    let metadata_cid = [&[0x01, 0x55, 0x12, 0x20][..], &id("cid")[..]].concat();
    let create = Op::CurationCreate(CurationCreate {
        wave_id: n.w,
        expected_version: 1,
        curators,
        metadata_cid: metadata_cid.clone(),
        order_key: [0x80; 16],
    });
    let (tx_id, made) = executed(&mut s, n.m, &wm, 0, &create);
    let c = cu::curation_id(&tx_id);
    let curation = |s: &State| typed::get::<Curation, _>(s, &keys::curation(&c)).unwrap();
    let made_record = Curation {
        wave_id: n.w,
        version: 1,
        curators,
        metadata_cid: metadata_cid.clone(),
        order_key: [0x80; 16],
        status: cu::status::OPEN,
        entry_count: 0,
        origin: cu::NATIVE,
    };
    assert_eq!(curation(&s), made_record, "at the id of its own transaction");
    let set = |act: u8, expected_version: u32, order_key: [u8; 16]| {
        Op::CurationEntrySet(CurationEntrySet {
            curation_id: c,
            expected_curation_version: 1,
            item_id: n.e,
            act,
            expected_version,
            order_key,
        })
    };
    let k = keys::curation_entry(&c, &n.e);
    let (_, added) = executed(&mut s, n.a, &wa, 0, &set(cu::act::SET, 0, [0x40; 16]));
    assert_eq!(typed::get::<CurationEntry, _>(&s, &k).unwrap(), CurationEntry { order_key: [0x40; 16], version: 1 });
    assert_eq!(curation(&s).entry_count, 1);
    let (_, moved) = executed(&mut s, n.a, &wa, 1, &set(cu::act::SET, 1, [0x20; 16]));
    assert_eq!(typed::get::<CurationEntry, _>(&s, &k).unwrap(), CurationEntry { order_key: [0x20; 16], version: 2 });
    let (_, removed) = executed(&mut s, n.a, &wa, 2, &set(cu::act::REMOVE, 2, cu::ZERO_KEY));
    assert!(!records::exists(&s, &k).unwrap(), "the removal deletes the item");
    assert_eq!(curation(&s).entry_count, 0);
    let replace = Op::CurationReplace(CurationReplace {
        curation_id: c,
        expected_version: 1,
        curators,
        metadata_cid,
        order_key: [0x90; 16],
    });
    let (_, replaced) = executed(&mut s, n.m, &wm, 1, &replace);
    assert_eq!((curation(&s).version, curation(&s).order_key), (2, [0x90; 16]));
    let close = Op::CurationClose(CurationClose { curation_id: c, expected_version: 2 });
    let (_, closed) = executed(&mut s, n.m, &wm, 2, &close);
    assert_eq!((curation(&s).version, curation(&s).status), (3, cu::status::CLOSED));
    // Each passed, and the meter counted its base and its membership reads:
    // none for the controller, two for the curator.
    let item = set(cu::act::SET, 0, [0x40; 16]);
    let ran = [
        (&create, made, 0),
        (&item, added, 2),
        (&item, moved, 2),
        (&item, removed, 2),
        (&replace, replaced, 0),
        (&close, closed, 0),
    ];
    let mut op_work = Vec::new();
    for (op, e, reads) in ran {
        let t = op.code();
        assert_eq!((e.code, e.detail), (codes::OK, 0), "0x{t:04X}");
        let base = chain_tx::work::base_op_work_in(t, &rules()).unwrap();
        assert_eq!(e.op_work, base + READ * reads, "0x{t:04X}: the base and {reads} membership reads");
        op_work.push(e.op_work);
    }
    assert_eq!(op_work, [49_100, 64_300, 64_300, 64_300, 52_800, 44_100]);
}

#[test]
fn public_references_are_independent_of_entries() {
    let (mut s, n) = genesis();
    let (wm, wa) = (wallet("M"), wallet("A"));
    let c = id("list");
    let k = keys::curation_post(&c, &n.e);
    let ek = keys::curation_entry(&c, &n.e);
    let ck = keys::curation(&c);
    let wk = keys::wave(&n.w);
    let list = Curation {
        wave_id: n.w,
        version: 1,
        curators: GroupRef { group_id: n.g, version: 0 },
        metadata_cid: vec![1],
        order_key: [0; 16],
        status: cu::status::OPEN,
        entry_count: 1,
        origin: cu::NATIVE,
    };
    typed::put(&mut s, &ck, &list).unwrap();
    let entry = CurationEntry { order_key: [4; 16], version: 7 };
    typed::put(&mut s, &ek, &entry).unwrap();
    let post = |version, key| {
        Op::CurationPostSet(cu::CurationPostSet {
            curation_id: c,
            expected_curation_version: 1,
            post_id: n.e,
            act: if key == 0 { cu::act::REMOVE } else { cu::act::SET },
            expected_version: version,
            order_key: [key; 16],
        })
    };
    let mut r = rules();
    let bytes = signed(n.a, &wa, 0, &post(0, 4), &r);
    assert!(
        matches!(tx::admit_at(&s,&bytes,&r,&Block {height:9,time_ms:T0+1000},&Native),Err(Fail::Rule(rejection)) if rejection.code==0x0106)
    );
    // The historical row rejects the closed operation at wire selection.
    let code = chain_tx::ops::code::CURATION_POST_SET;
    assert!(!r.runs(code, 1));
    assert!(!r.accepts_op(code, 1));
    r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
    for at in 1..=19 {
        r.version = at;
        if let Some(d) = chain_tx::versions::definition(at) {
            r.define(d);
        }
        if let Some(params) = chain_tx::versions::entry_params(at) {
            r.apply_params(&params).unwrap();
        }
    }
    assert!(r.joint_19());
    r.eth_start = chain_tx::schedule::TEST_ETH_START;
    assert_eq!(r.faults(), Vec::<String>::new());
    assert!(r.accepts_op(code, 1));
    assert!(!r.accepts_op(code, 2));
    let active = signed(n.a, &wa, 0, &post(0, 4), &r);
    assert_eq!(SignedTx::decode(&active).unwrap_err().code, codes::UNKNOWN_OP);
    let tx = SignedTx::decode_admitted(&active, &r).unwrap();
    assert_eq!(tx.encode().unwrap(), active);
    let mut header = Vec::new();
    tx.header.encode(&mut header);
    let at = 4 + NETWORK.len() + header.len();
    assert_eq!(active[at..at + 2], code.to_be_bytes());
    let mut unsupported = active.clone();
    unsupported[at + 2..at + 4].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(SignedTx::decode_admitted(&unsupported, &r).unwrap_err().code, codes::UNKNOWN_OP);
    // A post is registered only as the exact joint pair. The older
    // entry operation remains visible to the version check itself.
    let entry_op = Op::CurationEntrySet(CurationEntrySet {
        curation_id: c,
        expected_curation_version: 1,
        item_id: n.e,
        act: cu::act::SET,
        expected_version: 7,
        order_key: [4; 16],
    });
    let mut entry_bytes = signed(n.a, &wa, 0, &entry_op, &r);
    assert!(SignedTx::decode_admitted(&entry_bytes, &r).is_ok());
    entry_bytes[at + 2..at + 4].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(SignedTx::decode_admitted(&entry_bytes, &r).unwrap_err().code, codes::UNKNOWN_VERSION);
    let managed = executed_with(&mut s, n.m, &wm, 0, &post(0, 4), r.clone()).1;
    assert_eq!(managed.code, codes::NOT_AUTHORIZED_FOR_OBJECT);
    let run = |s: &mut State, nonce, version, key, code| {
        let outcome = executed_with(s, n.a, &wa, nonce, &post(version, key), r.clone()).1;
        assert_eq!(outcome.code, code);
        assert_eq!(outcome.op_work, 50_800 + 2 * READ);
    };
    run(&mut s, 0, 0, 4, codes::OK);
    run(&mut s, 1, 0, 5, codes::STALE_VERSION);
    run(&mut s, 2, 1, 4, codes::NO_CHANGE);
    run(&mut s, 3, 1, 6, codes::OK);
    run(&mut s, 4, 1, 0, codes::STALE_VERSION);
    let mut wave: Wave = typed::get(&s, &wk).unwrap();
    wave.read_group = list.curators;
    typed::put(&mut s, &wk, &wave).unwrap();
    run(&mut s, 5, 2, 8, codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(
        typed::get::<typed::CurationPost, _>(&s, &k).unwrap(),
        typed::CurationPost { order_key: [6; 16], version: 2 }
    );
    run(&mut s, 6, 2, 0, codes::OK);
    run(&mut s, 7, 2, 0, codes::NOT_FOUND);
    run(&mut s, 8, 0, 8, codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert!(!records::exists(&s, &k).unwrap());
    assert_eq!(typed::get::<CurationEntry, _>(&s, &ek).unwrap(), entry);
    assert_eq!(typed::get::<Curation, _>(&s, &ck).unwrap(), list);
}
