//! Rule version 18's 0x0D02 with a `line` (P61 1.24, "Listed contracts on
//! the Ethereum input", "0x0D02 with `line`"), on rule version 13's devnet
//! account proof (vectors-eth.json's `verifier.account`): step 6's
//! field 8; check 7 (the line's account and state, the head's age and
//! source, the pinned code) and its effects (LISTED to LIVE from T + 1; a
//! LIVE line shown other code marked and ended, by T + 1 for role 4 or by
//! time for a register); a step that ends at a hash with a line, refused.

use chain_exec::eth::lines;
use chain_exec::eth::proof;
use chain_exec::handlers::Cx;
use chain_exec::meter::Meter;
use chain_exec::typed::{self, EthHeader, EthInput, EthLine, EthLineOf, SOURCE_HEAD};
use chain_exec::{Block, Fail, Params, Signer};
use chain_state::keys;
use chain_state::{Overlay, State};
use chain_tx::codes::{self, Reject};
use chain_tx::eth_input::EthHead;
use chain_tx::eth_lines::{state, EthLineRole};
use chain_tx::eth_ops::{check_input, ExternalInputSubmit};
use chain_tx::eth_proof as ep;
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32};
use chain_tx::header::TxHeader;
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use chain_tx::rules::{EthStart, Rules};
use serde_json::Value;

const NOW: u64 = 1_765_065_600_000;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../chain-tx/vectors/spec/vectors-eth.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v}"))
}

/// An integer the vectors write as a number up to 2^53 - 1 and as a
/// decimal string above it, as its decimal digits.
fn dec(v: &Value) -> String {
    match v.as_u64() {
        Some(x) => x.to_string(),
        None => s(v).to_string(),
    }
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

fn rules() -> Rules {
    Rules::eth_lines_preview(NETWORK_ID_CHAIN_1, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 })
}

fn body(b: &Value, line: u16) -> ExternalInputSubmit {
    ExternalInputSubmit {
        trie: n(&b["trie"]) as u8,
        number: n(&b["number"]),
        account: bytes(&b["account"]).try_into().unwrap(),
        key: unhex32(s(&b["key"])).unwrap(),
        skip: n(&b["skip"]) as u8,
        nodes: b["nodes"].as_array().unwrap().iter().map(bytes).collect(),
        log_pos: n(&b["logPos"]) as u16,
        line,
        last: n(&b["last"]) as u8,
    }
}

/// The account's two steps, its address, its code hash and its header's
/// number.
struct Account {
    step1: Value,
    step2: Value,
    address: [u8; 20],
    code: B32,
    number: u64,
    header: Vec<u8>,
}

fn account() -> Account {
    let v = vectors();
    let a = &v["verifier"]["account"];
    let cases = a["cases"].as_array().unwrap();
    Account {
        step1: cases[0]["body"].clone(),
        step2: cases[1]["body"].clone(),
        address: bytes(&a["address"]).try_into().unwrap(),
        code: unhex32(s(&a["fact"]["codeHash"])).unwrap(),
        number: n(&a["number"]),
        header: bytes(&a["header"]),
    }
}

/// A state with the account's header committed at `added`, the input's
/// head at 64 and its delivery open, and line 1 listed at `listed` for
/// the account, of `role`, pinned to `code`, in `st8`.
fn world(a: &Account, added: u64, listed: u64, code: B32, role: u8, st8: u8) -> State {
    let mut s = State::new();
    let f = ep::header_fields(&a.header, &ep::HEADER_ITEMS).unwrap();
    let h = EthHeader {
        hash: keccak256(&a.header),
        state_root: f.state_root,
        receipts_root: f.receipts_root,
        timestamp: f.timestamp,
        source: SOURCE_HEAD,
        added_ms: added,
        next: 0,
    };
    typed::put(&mut s, &keys::eth_header(a.number), &h).unwrap();
    let inp = EthInput {
        seq: 1,
        head: EthHead { number: 64, timestamp: 1_000, ..EthHead::default() },
        ..EthInput::default()
    };
    typed::put(&mut s, &keys::eth_input(), &inp).unwrap();
    lines::open(&mut s, &rules()).unwrap();
    let l = EthLine {
        account: a.address,
        code_hash: code,
        role,
        rank: 1,
        share: 1,
        state: st8,
        listed_ms: listed,
        from_block: if st8 == state::LISTED { 0 } else { 97 },
        ..EthLine::default()
    };
    typed::put(&mut s, &keys::eth_line(1), &l).unwrap();
    typed::put(&mut s, &keys::eth_line_of(&a.address), &EthLineOf { line: 1 }).unwrap();
    s
}

/// Step 6 and the handler, the state kept on success.
fn run(st: &mut State, b: &ExternalInputSubmit, now: u64, r: &Rules) -> Result<(), Reject> {
    check_input(b, r)?;
    let p = Params::new(r.clone());
    let header = TxHeader::default();
    let signer = Signer::Wallet { address: [0xa1; 20] };
    let block = Block { height: 7, time_ms: now };
    let meter = Meter::unlimited();
    let no_tdh = chain_exec::tdh::HeldLists::new();
    let cx = Cx {
        header: &header,
        tx_id: &[0x33; 32],
        signer: &signer,
        block: &block,
        params: &p,
        tdh: &no_tdh,
        rosters: &chain_exec::consensus::NoRosters,
        meter: &meter,
        fee: None,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let mut o = Overlay::new(&*st);
    match proof::input(&mut o, &cx, b) {
        Ok(()) => {
            let d = o.into_diff();
            st.apply(&d).unwrap();
            Ok(())
        }
        Err(Fail::Rule(r)) => Err(r),
        Err(Fail::Stop(e)) => panic!("{e:?}"),
    }
}

fn line_of(st: &State) -> EthLine {
    lines::line(st, 1).unwrap().unwrap()
}

#[test]
fn a_proof_makes_a_listed_line_live() {
    let a = account();
    let r = rules();
    let mut st = world(&a, NOW, NOW - 1_000, a.code, EthLineRole::ASSET_ESCROW, state::LISTED);
    // The first step ends at a hash: with a line it proves nothing (0x1102,
    // field 8); without one it writes its EthStep.
    assert_eq!(run(&mut st, &body(&a.step1, 1), NOW, &r), Err(Reject::field(codes::INVALID_PROOF, 8, 0)));
    run(&mut st, &body(&a.step1, 0), NOW, &r).unwrap();
    run(&mut st, &body(&a.step2, 1), NOW, &r).unwrap();
    let l = line_of(&st);
    assert_eq!((l.state, l.proven_at, l.from_block, l.code_changed), (state::LIVE, a.number, 97, 0));
    // The same proof again: not above provenAt.
    assert_eq!(run(&mut st, &body(&a.step2, 1), NOW, &r), Err(Reject::field(codes::STALE_REFERENCE, 2, 0)));
}

#[test]
fn check_7s_refusals() {
    let a = account();
    let r = rules();
    let step2 = |st: &mut State, now: u64| {
        run(st, &body(&a.step1, 0), now, &r).unwrap();
        run(st, &body(&a.step2, 1), now, &r)
    };
    let state_bad = Err(Reject::field(codes::ETH_LINE_STATE, 8, 0));
    let stale = Err(Reject::field(codes::STALE_REFERENCE, 2, 0));
    // Other code than pinned: a wrong listing never goes live.
    let mut st = world(&a, NOW, NOW - 1_000, [7; 32], EthLineRole::ASSET_ESCROW, state::LISTED);
    assert_eq!(step2(&mut st, NOW), state_bad);
    assert_eq!(line_of(&st).state, state::LISTED);
    // A DRAINED line.
    let mut st = world(&a, NOW, NOW - 1_000, a.code, EthLineRole::ASSET_ESCROW, state::DRAINED);
    assert_eq!(step2(&mut st, NOW), state_bad);
    // The head committed before the listing.
    let mut st = world(&a, NOW - 2_000, NOW - 1_000, a.code, EthLineRole::ASSET_ESCROW, state::LISTED);
    assert_eq!(step2(&mut st, NOW), stale);
    // The head older than ethLineProofMs at the block.
    let mut st = world(&a, NOW, NOW - 1_000, a.code, EthLineRole::ASSET_ESCROW, state::LISTED);
    assert_eq!(step2(&mut st, NOW + 3_600_001), stale);
    // Step 6: a line on a STORAGE step, past maxEthLines, or before rule
    // version 18.
    let st = world(&a, NOW, NOW - 1_000, a.code, EthLineRole::ASSET_ESCROW, state::LISTED);
    let mut storage = body(&a.step2, 1);
    storage.trie = ep::trie::STORAGE;
    assert_eq!(check_input(&storage, &r), Err(Reject::field(codes::FIELD_RULE, 8, 0)));
    assert_eq!(check_input(&body(&a.step2, 33), &r), Err(Reject::field(codes::FIELD_RULE, 8, 0)));
    let rv13 = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 });
    assert_eq!(check_input(&body(&a.step2, 1), &rv13), Err(Reject::field(codes::FIELD_RULE, 8, 0)));
    drop(st);
}

#[test]
fn a_proof_of_changed_code_ends_a_live_line() {
    let a = account();
    let r = rules();
    // Role 4: ended from T + 1, its ending bit set, marked.
    let mut st = world(&a, NOW, NOW - 1_000, [7; 32], EthLineRole::ASSET_ESCROW, state::LIVE);
    run(&mut st, &body(&a.step1, 0), NOW, &r).unwrap();
    run(&mut st, &body(&a.step2, 1), NOW, &r).unwrap();
    let l = line_of(&st);
    assert_eq!((l.state, l.end_block, l.code_changed, l.end_time), (state::ENDED, 97, 1, 0));
    assert_eq!(lines::deliver(&st).unwrap().unwrap().ending, 1);
    // A register: ended by time, a day past the block's time (no entry).
    let mut st = world(&a, NOW, NOW - 1_000, [7; 32], EthLineRole::CONSUMPTION_REGISTER, state::LIVE);
    run(&mut st, &body(&a.step1, 0), NOW, &r).unwrap();
    run(&mut st, &body(&a.step2, 1), NOW, &r).unwrap();
    let l = line_of(&st);
    assert_eq!((l.state, l.end_block, l.end_time, l.code_changed), (state::ENDED, 0, NOW / 1_000 + 86_400, 1));
    // The pinned code on a LIVE line: nothing more.
    let mut st = world(&a, NOW, NOW - 1_000, a.code, EthLineRole::ASSET_ESCROW, state::LIVE);
    run(&mut st, &body(&a.step1, 0), NOW, &r).unwrap();
    run(&mut st, &body(&a.step2, 1), NOW, &r).unwrap();
    assert_eq!((line_of(&st).state, line_of(&st).code_changed), (state::LIVE, 0));
}

/// `rv15Proof` (vectors-bridge.json): 0x0D02 with a line through rule
/// version 13's step 6 and handler on the same devnet account proof, the
/// input's head on the grid at or below the proof's header, the line listed a
/// minute before; each case's refusal, or the line's state and fromBlock
/// and the account's fact.
#[test]
fn rv15_proof_vectors() {
    let v: Value = serde_json::from_str(include_str!("../../chain-tx/vectors/spec/vectors-bridge.json")).unwrap();
    let p = &v["rv15Proof"];
    let a = account();
    let r = rules();
    assert_eq!(
        (hex(&a.address), a.number, hex(&a.code)),
        (s(&p["account"]).to_string(), n(&p["number"]), s(&p["codeHash"]).to_string())
    );
    let cases = p["cases"].as_array().unwrap();
    let case = |name: &str| &cases.iter().find(|c| s(&c["case"]) == name).unwrap_or_else(|| panic!("{name}"))["result"];
    let refusal = |x: &Value| -> Reject {
        let code = u16::from_str_radix(s(&x["code"]).trim_start_matches("0x"), 16).unwrap();
        Reject { code, detail: n(&x["detail"]) as u32 }
    };
    // The world: the input's head the grid number below the header, the
    // line listed a minute before the block, the header committed at it.
    let grid = a.number - a.number % 32;
    let world_of = |code: B32| {
        let mut st = world(&a, NOW, NOW - 60_000, code, EthLineRole::ASSET_ESCROW, state::LISTED);
        let mut inp = typed::get::<EthInput, _>(&st, &keys::eth_input()).unwrap();
        inp.head.number = grid;
        typed::put(&mut st, &keys::eth_input(), &inp).unwrap();
        st
    };
    let mut s1 = world_of(a.code);
    let name = "step 1 with the line: CONTINUE is refused, 0x1102 field 8";
    assert_eq!(run(&mut s1, &body(&a.step1, 1), NOW, &r), Err(refusal(case(name))), "{name}");
    let name = "step 1 without the line";
    run(&mut s1, &body(&a.step1, 0), NOW, &r).unwrap();
    let l = line_of(&s1);
    assert_eq!((u64::from(l.state), l.from_block), (n(&case(name)["state"]), n(&case(name)["fromBlock"])), "{name}");
    let step2 = body(&a.step2, 1);
    let name = "step 6: the line on a STORAGE step";
    let storage = ExternalInputSubmit { trie: ep::trie::STORAGE, ..step2.clone() };
    assert_eq!(run(&mut s1.fork(), &storage, NOW, &r), Err(refusal(case(name))), "{name}");
    let name = "step 6: line 33";
    assert_eq!(run(&mut s1.fork(), &body(&a.step2, 33), NOW, &r), Err(refusal(case(name))), "{name}");
    let name = "check 7.1: line 2, absent";
    assert_eq!(run(&mut s1.fork(), &body(&a.step2, 2), NOW, &r), Err(refusal(case(name))), "{name}");
    let name = "check 7.2: a header 0x0D01 recorded";
    let mut s2 = s1.fork();
    let mut h = typed::get::<EthHeader, _>(&s2, &keys::eth_header(a.number)).unwrap();
    h.source = chain_exec::typed::SOURCE_PROVEN;
    typed::put(&mut s2, &keys::eth_header(a.number), &h).unwrap();
    assert_eq!(run(&mut s2, &step2, NOW, &r), Err(refusal(case(name))), "{name}");
    let name = "check 7.2: an hour and a millisecond late";
    assert_eq!(run(&mut s1.fork(), &step2, NOW + 3_600_001, &r), Err(refusal(case(name))), "{name}");
    let name = "check 7.3: other code pinned";
    let mut s3 = world_of(keccak256(b"other code"));
    run(&mut s3, &body(&a.step1, 0), NOW, &r).unwrap();
    assert_eq!(run(&mut s3, &step2, NOW, &r), Err(refusal(case(name))), "{name}");
    let name = "the leaf step with the line: the line is LIVE";
    run(&mut s1, &step2, NOW, &r).unwrap();
    let l = line_of(&s1);
    let x = case(name);
    assert_eq!((u64::from(l.state), l.from_block), (n(&x["state"]), n(&x["fromBlock"])), "{name}");
    let fact = &cases.iter().find(|c| s(&c["case"]) == name).unwrap()["fact"];
    let f = typed::get::<typed::EthAccount, _>(&s1, &keys::eth_account(a.number, &a.address)).unwrap();
    let balance = u128::from_be_bytes(f.balance[16..].try_into().unwrap());
    assert!(f.balance[..16].iter().all(|b| *b == 0));
    assert_eq!(
        (u64::from(f.exists), f.nonce, balance.to_string(), f.expires_ms),
        (n(&fact["exists"]), n(&fact["nonce"]), dec(&fact["balance"]), n(&fact["expiresMs"])),
        "{name}: the fact"
    );
    assert_eq!(
        (hex(&f.storage_root), hex(&f.code_hash)),
        (s(&fact["storageRoot"]).to_string(), s(&fact["codeHash"]).to_string())
    );
    let name = "again at the same head: not above provenAt, 0x1101 field 2";
    assert_eq!(run(&mut s1, &step2, NOW, &r), Err(refusal(case(name))), "{name}");
    assert_eq!(cases.len(), 10, "every case read");
}
