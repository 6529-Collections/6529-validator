//! The 6529 NFT on rule version 12 composed over the shipped rows 10 and
//! 11 (`assets::open`, `nft::open` and `nft_held::open` over row 11's
//! definition), where identity merges (rule version 10's `merges::open`)
//! run: a creator merges, through the merge itself.
//!
//! Merges run beside the NFT and nothing in it reads them (1.22, the network
//! draft A): each role is the identity it names, so a merged creator
//! keeps its places and its heir takes none. Whether an address counts as
//! a creator's is read from the identity its AddressBinding names, and only
//! when units are issued or delivered to it (1.22):
//! once the merge binds a creator's wallets to its heir, units issued or
//! delivered to them are not marked primary unless the heir is itself a
//! creator of the work or its controller, and units already marked keep
//! their mark until their next delivery.
//!
//! The world is chain-tx's merge vector's (`vectors-merges.json`): p holds
//! the wallets A and B, q holds C, D and E, and a stranger F runs the
//! merge's steps; r, with the wallet G, is a third identity. r makes a
//! collection and a draft in it whose creators are r and q, and an open work
//! of r and q, ten of whose units r issues to G. q makes its own open work,
//! whose MINT power is its first creator's, q's, and issues two to C. Then q
//! merges into p, every wallet of both sides signing, and F's steps run it
//! to its end. From the merge's first step, q MERGING with its wallets
//! already p's, to its end, q MERGED:
//! - p's CREATOR_ACCEPT of r's draft, accepting it or refusing it while it is
//!   live, is refused 0x1004 (NOT_AUTHORIZED_FOR_OBJECT) naming field 1,
//!   as for any identity that is neither a creator nor the maker;
//! - p's NFT_MINT of q's work is refused 0x3412 (POWER_NOT_HELD) naming
//!   field 1;
//! - q's own transaction stops at step 9: 0x020A (PRINCIPAL_RECONCILING)
//!   while q merges, 0x210C (MERGED) after;
//! - units r sends to q's former wallets are not marked primary, where the
//!   same send before the merge marked them;
//! - every unit stays at its address, and units marked before the merge
//!   keep their mark.

use chain_exec::handlers::nft::creator_side;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, Balance, Handle, Holding, IdentityImport, Principal, Work};
use chain_exec::{membership, tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::{records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, unhex, B32, ZERO32};
use chain_tx::header::{SigEntry, ROLE_COSIGNER, ROLE_MERGE_SOURCE, ROLE_SIGNER};
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2 as NET};
use chain_tx::nft_ops::{
    accept, as_receipt, floor, gift, numbering, power, recipient, resale_base, role, sale, supply, tier, ClassAdd,
    CollectionCreate, CreatorAccept, MintEntry, NftMint, NftTransfer, PowerTerm, ResaleTerms, Rights, Share,
    WorkCreate,
};
use chain_tx::ops::Op;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{rule_entry, Entry, Schedule};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use serde_json::Value as Json;

const N0: u64 = 20_769;
/// Inside the merge vector's window: 01:00:01 UTC on Fri 4 Dec 2026.
const BLOCK: Block = Block { height: 40, time_ms: 1_796_346_001_000 };
const RICH: u128 = 1_000_000_000_000_000_000_000;
/// r, the third identity, with the wallet G.
const R: B32 = [0x7e; 32];
const MANIFEST: B32 = [0x6d; 32];

fn vectors() -> Json {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-tx/vectors/spec/vectors-merges.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn b32(j: &Json) -> B32 {
    unhex(j.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn wallet(letter: &str) -> Wallet {
    Wallet::from_seed(format!("P61 merge wallet {letter}").as_bytes())
}

/// q's wallets ascending by address, as the vector lists them.
fn qs() -> Vec<Wallet> {
    let mut q = vec![wallet("C"), wallet("D"), wallet("E")];
    q.sort_by_key(|w| w.address());
    q
}

/// Rule version 12 composed over the shipped row 11: the first chain's
/// entries through rule version 11, a day apart, as chain-tx's
/// tests/rule_versions.rs builds them, and the created assets, the NFT and
/// its held sends opened over row 11's definition.
fn rules() -> Rules {
    let mut es = vec![Entry::new(1, Rules::v1(NET).params(), 0, N0 * DAY_MS)];
    for v in 2..=11 {
        let day = u32::try_from(N0).unwrap() + v - 1;
        es.push(rule_entry(&Schedule::new(es.clone(), NET), v, Some(day)).unwrap());
    }
    let last = es.len() - 1;
    let r11 = Schedule::new(es, NET).rules(last).unwrap().clone();
    assert_eq!(r11.version, 11);
    let mut r = Rules { version: 12, ..r11 };
    let mut d = Definition::of(&r);
    chain_tx::assets::open(&mut d);
    chain_tx::nft::open(&mut d);
    chain_tx::nft_held::open(&mut d);
    r.define(&d);
    assert!(r.nft() && r.nft_held() && r.runs(chain_tx::ops::code::IDENTITY_MERGE, 1), "the NFT over the merges");
    r
}

fn identity(s: &mut State, id: &B32, ws: &[[u8; 20]], handle: &str) {
    let pr = Principal { kind: 1, status: 1, anchor: ws[0], handle: handle.into(), ..Principal::default() };
    typed::put(s, &keys::principal(id), &pr).unwrap();
    for w in ws {
        membership::bind(s, id, w, AddressBinding::ANCHOR, 2, 1, false).unwrap();
    }
    let h = Handle { principal_id: *id, status: Handle::CLAIMED, since: 1, reserved_until: 0 };
    typed::put(s, &keys::handle(handle), &h).unwrap();
}

/// p (A, B), q (C, D, E) and r (G), the import done; every wallet has
/// signed before (its Receivable), so units sent to it land; A, C, F and G
/// rich in the currency, each paying its own transactions' fees.
fn genesis(v: &Json) -> (State, B32, B32) {
    let m = &v["identityMerge"];
    let (p, q) = (b32(&m["p"]), b32(&m["q"]));
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    identity(&mut s, &p, &[wallet("A").address(), wallet("B").address()], "pee");
    identity(&mut s, &q, &[wallet("C").address(), wallet("D").address(), wallet("E").address()], "queue");
    identity(&mut s, &R, &[wallet("G").address()], "arr");
    let currency = rules().currency_asset;
    for w in ["A", "C", "F", "G"] {
        let k = keys::balance(HolderKind::Address, &address_word(&wallet(w).address()), &currency);
        typed::put(&mut s, &k, &Balance { amount: RICH }).unwrap();
    }
    for w in ["A", "B", "C", "D", "E", "F", "G"] {
        records::write(&mut s, &keys::receivable(&wallet(w).address()), vec![]).unwrap();
    }
    (s, p, q)
}

/// Steps 1 to 10 at BLOCK: step 9's refusal, or what ran.
fn outcome(s: &State, r: &Rules, bytes: &[u8]) -> Result<tx::Executed, Reject> {
    let (a, signers) = match tx::admit_signed_at(s, bytes, r, &BLOCK, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(rj)) => return Err(rj),
        Err(Fail::Stop(e)) => panic!("stopped at admission: {e}"),
    };
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: BLOCK, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    match tx::execute_signed(s, &env, &a, &signers.cosigners).unwrap() {
        TxOutcome::Inadmissible(rj) => Err(rj),
        TxOutcome::Executed(e) => Ok(e),
    }
}

/// `outcome`'s code and detail and, when it executed, its writes.
fn run(s: &State, r: &Rules, bytes: &[u8]) -> (u16, u32, Option<chain_state::state::Diff>) {
    match outcome(s, r, bytes) {
        Err(rj) => (rj.code, rj.detail, None),
        Ok(e) => (e.code, e.detail, Some(e.diff)),
    }
}

/// Runs `bytes`, expecting `code` and `detail`, and applies its writes.
fn apply(s: &mut State, r: &Rules, bytes: &[u8], want: (u16, u32), what: &str) {
    let (code, detail, diff) = run(s, r, bytes);
    assert_eq!((code, detail), want, "{what}");
    s.apply(&diff.unwrap_or_else(|| panic!("{what}: not executed"))).unwrap();
}

/// The merge vector's header for `op`, for principal `principal`, signed by
/// `key` at nonce `nonce` under rule set `r`.
fn signed_op(v: &Json, r: &Rules, principal: &B32, op: &Op, key: &Wallet, nonce: u64) -> Vec<u8> {
    let raw = unhex(v["identityMerge"]["signedTx"].as_str().unwrap()).unwrap();
    let base = SignedTx::decode(&raw).unwrap();
    let mut tx = SignedTx { op_type: op.code(), op_version: 1, body: op.to_value(), signatures: vec![], ..base };
    tx.header.rule_version = r.version;
    tx.header.principal = *principal;
    tx.header.key_id = key.key_id();
    tx.header.nonce = nonce;
    tx.header.max_work = 3_000_000;
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![SigEntry { role: ROLE_SIGNER, ..key.entry(&id) }];
    tx.encode().unwrap()
}

/// The merge vector under rule set `r`, every wallet of both sides signing:
/// A, B, then q's wallets.
fn merge(v: &Json, r: &Rules) -> Vec<u8> {
    let (a, b, qw) = (wallet("A"), wallet("B"), qs());
    let mut list = vec![(ROLE_SIGNER, &a), (ROLE_COSIGNER, &b)];
    list.extend(qw.iter().map(|w| (ROLE_MERGE_SOURCE, w)));
    let raw = unhex(v["identityMerge"]["signedTx"].as_str().unwrap()).unwrap();
    let mut tx = SignedTx::decode(&raw).unwrap();
    tx.header.rule_version = r.version;
    tx.header.max_work = 3_000_000;
    let id = tx.tx_id().unwrap();
    tx.signatures = list.iter().map(|(role, w)| SigEntry { role: *role, ..w.entry(&id) }).collect();
    tx.encode().unwrap()
}

/// The merge vector's step (principal zero, F) under rule set `r` at nonce
/// `nonce`.
fn step(v: &Json, r: &Rules, nonce: u64) -> Vec<u8> {
    let raw = unhex(v["identityMergeStep"]["signedTx"].as_str().unwrap()).unwrap();
    let mut tx = SignedTx::decode(&raw).unwrap();
    tx.header.rule_version = r.version;
    tx.header.max_work = 3_000_000;
    tx.header.nonce = nonce;
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![SigEntry { role: ROLE_SIGNER, ..wallet("F").entry(&id) }];
    tx.encode().unwrap()
}

/// The object a signed transaction made: its `kind` from its txId.
fn made(bytes: &[u8], kind: u16) -> B32 {
    ids::object_id(&SignedTx::decode(bytes).unwrap().tx_id().unwrap(), 0, kind)
}

fn share(w: &Wallet) -> Share {
    Share { recipient_kind: recipient::ADDRESS, recipient: address_word(&w.address()), bps: 10_000 }
}

/// A work of `creators`, MINT and ADD_CLASS its first creator's, its splits
/// to `paid`, in `collection` (zero for none), its content `content`.
fn work(creators: Vec<B32>, paid: &Wallet, collection: B32, content: u8) -> Op {
    Op::WorkCreate(Box::new(WorkCreate {
        collection_id: collection,
        creators,
        content_root: [content; 32],
        manifest_hash: MANIFEST,
        storage_grade: 1,
        mutability: 1,
        conservation_tier: if collection == ZERO32 { tier::CONSERVATION_WAIVED } else { 0 },
        rights: Rights { basis: 1, ..Rights::default() },
        powers: vec![
            PowerTerm { power: power::MINT, holder: 1, rule: 1 },
            PowerTerm { power: power::ADD_CLASS, holder: 1, rule: 1 },
        ],
        delay_days: 7,
        primary_split: vec![share(paid)],
        resale_split: vec![share(paid)],
        ..WorkCreate::default()
    }))
}

/// A FIXED, FREE pooled class of 1,000 units.
fn class(work_id: B32) -> Op {
    Op::ClassAdd(Box::new(ClassAdd {
        work_id,
        role: role::EDITION,
        variation: 1,
        supply_rule: supply::FIXED,
        cap: 1_000,
        numbering: numbering::NONE,
        binding: 1,
        sale_handler: sale::NONE,
        gift_rule: gift::FREE,
        resale: ResaleTerms { base: resale_base::GAIN, rate_bps: 500, ..ResaleTerms::default() },
        ..ClassAdd::default()
    }))
}

fn creator_accept(work_id: B32, yes: bool) -> Op {
    Op::CreatorAccept(CreatorAccept {
        work_id,
        manifest_hash: MANIFEST,
        class_count: 1,
        floor: floor::ALWAYS_RECORDED,
        accept: if yes { accept::ACCEPT } else { accept::REFUSE },
    })
}

fn mint(work_id: B32, to: &Wallet, quantity: u64) -> Op {
    let entry = MintEntry { recipient_kind: recipient::ADDRESS, recipient: address_word(&to.address()), quantity };
    Op::NftMint(NftMint { work_id, class_index: 1, mints: vec![entry], ..NftMint::default() })
}

fn send(work_id: B32, to: &Wallet, quantity: u64) -> Op {
    Op::NftTransfer(NftTransfer {
        work_id,
        class_index: 1,
        serial: 0,
        quantity,
        recipient_kind: recipient::ADDRESS,
        recipient: address_word(&to.address()),
        as_receipt: as_receipt::LAND,
        fee: 0,
    })
}

/// `(quantity, primaryQty)` of `work_id`'s class 1 at `w`'s address.
fn held(s: &State, work_id: &B32, w: &Wallet) -> (u64, u64) {
    let k = keys::holding(work_id, 1, &address_word(&w.address()));
    if !records::exists(s, &k).unwrap() {
        return (0, 0);
    }
    let h = typed::get::<Holding, _>(s, &k).unwrap();
    (h.quantity, h.primary_qty)
}

fn work_of(s: &State, id: &B32) -> Work {
    typed::get::<Work, _>(s, &keys::work(id)).unwrap()
}

/// Whether units at `w` count as a creator's of `work_id` (`creator_side`),
/// without the heir rule, as rule version 12's rule set runs it.
fn creators_side(s: &State, work_id: &B32, w: &Wallet) -> bool {
    creator_side(s, &address_word(&w.address()), &work_of(s, work_id), false).unwrap().0
}

#[test]
fn a_merged_creators_heir_takes_none_of_its_places_and_its_wallets_take_no_new_marks() {
    let (v, rs) = (vectors(), rules());
    let (mut s, p, q) = genesis(&v);
    let (a, c, d, e, g) = (wallet("A"), wallet("C"), wallet("D"), wallet("E"), wallet("G"));
    let ok = (0, 0);

    // r's collection and its draft of r and q, with one class.
    let body = CollectionCreate { conservation_tier: tier::CONSERVATION_WAIVED, delay_days: 7, ..Default::default() };
    let coll = signed_op(&v, &rs, &R, &Op::CollectionCreate(body), &g, 0);
    apply(&mut s, &rs, &coll, ok, "r's collection");
    let draft_tx = signed_op(&v, &rs, &R, &work(vec![R, q], &g, made(&coll, ids::kind::COLLECTION), 1), &g, 1);
    apply(&mut s, &rs, &draft_tx, ok, "r's draft of r and q");
    let draft = made(&draft_tx, ids::kind::WORK);
    apply(&mut s, &rs, &signed_op(&v, &rs, &R, &class(draft), &g, 2), ok, "the draft's class");
    // r's open work of r and q; r issues ten to G, r's wallet: marked.
    let w1_tx = signed_op(&v, &rs, &R, &work(vec![R, q], &g, ZERO32, 2), &g, 3);
    apply(&mut s, &rs, &w1_tx, ok, "r's work of r and q");
    let w1 = made(&w1_tx, ids::kind::WORK);
    apply(&mut s, &rs, &signed_op(&v, &rs, &R, &class(w1), &g, 4), ok, "its class");
    apply(&mut s, &rs, &signed_op(&v, &rs, &R, &creator_accept(w1, true), &g, 5), ok, "r accepts");
    apply(&mut s, &rs, &signed_op(&v, &rs, &q, &creator_accept(w1, true), &c, 0), ok, "q accepts");
    assert_eq!(work_of(&s, &w1).status, Work::OPEN);
    apply(&mut s, &rs, &signed_op(&v, &rs, &R, &mint(w1, &g, 10), &g, 6), ok, "r issues ten to G");
    assert_eq!(held(&s, &w1, &g), (10, 10));
    // q's own open work; q issues two to C, q's wallet: marked.
    let w2_tx = signed_op(&v, &rs, &q, &work(vec![q], &c, ZERO32, 3), &c, 1);
    apply(&mut s, &rs, &w2_tx, ok, "q's own work");
    let w2 = made(&w2_tx, ids::kind::WORK);
    apply(&mut s, &rs, &signed_op(&v, &rs, &q, &class(w2), &c, 2), ok, "its class");
    apply(&mut s, &rs, &signed_op(&v, &rs, &q, &creator_accept(w2, true), &c, 3), ok, "q accepts its own");
    apply(&mut s, &rs, &signed_op(&v, &rs, &q, &mint(w2, &c, 2), &c, 4), ok, "q issues two to C");
    assert_eq!(held(&s, &w2, &c), (2, 2));

    // Before the merge D is q's, a creator's: three sent there keep their
    // mark.
    assert!(creators_side(&s, &w1, &d) && creators_side(&s, &w1, &e));
    apply(&mut s, &rs, &signed_op(&v, &rs, &ZERO32, &send(w1, &d, 3), &g, 0), ok, "G sends three to D");
    assert_eq!(held(&s, &w1, &d), (3, 3));

    // q merges into p, every wallet of both sides signing: q MERGING, its
    // wallets already p's.
    apply(&mut s, &rs, &merge(&v, &rs), ok, "q merges into p");
    let qq = typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap();
    assert_eq!((qq.status, qq.merged_into), (Principal::MERGING, p));
    let not_creator = (codes::NOT_AUTHORIZED_FOR_OBJECT, Reject::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, 0).detail);
    let no_power = (codes::POWER_NOT_HELD, Reject::field(codes::POWER_NOT_HELD, 1, 0).detail);
    // q's former wallets count as p's, no creator: two sent to E are not
    // marked.
    assert!(!creators_side(&s, &w1, &d) && !creators_side(&s, &w1, &e));
    apply(&mut s, &rs, &signed_op(&v, &rs, &ZERO32, &send(w1, &e, 2), &g, 1), ok, "G sends two to E");
    assert_eq!(held(&s, &w1, &e), (2, 0));
    // p takes none of q's places: it neither accepts nor refuses r's live
    // draft, nor issues q's work, by A or by C.
    let p_accepts = signed_op(&v, &rs, &p, &creator_accept(draft, true), &a, 1);
    apply(&mut s, &rs, &p_accepts, not_creator, "p accepts the draft while q merges");
    let p_refuses = signed_op(&v, &rs, &p, &creator_accept(draft, false), &a, 2);
    apply(&mut s, &rs, &p_refuses, not_creator, "p refuses the draft while q merges");
    apply(&mut s, &rs, &signed_op(&v, &rs, &p, &mint(w2, &c, 1), &c, 0), no_power, "p issues q's work by C");
    // q's own transaction stops at step 9.
    let (code, detail, diff) = run(&s, &rs, &signed_op(&v, &rs, &q, &creator_accept(draft, true), &c, 5));
    assert_eq!((code, detail, diff.is_none()), (codes::PRINCIPAL_RECONCILING, 0, true), "q's while it merges");

    // F's steps run the merge to its end: q MERGED, p's mergedFrom q.
    let mut steps = 0;
    while records::exists(&s, &keys::merge_work_of(&p)).unwrap() {
        assert!(steps < 64, "the merge ends");
        apply(&mut s, &rs, &step(&v, &rs, steps), ok, "a step");
        steps += 1;
    }
    assert_eq!(typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap().status, Principal::MERGED);
    assert_eq!(typed::get::<Principal, _>(&s, &keys::principal(&p)).unwrap().merged_from, vec![q]);
    assert!(!creators_side(&s, &w1, &d));
    apply(&mut s, &rs, &signed_op(&v, &rs, &ZERO32, &send(w1, &d, 1), &g, 2), ok, "G sends one more to D");
    assert_eq!(held(&s, &w1, &d), (4, 3), "the three sent before keep their mark, the one after has none");
    apply(&mut s, &rs, &signed_op(&v, &rs, &p, &creator_accept(draft, true), &a, 3), not_creator, "p accepts");
    apply(&mut s, &rs, &signed_op(&v, &rs, &p, &creator_accept(draft, false), &a, 4), not_creator, "p refuses");
    apply(&mut s, &rs, &signed_op(&v, &rs, &p, &mint(w2, &c, 1), &c, 1), no_power, "p issues q's work");
    let (code, detail, diff) = run(&s, &rs, &signed_op(&v, &rs, &q, &creator_accept(draft, true), &c, 5));
    assert_eq!((code, detail, diff.is_none()), (codes::MERGED, 0, true), "q's after its merge");

    // The works name whom they named, the draft is a draft still, and every
    // unit is where it was sent, marked as it was.
    assert_eq!(work_of(&s, &w1).creators, vec![R, q]);
    assert_eq!(work_of(&s, &w2).creators, vec![q]);
    assert_eq!((work_of(&s, &draft).status, work_of(&s, &draft).accepted), (Work::DRAFT, 0));
    assert_eq!(held(&s, &w1, &g), (4, 4));
    assert_eq!(held(&s, &w2, &c), (2, 2));
}
