//! Created assets on rule version 12 composed over the shipped rows 10
//! and 11 (`assets::open` over row 11's definition), where identity
//! merges (rule version 10's `merges::open`), held transfers and pending
//! credits (row 11's) all run.
//!
//! A created asset's controller merges (1.18 and 1.22 as the code runs
//! them). An identity that controls a created asset and merges into
//! another keeps its place as the controller: its heir doesn't take it,
//! so no one can issue more of the asset. The heir's ASSET_MINT is
//! refused 0x1004 (NOT_AUTHORIZED_FOR_OBJECT) naming field 1, as the
//! handler refuses any principal but the controller. The asset's
//! balances sit at addresses, so neither the merge nor its units move
//! them. An heir rule is rule version 14's. While q is MERGING the
//! heir's mint is refused the same way and q's own transaction 0x020A
//! (PRINCIPAL_RECONCILING); once q is MERGED, q's is refused 0x210C
//! (MERGED). Both come at step 9, before signer resolution.
//!
//! The world is chain-tx's merge vector's (`vectors-merges.json`): p holds
//! the wallets A and B, q holds C, D and E, and a stranger F runs the
//! merge's steps. q creates the asset (CAPPED, so q controls it), C holding
//! its first issue, and mints some to B. Then q merges into p, signed by
//! every wallet of both sides, and F's steps run the merge to its end.
//!
//! A created asset's transfer under held transfers and pending credits:
//! its credit is never held and never pends (1.18),
//! so the meter's opWork is 66,400, the transfer's 55,300 and the
//! asset's three reads, read here from the executed transaction, and
//! step 9's admission counts the same.

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, Asset, Balance, Handle, IdentityImport, Principal};
use chain_exec::{membership, money, tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::{records, State};
use chain_tx::asset_ops::{supply, AssetCreate, AssetMint};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, unhex, B32, ZERO32};
use chain_tx::header::{SigEntry, ROLE_COSIGNER, ROLE_MERGE_SOURCE, ROLE_SIGNER};
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2 as NET};
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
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
const ONE: u128 = 1_000_000_000_000_000_000;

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

/// Rule version 12's created assets composed over the shipped row 11: the
/// first chain's entries through rule version 11, a day apart, as chain-tx's
/// tests/rule_versions.rs builds them, and `assets::open` over row 11's
/// definition.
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
    r.define(&d);
    assert!(r.assets() && r.runs(chain_tx::ops::code::IDENTITY_MERGE, 1), "created assets over the merges");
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

/// p (A, B) and q (C, D, E), the import done; A, C and F rich in the
/// currency, each paying its own transactions' fees.
fn genesis(v: &Json, r: &Rules) -> (State, B32, B32) {
    let m = &v["identityMerge"];
    let (p, q) = (b32(&m["p"]), b32(&m["q"]));
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    identity(&mut s, &p, &[wallet("A").address(), wallet("B").address()], "pee");
    identity(&mut s, &q, &[wallet("C").address(), wallet("D").address(), wallet("E").address()], "queue");
    for w in ["A", "C", "F"] {
        let k = keys::balance(HolderKind::Address, &address_word(&wallet(w).address()), &r.currency_asset);
        typed::put(&mut s, &k, &Balance { amount: RICH }).unwrap();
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

/// MEME, CAPPED: the creating identity controls it; 100 of its 1,000
/// issued at once, to the signing wallet.
fn capped() -> Op {
    Op::AssetCreate(AssetCreate {
        symbol: "MEME".into(),
        decimals: 18,
        cap: 1_000 * ONE,
        supply_mode: supply::CAPPED,
        initial_supply: 100 * ONE,
        metadata_cid: vec![],
    })
}

/// The asset a signed ASSET_CREATE made.
fn created_id(bytes: &[u8]) -> B32 {
    ids::object_id(&SignedTx::decode(bytes).unwrap().tx_id().unwrap(), 0, ids::kind::ASSET)
}

fn mint(asset_id: B32, to: [u8; 20], amount: u128) -> Op {
    Op::AssetMint(AssetMint { asset_id, amount, recipient_kind: RECIPIENT_ADDRESS, recipient: address_word(&to) })
}

/// What each of A, B, C, D, E holds of `asset`, at its address.
fn holdings(s: &State, asset: &B32) -> Vec<u128> {
    ["A", "B", "C", "D", "E"]
        .iter()
        .map(|w| money::balance(s, HolderKind::Address, &address_word(&wallet(w).address()), asset).unwrap())
        .collect()
}

#[test]
fn the_heir_of_an_assets_controller_cant_issue_it() {
    let (v, r) = (vectors(), rules());
    let (mut s, p, q) = genesis(&v, &r);
    let (a, b, c) = (wallet("A"), wallet("B"), wallet("C"));

    // q creates MEME, CAPPED: q controls it, C holds its first 100.
    let created = signed_op(&v, &r, &q, &capped(), &c, 0);
    apply(&mut s, &r, &created, (0, 0), "q creates the asset");
    let meme = created_id(&created);
    // q issues 50 more, to B, a wallet of p.
    apply(&mut s, &r, &signed_op(&v, &r, &q, &mint(meme, b.address(), 50 * ONE), &c, 1), (0, 0), "q issues to B");
    let asset = |s: &State| typed::get::<Asset, _>(s, &keys::asset(&meme)).unwrap();
    assert_eq!((asset(&s).controller, asset(&s).issued), (q, 150 * ONE));
    let held = [0, 50 * ONE, 100 * ONE, 0, 0];
    assert_eq!(holdings(&s, &meme), held);
    let currency = |s: &State| holdings(s, &r.currency_asset);
    let before = currency(&s);

    // q merges into p, every wallet of both sides signing; F's steps run
    // its units to the end.
    apply(&mut s, &r, &merge(&v, &r), (0, 0), "q merges into p");
    let qq = typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap();
    assert_eq!((qq.status, qq.merged_into), (Principal::MERGING, p));
    assert_eq!(chain_exec::bindings::bound_wallets(&s, &p).unwrap().len(), 5, "q's wallets are p's");
    // While q is MERGING: the heir's mint runs to the handler and is
    // refused 0x1004 naming field 1, as for any principal but the
    // controller; q's own transaction stops at step 9, 0x020A
    // (PRINCIPAL_RECONCILING), before signer resolution.
    let refused = (codes::NOT_AUTHORIZED_FOR_OBJECT, Reject::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, 0).detail);
    let by_p = signed_op(&v, &r, &p, &mint(meme, a.address(), ONE), &a, 1);
    apply(&mut s, &r, &by_p, refused, "p's mint while q merges");
    let (code, detail, diff) = run(&s, &r, &signed_op(&v, &r, &q, &mint(meme, c.address(), ONE), &c, 2));
    assert_eq!((code, detail, diff.is_none()), (codes::PRINCIPAL_RECONCILING, 0, true), "q's mint while q merges");
    assert_eq!(asset(&s).issued, 150 * ONE);
    let mut steps = 0;
    while records::exists(&s, &keys::merge_work_of(&p)).unwrap() {
        assert!(steps < 64, "the merge ends");
        apply(&mut s, &r, &step(&v, &r, steps), (0, 0), "a step");
        steps += 1;
    }
    assert_eq!(typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap().status, Principal::MERGED);
    let pp = typed::get::<Principal, _>(&s, &keys::principal(&p)).unwrap();
    assert_eq!(pp.merged_from, vec![q], "p lists q as merged into it");

    // The asset is still q's: neither the merge nor its units touch it or
    // any of its balances, each at its address. The wallets' currency
    // stays where it was too: A, entry 0's wallet, pays whatever the
    // merge costs, and F its steps.
    assert_eq!(asset(&s), Asset { controller: q, issued: 150 * ONE, ..asset(&s) });
    assert_eq!(holdings(&s, &meme), held);
    let after = currency(&s);
    assert!(after[0] <= before[0], "A gains nothing");
    assert_eq!(after[1..], before[1..], "B, C, D and E keep their currency");

    // The heir's ASSET_MINT, by entry 0's wallet A and by C, now p's: 0x1004
    // naming field 1, as while q merged. Nothing is issued, and the fee is
    // all that moves.
    apply(&mut s, &r, &signed_op(&v, &r, &p, &mint(meme, a.address(), ONE), &a, 2), refused, "p's mint by A");
    // (A nonce per principal and key: C's first for p.)
    apply(&mut s, &r, &signed_op(&v, &r, &p, &mint(meme, a.address(), ONE), &c, 0), refused, "p's mint by C");
    assert_eq!(asset(&s), Asset { controller: q, issued: 150 * ONE, ..asset(&s) });
    assert_eq!(holdings(&s, &meme), held);
    // q has no wallet left, and step 9 refuses a MERGED principal's
    // transaction 0x210C (MERGED) before signer resolution: no one can
    // issue more.
    let (code, detail, diff) = run(&s, &r, &signed_op(&v, &r, &q, &mint(meme, c.address(), ONE), &c, 2));
    assert_eq!((code, detail, diff.is_none()), (codes::MERGED, 0, true), "q's mint after its merge");
    assert_eq!(asset(&s).issued, 150 * ONE);
}

#[test]
fn a_created_assets_transfer_meters_1_18s_figure_under_held_transfers() {
    let (v, r) = (vectors(), rules());
    assert!(r.held_transfers && r.pending_credits, "row 11 holds transfers; credits may pend");
    let (mut s, _, q) = genesis(&v, &r);
    let (c, g, h) = (wallet("C"), wallet("G"), wallet("H"));
    // G, an address account in no identity, pays its own fees.
    let kg = keys::balance(HolderKind::Address, &address_word(&g.address()), &r.currency_asset);
    typed::put(&mut s, &kg, &Balance { amount: RICH }).unwrap();
    let created = signed_op(&v, &r, &q, &capped(), &c, 0);
    apply(&mut s, &r, &created, (0, 0), "q creates the asset");
    let meme = created_id(&created);
    apply(&mut s, &r, &signed_op(&v, &r, &q, &mint(meme, g.address(), 50 * ONE), &c, 1), (0, 0), "q issues to G");
    // G sends 10 to H, principal zero.
    let send = Op::BalanceTransfer(BalanceTransfer {
        asset_id: meme,
        amount: 10 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&h.address()),
        memo: [0; 32],
    });
    let e = outcome(&s, &r, &signed_op(&v, &r, &ZERO32, &send, &g, 0)).expect("admitted");
    assert_eq!((e.code, e.detail), (0, 0));
    // The meter: the transfer's opWork and the asset's three reads, no
    // held credit and no pending record; step 9 counts the same.
    assert_eq!(e.op_work, 66_400, "1.18's opWork, from the meter");
    assert_eq!(chain_tx::work::admission_op_work(&send, &r), Some(e.op_work));
    assert!(e.handler_bytes <= 564, "within a fresh recipient's 564 bytes: {}", e.handler_bytes);
    s.apply(&e.diff).unwrap();
    // Credited at once: H holds the 10, G the rest.
    let at = |w: &Wallet| money::balance(&s, HolderKind::Address, &address_word(&w.address()), &meme).unwrap();
    assert_eq!((at(&g), at(&h)), (40 * ONE, 10 * ONE));
}
