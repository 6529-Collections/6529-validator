//! AUTH kinds 5 and 6 and check 7's top (P61 "A contract wallet's
//! delegate: rule version 19", "A delegate's validator authorization",
//! proposed), through `apply_items` and the pool's `check_account`, with
//! the parties of the spec's vectors (`vectors-delegates.json`):
//! - group `authorization`, each case after the digest's, in its order:
//!   a kind 5's signer, the item naming key 1 so that one the signer takes
//!   applies whole, and what an applied one writes;
//! - a kind 6's signer, its refusals at the kind's own fields;
//! - check 7's top in its order, before 0x2C11 and 0x2C28, for kinds 1, 2,
//!   5 and 6, and not under rule version 18;
//! - a kind 5's work, a kind 1's and one read, the WalletDelegate record.
//!
//! chain-tx's delegates_auth holds the forms, the digests, the bytes and
//! every case of group `authVersionTop`.

use super::*;
use chain_tx::approvals::APPROVALS_CONTRACT;
use chain_tx::consensus::{GrantAuthorization, AUTH_VERSION_FAR, AUTH_VERSION_TOP, DELEGATE_SEQ_FIELD};
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;
use serde_json::Value as Json;

const FILE: &[u8] = include_bytes!("../../../../../chain-tx/vectors/spec/vectors-delegates.json");

fn file() -> Json {
    serde_json::from_slice(FILE).unwrap()
}

fn a20(j: &Json) -> [u8; 20] {
    chain_tx::hash::unhex(j.as_str().unwrap()).and_then(|b| b.try_into().ok()).unwrap()
}

/// The vectors' block time, which the appointment's record holds.
const TAU: u64 = 1_797_390_000_000;

/// The vectors' parties by their labels: W and X contract wallets, D and
/// E delegates, T a stranger and K a key wallet.
struct Parties {
    w: [u8; 20],
    x: [u8; 20],
    d: Wallet,
    e: Wallet,
    t: Wallet,
    k: Wallet,
}

/// A contract wallet's address in the vectors: the last 20 bytes of
/// keccak256 of its label.
fn contract(label: &[u8]) -> [u8; 20] {
    chain_tx::hash::keccak256(label)[12..].try_into().unwrap()
}

fn parties(f: &Json) -> Parties {
    let pt = &f["parties"];
    let p = Parties {
        w: contract(b"P61 delegates contract wallet W"),
        x: contract(b"P61 delegates contract wallet X"),
        d: Wallet::from_seed(b"P61 delegates delegate D"),
        e: Wallet::from_seed(b"P61 delegates delegate E"),
        t: Wallet::from_seed(b"P61 delegates stranger T"),
        k: Wallet::from_seed(b"P61 delegates key wallet K"),
    };
    assert_eq!((p.w, p.x), (a20(&pt["W"]), a20(&pt["X"])));
    assert_eq!((p.d.address(), p.e.address()), (a20(&pt["D"]), a20(&pt["E"])));
    assert_eq!((p.t.address(), p.k.address()), (a20(&pt["T"]), a20(&pt["K"])));
    assert_eq!(pt["blockTime"].as_u64(), Some(TAU));
    p
}

/// `fixture::sched`'s rules at rule version `version`, the approvals' and
/// the delegates' flags set and approvalsContract the vectors': 19 runs
/// the delegates, and 18 does not. The join rules run in both.
fn delegates_at(version: u32) -> Schedule {
    let open = |r: &Rules| Rules {
        version,
        eth_approvals: true,
        wallet_delegates: true,
        approvals_contract: APPROVALS_CONTRACT,
        ..r.clone()
    };
    let sc = sched(2).map_rule_sets(open);
    let r = sc.rules_at(1).unwrap();
    assert_eq!(r.wallet_delegates(), version >= chain_tx::wallet_delegates::RULE_VERSION);
    assert!(r.grant_join_open() && chain_tx::approvals::gate_open(r));
    sc
}

/// TDH day N0 applied for the parties, W and X proven as approval
/// signers, and W's delegate D, seq 1, appointed at the vectors' time.
fn delegates_world(p: &Parties) -> (State, HeldLists) {
    let weights = [p.w, p.x, p.d.address(), p.e.address(), p.k.address()].map(|a| (a, 100));
    let (mut s, held) = world(&weights);
    crate::approvals::prove_signer(&mut s, &p.w).unwrap();
    crate::approvals::prove_signer(&mut s, &p.x).unwrap();
    crate::wallet_delegates::write_record(&mut s, &p.w, p.d.address(), TAU).unwrap();
    (s, held)
}

/// An authorization of `w`'s address account at `version`, naming test
/// keys `ks` with proofs that bind `w`, not yet signed.
fn chain_item(w: [u8; 20], version: u64, ks: &[(u8, u16)]) -> Authorization {
    let keys = ks
        .iter()
        .map(|&(seed, share)| {
            let pubkey = [seed; 48];
            AuthKey { pubkey, share, pop: mark(&pop_digest(&NID, &validator_key_id(&pubkey), &w), 1) }
        })
        .collect();
    Authorization {
        wallet: w,
        principal: ZERO32,
        auth_version: version,
        ref_block_number: 0,
        ref_block_hash: ZERO32,
        machine_group: ZERO32,
        keys,
        limited_key: None,
        wallet_signature: [0; 65],
    }
}

/// A kind 1: `it` signed by `by` in the wallet's own form.
fn own(by: &Wallet, mut it: Authorization) -> AuthItem {
    it.wallet_signature = by.sign(&it.digest(&NID, main_domain().domain()));
    AuthItem::Authorization(Box::new(it))
}

/// A kind 5 naming `seq`: `it` signed by `by` in the delegate's form under
/// `signed`.
fn by_delegate(by: &Wallet, mut it: Authorization, seq: u64, signed: u64) -> AuthItem {
    it.wallet_signature = by.sign(&it.delegate_digest(&NID, main_domain().domain(), signed).unwrap());
    AuthItem::ByDelegate(Box::new(it), seq)
}

/// A daily grant of `w`'s address account at `version` naming test keys
/// `ks` with daily proofs, its block `ref_block_number`, not yet signed.
fn grant_item(w: [u8; 20], version: u64, ks: &[(u8, u16)], ref_block_number: u64) -> GrantAuthorization {
    let rd = *main_domain().domain();
    let keys = ks
        .iter()
        .map(|&(seed, share)| {
            let pubkey = [seed; 48];
            AuthKey { pubkey, share, pop: mark(&daily_pop_digest(&rd, &validator_key_id(&pubkey), &w), 1) }
        })
        .collect();
    GrantAuthorization {
        wallet: w,
        auth_version: version,
        ref_block_number,
        ref_block_hash: ZERO32,
        keys,
        wallet_signature: [0; 65],
    }
}

/// A kind 2: `g` signed by `by` in the account's own form.
fn own_grant(by: &Wallet, mut g: GrantAuthorization) -> AuthItem {
    g.wallet_signature = by.sign(&g.authorization().grant_digest(main_domain().domain()).unwrap());
    AuthItem::Grant(g)
}

/// A kind 6 naming `seq`: `g` signed by `by` in the delegate's form under
/// `signed`.
fn grant_by(by: &Wallet, mut g: GrantAuthorization, seq: u64, signed: u64) -> AuthItem {
    let digest = g.authorization().delegate_grant_digest(main_domain().domain(), signed).unwrap();
    g.wallet_signature = by.sign(&digest);
    AuthItem::GrantByDelegate(g, seq)
}

/// One item as a block's AUTH at `slot` under `sc`, applied to `s` where
/// it applies; its refusal, at item 0.
fn apply_at(s: &mut State, held: &HeldLists, sc: &Schedule, slot: u64, item: AuthItem) -> Result<Vec<Applied>, Reject> {
    try_items_in(s, held, slot, &[item], sc).unwrap().map_err(|r| {
        assert_eq!(r.item, 0);
        r.reject
    })
}

/// `apply_at` slot 1 on a copy of `s`, which stays as it was.
fn on_copy(s: &State, held: &HeldLists, sc: &Schedule, item: AuthItem) -> Result<(), Reject> {
    apply_at(&mut s.copy_full(), held, sc, 1, item).map(|_| ())
}

/// A case's code and detail word, `Ok` for code 0.
fn want(c: &Json) -> Result<(), Reject> {
    let word = |k: &str| u32::from_str_radix(c[k].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    match u16::try_from(word("code")).unwrap() {
        0 => Ok(()),
        code => Err(Reject { code, detail: word("detail") }),
    }
}

/// Group `authorization`, each case after the digest's in the file's
/// order, on the state the reference's world has there: D appointed, then
/// E, then D twice more, then D's own address proven an approval signer.
/// Each item is W's authorization naming key 1, so one the signer takes
/// applies whole; "applied" is the first's writes.
#[test]
fn a_delegates_authorization_the_spec_cases() {
    let f = file();
    let p = parties(&f);
    let cases = f["authorization"].as_array().unwrap();
    assert_eq!(cases.len(), 20);
    let (on, off) = (delegates_at(19), delegates_at(18));
    let (mut s, held) = delegates_world(&p);
    let (w, d) = (p.w, p.d.address());
    let kind5 = |by: &Wallet, wallet: [u8; 20], seq: u64, signed: u64| {
        by_delegate(by, chain_item(wallet, 1, &[(1, 1)]), seq, signed)
    };
    // Case `i` of the file: its kind, the seq the item names and the
    // record's, then the code and detail an item so built gets.
    let check = |s: &State, sc: &Schedule, i: usize, item: AuthItem| {
        let c = &cases[i];
        let name = c["case"].as_str().unwrap();
        let (kind, seq, wallet) = match &item {
            AuthItem::ByDelegate(it, seq) => (5, Some(*seq), it.wallet),
            AuthItem::Authorization(it) => (1, None, it.wallet),
            _ => unreachable!("a kind 1 or a kind 5"),
        };
        assert_eq!(c["kind"].as_u64(), Some(kind), "{name}");
        if let Some(seq) = seq {
            let record = crate::wallet_delegates::record(s, &wallet).unwrap().map_or(0, |r| r.seq);
            assert_eq!((c["delegateSeq"].as_u64(), c["recordSeq"].as_u64()), (Some(seq), Some(record)), "{name}");
        }
        assert_eq!(on_copy(s, &held, sc, item), want(c), "{name}");
    };
    check(&s, &on, 1, kind5(&p.d, w, 1, 1));
    // Applied: D's Receivable written, the v1 value, and W's as it was.
    let after = &cases[2]["after"];
    let mut t = s.copy_full();
    let got = apply_at(&mut t, &held, &on, 1, kind5(&p.d, w, 1, 1)).unwrap();
    assert_eq!((got[0].account, got[0].receivable), (address_word(&w), Some(d)));
    let receivables = after["receivable"].as_array().unwrap();
    assert_eq!(receivables.len(), 2);
    for r in receivables {
        let at = a20(&r["address"]);
        let value = chain_tx::hash::unhex(r["value"].as_str().unwrap()).unwrap();
        assert_eq!(t.get(&keys::receivable(&at)).unwrap(), Some(value));
    }
    let rec = crate::wallet_delegates::record(&t, &w).unwrap().unwrap();
    let wd = &after["walletDelegate"][0];
    assert_eq!((a20(&wd["wallet"]), a20(&wd["delegate"])), (w, rec.delegate));
    assert_eq!((wd["seq"].as_u64(), wd["setAtMs"].as_u64()), (Some(rec.seq), Some(rec.set_at_ms)));
    assert_eq!(va(&t, &address_word(&w)).keys, 1, "key 1 named");
    check(&s, &on, 3, own(&p.d, chain_item(w, 1, &[(1, 1)])));
    check(&s, &off, 4, kind5(&p.d, w, 1, 1));
    let zero = on.clone().map_rule_sets(|r| Rules { approvals_contract: [0; 20], ..r.clone() });
    check(&s, &zero, 5, kind5(&p.d, w, 1, 1));
    let frozen = on.clone().map_rule_sets(|r| Rules { eth_input_frozen: 1, ..r.clone() });
    check(&s, &frozen, 6, kind5(&p.d, w, 1, 1));
    check(&s, &on, 7, kind5(&p.t, w, 1, 1));
    check(&s, &on, 8, kind5(&p.d, p.x, 0, 0));
    check(&s, &on, 9, kind5(&p.d, w, 2, 2));
    check(&s, &on, 10, kind5(&p.d, w, 1, 2));
    check(&s, &on, 11, own(&p.d, chain_item(d, 1, &[(2, 1)])));
    crate::wallet_delegates::write_record(&mut s, &w, p.e.address(), TAU + 1_000).unwrap();
    check(&s, &on, 12, kind5(&p.d, w, 1, 1));
    check(&s, &on, 13, kind5(&p.d, w, 2, 2));
    check(&s, &on, 14, kind5(&p.e, w, 2, 2));
    check(&s, &on, 15, kind5(&p.e, w, 1, 1));
    crate::wallet_delegates::write_record(&mut s, &w, d, TAU + 2_000).unwrap();
    check(&s, &on, 16, kind5(&p.d, w, 1, 1));
    check(&s, &on, 17, kind5(&p.d, w, 3, 3));
    crate::wallet_delegates::write_record(&mut s, &w, d, TAU + 3_000).unwrap();
    check(&s, &on, 18, kind5(&p.d, w, 3, 3));
    crate::approvals::prove_signer(&mut s, &d).unwrap();
    check(&s, &on, 19, kind5(&p.d, w, 4, 4));
    assert_eq!(Reject::field(codes::STALE_VERSION, DELEGATE_SEQ_FIELD, 0).detail, 0x000A_0000);
}

/// A kind 6 is a kind 2 that the account's delegate signed: its signer's
/// refusals at the kind's own fields, the signature 6 and `delegateSeq`
/// 7; applied, the delegate's Receivable written and the account's source
/// GRANT; check 6a as a kind 2's. Rule version 18 holds no kind 6, and
/// rule version 19 none outside the join rules, where a kind 5 still runs.
#[test]
fn a_delegates_grant_at_its_own_fields() {
    let p = parties(&file());
    let (s, held) = delegates_world(&p);
    let (on, off) = (delegates_at(19), delegates_at(18));
    let (w, d) = (p.w, p.d.address());
    let kind6 = |by: &Wallet, seq: u64, signed: u64| grant_by(by, grant_item(w, 1, &[(1, 1)], 0), seq, signed);
    let at = |code: u16, field: u32| Err(Reject::field(code, field, 0));
    let mut t = s.copy_full();
    let got = apply_at(&mut t, &held, &on, 1, kind6(&p.d, 1, 1)).unwrap();
    assert_eq!((got[0].receivable, got[0].source), (Some(d), Some(AuthSource::GRANT)));
    assert_eq!(on_copy(&s, &held, &on, kind6(&p.t, 1, 1)), at(codes::BAD_SIGNATURE, 6));
    assert_eq!(on_copy(&s, &held, &on, kind6(&p.d, 2, 2)), at(codes::STALE_VERSION, 7));
    assert_eq!(on_copy(&s, &held, &on, kind6(&p.d, 1, 2)), at(codes::BAD_SIGNATURE, 6));
    assert_eq!(on_copy(&s, &held, &on, kind6(&p.e, 1, 1)), at(codes::BAD_SIGNATURE, 6));
    let no_kind = Err(Reject::new(codes::AUTH_KIND));
    assert_eq!(on_copy(&s, &held, &off, kind6(&p.d, 1, 1)), no_kind);
    let closed = on.clone().map_rule_sets(|r| Rules { currency_asset: chain_tx::ids::asset_6529(), ..r.clone() });
    assert!(!closed.rules_at(1).unwrap().grant_join_open());
    assert_eq!(on_copy(&s, &held, &closed, kind6(&p.d, 1, 1)), no_kind);
    let kind5 = by_delegate(&p.d, chain_item(w, 1, &[(1, 1)]), 1, 1);
    assert_eq!(on_copy(&s, &held, &closed, kind5.clone()), Ok(()), "a kind 5 outside the join rules");
    // Check 6a: after a kind 5, the account's source is CHAIN.
    let mut c = s.copy_full();
    apply_at(&mut c, &held, &on, 1, kind5).unwrap();
    assert_eq!(on_copy(&c, &held, &on, kind6(&p.d, 1, 1)), at(codes::AUTH_GRANT_CLOSED, 1));
    // A delegate whose own address signs by approval.
    let mut a = s.copy_full();
    crate::approvals::prove_signer(&mut a, &d).unwrap();
    assert_eq!(on_copy(&a, &held, &on, kind6(&p.d, 1, 1)), at(codes::KEY_ON_APPROVAL_WALLET, 6));
}

/// Check 7's top (0x2C2A AUTH_VERSION_FAR) at the `authVersion` field, 3
/// in kinds 1 and 5 and 2 in kinds 2 and 6, after its first part and
/// before the rest of check 7: a revoke for an account that names no key
/// (0x2C11) and a block out of reach (0x2C28) report it when over the
/// top, and their own code within it. Under rule version 18 none. The
/// pool's first checks refuse with it too.
#[test]
fn check_7s_top_in_its_order() {
    let p = parties(&file());
    let (s0, held) = delegates_world(&p);
    let (on, off) = (delegates_at(19), delegates_at(18));
    let (w, k, e) = (p.w, p.k.address(), p.e.address());
    let top = AUTH_VERSION_TOP;
    let far = |field: u32| Err(Reject::field(AUTH_VERSION_FAR, field, 0));
    // The day after the setup's items, as an account names keys once a day.
    let next_day =
        |s: &State, sc: &Schedule, item: AuthItem| apply_at(&mut s.copy_full(), &held, sc, 5, item).map(|_| ());
    // W's and K's accounts at authVersion 8, naming no key: one key named
    // at 7, then revoked.
    let mut s = s0.copy_full();
    apply_at(&mut s, &held, &on, 1, by_delegate(&p.d, chain_item(w, 7, &[(1, 1)]), 1, 1)).unwrap();
    apply_at(&mut s, &held, &on, 1, by_delegate(&p.d, chain_item(w, 8, &[]), 1, 1)).unwrap();
    apply_at(&mut s, &held, &on, 1, own(&p.k, chain_item(k, 7, &[(2, 1)]))).unwrap();
    apply_at(&mut s, &held, &on, 1, own(&p.k, chain_item(k, 8, &[]))).unwrap();
    for x in [w, k] {
        let v = va(&s, &address_word(&x));
        assert_eq!((v.auth_version, v.keys), (8, 0));
    }
    let kind5 = |version: u64, ks: &[(u8, u16)]| by_delegate(&p.d, chain_item(w, version, ks), 1, 1);
    let kind1 = |version: u64, ks: &[(u8, u16)]| own(&p.k, chain_item(k, version, ks));
    let keys_at_7 = Err(Reject::field(codes::AUTH_KEYS, 7, 0));
    assert_eq!(next_day(&s, &on, kind5(9 + top, &[])), far(3), "over the top, a revoke of no key");
    assert_eq!(next_day(&s, &on, kind5(9, &[])), keys_at_7, "within it");
    assert_eq!(next_day(&s, &on, kind1(9 + top, &[])), far(3));
    assert_eq!(next_day(&s, &on, kind1(9, &[])), keys_at_7);
    assert_eq!(next_day(&s, &on, kind5(8 + top, &[(3, 1)])), Ok(()), "2^32 above: taken");
    assert_eq!(next_day(&s, &on, kind5(u64::MAX, &[(3, 1)])), far(3));
    assert_eq!(next_day(&s, &on, kind1(8 + top, &[(4, 1)])), Ok(()));
    assert_eq!(next_day(&s, &on, kind1(u64::MAX, &[(4, 1)])), far(3));
    assert_eq!(next_day(&s, &off, kind1(u64::MAX, &[(4, 1)])), Ok(()), "rule version 18");
    // Kinds 2 and 6: W's and E's grants at authVersion 7, each naming a
    // key; a block out of reach.
    let cutoff = typed::get::<TdhDay, _>(&s0, &keys::tdh_day(N0)).unwrap().cutoff_number;
    let (near, out) = (cutoff + REF_BLOCK_MARGIN, cutoff + REF_BLOCK_MARGIN + 1);
    let mut g = s0.copy_full();
    apply_at(&mut g, &held, &on, 1, grant_by(&p.d, grant_item(w, 7, &[(5, 1)], near), 1, 1)).unwrap();
    apply_at(&mut g, &held, &on, 1, own_grant(&p.e, grant_item(e, 7, &[(6, 1)], near))).unwrap();
    let kind6 = |version: u64, block: u64| grant_by(&p.d, grant_item(w, version, &[(7, 1)], block), 1, 1);
    let kind2 = |version: u64, block: u64| own_grant(&p.e, grant_item(e, version, &[(8, 1)], block));
    let ref_at_3 = Err(Reject::field(codes::AUTH_REF_BLOCK, 3, 0));
    assert_eq!(next_day(&g, &on, kind6(8 + top, out)), far(2), "over the top, a block out of reach");
    assert_eq!(next_day(&g, &on, kind6(8, out)), ref_at_3, "within it");
    assert_eq!(next_day(&g, &on, kind2(8 + top, out)), far(2));
    assert_eq!(next_day(&g, &on, kind2(8, out)), ref_at_3);
    assert_eq!(next_day(&g, &on, kind6(7 + top, near)), Ok(()), "2^32 above: taken");
    assert_eq!(next_day(&g, &on, kind6(u64::MAX, near)), far(2));
    assert_eq!(next_day(&g, &on, kind2(u64::MAX, near)), far(2));
    assert_eq!(next_day(&g, &off, kind2(u64::MAX, near)), Ok(()), "rule version 18");
    // A first grant, for an account with no ValidatorAuth: at most 2^32.
    let first = |version: u64| grant_by(&p.d, grant_item(w, version, &[(9, 1)], near), 1, 1);
    assert_eq!(next_day(&s0, &on, first(top)), Ok(()));
    assert_eq!(next_day(&s0, &on, first(top + 1)), far(2));
    // The pool's first checks, a kind 1's, the day after the setup.
    let (r, params) = (day_list(), Params::new(on.rules_at(5).unwrap().clone()));
    let cx = Cx8 {
        slot: 5,
        parent_slot: 4,
        parent_root: [0; 32],
        sched: &on,
        names: &EveryHolder,
        bls: &Marked,
        rosters: &r,
    };
    let env = Env {
        block: Block { height: 2, time_ms: on.slot_start_ms(5).unwrap() },
        params: &params,
        tdh: &held,
        entry_ordinal: &crate::EntryOrdinal::new(),
    };
    let pooled = |version: u64| check_account(&s, &cx, &env, &chain_item(k, version, &[(4, 1)])).unwrap();
    assert_eq!(pooled(9 + top), far(3));
    assert_eq!(pooled(9), Ok(()));
}

/// The logs' clock with each rule set the first chain's at rule version
/// 19, composed as the identity exit tests compose it. The champions'
/// preview builds the table's rows through row 16, so row 6's prices.
/// Co-signing, rule version 18's approvals and rule version 19's
/// delegates are opened over it. The slots, epochs and committees stay
/// the logs'.
fn first_chain_delegates() -> Schedule {
    use chain_tx::approvals as ap;
    use chain_tx::{cosign, wallet_delegates as wd};
    let fc = Rules::champions_preview(NID);
    let fc = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..fc }, cosign::FROM_RULE_VERSION);
    let fc = ap::opened(Rules { version: ap::RULE_VERSION, ..fc }, APPROVALS_CONTRACT);
    let fc = wd::opened(Rules { version: wd::RULE_VERSION, ..fc }, APPROVALS_CONTRACT);
    let on = sched(2).map_rule_sets(|r| Rules {
        slot_ms: r.slot_ms,
        slots_per_epoch: r.slots_per_epoch,
        committee_cap: r.committee_cap,
        max_committees_per_slot: r.max_committees_per_slot,
        vote_inclusion_epochs: r.vote_inclusion_epochs,
        ..fc.clone()
    });
    let r = on.rules_at(1).unwrap();
    assert_eq!(r.version, 19);
    assert!(r.wallet_delegates() && r.eth_approvals());
    on
}

/// A kind 5's work is a kind 1's and one read, the WalletDelegate record:
/// the Receivable it reads and writes is the delegate's in place of the
/// wallet's. Each is its account's first, naming one key; the difference
/// is the vectors' 82,100 - 78,400. Those are the first chain's prices: a
/// read is 3,700 there, row 6's table keeping rule version 1's AUTH
/// prices. The clock's own rule set L reads at 500, so the items here run
/// at the first chain's rule set (`first_chain_delegates`).
#[test]
fn a_delegates_item_reads_one_record_more() {
    let f = file();
    let p = parties(&f);
    let (s, held) = delegates_world(&p);
    let on = first_chain_delegates();
    let (k, d) = (p.k.address(), p.d.address());
    let k1 = apply_at(&mut s.copy_full(), &held, &on, 1, own(&p.k, chain_item(k, 1, &[(1, 1)]))).unwrap();
    let item = by_delegate(&p.d, chain_item(p.w, 1, &[(1, 1)]), 1, 1);
    let k5 = apply_at(&mut s.copy_full(), &held, &on, 1, item).unwrap();
    assert_eq!((k1[0].receivable, k5[0].receivable), (Some(k), Some(d)));
    let (a, b) = (k1[0].work, k5[0].work);
    assert_eq!((b.reads, b.writes, b.cap_wallets), (a.reads + 1, a.writes, a.cap_wallets));
    let read = on.rules_at(1).unwrap().prices().auth().read();
    let prices = &f["prices"];
    let row = |name: &str| prices[name].as_u64().unwrap();
    assert_eq!(b.ru - a.ru, read);
    assert_eq!(read, row("authItemDelegate") - row("authItem"));
}
