//! Champions receive ordinary Proxy TDH, subject to the same cap and
//! settlement as every other eligible identity.
use super::*;
use crate::typed::{Champion, Principal};
use chain_state::keys::HolderKind;
use chain_tx::{envelope::SignedTx, header::TxHeader, ops::Op, rules::Rules, sig::Native, testing::Wallet};

fn champion(w: &mut World, address: [u8; 20]) {
    let k = keys::principal(&E0.0);
    let mut p = typed::get::<Principal, _>(&w.s, &k).unwrap();
    p.flags |= chain_tx::champions::PRINCIPAL_CHAMPION;
    typed::put(&mut w.s, &k, &p).unwrap();
    let rec = Champion { founder: H.0, charter_hash: [8; 32], daily_out_cap: u128::MAX / 2, ..Default::default() };
    typed::put(&mut w.s, &keys::champion(&E0.0), &rec).unwrap();
    crate::champions::mark_wallet(&mut w.s, &address).unwrap();
}

fn current() -> Params {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=19 {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(values) = chain_tx::versions::entry_params(v) {
            r.apply_params(&values).unwrap();
        }
        assert!(!r.accepts_op(0x1109, 1));
    }
    assert!(r.joint_19() && r.accepts_op(0x0801, 1));
    assert!(r.wallet_only_ops.contains(&0x0801));
    assert!(!r.grant_ops.contains(&0x0801));
    Params::new(r)
}

fn body(amount: u64) -> PtdhGrant {
    PtdhGrant {
        scope: GrantScope { decisions: vec![D_MEMES], ..Default::default() },
        end_day: DAY + 2,
        grantees: vec![PtdhGrantee { kind: PRINCIPAL, id: E0.0 }],
        amounts: vec![amount],
    }
}

fn signed(p: &Params, who: &Wallet, principal: B32, nonce: u64, op: Op) -> (B32, Vec<u8>) {
    let at = crate::handlers::testkit::BLOCK.time_ms;
    let h = TxHeader {
        rule_version: p.rules.version,
        principal,
        key_type: 1,
        key_id: who.key_id(),
        nonce,
        not_before: at - 1000,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: p.rules.max_tx_work,
        ..Default::default()
    };
    let mut t = SignedTx {
        network_id: p.rules.network_id,
        header: h,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = t.tx_id().unwrap();
    t.signatures.push(who.entry(&id));
    (id, t.encode().unwrap())
}

fn apply(w: &mut World, p: &Params, bytes: &[u8], want: u16) {
    apply_at(w, p, bytes, want, crate::handlers::testkit::BLOCK);
}

fn apply_at(w: &mut World, p: &Params, bytes: &[u8], want: u16, block: Block) {
    let env = Env { block, params: p, tdh: &w.lists, entry_ordinal: &EntryOrdinal::new() };
    let view = chain_state::state::Recorder::new(&w.s);
    let (a, z) = crate::tx::admit_signed_at(&view, bytes, &p.rules, &block, &Native).unwrap();
    let outcome = crate::tx::execute_signed(&view, &env, &a, &z.cosigners).unwrap();
    let crate::TxOutcome::Executed(done) = outcome else { panic!("unexpected {outcome:?}") };
    assert_eq!(done.code, want, "{:04x} detail {:x}", a.op.code(), done.detail);
    assert!(done.ru_used <= p.rules.max_tx_work);
    let mut keys = view.keys();
    keys.extend(done.diff.keys().cloned());
    let roots = w.s.roots();
    let witness = w.s.witness(&keys).encode_witness();
    let mut replay = chain_state::State::decode_witness(&witness, &roots.0, &roots.1).unwrap();
    let (b, sigs) = crate::tx::admit_signed_at(&replay, bytes, &p.rules, &block, &Native).unwrap();
    let env2 = Env { entry_ordinal: &EntryOrdinal::new(), ..env };
    let again = crate::tx::execute_signed(&replay, &env2, &b, &sigs.cosigners).unwrap();
    assert_eq!(again, crate::TxOutcome::Executed(done.clone()));
    replay.apply(&done.diff).unwrap();
    w.s.apply(&done.diff).unwrap();
    assert_eq!(w.s.roots(), replay.roots());
}

#[test]
fn signed_grant_replays_and_keeps_the_ordinary_limits() {
    let p = current();
    let a = Wallet::from_seed(b"grantor wallet");
    let b = Wallet::from_seed(b"champion wallet");
    let (mut w, scan) = world(&[((G.0, a.address()), 1_000_000), ((E0.0, b.address()), 1_000)]);
    champion(&mut w, b.address());
    for (id, address) in [(G.0, a.address()), (E0.0, b.address())] {
        if id == G.0 {
            records::write(&mut w.s, &keys::receivable(&address), vec![]).unwrap();
        }
        crate::money::credit(
            &mut w.s,
            HolderKind::Principal,
            &id,
            &p.rules.currency_asset,
            500_000_000_000_000_000_000,
        )
        .unwrap();
    }
    typed::put(
        &mut w.s,
        &keys::identity_import(),
        &typed::IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    let cast = |nonce, o| signed(&p, &a, G.0, nonce, Op::PtdhGrant(Box::new(o)));
    let (tx_id, valid) = cast(0, body(600_000));
    let id = ids::object_id(&tx_id, 0, ids::kind::PTDH_GRANT);
    let block = crate::handlers::testkit::BLOCK;
    let mut wrong = valid.clone();
    let pos = wrong.len() - 2;
    wrong[pos] ^= 1;
    assert!(crate::tx::admit_signed_at(&w.s, &wrong, &p.rules, &block, &Native).is_err());
    let mut repeated = body(100_000);
    repeated.grantees.push(repeated.grantees[0]);
    assert_eq!(
        crate::tx::admit_signed_at(&w.s, &cast(0, repeated).1, &p.rules, &block, &Native).unwrap_err(),
        Fail::Rule(Reject::field(codes::FIELD_RULE, 3, 2))
    );
    apply(&mut w, &p, &valid, 0);
    let expected = Some((crate::ptdh::status::PENDING, 600_000, 0, DAY));
    assert_eq!(grant_of(&w, &id), expected);
    let roots = w.s.roots();
    match crate::tx::admit_signed_at(&w.s, &valid, &p.rules, &block, &Native) {
        Err(Fail::Rule(e)) => assert_eq!(e.code, codes::NONCE),
        Err(e) => panic!("unexpected {e:?}"),
        Ok((admitted, z)) => {
            let env = Env { block, params: &p, tdh: &w.lists, entry_ordinal: &EntryOrdinal::new() };
            let out = crate::tx::execute_signed(&w.s, &env, &admitted, &z.cosigners).unwrap();
            assert!(matches!(out, crate::TxOutcome::Inadmissible(e) if e.code == codes::NONCE), "{out:?}");
        }
    }
    assert_eq!(w.s.roots(), roots);
    for (nonce, o, code) in [
        (1, body(400_001), codes::PTDH_CAP),
        (2, PtdhGrant { end_day: DAY + 1, ..body(100_000) }, codes::PTDH_END_DAY),
        (3, PtdhGrant { end_day: DAY + 367, ..body(100_000) }, codes::PTDH_END_DAY),
        (4, PtdhGrant { end_day: 0, ..body(100_000) }, codes::PTDH_END_DAY),
    ] {
        let (bad_id, bytes) = cast(nonce, o);
        apply(&mut w, &p, &bytes, code);
        assert!(grant_of(&w, &ids::object_id(&bad_id, 0, ids::kind::PTDH_GRANT)).is_none());
        assert_eq!(grant_of(&w, &id), expected);
    }
    apply(&mut w, &p, &cast(5, body(400_000)).1, 0);

    // Both ordinary grants now exhaust the same cap. A real Champion wallet
    // cannot spend either until the settlement guard has completed.
    let ballot = |nonce, amount| {
        signed(
            &p,
            &b,
            E0.0,
            nonce,
            Op::VoteSet(VoteSet {
                decision_id: D_MEMES,
                expected_config_version: 1,
                entry_id: E_MEMES,
                amount,
                prior_vote_version: 0,
                budget_scope: SCOPE_DECISION,
            }),
        )
        .1
    };
    apply(&mut w, &p, &ballot(0, 1_001), codes::OVER_CREDIT);
    let first = blk(block.height + 1, block.time_ms + 1000);
    super::block(&mut w, &scan, &first, ALL);
    assert_eq!(grant_of(&w, &id), Some((ACTIVE, 600_000, 0, DAY)));
    apply_at(&mut w, &p, &ballot(1, 1_001_001), codes::OVER_CREDIT, first.at);
    apply_at(&mut w, &p, &ballot(2, 1_001_000), 0, first.at);
    assert_eq!(vote_of(&w, &E0.0).value, 1_001_000);
    w.advance(DAY + 1);
    super::block(&mut w, &scan, &blk(block.height + 2, at(DAY + 1, 6)), ALL);
    assert_eq!(grant_of(&w, &id), Some((ACTIVE, 600_000, 0, DAY)));
    w.advance(DAY + 2);
    super::block(&mut w, &scan, &blk(block.height + 3, at(DAY + 2, 6)), ALL);
    assert_eq!(grant_of(&w, &id), None);
    assert_eq!(vote_of(&w, &E0.0).value, 1_000);
}

#[test]
fn champion_credit_waits_for_settlement_and_cannot_be_granted_again() {
    let (mut w, params) = world(&[(G, 1_000_000), (E0, 1_000), (E1, 0)]);
    champion(&mut w, E0.1);
    let start = blk(99, at(DAY, 8));
    let (result, id) = grant(&mut w, &params, &start, G, E0.0, 600_000, 0x71);
    assert_eq!(result, Ok(()));
    let excess = Err(Fail::field(codes::OVER_CREDIT, 4));
    assert_eq!(vote(&mut w, &params, &start, E0, 1_001), excess);
    assert_eq!(vote(&mut w, &params, &start, G, 400_001), excess);
    let settled = blk(100, at(DAY, 9));
    block(&mut w, &params, &settled, ALL);
    assert_eq!(grant_of(&w, &id), Some((ACTIVE, 600_000, 0, DAY)));
    assert_eq!(vote(&mut w, &params, &settled, E0, 601_000), Ok(()));
    assert_eq!(vote(&mut w, &params, &settled, E0, 601_001), excess);
    assert_eq!(vote(&mut w, &params, &settled, G, 400_000), Ok(()));
    let before = w.s.roots();
    assert_eq!(
        grant(&mut w, &params, &settled, E0, E1.0, 2_000, 0x72).0,
        Err(Fail::Rule(Reject::field(codes::PTDH_CAP, 1, 1)))
    );
    let revoke = PtdhRevoke { grant_ids: vec![id] };
    assert_eq!(
        tx(&mut w, &params, &settled, E1, [0x73; 32], |s, c| crate::handlers::ptdh::revoke(s, c, &revoke)),
        Err(Fail::Rule(Reject::field(codes::PTDH_NOT_PARTY, 1, 1)))
    );
    assert_eq!(w.s.roots(), before);
    tx(&mut w, &params, &settled, E0, [0x74; 32], |s, c| crate::handlers::ptdh::revoke(s, c, &revoke)).unwrap();
    assert_eq!(grant_of(&w, &id), Some((ENDED, 0, 600_000, DAY + 1)));
    assert_eq!(vote(&mut w, &params, &settled, G, 400_001), excess);
    w.advance(DAY + 1);
    block(&mut w, &params, &blk(101, at(DAY + 1, 6)), ALL);
    assert_eq!(grant_of(&w, &id), None);
    assert_eq!(vote_of(&w, &E0.0).value, 1_000);
}
