//! A signed member operation needs its ordered execution context. In
//! particular, a complete old-format ballot must not make a direct cast
//! succeed. Run real admission, signature verification and fee settlement.
use super::*;
use crate::{nonce, tx, typed::BoundAt, Env, TxOutcome};
use chain_tx::{sig::Native, testing::Wallet};

fn funded(version: u32) -> (State, Params, Wallet) {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for n in 1..=version {
        r.version = n;
        r.define(versions::definition(n).unwrap());
        if let Some(values) = versions::entry_params(n) {
            r.apply_params(&values).unwrap();
        }
    }
    if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        r.issuance_start_day = 20_810;
    }
    let p = Params::lone(r);
    let w = Wallet::from_seed(b"isolated signed member vote test");
    let mut s = State::new();
    typed::put(
        &mut s,
        &keys::identity_import(),
        &typed::IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::waves_import(),
        &typed::WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 3 },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::principal(&PAYER),
        &Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            anchor: w.address(),
            wallets: 1,
            ..Default::default()
        },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::address_binding(&w.address()),
        &AddressBinding { principal_id: PAYER, via: AddressBinding::ANCHOR, ..Default::default() },
    )
    .unwrap();
    typed::put(&mut s, &keys::bound_at(&PAYER, 0), &BoundAt { address: w.address() }).unwrap();
    numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &PAYER, 1).unwrap();
    money::credit(&mut s, HolderKind::Principal, &PAYER, &p.currency_asset, FUNDS).unwrap();
    (s, p, w)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn member_tx(
    r: &Rules,
    w: &Wallet,
    principal: B32,
    nonce: u64,
    at: u64,
    tip: u128,
    vote: B32,
    page: Option<(B32, u64, B32)>,
    choice: u8,
) -> SignedTx {
    let (form, body) = match page {
        Some((cut, index, prior)) => {
            assert_eq!(choice, 0);
            (2, Value::Struct(vec![Value::b32(&vote), Value::b32(&cut), Value::Uint(index.into()), Value::b32(&prior)]))
        }
        None => {
            assert!((1..=8).contains(&choice));
            (1, Value::Struct(vec![Value::b32(&vote), Value::Uint(choice.into())]))
        }
    };
    let header = TxHeader {
        rule_version: r.version,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: at.saturating_sub(1000),
        expires_at: at + 120_000,
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: r.max_tx_work,
        tip_per_ru: tip,
        ..Default::default()
    };
    let mut tx =
        SignedTx { network_id: r.network_id, header, op_type: wire::VOTE, op_version: form, body, signatures: vec![] };
    tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
    tx
}

// Only a payer unrelated to the closing escrow can use this exact delta.
pub(super) fn verify_fee(before: &State, after: &State, tx: &SignedTx, charge: u128, currency: &B32) {
    let h = &tx.header;
    assert!(charge > 0 && charge <= h.max_fee);
    let balance = |s: &State| money::balance(s, HolderKind::Principal, &h.principal, currency).unwrap();
    let next = |s: &State| nonce::expected(s, &h.principal, &h.key_id, 0).unwrap();
    assert_eq!(next(before), h.nonce);
    assert_eq!(next(after), h.nonce + 1);
    assert_eq!(balance(before).checked_sub(charge), Some(balance(after)));
}

fn execute(s: &State, p: &Params, block: Block, tx: &SignedTx) -> TxOutcome {
    let bytes = tx.encode().unwrap();
    let (a, signers) = tx::admit_signed_at(s, &bytes, &p.rules, &block, &Native).unwrap();
    assert_eq!(a.tx_id, tx.tx_id().unwrap());
    assert_eq!(a.op.version(), tx.op_version);
    assert_eq!(a.op.code(), wire::VOTE);
    let env = Env { block, params: p, tdh: &HeldLists::new(), entry_ordinal: &EntryOrdinal::new() };
    let fee_rules = fees::FeeRules::v1();
    let fees = fees::BlockFees {
        fee_rules: &fee_rules,
        base_fees: fee_rules.first_base_fees(),
        ru_so_far: 0,
        proposer: ([45; 32], [46; 32]),
    };
    let step = fees::FeeStep::new(&fees, signers.fee_allowance, &p.rules);
    let outer = tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap();
    assert!(matches!(outer, TxOutcome::Inadmissible(e) if e.code == codes::NOT_RELEASED));
    // Independent defense inside the handler if invoked without a frame.
    let rules = &p.rules;
    let op_work = chain_tx::work::operation_base(&a.op, rules).unwrap();
    let model = (
        chain_tx::work::admission_op_work(&a.op, rules).unwrap(),
        chain_tx::work::handler_bound_bytes_under(&a.op, rules),
    );
    tx::execute_charged_with(s, &env, &a, &signers.cosigners, &step, op_work, model, |s, cx| {
        crate::handlers::run(s, cx, &a.op)
    })
    .unwrap()
}

#[test]
fn signed_members_cannot_reach_a_preview_ballot_without_an_ordered_frame() {
    for version in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let (mut s, p, w) = funded(version);
        let vote = [61; 32];
        let now = 20_811 * DAY_MS;
        let block = Block { time_ms: now, height: now / u64::from(p.slot_ms) };
        let old = voting::Ballot {
            champion: [62; 32],
            digest: vote,
            opens: now - 1,
            closes: now + 10_000,
            expires: now + 20_000,
            mode: 2,
            quorum_bps: 500,
            candidates: vec![],
            voters: vec![(PAYER, 10)],
            recused: vec![],
        };
        voting::open_vote(&mut s, &old).unwrap();
        let original = s.get(&pending(&vote)).unwrap().unwrap();
        for form in [1u16, 2] {
            let n = u64::from(form - 1);
            let body = if form == 1 {
                vec![Value::b32(&vote), Value::Uint(1)]
            } else {
                vec![Value::b32(&vote), Value::b32(&CUT), Value::Uint(0), Value::b32(&[63; 32])]
            };
            let page = (form == 2).then_some((CUT, 0, [63; 32]));
            let tx = member_tx(&p.rules, &w, PAYER, n, now, 1, vote, page, if form == 1 { 1 } else { 0 });
            assert_eq!(tx.body, Value::Struct(body.clone()));
            if chain_tx::actions::active(&p.rules) {
                // An earlier funded ballot may continue. Its members
                // must sign the current inclusion rule for both forms.
                let (_, prior, _) = funded(version - 1);
                let mut stale = tx.clone();
                stale.header.rule_version = prior.rules.version;
                stale.signatures = vec![w.entry(&stale.tx_id().unwrap())];
                let raw = stale.encode().unwrap();
                assert!(tx::admit_signed_at(&s, &raw, &prior.rules, &block, &Native).is_ok());
                assert!(tx::admit_signed_at(&s, &raw, &p.rules, &block, &Native).is_err());
                stale.header.rule_version = version;
                let retagged = stale.encode().unwrap();
                assert!(chain_tx::envelope::admit(&retagged, &p.rules).is_ok());
                assert!(tx::admit_signed_at(&s, &retagged, &p.rules, &block, &Native).is_err());
            }
            for index in 0..body.len() {
                let mut fields = body.clone();
                fields[index] = match &fields[index] {
                    Value::Uint(v) => Value::Uint(v + 1),
                    _ => Value::b32(&[94; 32]),
                };
                let edited = SignedTx { body: Value::Struct(fields), ..tx.clone() };
                let raw = edited.encode().unwrap();
                assert!(chain_tx::envelope::admit(&raw, &p.rules).is_ok());
                assert!(tx::admit_signed_at(&s, &raw, &p.rules, &block, &Native).is_err());
            }
            let before = s.roots();
            let TxOutcome::Executed(done) = execute(&s, &p, block, &tx) else {
                panic!("signed fee payer was not admitted")
            };
            assert_eq!(done.code, codes::NOT_AUTHORIZED_FOR_OBJECT);
            assert_eq!(done.handler_bytes, 0);
            let charge = done.fee.as_ref().unwrap().charge;
            assert!(charge > 0);
            assert_eq!(before, s.roots());
            let start = money::balance(&s, HolderKind::Principal, &PAYER, &p.currency_asset).unwrap();
            s.apply(&done.diff).unwrap();
            assert_eq!(money::balance(&s, HolderKind::Principal, &PAYER, &p.currency_asset).unwrap(), start - charge);
            assert_eq!(s.get(&pending(&vote)).unwrap().as_ref(), Some(&original));
            assert!(s.get(&voted(&vote, &PAYER)).unwrap().is_none());
            assert_eq!(nonce::expected(&s, &PAYER, &w.key_id(), 0).unwrap(), n + 1);
            let committed = s.roots();
            assert!(matches!(execute(&s, &p, block, &tx), TxOutcome::Inadmissible(_)));
            assert_eq!(s.roots(), committed);
        }
    }
}

// The funded opening is Example's isolated authorization. The envelope,
// signer, state, gas, nonce, vote handler and rollback use ordinary code.
#[test]
fn queued_signed_ballot_uses_inclusion_time_only() {
    use chain_tx::work;
    let (mut s, ex) = example();
    ex.open(&mut s);
    let (actors, _, w) = funded(19);
    for k in [keys::identity_import().to_vec(), keys::waves_import().to_vec()] {
        s.set(&k, actors.get(&k).unwrap().unwrap()).unwrap();
    }
    s.delete(&keys::address_binding(&[OWNER[0]; 20])).unwrap();
    let owner = typed::get::<Principal, _>(&actors, &keys::principal(&PAYER)).unwrap();
    typed::put(&mut s, &keys::principal(&OWNER), &owner).unwrap();
    typed::put(
        &mut s,
        &keys::address_binding(&w.address()),
        &AddressBinding { principal_id: OWNER, via: AddressBinding::ANCHOR, ..Default::default() },
    )
    .unwrap();
    typed::put(&mut s, &keys::bound_at(&OWNER, 0), &BoundAt { address: w.address() }).unwrap();
    let width = u64::from(ex.params.slot_ms);
    let end = ex.d.binding.closes;
    let block = |at| Block { time_ms: at, height: at / width };
    let queued = block(end - 2 * width);
    let ballot = member_tx(&ex.params.rules, &w, OWNER, 0, queued.time_ms, 1, ex.id(), None, 2);
    let raw = ballot.encode().unwrap();
    let rules = &ex.params.rules;
    let (original, _) = tx::admit_signed_at(&s, &raw, rules, &queued, &Native).unwrap();
    let before = s.roots();
    for at in [end - width, end, end + width] {
        let b = block(at);
        let (a, signers) = tx::admit_signed_at(&s, &raw, rules, &b, &Native).unwrap();
        assert_eq!(original.tx_id, a.tx_id);
        let env = Env { block: b, params: &ex.params, tdh: &HeldLists::new(), entry_ordinal: &EntryOrdinal::new() };
        let fee_rules = fees::FeeRules::v1();
        let fees = fees::BlockFees {
            fee_rules: &fee_rules,
            base_fees: fee_rules.first_base_fees(),
            ru_so_far: 0,
            proposer: ([45; 32], [46; 32]),
        };
        let step = fees::FeeStep::new(&fees, signers.fee_allowance, rules);
        let op_work = work::operation_base(&a.op, rules).unwrap();
        let model = (work::admission_op_work(&a.op, rules).unwrap(), work::handler_bound_bytes_under(&a.op, rules));
        let out = tx::execute_charged_with(&s, &env, &a, &signers.cosigners, &step, op_work, model, |s, cx| {
            vote(s, cx, &ex, &ex.d, &ex.p, ex.rate, &a.tx.body)
        })
        .unwrap();
        let TxOutcome::Executed(done) = out else { panic!("expected ordinary paid execution") };
        assert_eq!(s.roots(), before);
        assert_eq!(done.code, if at < end { codes::OK } else { 0x3120 });
        let mut next = s.fork();
        next.apply(&done.diff).unwrap();
        assert_eq!(nonce::expected(&next, &OWNER, &w.key_id(), 0).unwrap(), 1);
        verify_fee(&s, &next, &ballot, done.fee.unwrap().charge, &ex.params.currency_asset);
        let marker = next.get(&voted(&ex.id(), &OWNER)).unwrap();
        if at < end {
            assert_eq!(marker, Some(Marker { choice: 2, accepted_ms: at }.bytes().to_vec()));
        } else {
            assert_eq!(marker, None);
            assert_eq!(done.handler_bytes, 0);
            assert_eq!(next.get(&pending(&ex.id())).unwrap(), s.get(&pending(&ex.id())).unwrap());
        }
    }
}
