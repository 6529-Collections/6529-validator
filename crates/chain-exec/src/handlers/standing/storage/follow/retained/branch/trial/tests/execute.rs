use super::*;

#[derive(Clone, Copy)]
pub(super) enum Link<'a> {
    Create(&'a SignedCreate),
    Follow(&'a Timeline<'a>),
    Unattached,
}

pub(super) fn run(
    lab: &Lab,
    v: &dyn StateView,
    bytes: &[u8],
    link: Link<'_>,
) -> Result<(TxOutcome, Option<State>), crate::ExecError> {
    lab.with_ready(bytes, |env, a, step, rosters, co| {
        let (admitted, signers, listed) = tx::admit_listed(v, bytes, &lab.p.rules, &env.block, &Native).unwrap();
        assert_eq!(admitted.tx_id, a.tx_id);
        assert_eq!(signers.cosigners, co);
        assert_eq!(signers.fee_allowance, step.counts);
        assert!(listed.is_empty());
        let child = match link {
            Link::Create(signed) => Some(Attachment::new(signed.clone())),
            _ => None,
        };
        let step = match link {
            Link::Create(_) => step.with_store_creation(child.as_ref().unwrap()).unwrap(),
            Link::Follow(t) => step.with_champion_history(t, schedule()).unwrap(),
            Link::Unattached => step,
        };
        let result = tx::execute_charged_in(v, env, rosters, a, co, &listed, &step)?;
        if let TxOutcome::Executed(ref out) = result {
            let (base, work) = step.block.fee_rules.txs_base_fees(&step.block.base_fees).unwrap();
            let fee = out.fee.as_ref().unwrap();
            assert_eq!(fee.charge, base * bytes.len() as u128 + work * u128::from(out.ru_used));
            assert_eq!(fee.charge + fee.refund, step.terms().unwrap().reserve());
        }
        Ok((result, child.and_then(|child| child.before(&lab.s))))
    })
}

fn amount(lab: &Lab, s: &State, kind: HolderKind, id: &B32) -> u128 {
    money::balance(s, kind, id, &lab.p.currency_asset).unwrap()
}

pub(super) fn compare(lab: &Lab, bytes: &[u8], link: Link<'_>, expected: u16) -> (tx::Executed, Option<State>) {
    let recorder = Recorder::new(&lab.s);
    let a = admit(bytes, &lab.p.rules).unwrap();
    let (outcome, prefix) = run(lab, &recorder, bytes, link).unwrap();
    let TxOutcome::Executed(out) = outcome else {
        panic!("expected paid execution for {:04x}, {outcome:?}", a.tx.op_type)
    };
    assert_eq!(out.code, expected, "op {:04x}, code {:04x}, detail {:08x}", a.tx.op_type, out.code, out.detail);
    let mut keys = recorder.keys();
    keys.extend(out.diff.keys().cloned());
    let (app, reg) = lab.s.roots();
    let compact = lab.s.witness(&keys).encode_witness();
    let mut view = State::decode_witness(&compact, &app, &reg).unwrap();
    let (again, replayed) = run(lab, &view, bytes, link).unwrap();
    assert_eq!(again, TxOutcome::Executed(out.clone()));
    assert_eq!(prefix.as_ref().map(State::roots), replayed.as_ref().map(State::roots));
    view.apply(&out.diff).unwrap();
    let mut next = lab.s.fork();
    next.apply(&out.diff).unwrap();
    assert_eq!(next.roots(), view.roots());
    let fee = out.fee.as_ref().unwrap().charge;
    assert!(fee > 0 && out.ru_used > 0);
    let pool = |s: &State| amount(lab, s, HolderKind::System, &fees::fee_pool());
    assert_eq!(pool(&next), pool(&lab.s) + fee);
    let payer = |s: &State| fees::payer_of(s, &a, &lab.p.currency_asset).unwrap().1;
    assert_eq!(payer(&next) + fee, payer(&lab.s));
    if expected != 0 {
        assert_eq!(out.handler_bytes, 0);
    }
    if a.tx.op_type == ACT {
        let paid = if expected == 0 { ONE } else { 0 };
        let cash = |s: &State, id: &B32| {
            let holder = crate::typed::get::<crate::typed::Principal, _>(s, &keys::principal(id)).unwrap();
            amount(lab, s, HolderKind::Address, &chain_tx::hash::address_word(&holder.anchor))
        };
        assert_eq!(cash(&next, &ID) + paid, cash(&lab.s, &ID));
        assert_eq!(cash(&next, &[42; 32]), cash(&lab.s, &[42; 32]) + paid);
    }
    let (restored, stored) = cold::commit(&lab.s, lab.height, &out.diff);
    let raw = cold::request(bytes, &out);
    let bytes = raw.as_slice();
    assert_eq!(stored.roots(), next.roots());
    assert_eq!(run(lab, &restored, bytes, link).unwrap().0, TxOutcome::Executed(out.clone()));
    assert_eq!(
        run(lab, &stored, bytes, link).unwrap().0,
        TxOutcome::Inadmissible(codes::Reject::header(codes::NONCE, 7))
    );
    assert_eq!(stored.roots(), next.roots());
    let (op, version, code, id, height) = (a.tx.op_type, a.tx.op_version, out.code, hex(&a.tx_id), lab.height);
    println!(
        "ROOT|{op:04X}|{code:04X}|{id}|{height}|{}|{}|{}|{}|{}|{}",
        hex(&app),
        hex(&reg),
        hex(&next.roots().0),
        hex(&next.roots().1),
        keys.len(),
        out.diff.len()
    );
    println!("SEEN|{op:04X}|{version}|{code:04X}|{id}|{fee}|{height}");
    lab.check_wallet_record(&a, bytes, &keys, &out);
    println!("RUN|{op:04X}|{code:04X}|{}|{}|{}|{fee}", bytes.len(), out.ru_used, out.handler_bytes);
    println!("STORE_REPLAY|{op:04X}|{code:04X}|{height}|{}|{id}", compact.len());
    (out, prefix)
}
