//! Create a transaction on the synthetic calendar with no external signer.
use super::*;
use chain_tx::ops::Op;

pub(super) fn view(slot: u64) -> Views {
    let r = calendar().rules_at(slot).unwrap();
    let mut state = State::new();
    opening::people(&mut state, &Params::lone(r.clone()), 2);
    let mut v = views_with(&state, None, calendar().clone());
    v.network_id = actions::NET;
    set_slot(&mut v, slot);
    v
}

pub(super) fn sign(v: &Views, i: u8, principal: B32, op: &Op, max_work: u64) -> SignedTx {
    signed(v, i, principal, (op.code(), op.version()), op.to_value(), max_work)
}

pub(super) fn signed(
    v: &Views,
    person_no: u8,
    principal: B32,
    (op_type, op_version): (u16, u16),
    body: Value,
    max_work: u64,
) -> SignedTx {
    let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    let who = opening::wallet(person_no);
    let header = TxHeader {
        principal,
        rule_version: r.version,
        key_type: 1,
        key_id: who.key_id(),
        nonce: chain_exec::nonce::expected(&v.head.state, &principal, &who.key_id(), 0).unwrap(),
        fee_mode: 3,
        not_before: v.made_ms - 1000,
        expires_at: v.made_ms + 60_000,
        max_work,
        max_fee: 20_000_000_000_000_000_000,
        ..Default::default()
    };
    let mut tx = SignedTx { network_id: actions::NET, op_type, op_version, body, header, signatures: vec![] };
    tx.signatures.push(who.entry(&tx.tx_id().unwrap()));
    tx
}

pub(super) fn apply(v: &mut Views, tx: &SignedTx) -> B32 {
    let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    let block = chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    let (a, receipt) = submission::execute(&v.head.state, block, r, &tx.encode().unwrap());
    assert_eq!(receipt.code, 0);
    v.head.state.apply(&receipt.diff).unwrap();
    v.head.at.height += 1;
    a.tx_id
}

pub(super) fn set_slot(v: &mut Views, slot: u64) {
    v.head.at = Point {
        height: slot - 1,
        slot: slot - 1,
        time_ms: v.schedule.slot_start_ms(slot - 1).unwrap(),
        root: [29; 32],
    };
    v.made_ms = v.schedule.slot_start_ms(slot).unwrap();
}

pub(super) fn describe(v: &Views, tx: &SignedTx) -> Result<J, crate::api_mode::reads::ApiError> {
    let input = json!({"unsigned":h(&tx.unsigned_bytes().unwrap()),"signatures":[h(&tx.signatures[0].sig)]});
    crate::api_mode::policy::describe(v, input.as_object().unwrap(), None)
}
