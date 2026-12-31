//! Start with five identities. Fund two fresh wallets by transfer and claim,
//! then check how a join, exit and merge affect control and spendable funds.
use super::*;
use chain_exec::{merges, policy, typed::Principal};
use chain_state::records;
use chain_tx::{
    codes,
    header::{SigEntry, ROLE_JOINER, ROLE_MERGE_SOURCE},
    identity_extras::{HandleRelease, IdentityExit},
    ids,
    merges::{IdentityMerge, IdentityMergeStep},
    ops,
    shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
    statements::{statement_id, ProfileStatementRemove, ProfileStatementSet},
};

pub(crate) const CASE: Case = Case {
    name: "PROFILE",
    calendar,
    anchor: accounts,
    votes: Some(delivery::voter_lists),
    volatile: &[0, 5, 7, 17, 23, 30],
    durable: &[14, 26, 29, 32],
    blocks: 452,
    requests: run,
};

fn run(life: &mut Story<'_>, cut: u64) {
    // The handle claimant needs a history of TDH days under its own wallet.
    life.voting_prefix(cut);
    assert_eq!(life.next(), cut - 1);
    unproven(life);
    fund(life, 5, 6);
    fund(life, 4, 7);
    membership(life);
    profile(life);
    handle(life);
    shared(life);
    merge(life);
}

fn cash(life: &Story<'_>, i: u8) -> u128 {
    money::balance(&life.chain.state, HolderKind::Address, &addr(i), &life.cur()).unwrap()
}

fn principal(life: &Story<'_>, id: &B32) -> Principal {
    typed::get(&life.chain.state, &keys::principal(id)).unwrap()
}

fn account_balance(life: &Story<'_>, id: &B32) -> u128 {
    money::balance(&life.chain.state, HolderKind::Principal, id, &life.cur()).unwrap()
}

// These two requests can't use the ordinary next-slot nonce check. The
// calendar changes after the first, and the second moves a signing key.
fn after_charge(life: &Story<'_>, request: &Order) -> (u128, u64) {
    let c = &life.chain;
    let draft = c.draft(life.next(), Body { txs: vec![request.bytes.clone()], ..Default::default() });
    let result = verdict(c.run_draft(&draft));
    let [receipt] = result.results.as_slice() else { panic!("expected a single receipt") };
    assert_eq!((receipt.tx_id, receipt.code), (request.id, request.expected));
    let (p, a) = (person(request.signer), addr(request.signer));
    (account_balance(life, &p) - receipt.fee_paid, nonce::expected(&c.state, &p, &a, 0).unwrap() + 1)
}

fn paid_by(life: &Story<'_>, i: u8) -> (u128, u64) {
    let p = person(i);
    (account_balance(life, &p), nonce::expected(&life.chain.state, &p, &addr(i), 0).unwrap())
}

fn order(life: &Story<'_>, i: u8, p: B32, action: &Op, result: u16) -> Order {
    transaction(&life.chain, life.next(), i, p, (action.code(), action.version()), action.to_value(), result)
}

fn call(life: &mut Story<'_>, i: u8, p: B32, action: &Op, result: u16) -> B32 {
    life.submit_signed(order(life, i, p, action, result), p, (0, 0))
}

fn both(life: &Story<'_>, i: u8, other: u8, role: u8, action: &Op, result: u16) -> Order {
    let mut request = order(life, i, person(i), action, result);
    let mut tx = SignedTx::decode(&request.bytes).unwrap();
    tx.signatures.push(SigEntry { role, ..wallet(other).entry(&request.id) });
    request.bytes = tx.encode().unwrap();
    request
}

fn fund(life: &mut Story<'_>, sender: u8, recipient: u8) {
    let amount = 20_000_000_000_000_000_000;
    let transfer = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: life.cur(),
        amount,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(recipient),
        memo: ZERO32,
    });
    life.submit_signed(order(life, sender, ZERO32, &transfer, 0), ZERO32, (amount, 0));
    assert_eq!(cash(life, recipient), 0);
    let take = Op::PendingClaim(ops::PendingClaim { pending_ids: vec![ids::pending_id(&addr(sender), 0)] });
    life.submit_signed(order(life, recipient, ZERO32, &take, 0), ZERO32, (0, amount));
    assert!(cash(life, recipient) > 0);
}

fn membership(life: &mut Story<'_>) {
    let create =
        Op::IdentityCreate(ops::IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] });
    let first = call(life, 6, ZERO32, &create, 0);
    let id = object_id(&first, 0, ids::kind::PRINCIPAL);
    call(life, 6, ZERO32, &create, codes::ADDRESS_BOUND);
    assert_eq!(principal(life, &id).anchor, wallet(6).address());
    assert_eq!(policy::bound_to(&life.chain.state, &wallet(6).address()).unwrap(), Some(id));
    assert_eq!(account_balance(life, &id), 0);

    let a = wallet(7).address();
    let p = person(3);
    let join = Op::IdentityJoin(ops::IdentityJoin { wallet: a });
    let remove = Op::IdentityRemove(ops::IdentityRemove { wallet: a });
    let exit = Op::IdentityExit(IdentityExit { from: p });
    let bound = |life: &Story<'_>| policy::bound_to(&life.chain.state, &a).unwrap();
    for rc in [0, codes::ADDRESS_BOUND] {
        life.submit_signed(both(life, 3, 7, ROLE_JOINER, &join, rc), p, (0, 0));
        assert_eq!(bound(life), Some(p));
    }
    call(life, 3, p, &remove, 0);
    call(life, 3, p, &remove, codes::NOT_IN_IDENTITY);
    assert_eq!(bound(life), None);
    call(life, 7, ZERO32, &create, codes::REJOIN_WAIT);
    life.submit_signed(both(life, 3, 7, ROLE_JOINER, &join, 0), p, (0, 0));
    assert_eq!(bound(life), Some(p));
    call(life, 7, ZERO32, &exit, 0);
    call(life, 7, ZERO32, &exit, codes::NOT_IN_IDENTITY);
    assert_eq!(bound(life), None);
}

fn profile(life: &mut Story<'_>) {
    let p = person(4);
    let doc_cid = [vec![1, 0x55, 0x12, 0x20], vec![4; 32]].concat();
    let replace = Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: doc_cid.clone() });
    let updated_height = life.chain.height + 1;
    call(life, 4, p, &replace, 0);
    call(life, 4, p, &replace, codes::STALE_VERSION);
    let key = keys::statement(&p, &statement_id(&p, 1));
    let set = Op::ProfileStatementSet(ProfileStatementSet {
        slot: 1,
        expected_version: 0,
        statement_type: 1,
        content_hash: [42; 32],
    });
    let remove = Op::ProfileStatementRemove(ProfileStatementRemove { slot: 1, expected_version: 1 });
    call(life, 4, p, &set, 0);
    call(life, 4, p, &set, codes::STALE_VERSION);
    assert_eq!(
        typed::get::<typed::Statement, _>(&life.chain.state, &key).unwrap(),
        typed::Statement { version: 1, statement_type: 1, content_hash: [42; 32], set_by: typed::Statement::BY_WALLET }
    );
    call(life, 4, p, &remove, 0);
    call(life, 4, p, &remove, codes::NOT_FOUND);
    assert!(!records::exists(&life.chain.state, &key).unwrap());
    assert_eq!(
        typed::get::<typed::Profile, _>(&life.chain.state, &keys::profile(&p)).unwrap(),
        typed::Profile { version: 1, doc_cid, updated_height }
    );
}

fn handle(life: &mut Story<'_>) {
    let name = "own_001";
    let claim = Op::HandleClaim(ops::HandleClaim { handle: name.into(), expected_current: String::new() });
    let release = Op::HandleRelease(HandleRelease { expected_current: name.into() });
    let read = |life: &Story<'_>| typed::get::<typed::Handle, _>(&life.chain.state, &keys::handle(name)).unwrap();
    call(life, 4, person(4), &claim, 0);
    call(life, 5, person(5), &claim, codes::HANDLE_TAKEN);
    assert_eq!(read(life).principal_id, person(4));
    call(life, 4, person(4), &release, 0);
    call(life, 4, person(4), &release, codes::STALE_VERSION);
    assert_eq!(read(life).status, typed::Handle::RESERVED);
    assert!(read(life).reserved_until > life.time());
    assert!(principal(life, &person(4)).handle.is_empty());
    call(life, 5, person(5), &claim, codes::HANDLE_RESERVED);
    call(life, 4, person(4), &claim, 0);
    assert_eq!(principal(life, &person(4)).handle, name);
    assert_eq!(read(life).status, typed::Handle::CLAIMED);
    assert_eq!(read(life).principal_id, person(4));
}

fn single() -> Policy {
    let rule = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    Policy::from_rules(
        vec![PolicyMember { kind: MEMBER_WALLET, id: addr(7) }],
        vec![(class::MONEY, rule()), (class::POLICY, rule()), (class::RECOVERY, rule())],
    )
}

// Neither clock accepts a member who has never signed. The same request
// succeeds once that wallet has claimed its pending transfer and left.
fn unproven(life: &mut Story<'_>) {
    let action = Op::SharedCreate(single());
    assert!(!records::exists(&life.chain.state, &keys::receivable(&wallet(7).address())).unwrap());
    let old = order(life, 5, person(5), &action, codes::MEMBER_UNPROVEN);
    let charged = after_charge(life, &old);
    let first = paid(life, old);
    assert_eq!(paid_by(life, 5), charged);
    let next = call(life, 5, person(5), &action, codes::MEMBER_UNPROVEN);
    for refused in [first, next] {
        let id = object_id(&refused, 0, ids::kind::PRINCIPAL);
        assert!(!records::exists(&life.chain.state, &keys::principal(&id)).unwrap());
    }
}

fn shared(life: &mut Story<'_>) {
    assert!(records::exists(&life.chain.state, &keys::receivable(&wallet(7).address())).unwrap());
    let tx = call(life, 5, person(5), &Op::SharedCreate(single()), 0);
    let id = object_id(&tx, 0, ids::kind::PRINCIPAL);
    let p = principal(life, &id);
    assert_eq!((p.kind, p.status, p.created_height), (Principal::SHARED, Principal::ACTIVE, life.chain.height));
    assert_eq!(policy::record(&life.chain.state, &id).unwrap().unwrap().policy, single());
}

fn merge(life: &mut Story<'_>) {
    let into = person(1);
    let from = person(2);
    let merge = |keep_handle| Op::IdentityMerge(IdentityMerge { from, keep_handle, max_units: 0 });
    life.submit_signed(both(life, 1, 2, ROLE_MERGE_SOURCE, &merge(1), codes::NOT_FOUND), into, (0, 0));
    assert_eq!(policy::bound_to(&life.chain.state, &wallet(2).address()).unwrap(), Some(from));
    let payer = cash(life, 1);
    let order = both(life, 1, 2, ROLE_MERGE_SOURCE, &merge(0), 0);
    // Moving the second key ends its authority before the duplicate nonce check.
    let duplicate = codes::Reject::signatures(codes::KEY_NOT_BOUND, 2);
    let repeated = order.bytes.clone();
    let charged = after_charge(life, &order);
    let id = paid_retry(life, order, duplicate);
    assert_eq!(paid_by(life, 1), charged);
    let roots = life.chain.state.roots();
    let frame = life.chain.draft(life.next(), Body { txs: vec![repeated], ..Default::default() });
    let chain_block::frame::Invalid::Tx { reject, .. } = invalid_of(life.chain.run_draft(&frame)) else {
        panic!("source signature still accepted after merge")
    };
    assert_eq!(reject, duplicate);
    assert_eq!(life.chain.state.roots(), roots);
    let work = merges::record(&life.chain.state, &into).unwrap().unwrap();
    assert_eq!(work.merge_id, chain_tx::merges::merge_id(&id));
    assert_eq!(work.reserve_payer, wallet(1).address());
    let locked = u128::from(work.units_paid) * work.unit_fee;
    assert!(locked > 0);
    assert_eq!(merges::reserve::held(&life.chain.state, &work.merge_id, &life.cur()).unwrap(), Some(locked));
    assert_eq!(cash(life, 1), payer - locked);
    assert_eq!(principal(life, &from).status, Principal::MERGING);
    assert_eq!(policy::bound_to(&life.chain.state, &wallet(2).address()).unwrap(), Some(into));

    let step = Op::IdentityMergeStep(IdentityMergeStep { into, max_units: 48 });
    call(life, 3, ZERO32, &step, 0);
    let left = merges::record(&life.chain.state, &into).unwrap().unwrap();
    assert_eq!(left.units_paid, work.units_paid - 48);
    let remaining = left.unit_fee * u128::from(left.units_paid);
    assert_eq!(merges::reserve::held(&life.chain.state, &work.merge_id, &life.cur()).unwrap(), Some(remaining));
    assert_eq!(cash(life, 1), payer - remaining);
    call(life, 3, ZERO32, &step, 0);
    assert!(merges::record(&life.chain.state, &into).unwrap().is_none());
    assert_eq!(principal(life, &from).status, Principal::MERGED);
    assert_eq!(principal(life, &into).merged_from, vec![from]);
    assert_eq!(merges::reserve::held(&life.chain.state, &work.merge_id, &life.cur()).unwrap(), None);
    call(life, 3, ZERO32, &step, codes::NOT_FOUND);
    assert_eq!(cash(life, 1), payer);
    assert_eq!(cash(life, 2), 2 * BAL);
    assert_eq!(account_balance(life, &from), 0);
}
