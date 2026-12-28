//! The second wallet signs its own request to join. A delayed act
//! cannot be undone by the wallet that signed it.
use super::*;
use chain_exec::typed::{ContentVersion, Covenant};
use chain_state::state::StateView;
use chain_tx::{
    binding_release,
    content_ops::{self, ContentAccept, ContentSet, PowerRenounce, HOLDER_PATH},
    header::{SigEntry, ROLE_JOINER},
};

const SECOND: u8 = 12;

fn fee_paid(life: &mut Story<'_>, who: u8, principal: B32, order: Order) -> B32 {
    let (kind, id) = if who == 1 { (HolderKind::Principal, principal) } else { (HolderKind::Address, addr(who)) };
    let fee_account = |x: &Story<'_>| money::balance(&x.chain.state, kind, &id, &x.cur()).unwrap();
    let next = |x: &Story<'_>| nonce::expected(&x.chain.state, &principal, &wallet(who).key_id(), 0).unwrap();
    let (before, n) = (fee_account(life), next(life));
    let block = life.chain.draft(life.next(), Body { txs: vec![order.bytes.clone()], ..Body::default() });
    let receipt = verdict(life.chain.run_draft(&block));
    let [result] = &receipt.results[..] else { panic!("one result per request") };
    assert_eq!(result.tx_id, order.id);
    let id = paid(life, order);
    assert_eq!(next(life), n + 1);
    assert_eq!(fee_account(life) + result.fee_paid, before);
    id
}

fn second_signature(life: &mut Story<'_>, i: u8, p: B32, second: u8, rc: u16) {
    let joining = wallet(second);
    let join = Op::IdentityJoin(ops::IdentityJoin { wallet: joining.address() });
    let mut order = transaction(&life.chain, life.next(), i, p, (join.code(), 1), join.to_value(), rc);
    let mut tx = SignedTx::decode(&order.bytes).unwrap();
    tx.signatures.push(SigEntry { role: ROLE_JOINER, ..joining.entry(&order.id) });
    order.bytes = tx.encode().unwrap();
    fee_paid(life, i, p, order);
}

pub(super) fn join(life: &mut Story<'_>) -> B32 {
    let bound = |x: &Story<'_>, who| chain_exec::policy::bound_to(&x.chain.state, &wallet(who).address()).unwrap();
    // The original funded signers have no senior standing on this clock.
    second_signature(life, 1, person(1), OTHER, codes::NOT_SENIOR);
    assert_eq!(bound(life, OTHER), None);
    let create =
        Op::IdentityCreate(ops::IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] });
    let p = object_id(&owner(life, OTHER, create, 0), 0, kind::PRINCIPAL);
    assert_eq!(bound(life, OTHER), Some(p));
    let amount = BAL / 20;
    let send = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: life.cur(),
        amount,
        recipient_kind: ops::RECIPIENT_PRINCIPAL,
        recipient: p,
        memo: ZERO32,
    });
    let order =
        transaction(&life.chain, life.next(), OTHER, ZERO32, (send.code(), 1), send.to_value(), codes::TARGET_INACTIVE);
    life.submit_signed(order, ZERO32, (0, 0));
    assert_eq!(money::balance(&life.chain.state, HolderKind::Principal, &p, &life.cur()).unwrap(), 0);
    fund_recipient(life, 2, SECOND);
    assert_eq!(bound(life, SECOND), None);
    second_signature(life, OTHER, p, SECOND, 0);
    assert_eq!(bound(life, SECOND), Some(p));
    p
}
fn act(life: &mut Story<'_>, p: B32, who: u8, pair: (u16, u16), body: Value, rc: u16) -> B32 {
    let order = transaction(&life.chain, life.next(), who, p, pair, body, rc);
    fee_paid(life, who, p, order)
}

fn first(life: &mut Story<'_>, p: B32, op: Op, rc: u16) -> B32 {
    act(life, p, OTHER, (op.code(), 1), op.to_value(), rc)
}

pub(super) fn cancel(life: &mut Story<'_>, p: B32) {
    let mut draft = work(addr(OTHER));
    let Op::WorkCreate(d) = &mut draft else { unreachable!() };
    d.creators = vec![p];
    d.mutability = mutability::PROPOSE;
    for power in [power::EDIT, power::BIND_RELEASE] {
        d.powers.push(PowerTerm { power, holder: holder::CREATOR, rule: rule::PRIMARY });
    }
    let w = object_id(&first(life, p, draft, 0), 0, kind::WORK);
    first(life, p, numbered(w), 0);
    let S(mut extra) = terms(w, false, false) else { unreachable!() };
    extra[10] = N(binding::IDENTITY.into());
    let body = S(extra);
    let bad = transaction(
        &life.chain,
        life.next(),
        2,
        person(2),
        (0x1411, 2),
        body.clone(),
        codes::NOT_AUTHORIZED_FOR_OBJECT,
    );
    life.submit_signed(bad, person(2), (0, 0));
    assert!(!chain_state::records::exists(&life.chain.state, &keys::nft_class(&w, 2)).unwrap());
    act(life, p, OTHER, (0x1411, 2), body, 0);
    first(life, p, accept_work(w, 2), 0);
    first(life, p, mint(w, 1, addr(2), 1), 0);
    content(life, p, w);
    cancel_edit(life, p, w);
    cancel_release(life, p, w);
}

fn content(life: &mut Story<'_>, p: B32, w: B32) {
    let offer = || {
        Op::ContentSet(ContentSet {
            work_id: w,
            act: content_ops::act::OFFER,
            manifest_hash: [31; 32],
            content_root: [32; 32],
            ..Default::default()
        })
    };
    let at = life.time();
    first(life, p, offer(), 0);
    let v: ContentVersion = typed::get(&life.chain.state, &keys::content_version(&w, 2)).unwrap();
    assert_eq!((v.manifest_hash, v.offered_by, v.offered_ms), ([31; 32], p, at));
    first(life, p, offer(), codes::OFFER_EARLY);
    assert!(!chain_state::records::exists(&life.chain.state, &keys::content_version(&w, 3)).unwrap());
    let take = || Op::ContentAccept(ContentAccept { work_id: w, class_index: 1, serial: 1, version: 2 });
    let before = life.unit(w, 1, 1);
    assert_eq!((before.holder, before.content_version), (addr(2), 0));
    owner(life, 1, take(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(life.unit(w, 1, 1), before);
    owner(life, 2, take(), 0);
    owner(life, 2, take(), codes::VERSION_RANGE);
    let base: Work = typed::get(&life.chain.state, &keys::work(&w)).unwrap();
    assert_eq!((life.unit(w, 1, 1).content_version, base.content_version), (2, 1));
}

fn cancel_edit(life: &mut Story<'_>, p: B32, w: B32) {
    let edit = |x: &Story<'_>| {
        typed::get::<Covenant, _>(&x.chain.state, &keys::covenant(&w))
            .unwrap()
            .powers
            .into_iter()
            .find(|item| item.power == power::EDIT)
            .unwrap()
    };
    let end = || {
        Op::PowerRenounce(PowerRenounce {
            object_kind: content_ops::object_kind::WORK,
            object_id: w,
            power: power::EDIT,
            creator: HOLDER_PATH,
        })
    };
    creator(life, 2, end(), codes::POWER_NOT_HELD);
    assert_eq!(edit(life).ends_ms, 0);
    let due = life.time() + 7 * DAY;
    first(life, p, end(), 0);
    let stop = || S(vec![N(1), b(w), N(content_ops::slot::POWER.into()), N(power::EDIT.into()), N(HOLDER_PATH.into())]);
    let v = (binding_release::CANCEL, 1);
    act(life, p, OTHER, v, stop(), codes::CANCEL_SAME_WALLET);
    let bad = transaction(&life.chain, life.next(), 2, person(2), v, stop(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    life.submit_signed(bad, person(2), (0, 0));
    assert_eq!((edit(life).ends_ms, edit(life).act_wallet), (due, addr(OTHER)));
    act(life, p, SECOND, v, stop(), 0);
    assert_eq!((edit(life).ends_ms, edit(life).act_wallet), (0, ZERO32));
    act(life, p, SECOND, v, stop(), codes::ACT_NOT_PENDING);
}

fn cancel_release(life: &mut Story<'_>, p: B32, w: B32) {
    let key = keys::class_terms(&w, 2);
    let prior = life.chain.state.get(&key).unwrap();
    let open = || S(vec![b(w), N(2), N(255), N(1), N(0)]);
    let cancel = |id| S(vec![N(1), b(w), N(binding_release::SLOT.into()), N(2), N(255), b(id)]);
    let release = (binding_release::OPEN, 1);
    let undo = (binding_release::CANCEL, 2);
    let bad = transaction(&life.chain, life.next(), 2, person(2), release, open(), codes::POWER_NOT_HELD);
    life.submit_signed(bad, person(2), (0, 0));
    let origin = act(life, p, OTHER, release, open(), 0);
    act(life, p, OTHER, undo, cancel(origin), codes::CANCEL_SAME_WALLET);
    assert_eq!(&life.chain.state.get(&key).unwrap().unwrap()[164..], &origin);
    act(life, p, SECOND, undo, cancel(origin), 0);
    assert_eq!(life.chain.state.get(&key).unwrap(), prior);
    let next = act(life, p, OTHER, release, open(), 0);
    assert_ne!(origin, next);
    act(life, p, SECOND, undo, cancel(origin), codes::ACT_NOT_PENDING);
    assert_eq!(&life.chain.state.get(&key).unwrap().unwrap()[164..], &next);
    act(life, p, SECOND, undo, cancel(next), 0);
    assert_eq!(life.chain.state.get(&key).unwrap(), prior);
}
