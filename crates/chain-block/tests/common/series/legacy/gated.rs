//! The list changes after the class opens. Pin the original version across
//! cold reopens, a returned mint, a replacement, and two ordinary gifts.
use super::*;
use chain_exec::typed::Receipt;
use chain_state::records;
use chain_tx::{
    beyond::classes::GATED,
    wave_ops::{group, GroupCreate, GroupReplace, Member},
};

pub(crate) const CASE: Case = Case {
    name: "LEGACY_GATED",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[1, 3, 5, 7, 9, 11, 13, 15],
    durable: &[2, 4, 6, 8, 10, 12, 14, 16, 17],
    blocks: 229 + 18,
    requests: run,
};

fn open(life: &mut Story<'_>) -> B32 {
    let list = Op::GroupCreate(GroupCreate {
        visibility: group::PUBLIC,
        predicate_mode: group::LIST_ONLY,
        includes: vec![
            Member { kind: group::PRINCIPAL, value: person(3) },
            Member { kind: group::ADDRESS, value: addr(4) },
        ],
        ..Default::default()
    });
    let g = object_id(&creator(life, 1, list, 0), 0, kind::GROUP);
    let (w, mut f) = pooled::draft(life);
    f[10] = N(GATED.into());
    f[20] = N(2);
    f[21] = b(g);
    let o = transaction(&life.chain, life.next(), 1, person(1), (0x1411, 3), S(f.clone()), codes::GROUP_NOT_FOUND);
    life.submit_signed(o, person(1), (0, 0));
    assert!(!records::exists(&life.chain.state, &keys::nft_class(&w, 1)).unwrap());
    f[20] = N(1);
    pooled::accept(life, w, f);
    let replace = Op::GroupReplace(GroupReplace {
        group_id: g,
        expected_version: 1,
        predicate_mode: group::LIST_ONLY,
        includes: vec![Member { kind: group::PRINCIPAL, value: person(2) }],
        ..Default::default()
    });
    creator(life, 1, replace, 0);
    for version in [1, 2] {
        assert!(records::exists(&life.chain.state, &keys::group_def(&g, version)).unwrap());
    }
    let c = class_at(life, &w);
    assert_eq!((c.numbering, c.binding, c.binding_ref, c.binding_arg), (numbering::AT_MINT, GATED, g, 1));
    w
}

fn receipt(life: &Story<'_>, tx: B32, origin: u8, to: u8) -> B32 {
    let id = ids::receipt_id(&tx, 1);
    let r: Receipt = typed::get_present(&life.chain.state, &keys::receipt(&id), "pending delivery").unwrap();
    assert_eq!((r.recipient, r.serial, r.origin), (addr(to), 1, origin));
    id
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    life.block(cut - 1, None);
    let w = open(life);
    let send = |to| {
        Op::NftTransfer(NftTransfer {
            work_id: w,
            class_index: 1,
            serial: 1,
            quantity: 1,
            recipient_kind: recipient::ADDRESS,
            recipient: addr(to),
            as_receipt: as_receipt::LAND,
            fee: 0,
        })
    };
    let unit = |x: &Story<'_>| typed::get::<Unit, _>(&x.chain.state, &keys::unit(&w, 1, 1)).unwrap();
    let take = |receipt_id| Op::ReceiptAccept(ReceiptAccept { receipt_id, fee: 0 });
    pooled::issue(life, w, 1, 1, 0x3479);
    let first = pooled::issue(life, w, 2, 1, 0);
    let id = receipt(life, first, Receipt::MINT, 2);
    owner(life, 2, take(id), 0x3479);
    request(life, 2, op::RECEIPT_REFUSE, S(vec![L(vec![b(id)])]), 0);
    assert_eq!(unit(life).holder, addr(1));
    assert_ne!(unit(life).flags & Unit::UNPLACED, 0);

    let second = owner(life, 1, send(3), 0);
    let replacement = receipt(life, second, Receipt::MINT, 3);
    owner(life, 3, take(replacement), 0);
    assert_eq!(unit(life).holder, addr(3));
    assert_eq!(unit(life).flags & Unit::UNPLACED, 0);
    let third = owner(life, 3, send(2), 0);
    let gift = receipt(life, third, Receipt::TRANSFER, 2);
    owner(life, 2, take(gift), 0x3479);
    request(life, 2, op::RECEIPT_REFUSE, S(vec![L(vec![b(gift)])]), 0);
    assert_eq!(unit(life).holder, addr(3));
    assert_eq!(unit(life).flags & Unit::UNPLACED, 0);
    let fourth = owner(life, 3, send(4), 0);
    let final_id = receipt(life, fourth, Receipt::TRANSFER, 4);
    owner(life, 4, take(final_id), 0);
    assert_eq!(unit(life).holder, addr(4));
    for r in [id, replacement, gift, final_id] {
        assert!(!records::exists(&life.chain.state, &keys::receipt(&r)).unwrap());
    }
    owner(life, 4, Op::NftBurn(NftBurn { work_id: w, class_index: 1, serial: 1, quantity: 1 }), 0);
    let c = class_at(life, &w);
    assert_eq!((c.minted, c.burned, c.pending_qty), (1, 1, 0));
}
