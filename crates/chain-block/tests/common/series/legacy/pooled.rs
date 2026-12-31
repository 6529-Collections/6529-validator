//! A returned IDENTITY issue shares a holding with a primary self-mint.
//! Reopen while a receipt is pending, after refusal and after timed return.
use super::*;
use chain_exec::{handlers::beyond::draft_commitment, typed::Receipt};
use chain_state::records;
use chain_tx::beyond::authority::empty;

const EXPIRES: u64 = 12 + 30 * 2_880;
const END: u64 = 31 * 2_880;
pub(crate) const CASE: Case = Case {
    name: "LEGACY_POOLED",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[1, 4, 6, 9, 12, EXPIRES, END + 1],
    durable: &[2, 5, 7, 10, END, END + 2, END + 4],
    blocks: 229 + 13 + 360 + 1 + 12 + 1 + 4,
    requests: run,
};

pub(super) fn draft(life: &mut Story<'_>) -> (B32, Vec<Value>) {
    let Op::WorkCreate(mut work) = work(addr(1)) else { unreachable!() };
    work.no_export = 1;
    work.mutability = mutability::FROZEN;
    let mut terms_of_work = work.to_fields();
    terms_of_work[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    terms_of_work.extend([N(8), N(0x03ff), L(vec![])]);
    let w = object_id(&life.named(1, (0x1407, 2), S(terms_of_work)), 0, kind::WORK);

    let S(mut f) = terms(w, false, false) else { unreachable!() };
    f.resize(75, N(0));
    f[49] = N(255);
    f[54] = S(vec![N(0), z(), N(0), N(0), N(0), N(0)]);
    f[58] = empty();
    f[68] = L(vec![]);
    f[70] = z();
    f[74] = L(vec![]);
    (w, f)
}

pub(super) fn accept(life: &mut Story<'_>, w: B32, f: Vec<Value>) {
    for (version, len) in [(1, 18), (2, 41)] {
        let order = transaction(&life.chain, life.next(), 1, person(1), (0x1411, version), S(f[..len].to_vec()), 0);
        life.reject_signed(order, codes::BAD_ENUM);
    }
    life.named(1, (0x1411, 3), S(f));
    let S(mut yes) = accept_work(w, 1).to_value() else { unreachable!() };
    yes.push(b(draft_commitment(&life.chain.state, &w).unwrap()));
    life.named(1, (0x1410, 2), S(yes));
}

fn open(life: &mut Story<'_>) -> B32 {
    let (w, mut f) = draft(life);
    f[9] = N(numbering::NONE.into());
    f[10] = N(binding::IDENTITY.into());
    accept(life, w, f);
    let c = class_at(life, &w);
    assert_eq!((c.numbering, c.binding, c.minted), (numbering::NONE, binding::IDENTITY, 0));
    w
}

pub(super) fn issue(life: &mut Story<'_>, w: B32, to: u8, q: u64, expected: u16) -> B32 {
    let S(mut f) = mint(w, 1, addr(to), q).to_value() else { unreachable!() };
    f.push(empty());
    let o = transaction(&life.chain, life.next(), 1, person(1), (0x1408, 2), S(f), expected);
    life.submit_signed(o, person(1), (0, 0))
}

fn place(w: B32, to: u8, q: u64) -> Op {
    Op::NftTransfer(NftTransfer {
        work_id: w,
        class_index: 1,
        serial: 0,
        quantity: q,
        recipient_kind: recipient::ADDRESS,
        recipient: addr(to),
        as_receipt: as_receipt::LAND,
        fee: 0,
    })
}

fn marks(life: &Story<'_>, w: B32, i: u8, want: (u64, u64, u64, u32)) {
    let h: Holding = typed::get(&life.chain.state, &keys::holding(&w, 1, &addr(i))).unwrap();
    assert_eq!((h.quantity, h.primary_qty, h.unplaced_qty, h.open_receipts), want);
    assert!(h.primary_qty + h.unplaced_qty <= h.quantity);
}

fn pending(life: &Story<'_>, w: B32, tx: B32, quantity: u64) -> B32 {
    let id = ids::receipt_id(&tx, 1);
    let r: Receipt = typed::get_present(&life.chain.state, &keys::receipt(&id), "receipt").unwrap();
    assert_eq!((r.origin, r.serial, r.primary_qty, r.quantity), (Receipt::MINT, 0, 0, quantity));
    assert_eq!((r.sender, r.work_id, r.class_index), (addr(1), w, 1));
    assert_eq!(class_at(life, &w).pending_qty, quantity);
    assert!(!records::exists(&life.chain.state, &keys::receipt(&ids::receipt_id(&tx, 2))).unwrap());
    id
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    life.block(cut - 1, None);
    let w = open(life);
    creator(life, 1, mint(w, 1, addr(2), 5), 0x3803);
    issue(life, w, 1, 3, 0);
    let first = issue(life, w, 2, 5, 0);
    let id = pending(life, w, first, 5);
    marks(life, w, 1, (3, 3, 0, 1));
    let take = |receipt_id| Op::ReceiptAccept(ReceiptAccept { receipt_id, fee: 0 });
    owner(life, 3, take(id), codes::NOT_AUTHORIZED_FOR_OBJECT);
    request(life, 2, op::RECEIPT_REFUSE, S(vec![L(vec![b(id)])]), 0);
    marks(life, w, 1, (8, 3, 5, 0));
    owner(life, 1, place(w, 3, 6), 0x3418);
    let second = owner(life, 1, place(w, 3, 2), 0);
    let accepted = pending(life, w, second, 2);
    owner(life, 3, take(accepted), 0);
    marks(life, w, 3, (2, 0, 0, 0));
    owner(life, 3, place(w, 4, 1), 0x3418);

    let third = owner(life, 1, place(w, 4, 3), 0);
    let timed = pending(life, w, third, 3);
    let r: Receipt = typed::get(&life.chain.state, &keys::receipt(&timed)).unwrap();
    assert_eq!(r.expires_ms, life.chain.sched.slot_start_ms(cut + EXPIRES).unwrap());
    life.before(cut + EXPIRES);
    owner(life, 4, take(timed), codes::RECEIPT_EXPIRED);
    life.before(cut + END);
    marks(life, w, 1, (3, 3, 0, 1));
    life.block(cut + END, None);
    marks(life, w, 1, (6, 3, 3, 0));
    let fourth = owner(life, 1, place(w, 5, 3), 0);
    let final_id = pending(life, w, fourth, 3);
    owner(life, 5, take(final_id), 0);
    let burn = Op::NftBurn(NftBurn { work_id: w, class_index: 1, serial: 0, quantity: 1 });
    owner(life, 1, burn, 0);
    issue(life, w, 2, 3, codes::SUPPLY_CAP);
    for closed in [id, accepted, timed, final_id] {
        assert!(!records::exists(&life.chain.state, &keys::receipt(&closed)).unwrap());
    }
    marks(life, w, 1, (2, 2, 0, 0));
    marks(life, w, 3, (2, 0, 0, 0));
    marks(life, w, 4, (0, 0, 0, 0));
    marks(life, w, 5, (3, 0, 0, 0));
    let c = class_at(life, &w);
    assert_eq!((c.minted, c.pending_qty, c.burned), (8, 0, 1));
}
