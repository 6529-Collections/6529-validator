//! All recipients initially have fee balances only. A receipt is their
//! first contact with the network, through a real wallet signature.
use super::*;
use chain_exec::typed::{Receipt, ReceiptCount, Unit};

fn recipients() -> Run {
    let mut x = Run::new();
    let asset = x.cur();
    for i in 11..=13 {
        money::credit(&mut x.s, HolderKind::Address, &addr(i), &asset, BAL).unwrap();
        assert!(!nft::proven(&x.s, &addr(i)).unwrap());
    }
    x
}

fn issue(x: &mut Run, w: B32, set: B32, to: u8, q: u64) -> B32 {
    let auth = |rows| S(vec![N(2), N(0), z(), N(to.into()), N((T + DAY).into()), L(rows)]);
    let act = wire::act_hash(&w, 0x1408, 2, 1, &mint(w, to, q, auth(vec![])), 7).unwrap();
    let rows = approvals(set, w, &act, T + DAY, &[(0, 2), (1, 3)]);
    let tx = x.request(6, person(6), MINT, mint(w, to, q, auth(rows)), 0);
    let id = ids::receipt_id(&tx, 1);
    let r: Receipt = typed::get(&x.s, &keys::receipt(&id)).unwrap();
    assert_eq!((r.origin, r.sender, r.recipient, r.quantity), (Receipt::MINT_AUTH, addr(6), addr(to), q));
    id
}

fn refuse(x: &mut Run, i: u8, id: B32, want: u16) -> B32 {
    x.request(i, ZERO32, (0x1414, 1), S(vec![L(vec![b(id)])]), want)
}

fn class(x: &Run, w: B32) -> NftClass {
    typed::get(&x.s, &keys::nft_class(&w, 1)).unwrap()
}

fn returned_root(root: B32, r: &Receipt, cause: B32, at: u64) -> B32 {
    let n = nft::class_quantity(1, r.quantity);
    let ended = nft::event_root(&root, nft::event::RECEIPT_ENDED, at, &cause, &r.sender, &r.recipient, n, 0);
    nft::event_root(&ended, nft::event::BURNED, at, &cause, &ZERO32, &ZERO32, n, 0)
}

fn exercise(numbering: u8, q: u64) {
    let mut x = recipients();
    let set = set(&mut x);
    let w = draft(&mut x, 5, PartyIn { kind: 2, reference: set, ..Default::default() });
    open_class(&mut x, w, numbering);
    let declined = issue(&mut x, w, set, 11, q);
    let expires = issue(&mut x, w, set, 12, q);
    let taken = issue(&mut x, w, set, 13, q);
    let r: Receipt = typed::get(&x.s, &keys::receipt(&declined)).unwrap();
    let e: Receipt = typed::get(&x.s, &keys::receipt(&expires)).unwrap();
    assert_eq!((class(&x, w).pending_qty, x.holding(w, 6).open_receipts), (3 * q, 3));
    let history = |x: &Run, r: &Receipt| if r.serial == 0 { root(x, w) } else { x.unit(w, r.serial).history_root };
    let before = history(&x, &r);
    refuse(&mut x, 13, declined, codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(history(&x, &r), before);
    let tx = refuse(&mut x, 11, declined, 0);
    assert_eq!(history(&x, &r), returned_root(before, &r, tx, T));
    assert_eq!((class(&x, w).burned, x.holding(w, 6).quantity, x.holding(w, 6).open_receipts), (q, 0, 2));
    x.request(13, ZERO32, (0x1413, 1), S(vec![b(taken), N(0)]), 0);
    assert_eq!((class(&x, w).pending_qty, x.holding(w, 13).quantity), (q, q));
    let before = history(&x, &e);
    x.queue(e.expires_ms - 1);
    assert!(records::exists(&x.s, &keys::receipt(&expires)).unwrap());
    x.queue(e.expires_ms);
    x.request(12, ZERO32, (0x1413, 1), S(vec![b(expires), N(0)]), codes::RECEIPT_EXPIRED);
    // An expired receipt cannot be taken. The queue consumes it at the
    // end of its UTC day, so the second event uses the processing time.
    let end = (e.expires_ms / DAY + 1) * DAY;
    x.queue(end - 1);
    assert_eq!(history(&x, &e), before);
    x.queue(end);
    assert_eq!(history(&x, &e), returned_root(before, &e, expires, end));
    x.queue(end + 1);
    let c = class(&x, w);
    assert_eq!((c.minted, c.pending_qty, c.burned), (3 * q, 0, 2 * q));
    for id in [declined, expires, taken] {
        assert!(!records::exists(&x.s, &keys::receipt(&id)).unwrap());
    }
    for i in [6, 11, 12] {
        assert!(!records::exists(&x.s, &keys::holding(&w, 1, &addr(i))).unwrap());
        assert!(!records::exists(&x.s, &keys::owned(Owned::WORK, &w, &addr(i))).unwrap());
    }
    for i in [6, 11, 12, 13] {
        let side = if i == 6 { ReceiptCount::SENDER } else { ReceiptCount::RECIPIENT };
        assert!(!records::exists(&x.s, &keys::receipt_count(side, &addr(i))).unwrap());
    }
    if numbering == no::numbering::AT_MINT {
        for serial in [1, 2] {
            let u = x.unit(w, serial);
            assert_eq!(
                (u.status, u.holder, u.lock_ref, u.flags, u.holder_count, u.transfer_count),
                (Unit::BURNED, ZERO32, ZERO32, 0, 0, 0)
            );
        }
        assert_eq!((x.unit(w, 3).status, x.unit(w, 3).holder), (Unit::HELD, addr(13)));
    }
}

#[test]
fn a_numbered_collective_issue_burns_unclaimed_units_and_delivers_the_accepted_one() {
    exercise(no::numbering::AT_MINT, 1);
}

#[test]
fn a_pooled_collective_issue_burns_only_the_unclaimed_quantity() {
    exercise(no::numbering::NONE, 3);
}

#[test]
fn a_named_issuer_still_takes_back_a_declined_first_delivery() {
    let mut x = recipients();
    let w = draft(&mut x, 9, PartyIn { kind: 1, reference: person(4), ..Default::default() });
    open(&mut x, w);
    let tx = x.request(4, person(4), MINT, mint(w, 11, 1, wire::empty()), 0);
    let id = ids::receipt_id(&tx, 1);
    let r: Receipt = typed::get(&x.s, &keys::receipt(&id)).unwrap();
    assert_eq!(r.origin, Receipt::MINT);
    refuse(&mut x, 11, id, 0);
    assert_eq!((class(&x, w).burned, x.holding(w, 4).quantity, x.unit(w, 1).holder), (0, 1, addr(4)));
}
