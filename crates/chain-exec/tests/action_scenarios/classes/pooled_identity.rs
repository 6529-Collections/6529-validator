//! NF1 static pooled IDENTITY. Returned origin-MINT receipts count as
//! unplaced, never as primary too (N-K and RECEIPT_END).
use super::*;
use chain_exec::typed::Receipt;

fn declaration(w: B32) -> Vec<Value> {
    let mut f = extended(builders::terms(w, false, false));
    f[9] = N(no::numbering::NONE.into());
    f[10] = N(no::binding::IDENTITY.into());
    f
}

fn open(x: &mut Run, window: bool) -> B32 {
    let w = create(x, Some((0x03ff, vec![])));
    let mut f = declaration(w);
    if window {
        f[3] = N(no::supply::WINDOW.into());
        f[5] = N((T + 1_000).into());
        f[6] = N((T + DAY).into());
        f[11] = N(no::sale::FIXED_PRICE.into());
        f[12] = N(101);
        f[17] = N(4);
    }
    x.request(1, person(1), ADD, S(f), 0);
    decide(x, w, 1, no::accept::ACCEPT);
    assert_eq!(work(x, &w).status, Work::OPEN);
    let c = row(x, &w, 1);
    assert_eq!((c.numbering, c.binding), (no::numbering::NONE, no::binding::IDENTITY));
    w
}

pub(super) fn mint(x: &mut Run, w: B32, who: u8, to: u8, q: u64, pay: u128, want: u16) -> B32 {
    let Op::NftMint(mut o) = builders::mint(w, 1, addr(to), q) else { unreachable!() };
    o.pay = pay;
    let mut f = o.to_fields();
    f.push(auth::empty());
    x.request(who, person(who), (0x1408, 2), S(f), want)
}

fn send(w: B32, to: u8, q: u64) -> Value {
    Op::NftTransfer(no::NftTransfer {
        work_id: w,
        class_index: 1,
        serial: 0,
        quantity: q,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(to),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    })
    .to_value()
}

fn first(x: &Run, tx: B32, q: u64) -> B32 {
    let id = ids::receipt_id(&tx, 1);
    let r = receipt(x, &id);
    assert_eq!((r.origin, r.serial, r.quantity, r.primary_qty), (Receipt::MINT, 0, q, 0));
    assert!(!records::exists(&x.s, &keys::receipt(&ids::receipt_id(&tx, 2))).unwrap());
    id
}

fn mark(x: &Run, w: B32, who: u8, want: (u64, u64, u64, u32)) {
    let h = x.holding(w, who);
    assert_eq!((h.quantity, h.primary_qty, h.unplaced_qty, h.open_receipts), want);
    assert!(h.primary_qty + h.unplaced_qty <= h.quantity);
    assert!(!records::exists(&x.s, &keys::unit(&w, 1, 1)).unwrap());
}

pub(super) fn take(x: &mut Run, who: u8, id: B32, want: u16) {
    let a = Op::ReceiptAccept(no::ReceiptAccept { receipt_id: id, fee: 0 });
    x.request(who, ZERO32, (a.code(), 1), a.to_value(), want);
}

#[test]
fn returned_quantity_alone_can_be_placed_again_even_to_a_proven_wallet() {
    let mut x = Run::new();
    let w = open(&mut x, false);
    mint(&mut x, w, 1, 1, 3, 0, 0);
    mark(&x, w, 1, (3, 3, 0, 0));
    let tx = mint(&mut x, w, 1, 2, 5, 0, 0);
    let id = first(&x, tx, 5);
    mark(&x, w, 1, (3, 3, 0, 1));
    mark(&x, w, 2, (0, 0, 0, 0));
    assert_eq!(row(&x, &w, 1).pending_qty, 5);
    take(&mut x, 3, id, codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.request(2, ZERO32, (0x1414, 1), S(vec![L(vec![b(id)])]), 0);
    take(&mut x, 2, id, codes::NOT_FOUND);
    mark(&x, w, 1, (8, 3, 5, 0));
    let send_pair = (0x1409, 1);
    x.uncharged(1, ZERO32, send_pair, send(w, 3, 0), Reject::field(codes::FIELD_BOUND, 4, 0));
    x.request(1, ZERO32, send_pair, send(w, 3, 6), 0x3418);
    x.request(1, ZERO32, send_pair, send(w, 1, 2), codes::NFT_SELF_TRANSFER);
    mark(&x, w, 1, (8, 3, 5, 0));
    let placing = x.request(1, ZERO32, send_pair, send(w, 3, 2), 0);
    let replacement = first(&x, placing, 2);
    mark(&x, w, 1, (6, 3, 3, 1));
    take(&mut x, 3, replacement, 0);
    mark(&x, w, 1, (6, 3, 3, 0));
    mark(&x, w, 3, (2, 0, 0, 0));
    x.request(3, ZERO32, send_pair, send(w, 4, 1), 0x3418);
    let burn = |q| Op::NftBurn(no::NftBurn { work_id: w, class_index: 1, serial: 0, quantity: q }).to_value();
    x.request(1, ZERO32, (0x140a, 1), burn(4), 0);
    mark(&x, w, 1, (2, 2, 0, 0));
    let c = row(&x, &w, 1);
    assert_eq!((c.minted, c.burned, c.pending_qty), (8, 4, 0));
    mint(&mut x, w, 1, 2, 3, 0, codes::SUPPLY_CAP);
    assert_eq!((x.cash(1), x.cash(2), x.cash(3), x.principal_cash(1)), (BAL, BAL, BAL, BAL));
}

#[test]
fn expiry_reopens_the_same_quantity_without_creating_an_owner_or_more_supply() {
    let mut x = Run::new();
    let w = open(&mut x, false);
    let mut tx = mint(&mut x, w, 1, 2, 10, 0, 0);
    for who in [2, 3] {
        let id = first(&x, tx, 10);
        let expires = receipt(&x, &id).expires_ms;
        let end = (expires / DAY + 1) * DAY;
        let cost = expiry_budget(&x, &id, expires);
        x.now = expires;
        take(&mut x, who, id, codes::RECEIPT_EXPIRED);
        x.queue(end - 1);
        mark(&x, w, 1, (0, 0, 0, 1));
        assert!(x.queue(end).work >= cost);
        mark(&x, w, 1, (10, 0, 10, 0));
        assert!(!records::exists(&x.s, &keys::receipt(&id)).unwrap());
        assert_eq!(row(&x, &w, 1).pending_qty, 0);
        tx = x.request(1, ZERO32, (0x1409, 1), send(w, who + 1, 10), 0);
    }
    let id = first(&x, tx, 10);
    take(&mut x, 4, id, 0);
    mark(&x, w, 1, (0, 0, 0, 0));
    mark(&x, w, 4, (10, 0, 0, 0));
    let c = row(&x, &w, 1);
    assert_eq!((c.minted, c.burned, c.pending_qty), (10, 0, 0));
}

#[test]
fn window_still_debits_the_payer_and_requires_a_wallet_of_that_principal() {
    let mut x = Run::new();
    let w = open(&mut x, true);
    x.now = T + 1_000;
    mint(&mut x, w, 2, 3, 4, 404, codes::CLASS_RULE);
    mint(&mut x, w, 2, 2, 4, 403, codes::PRICE_MISMATCH);
    assert_eq!((x.cash(1), x.principal_cash(2)), (BAL, BAL));
    let tx = mint(&mut x, w, 2, 2, 4, 404, 0);
    assert!(!records::exists(&x.s, &keys::receipt(&ids::receipt_id(&tx, 1))).unwrap());
    let c = row(&x, &w, 1);
    assert_eq!((c.minted, c.pending_qty, c.sale_count, c.volume), (4, 0, 4, 404));
    assert_eq!((x.cash(1), x.principal_cash(2), x.cash(2)), (BAL + 404, BAL - 404, BAL));
    mark(&x, w, 2, (4, 0, 0, 0));
    assert_eq!(x.holding(w, 2).avg_basis, 101);
    x.request(2, ZERO32, (0x1409, 1), send(w, 3, 1), 0x3418);
}

#[test]
fn a_pooled_ranked_award_stays_bound_to_its_winner() {
    use chain_tx::wave_ops as wo;
    let mut x = Run::new();
    x.funded_day();
    let wave = x.new_wave();
    let start = x.previous(1, &earlier::ranked_decision(wave), 0);
    let d = ids::object_id(&start, 0, ids::kind::DECISION);
    x.previous(
        1,
        &Op::DecisionOpen(wo::DecisionOpen { decision_id: d, expected_config_version: 1, ..Default::default() }),
        0,
    );
    let w = create(&mut x, Some((0x03ff, vec![])));
    let mut f = declaration(w);
    f[3] = N(no::supply::DECISION.into());
    f[7] = b(d);
    f[8] = N(2);
    x.request(1, person(1), ADD, S(f), 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    let entry = Op::SubmissionCreate(wo::SubmissionCreate {
        decision_id: d,
        expected_config_version: 1,
        manifest_hash: [2; 32],
        content_cid: [&[1, 0x55, 0x12, 0x20][..], &[2; 32]].concat(),
    });
    let entry_id = ids::object_id(&x.previous(2, &entry, 0), 0, ids::kind::ENTRY);
    let vote = Op::VoteSet(wo::VoteSet {
        decision_id: d,
        expected_config_version: 1,
        entry_id,
        amount: 20,
        prior_vote_version: 0,
        budget_scope: 1,
    });
    x.previous(4, &vote, 0);
    let award = |to| {
        let Op::NftMint(mut o) = builders::mint(w, 1, addr(to), 2) else { unreachable!() };
        o.result_time = T + DAY;
        let mut f = o.to_fields();
        f.push(auth::empty());
        S(f)
    };
    let issue = (0x1408, 2);
    x.request(2, person(2), issue, award(2), codes::MINT_NOT_AUTHORIZED);
    x.now = T + DAY;
    x.previous(5, &Op::SettlementRequest(wo::SettlementRequest { decision_id: d, occurrence: 0, max_entries: 1 }), 0);
    x.request(3, person(3), issue, award(3), codes::CLASS_RULE);
    let tx = x.request(2, person(2), issue, award(2), 0);
    assert!(!records::exists(&x.s, &keys::receipt(&ids::receipt_id(&tx, 1))).unwrap());
    x.request(2, person(2), issue, award(2), codes::ALREADY_EXISTS);
    x.request(2, ZERO32, (0x1409, 1), send(w, 3, 1), 0x3418);
    mark(&x, w, 2, (2, 0, 0, 0));
    assert_eq!(row(&x, &w, 1).minted, 2);
}

#[test]
fn pooled_authority_stays_static_and_other_bindings_stay_closed() {
    let mut x = Run::new();
    let S(mut fields) = builders::work(addr(1)).to_value() else { unreachable!() };
    fields[7] = N(no::mutability::FROZEN.into());
    fields[11] = L([1, 2, 12].into_iter().map(|p| S(vec![N(p), N(1), N(1), N(0)])).collect());
    fields.extend([N(8), N(0x37ff), L(vec![])]);
    let tx = x.request(1, person(1), (0x1407, 2), S(fields), 0);
    let w = ids::object_id(&tx, 0, ids::kind::WORK);
    let mut capped = fixed_cap(w, 100, Some(0));
    capped[9] = N(no::numbering::NONE.into());
    x.uncharged(1, person(1), ADD, S(capped), Reject::field(codes::FIELD_RULE, 11, 0));
    let mut gated = declaration(w);
    gated[10] = N(5);
    gated[20] = N(1);
    gated[21] = b([1; 32]);
    x.uncharged(1, person(1), ADD, S(gated), Reject::field(codes::BAD_ENUM, 11, 0));
    x.request(1, person(1), ADD, S(declaration(w)), 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    let release = S(vec![b(w), N(1), N(255), N(1), N(0), auth::empty()]);
    x.request(1, person(1), (0x1446, 2), release, codes::UNKNOWN_VERSION);
    assert_eq!(row(&x, &w, 1).binding, no::binding::IDENTITY);
    assert!(!records::exists(&x.s, &keys::class_terms(&w, 1)).unwrap());
}

#[test]
fn court_floor_blocks_replacement_but_preserves_the_bound_holder_burn() {
    let mut x = Run::new();
    let court = auth::PartyIn { kind: 1, reference: person(2), ..Default::default() };
    let w = create(&mut x, Some((0x3fff, vec![S(court.to_fields())])));
    x.request(1, person(1), ADD, S(declaration(w)), 0);
    let reach =
        S(vec![b(w), N(1), N(31), N(1), N(180_000), N(360_000), N(2_000), N(10_000), N(20_000), N(2_000), L(vec![])]);
    x.request(1, person(1), (0x1840, 1), reach, 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    let tx = mint(&mut x, w, 1, 3, 5, 0, 0);
    let id = first(&x, tx, 5);
    x.request(3, ZERO32, (0x1414, 1), S(vec![L(vec![b(id)])]), 0);
    let target = S(vec![N(1), N(0), b(person(1)), N(4)]);
    let stop = S(vec![b(w), b([0x72; 32]), N(3_000), L(vec![target]), auth::empty()]);
    x.request(2, person(2), (0x1842, 1), stop, 0);
    x.request(1, ZERO32, (0x1409, 1), send(w, 3, 2), 0x3842);
    mark(&x, w, 1, (5, 0, 5, 0));
    let tx = x.request(1, ZERO32, (0x1409, 1), send(w, 3, 1), 0);
    let id = first(&x, tx, 1);
    let burn = Op::NftBurn(no::NftBurn { work_id: w, class_index: 1, serial: 0, quantity: 1 });
    x.request(1, ZERO32, (0x140a, 1), burn.to_value(), 0);
    mark(&x, w, 1, (3, 0, 3, 1));
    take(&mut x, 3, id, 0x3842);
    x.now = T + 3_000;
    take(&mut x, 3, id, 0);
    mark(&x, w, 3, (1, 0, 0, 0));
    assert_eq!(row(&x, &w, 1).pending_qty, 0);
}

#[test]
fn refusal_and_expiry_of_collective_mints_never_give_the_courier_placement_rights() {
    let mut x = Run::new();
    let (w, set) = collective_work(&mut x, true);
    x.request(1, person(1), ADD, S(declaration(w)), 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    let until = T + DAY;
    for to in [7, 8] {
        let body = |votes| {
            let S(mut fields) = builders::mint(w, 1, addr(to), 4).to_value() else { unreachable!() };
            fields.push(S(vec![N(2), N(0), z(), N(to.into()), N(until.into()), L(votes)]));
            S(fields)
        };
        let act = auth::act_hash(&w, 0x1408, 2, 1, &body(vec![]), 7).unwrap();
        let tx = x.request(6, person(6), (0x1408, 2), body(set_votes(set, w, &act, until)), 0);
        let id = ids::receipt_id(&tx, 1);
        let r = receipt(&x, &id);
        assert_eq!((r.origin, r.sender, r.quantity, r.serial), (Receipt::MINT_AUTH, addr(6), 4, 0));
        mark(&x, w, 6, (0, 0, 0, 1));
        if to == 7 {
            x.request(to, ZERO32, (0x1414, 1), S(vec![L(vec![b(id)])]), 0);
        } else {
            let cost = expiry_budget(&x, &id, r.expires_ms);
            assert!(x.queue((r.expires_ms / DAY + 1) * DAY).work >= cost);
        }
        mark(&x, w, 6, (0, 0, 0, 0));
        mark(&x, w, to, (0, 0, 0, 0));
        assert!(!records::exists(&x.s, &keys::receipt(&id)).unwrap());
    }
    let c = row(&x, &w, 1);
    assert_eq!((c.minted, c.burned, c.pending_qty), (8, 8, 0));
    x.request(6, ZERO32, (0x1409, 1), send(w, 5, 1), 0x3418);
}
