//! A wallet buys its own issue or claims a ranked award. Use the signed
//! work, class, creator acceptance and mint paths in the same state.
use super::*;
use chain_exec::{handlers::beyond::draft_commitment, numbers, typed::Unit};
use chain_tx::{beyond::authority::empty, codes, ops::Op};
use nft_builders as builder;

const MINT: (u16, u16) = (0x1408, 2);
const START: u64 = T + 1_000;
const END: u64 = T + DAY;

fn share(i: u8, bps: u16) -> no::Share {
    no::Share { recipient_kind: no::recipient::ADDRESS, recipient: addr(i), bps }
}

fn draft(x: &mut Run, shares: Vec<no::Share>) -> B32 {
    let Op::WorkCreate(mut work) = builder::work(addr(1)) else { unreachable!() };
    work.no_export = 1;
    work.mutability = no::mutability::FROZEN;
    work.primary_split = shares;
    let mut fields = work.to_fields();
    fields[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    fields.extend([N(8), N(0x03ff), L(vec![])]);
    let create = x.request(1, person(1), (0x1407, 2), S(fields), 0);
    ids::object_id(&create, 0, ids::kind::WORK)
}

fn accept(x: &mut Run, w: B32, count: u8) {
    let mut a = no::CreatorAccept {
        work_id: w,
        manifest_hash: builder::MANIFEST,
        class_count: count,
        floor: no::floor::ALWAYS_RECORDED,
        accept: no::accept::ACCEPT,
    }
    .to_fields();
    a.push(b(draft_commitment(&x.s, &w).unwrap()));
    x.request(1, person(1), (0x1410, 2), S(a), 0);
}

fn window(w: B32, price: u128, max: u32, cap: u64) -> no::ClassAdd {
    no::ClassAdd {
        work_id: w,
        role: no::role::EDITION,
        variation: no::variation::IDENTICAL,
        supply_rule: no::supply::WINDOW,
        numbering: no::numbering::AT_MINT,
        binding: no::binding::FREE,
        gift_rule: no::gift::FREE,
        sale_handler: no::sale::FIXED_PRICE,
        start_ms: START,
        end_ms: END,
        price,
        per_mint_max: max,
        cap,
        ..Default::default()
    }
}

fn add(x: &mut Run, c: no::ClassAdd, proceeds: u8) {
    let mut f = classes::extended(builder::terms(c.work_id, false, false));
    f[..18].clone_from_slice(&c.to_fields());
    f[71] = N(proceeds.into());
    x.request(1, person(1), (0x1411, 3), S(f), 0);
}

fn class(x: &Run, w: B32, c: u8) -> NftClass {
    typed::get_present(&x.s, &keys::nft_class(&w, c), "class").unwrap()
}

fn mint(w: B32, to: u8, q: u64, pay: u128) -> no::NftMint {
    let Op::NftMint(mut o) = builder::mint(w, 1, addr(to), q) else { unreachable!() };
    o.pay = pay;
    o
}

fn body(o: &no::NftMint) -> Value {
    let mut f = o.to_fields();
    f.push(empty());
    S(f)
}

fn issue(x: &mut Run, i: u8, o: &no::NftMint, code: u16, field: u32) {
    x.request(i, person(i), MINT, body(o), code);
    assert_eq!(x.last_detail >> 16, field);
}

#[test]
fn purchase_splits_the_paid_amount_once_and_opens_no_receipt() {
    let mut x = Run::new();
    // A previously proven address need not have joined an identity.
    records::write(&mut x.s, &keys::receivable(&wallet(33).address()), vec![]).unwrap();
    let w = draft(&mut x, vec![share(1, 5000), share(3, 3333), share(33, 1667)]);
    add(&mut x, window(w, 101, 2, 3), 0);
    accept(&mut x, w, 1);
    let purchase = mint(w, 2, 2, 202);
    x.now = START - 1;
    issue(&mut x, 2, &purchase, 0x3415, 2);
    x.now = START;
    let mut duplicate = purchase.clone();
    duplicate.mints.push(duplicate.mints[0].clone());
    issue(&mut x, 2, &duplicate, codes::CLASS_RULE, 3);
    issue(&mut x, 2, &mint(w, 2, 3, 302), codes::LIMIT, 3);
    issue(&mut x, 2, &mint(w, 3, 1, 102), codes::PRICE_MISMATCH, 4);
    issue(&mut x, 2, &mint(w, 3, 1, 101), codes::CLASS_RULE, 3);
    issue(&mut x, 2, &mint(w, 33, 1, 101), 0x3403, 3);
    assert_eq!(x.last_detail & 0xffff, 1);
    let mut award = purchase.clone();
    award.award_index = 1;
    issue(&mut x, 2, &award, codes::MINT_NOT_AUTHORIZED, 5);
    let mut auth = purchase.to_fields();
    auth.push(S(vec![N(9), N(T.into()), z(), N(0), N(0), L(vec![])]));
    x.request(2, person(2), MINT, S(auth), 0x3803);
    x.request(2, person(2), (0x1408, 1), S(purchase.to_fields()), codes::BAD_ENUM);
    assert_eq!((class(&x, w, 1).minted, x.principal_cash(2), x.cash(33)), (0, BAL, 0));
    issue(&mut x, 2, &purchase, 0, 0);
    let c = class(&x, w, 1);
    assert_eq!((c.minted, c.pending_qty, c.sale_count, c.volume), (2, 0, 2, 202));
    assert_eq!((c.last_price, c.high_price, c.low_price), (101, 101, 101));
    assert_eq!((x.principal_cash(2), x.cash(2)), (BAL - 202, BAL));
    assert_eq!((x.cash(1), x.cash(3), x.cash(33)), (BAL + 102, BAL + 67, 33));
    assert_eq!(x.principal_cash(3), BAL);
    let holding = x.holding(w, 2);
    assert_eq!((holding.quantity, holding.avg_basis, holding.primary_qty, holding.open_receipts), (2, 101, 0, 0));
    for serial in 1..=2 {
        let u = x.unit(w, serial);
        assert_eq!((u.status, u.holder, u.mint_ref, u.flags), (Unit::HELD, addr(2), ZERO32, 0));
        assert_eq!((u.basis, u.last_price, u.high_price, u.sale_count, u.last_sale_ms), (101, 101, 101, 1, START));
    }
    x.now = END - 1;
    issue(&mut x, 2, &purchase, codes::SUPPLY_CAP, 3);
    issue(&mut x, 2, &mint(w, 2, 1, 101), 0, 0);
    assert_eq!((class(&x, w, 1).volume, x.cash(1), x.cash(3), x.cash(33)), (303, BAL + 154, BAL + 100, 49));
    x.now = END;
    issue(&mut x, 2, &purchase, 0x3415, 2);
    assert_eq!(x.principal_cash(2), BAL - 303);
}

#[test]
fn the_largest_split_credits_every_fresh_address_in_order() {
    let mut x = Run::new();
    x.p.rules.max_split_recipients = 32;
    for i in 20..52 {
        records::write(&mut x.s, &keys::receivable(&wallet(i).address()), vec![]).unwrap();
    }
    let shares = (20..52).map(|i| share(i, if i == 20 { 328 } else { 312 })).collect();
    let w = draft(&mut x, shares);
    add(&mut x, window(w, 625, 16, 16), 0);
    accept(&mut x, w, 1);
    x.now = START;
    let height = x.height;
    let value = body(&mint(w, 2, 16, 10_000));
    let t = x.signed_request(2, person(2), MINT, value.clone());
    let block = Block { height, time_ms: x.now };
    let (a, _) = tx::admit_signed_at(&x.s, &t.encode().unwrap(), &x.p.rules, &block, &Native).unwrap();
    let stored = tx::stored_for_admission(&x.s, &a.op, &person(2)).unwrap();
    let bound = chain_tx::work::admission_bound_for_header(&a.op, &t.signatures, &x.p.rules, false, &stored, &t.header)
        .unwrap();
    assert!(bound <= x.p.rules.max_tx_work);
    let short = x.signed_with_work(2, person(2), MINT, value.clone(), bound - 1);
    let retry = codes::Reject::header(codes::NONCE, 7);
    x.submit_signed(2, short, Expected::Uncharged(codes::Reject::header(codes::WORK_EXHAUSTED, 14)), None, retry);
    let exact = x.signed_with_work(2, person(2), MINT, value, bound);
    x.submit_signed(2, exact, Some(0), None, retry);
    assert_eq!(x.principal_cash(2), BAL - 10_000);
    let mut previous = None;
    for i in 20..52 {
        assert_eq!(x.cash(i), if i == 20 { 328 } else { 312 });
        let n = numbers::number_of(&x.s, numbers::kind::ADDRESS, &ZERO32, &addr(i)).unwrap().unwrap();
        if let Some(last) = previous {
            assert_eq!(n, last + 1);
        }
        previous = Some(n);
    }
    assert_eq!((x.holding(w, 2).quantity, x.unit(w, 16).basis), (16, 625));
    assert_eq!(x.height, height + 1);
}

#[test]
fn a_rounded_zero_share_does_not_allocate_an_address_number() {
    let mut x = Run::new();
    records::write(&mut x.s, &keys::receivable(&wallet(33).address()), vec![]).unwrap();
    let w = draft(&mut x, vec![share(1, 1), share(33, 9_999)]);
    add(&mut x, window(w, 1, 1, 1), 0);
    accept(&mut x, w, 1);
    x.now = START;
    issue(&mut x, 2, &mint(w, 2, 1, 1), 0, 0);
    assert_eq!((x.cash(1), x.principal_cash(2), x.cash(33)), (BAL + 1, BAL - 1, 0));
    assert_eq!(numbers::number_of(&x.s, numbers::kind::ADDRESS, &ZERO32, &addr(33)).unwrap(), None);
}

fn award_class(w: B32, d: B32) -> no::ClassAdd {
    no::ClassAdd {
        work_id: w,
        role: no::role::EDITION,
        variation: no::variation::IDENTICAL,
        numbering: no::numbering::AT_MINT,
        supply_rule: no::supply::DECISION,
        binding: no::binding::FREE,
        gift_rule: no::gift::FREE,
        cap: 4,
        units_per_award: 2,
        decision_id: d,
        ..Default::default()
    }
}

fn award(w: B32, i: u8, index: u32) -> no::NftMint {
    no::NftMint { result_time: END, award_index: index, ..mint(w, i, 2, 0) }
}

fn marker(d: B32, w: B32, c: u8, index: u32) -> (B32, Vec<u8>) {
    let result = ids::result_id(&d, END);
    let id = ids::derived_id(&result, index.into(), 0x0680);
    (id, keys::KeyBuilder::new(0x1718).b32(&w).u8(c).b32(&id).build())
}

#[test]
fn only_a_final_ranked_winner_can_issue_once_per_work_and_class() {
    use chain_tx::wave_ops as wo;
    let mut x = Run::new();
    x.funded_day();
    let wave = x.new_wave();
    let mut create = earlier::ranked_decision(wave);
    let Op::DecisionCreate(op) = &mut create else { unreachable!() };
    op.decision.winners_per_result = 2;
    let d = ids::object_id(&x.previous(1, &create, 0), 0, ids::kind::DECISION);
    x.previous(
        1,
        &Op::DecisionOpen(wo::DecisionOpen { decision_id: d, expected_config_version: 1, ..Default::default() }),
        0,
    );
    let w = draft(&mut x, vec![share(1, 10000)]);
    add(&mut x, award_class(w, d), 0);
    add(&mut x, no::ClassAdd { numbering: no::numbering::NONE, cap: 2, ..award_class(w, d) }, 0);
    accept(&mut x, w, 2);
    let mut entries = vec![];
    for who in [2, 3] {
        let submit = Op::SubmissionCreate(wo::SubmissionCreate {
            decision_id: d,
            expected_config_version: 1,
            manifest_hash: [who; 32],
            content_cid: [&[1, 0x55, 0x12, 0x20][..], &[who; 32]].concat(),
        });
        let entry_id = ids::object_id(&x.previous(who, &submit, 0), 0, ids::kind::ENTRY);
        entries.push(entry_id);
        x.previous(
            4,
            &Op::VoteSet(wo::VoteSet {
                decision_id: d,
                expected_config_version: 1,
                entry_id,
                amount: i64::from(who) * 10,
                prior_vote_version: 0,
                budget_scope: 1,
            }),
            0,
        );
    }
    let first = award(w, 3, 0);
    let second = award(w, 2, 1);
    issue(&mut x, 3, &first, codes::MINT_NOT_AUTHORIZED, 5);
    x.now = END;
    let step = Op::SettlementRequest(wo::SettlementRequest { decision_id: d, occurrence: 0, max_entries: 1 });
    x.previous(5, &step, 0);
    let r = keys::result(&d, END);
    let partial: typed::ResultRecord = typed::get_present(&x.s, &r, "partial").unwrap();
    assert_eq!(partial.settled_height, 0);
    issue(&mut x, 2, &award(w, 2, 0), codes::MINT_NOT_AUTHORIZED, 5);
    x.previous(5, &step, 0);
    let result: typed::ResultRecord = typed::get_present(&x.s, &r, "settled").unwrap();
    assert_eq!(result.settled_height, x.height - 1);
    assert_eq!(result.winners.iter().map(|t| t.entry_id).collect::<Vec<_>>(), [entries[1], entries[0]]);
    let (id, key) = marker(d, w, 1, 0);
    issue(&mut x, 3, &no::NftMint { result_time: END - 1, ..first.clone() }, codes::MINT_NOT_AUTHORIZED, 5);
    issue(&mut x, 2, &award(w, 2, 2), codes::MINT_NOT_AUTHORIZED, 6);
    issue(&mut x, 2, &award(w, 2, 0), codes::CLASS_RULE, 3);
    issue(&mut x, 3, &no::NftMint { result_time: END, ..mint(w, 3, 1, 0) }, codes::CLASS_RULE, 3);
    issue(&mut x, 3, &no::NftMint { pay: 1, ..first.clone() }, codes::PRICE_MISMATCH, 4);
    issue(&mut x, 3, &award(w, 2, 0), codes::CLASS_RULE, 3);
    assert!(!records::exists(&x.s, &key).unwrap());
    issue(&mut x, 3, &first, 0, 0);
    assert_eq!(x.s.get(&key).unwrap(), Some(vec![0x17, 0x18, 0, 1]));
    for serial in [1, 2] {
        let u = x.unit(w, serial);
        assert_eq!((u.mint_ref, u.holder, u.basis, u.sale_count), (id, addr(3), 0, 0));
    }
    issue(&mut x, 3, &first, codes::ALREADY_EXISTS, 6);
    issue(&mut x, 2, &second, 0, 0);
    assert_eq!(x.unit(w, 4).mint_ref, marker(d, w, 1, 1).0);
    let c = class(&x, w, 1);
    assert_eq!((c.minted, c.sale_count, c.volume, c.last_price), (4, 0, 0, 0));
    let pooled = no::NftMint { class_index: 2, ..first.clone() };
    issue(&mut x, 3, &pooled, 0, 0);
    issue(&mut x, 3, &pooled, codes::ALREADY_EXISTS, 6);
    issue(&mut x, 2, &no::NftMint { class_index: 2, ..second }, codes::SUPPLY_CAP, 3);
    assert!(!records::exists(&x.s, &marker(d, w, 2, 1).1).unwrap());
    assert_eq!((x.principal_cash(2), x.principal_cash(3), x.cash(1)), (BAL, BAL, BAL));
}

#[test]
fn a_directed_window_pays_the_account_instead_of_the_split() {
    const COIN: u128 = 1_000_000_000_000_000_000;
    let mut x = Run::new();
    let w = draft(&mut x, vec![share(1, 10000)]);
    let cur = x.cur();
    x.pay(1, 0x1880, fund::cash::vault(w, cur, 1, 8));
    add(&mut x, window(w, COIN, 3, 3), 1);
    accept(&mut x, w, 1);
    x.now = START;
    let vault = ids::derived_id(&w, 1, 0x1b40);
    let custody = |x: &Run| money::balance(&x.s, HolderKind::Escrow, &vault, &cur).unwrap();
    issue(&mut x, 2, &mint(w, 2, 3, 3 * COIN - 1), codes::PRICE_MISMATCH, 4);
    assert_eq!(custody(&x), 0);
    issue(&mut x, 2, &mint(w, 2, 3, 3 * COIN), 0, 0);
    assert_eq!((custody(&x), x.cash(1), x.principal_cash(2)), (3 * COIN, BAL, BAL - 3 * COIN));
    let c = class(&x, w, 1);
    assert_eq!((c.volume, c.sale_count, x.unit(w, 1).basis), (3 * COIN, 3, COIN));
    let draw = |m, n| S(vec![b(w), N(1), N(m), N(n)]);
    x.pay(3, 0x1882, draw(1, 3 * COIN));
    x.now += 1000;
    x.pay(3, 0x1882, draw(2, 0));
    assert_eq!((custody(&x), x.principal_cash(3)), (0, BAL + 3 * COIN));
}

#[test]
fn payer_coverage_is_checked_after_reserving_fees_and_an_own_second_wallet_can_receive() {
    let mut x = Run::new();
    let who = person(2);
    chain_exec::membership::bind(
        &mut x.s,
        &who,
        &wallet(11).address(),
        chain_exec::membership::VIA_JOINED,
        2,
        x.height,
        x.p.ptdh(),
    )
    .unwrap();
    let w = draft(&mut x, vec![share(1, 10000)]);
    add(&mut x, window(w, BAL, 1, 1), 0);
    add(&mut x, no::ClassAdd { numbering: no::numbering::NONE, ..window(w, 19, 3, 3) }, 0);
    accept(&mut x, w, 2);
    x.now = START;
    assert_eq!(x.principal_cash(2), BAL);
    issue(&mut x, 2, &mint(w, 2, 1, BAL), codes::INSUFFICIENT_BALANCE, 4);
    assert_eq!((x.principal_cash(2), x.cash(1), class(&x, w, 1).minted), (BAL, BAL, 0));
    assert!(x.person_paid[2] > 0);
    let second = no::NftMint { class_index: 2, ..mint(w, 11, 3, 57) };
    issue(&mut x, 2, &second, 0, 0);
    let h: Holding = typed::get_present(&x.s, &keys::holding(&w, 2, &addr(11)), "other owned wallet").unwrap();
    assert_eq!((h.quantity, h.avg_basis, h.primary_qty, h.open_receipts), (3, 19, 0, 0));
    assert_eq!((x.principal_cash(2), x.cash(1), class(&x, w, 2).volume), (BAL - 57, BAL + 57, 57));
}

#[test]
fn a_stale_entry_or_changed_decision_cannot_grant_the_award() {
    use chain_exec::handlers::beyond::authority;
    let mut x = Run::new();
    x.funded_day();
    let d = waves::open_ranked(&mut x);
    let w = draft(&mut x, vec![share(1, 10_000)]);
    add(&mut x, award_class(w, d), 0);
    accept(&mut x, w, 1);
    let (t, e) = waves::win(&mut x, d, [22; 32]);
    assert_eq!(t, END);
    let ek = keys::entry(&e);
    let rk = keys::result(&d, END);
    let dk = keys::decision(&d);
    let entry: typed::Entry = typed::get_present(&x.s, &ek, "winner").unwrap();
    let result: typed::ResultRecord = typed::get_present(&x.s, &rk, "result").unwrap();
    let decision: typed::Decision = typed::get_present(&x.s, &dk, "source").unwrap();
    let claim = award(w, 2, 0);
    // Each synthetic control changes one link of the signed result.
    for replacement in [
        typed::Entry { rank: 2, ..entry.clone() },
        typed::Entry { result_time: END - 1, ..entry.clone() },
        typed::Entry { origin: 2, ..entry.clone() },
        typed::Entry { decision_id: [71; 32], ..entry.clone() },
        typed::Entry { status: 1, ..entry.clone() },
    ] {
        typed::put(&mut x.s, &ek, &replacement).unwrap();
        issue(&mut x, 2, &claim, codes::MINT_NOT_AUTHORIZED, 6);
    }
    typed::put(&mut x.s, &ek, &entry).unwrap();
    for replacement in [
        typed::ResultRecord { settled_height: 0, ..result.clone() },
        typed::ResultRecord { settled_height: u64::MAX, ..result.clone() },
        typed::ResultRecord { origin: 2, ..result.clone() },
        typed::ResultRecord { status: 1, ..result.clone() },
        typed::ResultRecord { stage: 1, ..result.clone() },
    ] {
        typed::put(&mut x.s, &rk, &replacement).unwrap();
        issue(&mut x, 2, &claim, codes::MINT_NOT_AUTHORIZED, 5);
    }
    typed::put(&mut x.s, &rk, &result).unwrap();
    // Under reach the decision must also have a known, clean history.
    let mut terms = authority::terms(&x.s, &w).unwrap();
    terms.features |= 1 << 13;
    authority::put_terms(&mut x.s, &w, &terms).unwrap();
    for mark in [None, Some(true)] {
        typed::put(&mut x.s, &dk, &typed::Decision { ever_main_stage: mark, ..decision.clone() }).unwrap();
        issue(&mut x, 2, &claim, 0x384e, 1);
    }
    assert!(!records::exists(&x.s, &marker(d, w, 1, 0).1).unwrap());
    typed::put(&mut x.s, &dk, &decision).unwrap();
    issue(&mut x, 2, &claim, 0, 0);
    assert_eq!(x.unit(w, 1).mint_ref, marker(d, w, 1, 0).0);
}

#[test]
fn a_limit_failure_after_billing_rolls_back_the_split_and_the_account() {
    let mut x = Run::new();
    let w = draft(&mut x, vec![share(1, 10_000)]);
    x.pay(1, 0x1880, fund::cash::vault(w, x.cur(), 1, 8));
    let vault = ids::derived_id(&w, 1, 0x1b40);
    let custody = |x: &Run| money::balance(&x.s, HolderKind::Escrow, &vault, &x.cur()).unwrap();
    for proceeds in [0, 1] {
        let mut f = classes::extended(builder::terms(w, false, false));
        f[..18].clone_from_slice(&window(w, 77, 3, 9).to_fields());
        f[66] = N(2);
        f[71] = N(proceeds);
        x.request(1, person(1), (0x1411, 3), S(f), 0);
    }
    accept(&mut x, w, 2);
    x.now = START;
    for class_index in [1, 2] {
        let first = no::NftMint { class_index, ..mint(w, 2, 2, 154) };
        let next = no::NftMint { class_index, ..mint(w, 2, 1, 77) };
        issue(&mut x, 2, &first, 0, 0);
        let before = (x.cash(1), x.principal_cash(2), custody(&x), class(&x, w, class_index));
        issue(&mut x, 2, &next, 0x3895, 2);
        assert_eq!((x.cash(1), x.principal_cash(2), custody(&x), class(&x, w, class_index)), before);
        assert!(!records::exists(&x.s, &keys::unit(&w, class_index, 3)).unwrap());
    }
    assert_eq!((x.cash(1), x.principal_cash(2), custody(&x)), (BAL + 154, BAL - 308, 154));
}

pub(super) fn covered() -> (Run, B32, u64, u128) {
    covered_window(false)
}

pub(super) fn covered_window(capped: bool) -> (Run, B32, u64, u128) {
    let mut x = Run::new();
    let w = draft(&mut x, vec![share(1, 10_000)]);
    cover(x, w, capped, None, 2)
}

pub(super) fn cover(mut x: Run, w: B32, capped: bool, refund_edge: Option<u8>, units: u8) -> (Run, B32, u64, u128) {
    let deadline = START + 3_000;
    let cur = x.cur();
    let price = 1_000_000_000_000_000_000;
    let terms = S(vec![
        b(w),
        N(1),
        N(1),
        b(cur),
        N(deadline.into()),
        L(vec![S(vec![N(3), N(1), N((START + 2_000).into()), z()])]),
        N(1),
        b(person(4)),
        z(),
        N(0),
        z(),
        N(0),
        N(0),
        N(0),
        L(vec![S(vec![N(1), N(price)])]),
        N(u128::from(refund_edge.is_some())),
        N(refund_edge.unwrap_or(0).into()),
        N(255),
        N(255),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        b([99; 32]),
        empty(),
    ]);
    x.pay(1, 0x1884, terms);
    let mut cl = window(w, price, units.into(), u64::from(units).max(4));
    if capped {
        cl.binding = chain_tx::beyond::classes::CAPPED;
        cl.gift_rule = no::gift::NONE;
        let mut f = classes::fixed_cap(w, 0, Some(0));
        f[20] = N(10_000);
        f[..18].clone_from_slice(&cl.to_fields());
        f[71] = N(1);
        x.request(1, person(1), (0x1411, 3), S(f), 0);
    } else {
        add(&mut x, cl, 1);
    }
    accept(&mut x, w, 1);
    x.now = deadline - 1;
    issue(&mut x, 2, &mint(w, 2, units.into(), u128::from(units) * price), 0, 0);
    (x, w, deadline, price)
}

#[test]
fn a_covered_unit_cannot_sell_after_the_escrow_deadline_and_refunds_only_its_paid_holder() {
    let (mut x, w, deadline, price) = covered();
    let cur = x.cur();
    let vault = ids::derived_id(&w, 1, 0x1b40);
    let custody = |x: &Run| money::balance(&x.s, HolderKind::Escrow, &vault, &cur).unwrap();
    let purchase = mint(w, 2, 2, 2 * price);
    assert_eq!((custody(&x), x.principal_cash(2), x.cash(1)), (2 * price, BAL - 2 * price, BAL));
    let refund = |min| S(vec![b(w), N(1), N(1), N(1), N(0), L(vec![N(1), N(2)]), z(), N(min)]);
    x.attempt(2, 0x188a, refund(2 * price), 0x388b);
    x.now = deadline;
    issue(&mut x, 2, &purchase, 0x388b, 2);
    x.attempt(2, 0x188a, refund(2 * price + 1), 0x3884);
    assert_eq!((custody(&x), x.holding(w, 2).quantity), (2 * price, 2));
    x.pay(2, 0x188a, refund(2 * price));
    assert_eq!((custody(&x), x.holding(w, 2).quantity, x.principal_cash(2)), (0, 0, BAL));
    let c = class(&x, w, 1);
    assert_eq!((c.minted, c.burned, c.sale_count, c.volume), (2, 2, 2, 2 * price));
    assert_eq!(x.unit(w, 1).status, Unit::BURNED);
    assert_eq!(x.unit(w, 2).status, Unit::BURNED);
    issue(&mut x, 2, &purchase, 0x388b, 2);
}

#[test]
fn a_merged_winners_heir_can_claim_on_the_wallet_that_moved() {
    use chain_tx::{
        header::{SigEntry, ROLE_MERGE_SOURCE},
        merges::{IdentityMerge, IdentityMergeStep},
    };
    let mut x = Run::new();
    x.funded_day();
    let d = waves::open_ranked(&mut x);
    let w = draft(&mut x, vec![share(1, 10_000)]);
    add(&mut x, award_class(w, d), 0);
    accept(&mut x, w, 1);
    let (_, e) = waves::win(&mut x, d, [71; 32]);
    let into = person(6);
    let from = person(2);
    let claim = award(w, 2, 0);
    issue(&mut x, 6, &claim, codes::CLASS_RULE, 3);
    let op = Op::IdentityMerge(IdentityMerge { from, keep_handle: 0, max_units: 0 });
    let mut tx = x.signed_request(6, into, (op.code(), op.version()), op.to_value());
    let id = tx.tx_id().unwrap();
    tx.signatures.push(SigEntry { role: ROLE_MERGE_SOURCE, ..wallet(2).entry(&id) });
    x.submit_signed(6, tx, Some(0), None, codes::Reject::signatures(codes::KEY_NOT_BOUND, 2));
    let step = Op::IdentityMergeStep(IdentityMergeStep { into, max_units: 48 });
    for _ in 0..4 {
        if chain_exec::merges::record(&x.s, &into).unwrap().is_none() {
            break;
        }
        x.request(3, ZERO32, (step.code(), step.version()), step.to_value(), 0);
    }
    assert!(chain_exec::merges::record(&x.s, &into).unwrap().is_none());
    let author: typed::Entry = typed::get_present(&x.s, &keys::entry(&e), "original winner").unwrap();
    assert_eq!(author.author, from);
    assert_eq!(chain_exec::heirs::heir(&x.s, &from).unwrap().0, into);
    issue(&mut x, 6, &claim, 0, 0);
    assert_eq!((x.unit(w, 1).holder, x.unit(w, 2).mint_ref), (addr(2), marker(d, w, 1, 0).0));
    issue(&mut x, 6, &award(w, 6, 0), codes::ALREADY_EXISTS, 6);
}

#[test]
fn a_lower_limit_on_new_classes_preserves_the_recorded_window_and_award() {
    let mut x = Run::new();
    x.funded_day();
    let d = waves::open_ranked(&mut x);
    let w = draft(&mut x, vec![share(1, 10_000)]);
    add(&mut x, window(w, 20, 4, 8), 0);
    add(&mut x, award_class(w, d), 0);
    accept(&mut x, w, 2);
    x.now = START;
    x.p.rules.max_mint_units = 1;
    issue(&mut x, 2, &mint(w, 2, 5, 100), codes::LIMIT, 3);
    issue(&mut x, 2, &mint(w, 2, 4, 80), 0, 0);
    waves::win(&mut x, d, [59; 32]);
    let claim = no::NftMint { class_index: 2, ..award(w, 2, 0) };
    issue(&mut x, 2, &claim, 0, 0);
    assert_eq!((class(&x, w, 1).minted, class(&x, w, 2).minted), (4, 2));
    assert_eq!(x.principal_cash(2), BAL - 80);
}
