//! The 6529 NFT's step-6 rules: each field in order with its code and
//! detail, rule version 12's values against tier 1's whole matrix, and the
//! bodies' types.

use super::*;
use crate::hash::address_word;
use crate::schema::registry;

fn rules() -> Rules {
    Rules::nft_preview([3; 32])
}

fn word(a: u8) -> B32 {
    address_word(&[a; 20])
}

fn cid() -> Vec<u8> {
    let mut c = vec![0x01, 0x55, 0x12, 0x20];
    c.extend([7u8; 32]);
    c
}

fn share(a: u8, bps: u16) -> Share {
    Share { recipient_kind: recipient::ADDRESS, recipient: word(a), bps }
}

fn work() -> WorkCreate {
    WorkCreate {
        creators: vec![[1; 32], [2; 32]],
        content_root: [5; 32],
        manifest_hash: [6; 32],
        storage_grade: storage_grade::STORED,
        mutability: mutability::FROZEN,
        conservation_tier: tier::CONSERVATION_WAIVED,
        rights: Rights { basis: 1, ..Rights::default() },
        powers: vec![
            PowerTerm { power: power::MINT, holder: holder::CREATOR, rule: rule::PRIMARY },
            PowerTerm { power: power::ROYALTY, holder: holder::CREATOR, rule: rule::PRIMARY },
        ],
        delay_days: 7,
        primary_split: vec![share(1, 6_000), share(2, 4_000)],
        resale_split: vec![share(1, 10_000)],
        ..WorkCreate::default()
    }
}

fn class() -> ClassAdd {
    ClassAdd {
        work_id: [9; 32],
        role: 7,
        variation: variation::IDENTICAL,
        supply_rule: supply::FIXED,
        cap: 100,
        numbering: numbering::NONE,
        binding: binding::FREE,
        sale_handler: sale::NONE,
        gift_rule: gift::FREE,
        resale: ResaleTerms { base: resale_base::GAIN, rate_bps: 500, ..ResaleTerms::default() },
        ..ClassAdd::default()
    }
}

fn enum_(f: u32, i: u32) -> Result<(), Reject> {
    Err(Reject::field(codes::BAD_ENUM, f, i))
}

fn rule_(f: u32, i: u32) -> Result<(), Reject> {
    Err(Reject::field(codes::FIELD_RULE, f, i))
}

fn bound_(f: u32, i: u32) -> Result<(), Reject> {
    Err(Reject::field(codes::FIELD_BOUND, f, i))
}

#[test]
fn collection_create_by_field() {
    let r = rules();
    let ok = CollectionCreate { conservation_tier: 3, delay_days: 30, ..CollectionCreate::default() };
    let c = |o: CollectionCreate| check_collection_create(&o, &r);
    assert_eq!(c(ok.clone()), Ok(()));
    // 1: tiers 1 and 2 wait for the storage floor; 0 and 4 are no tier.
    for t in [0, 1, 2, 4] {
        assert_eq!(c(CollectionCreate { conservation_tier: t, ..ok.clone() }), enum_(1, 0), "tier {t}");
    }
    assert_eq!(c(CollectionCreate { delay_days: 31, ..ok.clone() }), bound_(2, 0));
    // 3: every later power may be banned at birth; MINT and ADD_WORK never.
    let bans = |b: Vec<u8>| c(CollectionCreate { bans: Bans(b), ..ok.clone() });
    assert_eq!(bans(vec![2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]), Ok(()));
    assert_eq!(bans(vec![2, 3]), rule_(3, 2));
    assert_eq!(bans(vec![1]), rule_(3, 1));
    assert_eq!(bans(vec![0]), enum_(3, 1));
    assert_eq!(bans(vec![2, 14]), enum_(3, 2));
    assert_eq!(c(CollectionCreate { metadata_cid: cid(), ..ok.clone() }), Ok(()));
    assert_eq!(c(CollectionCreate { metadata_cid: vec![1], ..ok.clone() }), Err(Reject::field(codes::BAD_CID, 4, 0)));
}

#[test]
fn work_create_by_field() {
    let r = rules();
    let c = |o: WorkCreate| check_work_create(&o, &r);
    assert_eq!(c(work()), Ok(()));
    assert_eq!(c(WorkCreate { has_controller: 2, ..work() }), enum_(2, 0));
    // 3: the count against maxWorkCreators first, then each entry.
    let many: Vec<B32> = (1..=17u8).map(|i| [i; 32]).collect();
    assert_eq!(c(WorkCreate { creators: many, ..work() }), bound_(3, 0));
    assert_eq!(c(WorkCreate { creators: vec![], ..work() }), rule_(3, 0));
    assert_eq!(c(WorkCreate { creators: vec![[1; 32], ZERO32], ..work() }), rule_(3, 2));
    assert_eq!(c(WorkCreate { creators: vec![[1; 32], [2; 32], [1; 32]], ..work() }), rule_(3, 3));
    assert_eq!(c(WorkCreate { content_root: ZERO32, ..work() }), rule_(4, 0));
    assert_eq!(c(WorkCreate { manifest_hash: ZERO32, ..work() }), rule_(5, 0));
    assert_eq!(c(WorkCreate { content_cid: vec![2; 36], ..work() }), Err(Reject::field(codes::BAD_CID, 6, 0)));
    assert_eq!(c(WorkCreate { storage_grade: 3, ..work() }), enum_(7, 0));
    assert_eq!(c(WorkCreate { mutability: 2, ..work() }), enum_(8, 0));
    // 9: alone, only the waived tier; 0 is stored as MUSEUM_GRADE_LITE and
    // waits with it. In a collection, 0 alone.
    for t in [0, 1, 2, 4] {
        assert_eq!(c(WorkCreate { conservation_tier: t, ..work() }), enum_(9, 0), "tier {t}");
    }
    let in_coll = WorkCreate { collection_id: [8; 32], conservation_tier: 0, ..work() };
    assert_eq!(c(in_coll.clone()), Ok(()));
    assert_eq!(c(WorkCreate { conservation_tier: 3, ..in_coll.clone() }), rule_(9, 0));
    assert_eq!(c(WorkCreate { conservation_tier: 1, ..in_coll.clone() }), enum_(9, 0));
    // 10: bit 15 waits; other bits and both bits of an item are refused.
    assert_eq!(c(WorkCreate { floor: 0x8000, ..work() }), enum_(10, 0));
    assert_eq!(c(WorkCreate { floor: 0x8000 | 0x0010, ..work() }), enum_(10, 0), "bit 15 first");
    assert_eq!(c(WorkCreate { floor: 0x0010, ..work() }), rule_(10, 0));
    assert_eq!(c(WorkCreate { floor: 0b11, ..work() }), rule_(10, 0));
    assert_eq!(
        c(WorkCreate { floor: 0b1000_0110, ..work() }),
        Ok(()),
        "the floor's own rules pass; the tier is the handler's"
    );
    // 11: the rights statement.
    let rights = |x: Rights| c(WorkCreate { rights: x, ..work() });
    assert_eq!(rights(Rights { basis: 0, ..Rights::default() }), enum_(11, 0));
    assert_eq!(rights(Rights { basis: 7, ..Rights::default() }), enum_(11, 0));
    assert_eq!(rights(Rights { basis: 6, from_ms: 5, to_ms: 5, ..Rights::default() }), rule_(11, 0));
    assert_eq!(rights(Rights { basis: 6, from_ms: 5, to_ms: 6, ..Rights::default() }), Ok(()));
    assert_eq!(rights(Rights { basis: 2, widen_mask: 1, ..Rights::default() }), rule_(11, 0));
    let licensed = vec![
        PowerTerm { power: power::MINT, holder: 1, rule: 1 },
        PowerTerm { power: power::LICENSE, holder: 1, rule: 1 },
    ];
    let widening =
        WorkCreate { rights: Rights { basis: 2, widen_mask: 1, ..Rights::default() }, powers: licensed, ..work() };
    assert_eq!(c(widening), Ok(()));
    // 12: the powers.
    let powers = |p: Vec<(u8, u8, u8)>, ctl: u8| {
        let powers = p.into_iter().map(|(power, holder, rule)| PowerTerm { power, holder, rule }).collect();
        c(WorkCreate { powers, has_controller: ctl, ..work() })
    };
    assert_eq!(powers(vec![(1, 1, 1), (2, 1, 1), (5, 1, 1), (7, 1, 1), (8, 1, 1)], 0), Ok(()));
    assert_eq!(powers(vec![(1, 2, 0), (2, 2, 0)], 1), Ok(()));
    for p in [4, 6, 9, 10, 11, 12, 13, 14, 0] {
        assert_eq!(powers(vec![(1, 1, 1), (p, 1, 1)], 0), enum_(12, 2), "power {p}");
    }
    assert_eq!(powers(vec![(1, 1, 1), (3, 1, 1)], 0), rule_(12, 2));
    assert_eq!(powers(vec![(1, 3, 0)], 0), enum_(12, 1), "a DECISION holder waits");
    assert_eq!(powers(vec![(1, 1, 2)], 0), enum_(12, 1), "rule ALL waits");
    assert_eq!(powers(vec![(1, 1, 0)], 0), rule_(12, 1), "a creator's power needs a rule");
    assert_eq!(powers(vec![(1, 2, 1)], 1), rule_(12, 1), "a controller's power has none");
    assert_eq!(powers(vec![(1, 2, 0)], 0), rule_(12, 1), "no controller to hold it");
    assert_eq!(powers(vec![(1, 1, 1), (1, 2, 0)], 1), rule_(12, 2), "a power listed twice");
    assert_eq!(powers(vec![(2, 1, 1)], 0), rule_(12, 0), "MINT is always listed");
    assert_eq!(powers(vec![], 0), rule_(12, 0));
    assert_eq!(c(WorkCreate { delay_days: 31, ..work() }), bound_(13, 0));
    // 14 and 15: the splits, each an address's.
    let split = |s: Vec<Share>| c(WorkCreate { primary_split: s, ..work() });
    assert_eq!(split(vec![]), rule_(14, 0));
    assert_eq!(split((1..=17).map(|i| share(i, 1)).collect()), bound_(14, 0));
    let principal = Share { recipient_kind: recipient::PRINCIPAL, recipient: [1; 32], bps: 10_000 };
    assert_eq!(split(vec![principal]), enum_(14, 1), "a principal is paid no money");
    assert_eq!(split(vec![Share { recipient_kind: 3, ..share(1, 10_000) }]), enum_(14, 1));
    assert_eq!(split(vec![share(1, 5_000), Share { recipient: [1; 32], ..share(2, 5_000) }]), rule_(14, 2));
    assert_eq!(split(vec![share(1, 10_000), share(2, 0)]), rule_(14, 2));
    assert_eq!(split(vec![share(1, 5_000), share(1, 5_000)]), rule_(14, 2));
    assert_eq!(split(vec![share(1, 5_000), share(2, 4_999)]), rule_(14, 0));
    assert_eq!(c(WorkCreate { resale_split: vec![share(1, 9_999)], ..work() }), rule_(15, 0));
    assert_eq!(c(WorkCreate { no_export: 2, ..work() }), enum_(16, 0));
    // The first failing field is the one named.
    let all_bad = WorkCreate { has_controller: 9, creators: vec![], storage_grade: 0, delay_days: 99, ..work() };
    assert_eq!(c(all_bad), enum_(2, 0));
}

/// Rule version 18 (`content`) opens the PROPOSE mode with its EDIT power,
/// held by a creator under PRIMARY or by the controller, and the two rows
/// that pair them (the catalogue's NF3.12 items 1 and 2): a PROPOSE work
/// lists EDIT, 0x010D on field 8; EDIT only in a DECLARED or PROPOSE work,
/// 0x010D on field 12 and the entry. DECLARED and STATE stay shut.
#[test]
fn work_create_at_rule_version_18() {
    let r = crate::content::opened(Rules::market_preview([3; 32]));
    assert_eq!(*Open::of(&r), Open::RV18);
    let c = |o: WorkCreate| check_work_create(&o, &r);
    let with = |m: u8, p: Vec<(u8, u8, u8)>, ctl: u8| {
        let powers = p.into_iter().map(|(power, holder, rule)| PowerTerm { power, holder, rule }).collect();
        c(WorkCreate { mutability: m, powers, has_controller: ctl, ..work() })
    };
    let (frozen, declared, propose) = (mutability::FROZEN, mutability::DECLARED, mutability::PROPOSE);
    assert_eq!(c(work()), Ok(()), "a FROZEN work as before");
    assert_eq!(with(propose, vec![(1, 1, 1), (4, 1, 1)], 0), Ok(()), "EDIT with a creator under PRIMARY");
    assert_eq!(with(propose, vec![(1, 1, 1), (4, 2, 0)], 1), Ok(()), "EDIT with the controller");
    assert_eq!(with(propose, vec![(1, 1, 1), (4, 1, 2)], 0), enum_(12, 2), "rule ALL waits");
    assert_eq!(with(propose, vec![(1, 1, 1), (4, 2, 0)], 0), rule_(12, 2), "no controller to hold it");
    // The pair rows: a PROPOSE work without EDIT, and EDIT in a FROZEN work.
    assert_eq!(with(propose, vec![(1, 1, 1)], 0), rule_(8, 0));
    assert_eq!(with(frozen, vec![(1, 1, 1), (4, 1, 1)], 0), rule_(12, 2));
    assert_eq!(with(frozen, vec![(1, 1, 1), (2, 1, 1), (4, 1, 1)], 0), rule_(12, 3), "the entry is named");
    // Field 8's rule reads field 12 before field 12's own rules: a PROPOSE
    // work without EDIT fails on field 8 even with no MINT and a shut
    // power listed; with EDIT, field 12's rules run.
    assert_eq!(with(propose, vec![(2, 1, 1)], 0), rule_(8, 0));
    assert_eq!(with(propose, vec![(2, 1, 1), (9, 1, 1)], 0), rule_(8, 0));
    assert_eq!(with(propose, vec![(2, 1, 1), (4, 1, 1)], 0), rule_(12, 0), "MINT listed");
    // And it runs after field 8's own values, before field 9's.
    let tier = |m: u8| c(WorkCreate { mutability: m, conservation_tier: 9, ..work() });
    assert_eq!((tier(propose), tier(7)), (rule_(8, 0), enum_(8, 0)));
    // DECLARED, STATE and the later modes and powers stay shut.
    assert_eq!(with(declared, vec![(1, 1, 1), (4, 1, 1)], 0), enum_(8, 0));
    for m in [4, 5, 6, 7] {
        assert_eq!(with(m, vec![(1, 1, 1), (4, 1, 1)], 0), enum_(8, 0), "mode {m}");
    }
    for p in [6, 9, 10, 11, 12, 13] {
        assert_eq!(with(propose, vec![(1, 1, 1), (4, 1, 1), (p, 1, 1)], 0), enum_(12, 3), "power {p}");
    }
    // Under rule version 12's values the mode and the power are shut, the
    // field order unchanged.
    let r12 = Rules::market_preview([3; 32]);
    assert_eq!(*Open::of(&r12), Open::RV12);
    let mut o = work();
    o.mutability = propose;
    o.powers.push(PowerTerm { power: power::EDIT, holder: 1, rule: 1 });
    o.powers.sort_by_key(|t| t.power);
    assert_eq!(check_work_create(&o, &r12), enum_(8, 0));
    assert_eq!(check_work_create(&WorkCreate { mutability: frozen, ..o.clone() }, &r12), enum_(12, 2));
    assert_eq!(check_work_create(&o, &r), Ok(()));
    // Rule version 18's values are rule version 12's with the two added.
    assert_eq!(Open { powers: Open::RV12.powers, mutabilities: Open::RV12.mutabilities, ..Open::RV18 }, Open::RV12);
}

#[test]
fn class_add_by_field_and_matrix() {
    let r = rules();
    let c = |o: ClassAdd| check_class_add(&o, &r);
    assert_eq!(c(class()), Ok(()));
    assert_eq!(c(ClassAdd { work_id: ZERO32, ..class() }), rule_(1, 0));
    for role in [0, 9, 15] {
        assert_eq!(c(ClassAdd { role, ..class() }), enum_(2, 0), "role {role}");
    }
    assert_eq!(c(ClassAdd { variation: 2, ..class() }), enum_(3, 0));
    // Rule version 12 opens FIXED alone.
    for s in [0, 2, 3, 4, 5] {
        assert_eq!(c(ClassAdd { supply_rule: s, ..class() }), enum_(4, 0), "supply {s}");
    }
    assert_eq!(c(ClassAdd { cap: MAX_QUANTITY + 1, ..class() }), bound_(5, 0));
    assert_eq!(c(ClassAdd { start_ms: 5, end_ms: 5, ..class() }), bound_(7, 0));
    assert_eq!(c(ClassAdd { numbering: 3, ..class() }), enum_(10, 0));
    assert_eq!(c(ClassAdd { binding: binding::IDENTITY, ..class() }), enum_(11, 0), "a bound unit needs receipts");
    assert_eq!(c(ClassAdd { sale_handler: sale::FIXED_PRICE, ..class() }), enum_(12, 0));
    assert_eq!(c(ClassAdd { price: r.max_amount + 1, ..class() }), bound_(13, 0));
    assert_eq!(c(ClassAdd { gift_rule: gift::FALLBACK, gift_fee: 1, ..class() }), enum_(14, 0));
    assert_eq!(c(ClassAdd { gift_rule: gift::NONE, ..class() }), enum_(14, 0));
    let resale = |x: ResaleTerms| c(ClassAdd { resale: x, ..class() });
    assert_eq!(
        resale(ResaleTerms { base: resale_base::NEW_HIGH, rate_bps: 1, ..ResaleTerms::default() }),
        enum_(17, 0)
    );
    assert_eq!(
        resale(ResaleTerms { base: 2, rate_bps: 6_000, price_rate_bps: 4_001, ..ResaleTerms::default() }),
        bound_(17, 0)
    );
    assert_eq!(
        resale(ResaleTerms { base: 2, rate_bps: 6_000, price_rate_bps: 4_000, ..ResaleTerms::default() }),
        Ok(())
    );
    assert_eq!(c(ClassAdd { per_mint_max: 65_536, ..class() }), bound_(18, 0));
    // FIXED's row: a cap, no window, no award, no handler, no price, no
    // per-mint bound.
    assert_eq!(c(ClassAdd { cap: 0, ..class() }), rule_(5, 0));
    assert_eq!(c(ClassAdd { start_ms: 1, end_ms: 9, ..class() }), rule_(6, 0));
    assert_eq!(c(ClassAdd { decision_id: [1; 32], ..class() }), rule_(8, 0));
    assert_eq!(c(ClassAdd { units_per_award: 1, ..class() }), rule_(9, 0));
    assert_eq!(c(ClassAdd { price: 1, ..class() }), rule_(13, 0));
    assert_eq!(c(ClassAdd { per_mint_max: 1, ..class() }), rule_(18, 0));
    // The pairs: the 1/1, the gift rule's fees, the resale bases.
    let original = ClassAdd { role: role::ORIGINAL, cap: 1, numbering: numbering::AT_MINT, ..class() };
    assert_eq!(c(original.clone()), Ok(()));
    assert_eq!(c(ClassAdd { cap: 2, ..original.clone() }), rule_(5, 0));
    assert_eq!(c(ClassAdd { numbering: numbering::NONE, ..original }), rule_(10, 0));
    assert_eq!(c(ClassAdd { role: role::OPEN, ..class() }), rule_(4, 0), "an open edition is bounded by time");
    assert_eq!(c(ClassAdd { gift_fee: 1, ..class() }), rule_(15, 0));
    assert_eq!(c(ClassAdd { sale_floor: 1, ..class() }), rule_(16, 0));
    assert_eq!(resale(ResaleTerms { base: 0, term_end_ms: 1, ..ResaleTerms::default() }), rule_(17, 0));
    assert_eq!(resale(ResaleTerms { base: 1, rate_bps: 0, ..ResaleTerms::default() }), rule_(17, 0));
    assert_eq!(resale(ResaleTerms { base: 1, rate_bps: 5, price_rate_bps: 5, ..ResaleTerms::default() }), rule_(17, 0));
    assert_eq!(resale(ResaleTerms { base: 2, rate_bps: 5, price_rate_bps: 5, ..ResaleTerms::default() }), Ok(()));
    let minmax = |min, max| {
        resale(ResaleTerms { base: 2, rate_bps: 5, min_per_sale: min, max_per_sale: max, ..ResaleTerms::default() })
    };
    assert_eq!(minmax(9, 8), rule_(17, 0));
    assert_eq!(minmax(9, 0), Ok(()), "a minimum with no maximum");
    // A lower maxRoyaltyBps bounds classes made after it.
    let low = Rules { max_royalty_bps: 1_000, ..rules() };
    assert_eq!(
        check_class_add(
            &ClassAdd { resale: ResaleTerms { base: 2, rate_bps: 1_001, ..ResaleTerms::default() }, ..class() },
            &low
        ),
        bound_(17, 0)
    );
}

#[test]
fn tier_1s_matrix_for_later_rows() {
    // The values rule version 12 shuts, read under tier 1's whole table:
    // each supply rule's row and the pairs a later row will test.
    let r = rules();
    let t = &Open::TIER_1;
    let c = |o: ClassAdd| check_class_add_in(&o, &r, t);
    let window = ClassAdd {
        supply_rule: supply::WINDOW,
        cap: 0,
        start_ms: 10,
        end_ms: 20,
        sale_handler: sale::FIXED_PRICE,
        price: 5,
        per_mint_max: 3,
        ..class()
    };
    assert_eq!(c(window.clone()), Ok(()));
    assert_eq!(c(ClassAdd { start_ms: 0, end_ms: 0, ..window.clone() }), rule_(7, 0));
    assert_eq!(c(ClassAdd { price: 0, ..window.clone() }), rule_(13, 0));
    assert_eq!(c(ClassAdd { per_mint_max: 0, ..window.clone() }), rule_(18, 0));
    assert_eq!(c(ClassAdd { end_ms: 10 + r.max_window_ms + 1, ..window.clone() }), bound_(7, 0));
    let numbered = ClassAdd { numbering: numbering::AT_MINT, per_mint_max: 17, ..window.clone() };
    assert_eq!(c(numbered), bound_(18, 0));
    assert_eq!(c(ClassAdd { role: role::OPEN, ..window.clone() }), Ok(()));
    let decision = ClassAdd { supply_rule: supply::DECISION, decision_id: [4; 32], units_per_award: 100, ..class() };
    assert_eq!(c(decision.clone()), Ok(()));
    assert_eq!(c(ClassAdd { units_per_award: 101, ..decision.clone() }), rule_(9, 0));
    assert_eq!(c(ClassAdd { decision_id: ZERO32, ..decision }), rule_(8, 0));
    let market =
        ClassAdd { supply_rule: supply::MARKET, sale_handler: sale::UNIFORM, start_ms: 1, end_ms: 2, ..class() };
    assert_eq!(c(market.clone()), Ok(()));
    assert_eq!(c(ClassAdd { binding: binding::IDENTITY, ..market }), rule_(11, 0));
    assert_eq!(c(ClassAdd { gift_rule: gift::FALLBACK, ..class() }), rule_(15, 0));
    assert_eq!(c(ClassAdd { gift_rule: gift::FALLBACK, gift_fee: 1, ..class() }), Ok(()));
    assert_eq!(c(ClassAdd { gift_rule: gift::NONE, sale_floor: 9, ..class() }), Ok(()));
    let floor_no_right = ClassAdd { gift_rule: gift::NONE, sale_floor: 9, resale: ResaleTerms::default(), ..class() };
    assert_eq!(c(floor_no_right), rule_(17, 0));
    // A work under tier 1: the tiers wait for the floor, and a collection's
    // work says 0.
    let w = |o: WorkCreate| check_work_create_in(&o, &r, t);
    assert_eq!(w(WorkCreate { conservation_tier: 0, ..work() }), Ok(()));
    assert_eq!(w(WorkCreate { conservation_tier: 1, floor: 0x8000, ..work() }), Ok(()));
    assert_eq!(w(WorkCreate { collection_id: [1; 32], conservation_tier: 2, ..work() }), rule_(9, 0));
}

#[test]
fn mint_transfer_burn_and_accept_by_field() {
    let r = rules();
    let entry = |kind, recipient, quantity| MintEntry { recipient_kind: kind, recipient, quantity };
    let mint = NftMint { work_id: [9; 32], class_index: 1, mints: vec![entry(2, word(1), 5)], ..NftMint::default() };
    let m = |o: NftMint| check_mint(&o, &r);
    assert_eq!(m(mint.clone()), Ok(()));
    assert_eq!(m(NftMint { work_id: ZERO32, ..mint.clone() }), rule_(1, 0));
    assert_eq!(m(NftMint { class_index: 0, ..mint.clone() }), bound_(2, 0));
    assert_eq!(m(NftMint { mints: vec![], ..mint.clone() }), bound_(3, 0));
    assert_eq!(m(NftMint { mints: vec![entry(2, word(1), 1); 17], ..mint.clone() }), bound_(3, 0));
    assert_eq!(m(NftMint { mints: vec![entry(2, word(1), 1), entry(1, [4; 32], 1)], ..mint.clone() }), enum_(3, 2));
    assert_eq!(m(NftMint { mints: vec![entry(2, ZERO32, 1)], ..mint.clone() }), rule_(3, 1));
    assert_eq!(m(NftMint { mints: vec![entry(2, [4; 32], 1)], ..mint.clone() }), rule_(3, 1));
    assert_eq!(m(NftMint { mints: vec![entry(2, word(1), 0)], ..mint.clone() }), bound_(3, 1));
    assert_eq!(m(NftMint { mints: vec![entry(2, word(1), MAX_QUANTITY + 1)], ..mint.clone() }), bound_(3, 1));
    assert_eq!(m(NftMint { pay: r.max_amount + 1, ..mint.clone() }), bound_(4, 0));
    // Fields 5 and 6 and a `pay` within bound are the handler's.
    assert_eq!(m(NftMint { pay: 1, result_time: 5, award_index: 1, ..mint }), Ok(()));
    let send = NftTransfer {
        work_id: [9; 32],
        class_index: 1,
        quantity: 3,
        recipient_kind: 2,
        recipient: word(1),
        ..NftTransfer::default()
    };
    let t = |o: NftTransfer| check_transfer(&o, &r);
    assert_eq!(t(send.clone()), Ok(()));
    assert_eq!(t(NftTransfer { work_id: ZERO32, ..send.clone() }), rule_(1, 0));
    assert_eq!(t(NftTransfer { class_index: 0, ..send.clone() }), bound_(2, 0));
    assert_eq!(t(NftTransfer { quantity: 0, ..send.clone() }), bound_(4, 0));
    assert_eq!(t(NftTransfer { serial: 4, ..send.clone() }), rule_(4, 0));
    assert_eq!(t(NftTransfer { serial: 4, quantity: 1, ..send.clone() }), Ok(()));
    assert_eq!(t(NftTransfer { recipient_kind: 1, recipient: [4; 32], ..send.clone() }), enum_(5, 0));
    assert_eq!(t(NftTransfer { recipient: ZERO32, ..send.clone() }), rule_(6, 0));
    assert_eq!(t(NftTransfer { recipient: [4; 32], ..send.clone() }), rule_(6, 0));
    // A receipt waits for the receipt types; 2 is no value.
    assert_eq!(t(NftTransfer { as_receipt: 1, ..send.clone() }), enum_(7, 0));
    assert_eq!(t(NftTransfer { as_receipt: 2, ..send.clone() }), enum_(7, 0));
    assert_eq!(t(NftTransfer { fee: r.max_amount + 1, ..send.clone() }), bound_(8, 0));
    assert_eq!(t(NftTransfer { fee: 1, ..send }), Ok(()), "a gift fee is the handler's");
    let burn = NftBurn { work_id: [9; 32], class_index: 1, serial: 0, quantity: 2 };
    assert_eq!(check_burn(&burn), Ok(()));
    assert_eq!(check_burn(&NftBurn { work_id: ZERO32, ..burn.clone() }), rule_(1, 0));
    assert_eq!(check_burn(&NftBurn { class_index: 0, ..burn.clone() }), bound_(2, 0));
    assert_eq!(check_burn(&NftBurn { serial: 1, ..burn.clone() }), rule_(4, 0));
    assert_eq!(check_burn(&NftBurn { quantity: 0, ..burn }), bound_(4, 0));
    let acc = CreatorAccept { work_id: [9; 32], manifest_hash: [6; 32], class_count: 1, floor: 0x110, accept: 1 };
    assert_eq!(check_creator_accept(&acc), Ok(()));
    assert_eq!(check_creator_accept(&CreatorAccept { work_id: ZERO32, ..acc.clone() }), rule_(1, 0));
    assert_eq!(check_creator_accept(&CreatorAccept { manifest_hash: ZERO32, ..acc.clone() }), rule_(2, 0));
    assert_eq!(check_creator_accept(&CreatorAccept { class_count: 0, ..acc.clone() }), bound_(3, 0));
    assert_eq!(check_creator_accept(&CreatorAccept { accept: 2, ..acc.clone() }), enum_(5, 0));
    assert_eq!(check_creator_accept(&CreatorAccept { accept: 0, ..acc }), Ok(()));
}

#[test]
fn the_bodies_round_trip_and_their_types() {
    let reg = registry();
    let want = [
        (
            crate::ops::code::COLLECTION_CREATE,
            "CollectionCreateBody(uint8 conservationTier,uint8 delayDays,uint8[] bans,bytes metadataCid)",
        ),
        (crate::ops::code::NFT_BURN, "NftBurnBody(bytes32 workId,uint8 classIndex,uint64 serial,uint64 quantity)"),
        (
            crate::ops::code::CREATOR_ACCEPT,
            "CreatorAcceptBody(bytes32 workId,bytes32 manifestHash,uint8 classCount,uint16 floor,uint8 accept)",
        ),
    ];
    for (c, body) in want {
        let primary = reg.primary_type(c, 1).expect("a primary type");
        assert_eq!(reg.encode_type(&format!("{primary}Body")), body, "0x{c:04X}");
    }
    for c in crate::schema::NFT_OPS {
        assert!(reg.primary_type(c, 1).is_some(), "0x{c:04X}");
    }
    let w = WorkCreate { content_cid: cid(), ..work() };
    assert_eq!(WorkCreate::from_fields(&w.to_fields()), Some(w.clone()));
    let op = crate::ops::Op::WorkCreate(Box::new(w));
    assert_eq!(op.code(), 0x1407);
    let k = class();
    assert_eq!(ClassAdd::from_fields(&k.to_fields()), Some(k));
    let b = CollectionCreate { bans: Bans(vec![2, 9]), ..CollectionCreate::default() };
    assert_eq!(CollectionCreate::from_fields(&b.to_fields()), Some(b));
    let m = NftMint {
        work_id: [9; 32],
        class_index: 1,
        mints: vec![MintEntry { recipient_kind: 2, recipient: word(1), quantity: 5 }],
        ..NftMint::default()
    };
    assert_eq!(NftMint::from_fields(&m.to_fields()), Some(m));
}
