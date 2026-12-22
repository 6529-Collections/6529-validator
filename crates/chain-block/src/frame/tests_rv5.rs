//! Rule version 5 in blocks (one-chain design 2.3, 2.4; P61 5.1, 5.3,
//! 8.10): the SYSTEM section's attestations before its apply, the apply's
//! pass, the AUTH ban, and an apply block that runs with no list of its
//! own day. Each block built as its proposer builds it and judged from its
//! bytes, on the test chain's rule versions 2 to 5 (`Chain::v5`).

use chain_exec::typed::{self, Meta};
use chain_state::keys;
use chain_tx::codes::{self, Reject};
use chain_tx::rules::TDH_AGREE_RULE_VERSION;

use super::*;
use crate::validity::Invalid as Rule;

use crate::testing::*;

/// The slot after V5_SLOT, 06:00 of V5_DAY: the round of every
/// attestation here.
const SLOT: u64 = V5_SLOT + 1;

fn current(c: &Chain) -> u32 {
    typed::get::<Meta, _>(&c.state, &keys::meta()).unwrap().tdh_cycle_current
}

fn system(items: &[Vec<u8>]) -> Body {
    Body { system: items.to_vec(), ..Body::default() }
}

/// What the proposer's VOTES view makes of SYSTEM items `items` at
/// `slot`: `Ok(())` when the block would take them, else the block's
/// refusal. Never an error: a proposer repairs a refusal.
fn view(c: &Chain, slot: u64, items: &[Vec<u8>]) -> Result<(), Invalid> {
    let step = slot_step(&c.parent(), slot, &c.inputs()).unwrap();
    with_votes_view(&c.parent(), &step, items, &c.inputs(), |_, _| ()).expect("a refusal, never an error")
}

#[test]
fn attestations_past_the_bar_then_the_apply_in_one_block_apply_the_day() {
    // 2.3: every key of Roster(V5_DAY) attests day V5_DAY's root in round
    // V5_DAY, and the same block applies the day after them: TdhPassed
    // holds the root once the attestation has run. The block returns both
    // kinds, the apply in `tdh` as before.
    let mut c = Chain::v5();
    assert_eq!(current(&c), V5_DAY - 1);
    let day = c.v5_day(V5_DAY);
    let att = attest_all(&c, &day, V5_DAY);
    let items = [att.system_item(), day.system_item()];
    assert_eq!(view(&c, SLOT, &items), Ok(()));
    let a = c.apply(&c.build(SLOT, system(&items)));
    assert_eq!((a.tdh.clone(), a.attests.clone()), (vec![day], vec![att]));
    assert_eq!(current(&c), V5_DAY);
    assert!(a.system_items_work >= c.sched.rules_at(SLOT).unwrap().prices().tdh_apply());
}

#[test]
fn attestations_in_one_block_and_the_apply_in_the_next() {
    // The pass is state: a block of attestations alone, then a block that
    // carries the apply alone, in the same round.
    let mut c = Chain::v5();
    let day = c.v5_day(V5_DAY);
    let att = attest_all(&c, &day, V5_DAY);
    let a = c.apply(&c.build(SLOT, system(&[att.system_item()])));
    assert_eq!((a.tdh.len(), a.attests.len(), current(&c)), (0, 1, V5_DAY - 1));
    let a = c.apply(&c.build(SLOT + 1, system(&[day.system_item()])));
    assert_eq!((a.tdh, current(&c)), (vec![day], V5_DAY));
}

#[test]
fn an_apply_without_a_pass_is_a_refusal_the_proposer_can_repair() {
    // 5.3 from rule version 5: an apply whose root isn't TdhPassed's for
    // (cycleDay, the block's day) after the block's attestations is
    // 0x0422, a refusal of the block, never an execution error (the
    // owner's liveness rule): with no attestation at all, after one key's
    // attestation (short of the bar), and after every key attests another
    // root. The proposer's view gives the same refusal, and the block
    // without the apply is valid.
    let mut c = Chain::v5();
    let day = c.v5_day(V5_DAY);
    let other = TdhDailyApply { total_tdh: day.total_tdh + 1, ..day };
    let not_passed = |item: u16| Invalid::System { item: Some(item), reject: Reject::new(codes::TDH_APPLY_NOT_PASSED) };
    let one = attest_by(&c, &day, V5_DAY, &[0]);
    let elsewhere = attest_all(&c, &other, V5_DAY);
    for (items, item) in [
        (vec![day.system_item()], 0),
        (vec![one.system_item(), day.system_item()], 1),
        (vec![elsewhere.system_item(), day.system_item()], 1),
    ] {
        let got = invalid_of(c.run_draft(&c.draft(SLOT, system(&items))));
        assert_eq!(got, not_passed(item), "{items:?}");
        assert_eq!(view(&c, SLOT, &items), Err(not_passed(item)));
        // Repaired: the attestations alone.
        let kept = &items[..items.len() - 1];
        assert_eq!(view(&c, SLOT, kept), Ok(()));
    }
    let a = c.apply(&c.build(SLOT, system(&[one.system_item()])));
    assert_eq!((a.attests, current(&c)), (vec![one], V5_DAY - 1));
}

#[test]
fn an_apply_block_runs_with_no_list_of_its_own_day() {
    // 2.4, P61 5.1's `external`: the apply block reads no list of day N.
    // System work runs on the day before, and no section after SYSTEM
    // reads the day in force: the block carries no AUTH (below) and its
    // TXS opens no TDH-reading operation. Here day V5_DAY's lists are held
    // nowhere, the block carries a vote and the apply, and it is valid,
    // built and judged.
    let mut c = Chain::v5();
    let day = c.v5_day(V5_DAY);
    assert!(c.tdh.roots(V5_DAY).is_none());
    let att = attest_all(&c, &day, V5_DAY);
    let vote = c.vote(V5_SLOT, 0, c.root);
    let body = Body { system: vec![att.system_item(), day.system_item()], votes: vec![vote], ..Body::default() };
    let a = c.apply(&c.build(SLOT, body));
    assert_eq!((a.tdh, current(&c)), (vec![day], V5_DAY));
    assert_eq!(a.votes.items.len(), 1, "the vote ran after the apply");
}

#[test]
fn auth_beside_an_apply_is_refused_on_contents_before_any_item_runs() {
    // 5.1, 5.3 from rule version 5: a block carrying TDH_DAILY_APPLY
    // carries no AUTH item, 0x0423, judged on contents. The AUTH item here
    // would reach check 9 on day V5_DAY, whose lists this node doesn't
    // hold: S10's crafted block. It is invalid, not an execution error,
    // and the proposer's FAULTS view refuses it the same way. Beside
    // attestations alone the AUTH item is judged as before.
    let mut c = Chain::v5();
    let day = c.v5_day(V5_DAY);
    let att = attest_all(&c, &day, V5_DAY);
    let w = validator(0);
    let auth = authorization(&w, 2, &[[0x10; 48], [0x11; 48]]);
    let body = Body { system: vec![att.system_item(), day.system_item()], auth: vec![auth.clone()], ..Body::default() };
    let blk = c.draft(SLOT, body);
    assert_eq!(invalid_of(c.run_draft(&blk)), Invalid::Block(Rule::AuthWithApply));
    assert_eq!(Invalid::Block(Rule::AuthWithApply).reject(), Some(Reject::new(codes::TDH_APPLY_WITH_AUTH)));
    let step = slot_step(&c.parent(), SLOT, &c.inputs()).unwrap();
    let auth_bytes = vec![chain_tx::consensus::encode_auth_item(&auth).unwrap()];
    let system = [att.system_item(), day.system_item()];
    let faults = with_faults_view(&c.parent(), &step, &system, &[], &auth_bytes, &c.inputs(), |_, _| ());
    assert_eq!(faults.expect("a refusal, never an error"), Err(Invalid::Block(Rule::AuthWithApply)));
    // An apply with no pass: the ban still comes first, on contents, in
    // the block and in the view alike.
    let bare = [day.system_item()];
    let blk = c.draft(SLOT, Body { system: bare.to_vec(), auth: vec![auth.clone()], ..Body::default() });
    assert_eq!(invalid_of(c.run_draft(&blk)), Invalid::Block(Rule::AuthWithApply));
    let faults = with_faults_view(&c.parent(), &step, &bare, &[], &auth_bytes, &c.inputs(), |_, _| ());
    assert_eq!(faults.expect("a refusal, never an error"), Err(Invalid::Block(Rule::AuthWithApply)));
    // The same AUTH beside the attestation alone isn't the ban's.
    let alone = c.draft(SLOT, Body { system: vec![att.system_item()], auth: vec![auth], ..Body::default() });
    let got = c.run_draft(&alone);
    assert!(!matches!(got, Verdict::Invalid(Invalid::Block(Rule::AuthWithApply))), "{got:?}");
}

#[test]
fn system_out_of_order_is_refused_before_any_item_runs() {
    // 2.3: every TDH_ATTEST first, then at most one TDH_DAILY_APPLY, and at
    // most tdhAttestItemsMax (2) attestations. The block is invalid on its
    // contents, and the proposer's view refuses it the same way.
    let mut c = Chain::v5();
    let day = c.v5_day(V5_DAY);
    let att = attest_all(&c, &day, V5_DAY).system_item();
    let part = |i: usize| attest_by(&c, &day, V5_DAY, &[i]).system_item();
    for (items, want) in [
        (vec![day.system_item(), att.clone()], Rule::SystemOrder { index: 1 }),
        (vec![day.system_item(), day.system_item()], Rule::SystemOrder { index: 1 }),
        (vec![part(0), part(1), part(2), day.system_item()], Rule::AttestItems { index: 2 }),
    ] {
        let got = invalid_of(c.run_draft(&c.draft(SLOT, system(&items))));
        assert_eq!(got, Invalid::Block(want), "{want}");
        assert_eq!(view(&c, SLOT, &items), Err(Invalid::Block(want)));
    }
    assert_eq!(Rule::SystemOrder { index: 1 }.reject(), Some(Reject::new(codes::SYSTEM_ORDER)));
    assert_eq!(Rule::AttestItems { index: 2 }.reject(), Some(Reject::new(codes::TDH_ATTEST_ITEMS)));
    // Two attestations, then the apply: in order.
    let a = c.apply(&c.build(SLOT, system(&[part(0), att, day.system_item()])));
    assert_eq!((a.attests.len(), current(&c)), (2, V5_DAY));
}

#[test]
fn a_refused_attestation_is_the_blocks_refusal_with_its_place() {
    // 8.10's checks are exec's; the frame gives a refused attestation's
    // code with its index in SYSTEM, never an error: here the second item,
    // whose round is not the block's day (0x0418 TDH_ATTEST_ROUND).
    let mut c = Chain::v5();
    let day = c.v5_day(V5_DAY);
    let good = attest_by(&c, &day, V5_DAY, &[0]);
    let late = TdhAttest { round: V5_DAY - 1, ..attest_by(&c, &day, V5_DAY, &[1]) };
    let items = [good.system_item(), late.system_item()];
    let got = invalid_of(c.run_draft(&c.draft(SLOT, system(&items))));
    match got {
        Invalid::System { item: Some(1), reject } => assert_eq!(reject.code, codes::TDH_ATTEST_ROUND),
        other => panic!("{other:?}"),
    }
    assert_eq!(view(&c, SLOT, &items), Err(got));
}

#[test]
fn before_rule_version_5_an_attestation_is_an_unknown_kind() {
    // Rule versions 1 to 4: SystemItem kind 2 is 0x0410 as any other
    // unknown kind, and the apply runs as it always did. At slot 5, rule
    // version 2's.
    let mut c = Chain::new(v5_sched());
    let item = tdh_day_of(&mut c, N0);
    c.apply(&c.build(1, system(&[item.system_item()])));
    let next = tdh_day_of(&mut c, N0 + 1);
    let att = attest_signed(c.list(N0), N0 + 1, N0 + 1, [1; 32], [0; 32], 0, 1, &[0]);
    let got = invalid_of(c.run_draft(&c.draft(5, system(&[att.system_item()]))));
    let want = Rule::Item { section: SEC_SYSTEM, index: 0, reject: Reject::new(codes::SYSTEM_TX_MISMATCH) };
    assert_eq!(got, Invalid::Block(want));
    assert!(c.sched.rules_at(5).unwrap().version < TDH_AGREE_RULE_VERSION);
    let a = c.apply(&c.build(5, system(&[next.system_item()])));
    assert_eq!(a.tdh, [next]);
    assert!(a.attests.is_empty());
}
