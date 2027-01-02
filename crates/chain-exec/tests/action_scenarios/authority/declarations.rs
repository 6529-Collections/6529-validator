//! NF4.13 and R32 sign the current declarations. Neither the controller
//! nor a signature on the old draft can open a changed work.
use super::*;
use chain_exec::handlers::beyond::draft_commitment;

fn revision(x: &Run, w: B32) -> B32 {
    draft_commitment(&x.s, &w).unwrap()
}

fn current(x: &Run, w: B32) -> Work {
    typed::get(&x.s, &keys::work(&w)).unwrap()
}

fn approve(x: &mut Run, who: u8, w: B32, digest: B32, status: u16) {
    let mut fields = approval_fields(w);
    fields.push(b(digest));
    x.request(who, person(who), (0x1410, 2), S(fields), status);
}

fn start(x: &mut Run) -> B32 {
    let author = PartyIn { kind: 1, reference: person(2), ..Default::default() };
    let mut fields = declaration(9, author).as_struct().unwrap().to_vec();
    fields[2] = L(vec![b(person(1)), b(person(2))]);
    let id = x.request(1, person(1), CREATE, S(fields), 0);
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    add_class(x, w, no::numbering::AT_MINT);
    w
}

fn slots(w: B32, index: u8) -> Value {
    S(vec![b(w), L(vec![S(vec![N(1), L(vec![S(vec![b(w), N(index.into())])])])]), N(200)])
}

#[test]
fn changed_slots_and_citations_each_require_both_creators_again() {
    let mut x = Run::new();
    let parent = draft(&mut x, 9, PartyIn { kind: 1, reference: person(3), ..Default::default() });
    open(&mut x, parent);
    let w = start(&mut x);
    let original = revision(&x, w);
    approve(&mut x, 2, w, original, 0);
    assert_eq!(current(&x, w).accepted, 2);
    x.request(2, person(2), (0x144c, 1), slots(w, 1), 0x1004);
    x.request(1, person(1), (0x144c, 1), slots(w, 2), 0x1002);
    assert_eq!(current(&x, w).accepted, 2);
    assert_eq!(revision(&x, w), original);
    x.request(1, person(1), (0x144c, 1), slots(w, 1), 0);
    assert_eq!(current(&x, w).accepted, 0);
    let composed = revision(&x, w);
    assert_ne!(original, composed);
    approve(&mut x, 1, w, original, codes::STALE_VERSION);
    approve(&mut x, 1, w, composed, 0);
    assert_eq!(current(&x, w).accepted, 1);
    let cite = |id| S(vec![b(w), L(vec![S(vec![N(2), b(id)])])]);
    x.request(1, person(1), (0x144e, 1), cite([0x81; 32]), 0x1002);
    assert_eq!(current(&x, w).accepted, 1);
    assert_eq!(revision(&x, w), composed);
    x.request(1, person(1), (0x144e, 1), cite(parent), 0);
    assert_eq!(current(&x, w).accepted, 0);
    let cited = revision(&x, w);
    assert_ne!(cited, composed);
    approve(&mut x, 2, w, composed, codes::STALE_VERSION);
    x.request(2, person(2), (0x1410, 1), S(approval_fields(w)), codes::STALE_VERSION);
    approve(&mut x, 2, w, cited, 0);
    assert_eq!(current(&x, w).status, Work::DRAFT);
    approve(&mut x, 1, w, cited, 0);
    assert_eq!(current(&x, w).status, Work::OPEN);
    x.request(1, person(1), (0x144c, 1), slots(w, 1), 0x3410);
    x.request(1, person(1), (0x144e, 1), cite(parent), 0x3410);
}

#[test]
fn a_declined_declaration_removes_draft_only_records() {
    let mut x = Run::new();
    let w = start(&mut x);
    x.request(1, person(1), (0x144c, 1), slots(w, 1), 0);
    let digest = revision(&x, w);
    approve(&mut x, 1, w, digest, 0);
    let mut fields = approval_fields(w);
    fields[4] = N(no::accept::REFUSE.into());
    fields.push(b(digest));
    x.request(2, person(2), (0x1410, 2), S(fields), 0);
    for k in [keys::compose(&w), keys::nft_class(&w, 1), auth::terms_key(&w)] {
        assert!(x.s.get(&k).unwrap().is_none());
    }
}

// One class, no other declaration records. Reconstruct the exact six
// ordered digests without consulting the handler's declaration reader.
fn single_class(w: &B32, terms: &B32, class: &B32, mask: &B32, extra: bool) -> B32 {
    let mut classes =
        Abi::tagged("6529.TrialClassDeclarations.v1").bytes32(w).uint(1).uint(1).bytes32(class).bytes32(mask);
    for _ in 0..(4 + usize::from(extra)) {
        classes = classes.bytes32(&ZERO32);
    }
    let mut work = Abi::tagged("6529.TrialWorkDeclarations.v1").bytes32(w).bytes32(terms).bytes32(&classes.hash());
    for _ in 0..7 {
        work = work.bytes32(&ZERO32);
    }
    work.uint(0).hash()
}

#[test]
fn creators_sign_class_terms_once_in_both_vault_declarations() {
    for version in [2, 3] {
        let mut x = Run::new();
        let w = draft(&mut x, 9, PartyIn { kind: 1, reference: person(2), ..Default::default() });
        let base = crate::nft_builders::terms(w, true, false);
        let body = if version == 3 { S(crate::classes::extended(base)) } else { base };
        x.request(1, person(1), (0x1411, version), body, 0);
        let key = keys::class_terms(&w, 1);
        let mask = x.s.get(&key).unwrap().unwrap();
        assert_eq!(&mask[..6], &[0x17, 0x41, 0, 1, 0, 1]);
        let class = keccak256(&x.s.get(&keys::nft_class(&w, 1)).unwrap().unwrap());
        let row = x.s.get(&auth::terms_key(&w)).unwrap().unwrap();
        let terms = keccak256(&row[37..]);
        let signed = single_class(&w, &terms, &class, &keccak256(&mask), false);
        assert_eq!(signed, revision(&x, w));
        for changed in [
            single_class(&w, &terms, &class, &ZERO32, false),
            single_class(&w, &terms, &class, &keccak256(&mask), true),
        ] {
            approve(&mut x, 1, w, changed, codes::STALE_VERSION);
            assert_eq!(current(&x, w).accepted, 0);
        }
        approve(&mut x, 1, w, signed, 0);
        assert_eq!(current(&x, w).status, Work::OPEN);
        assert_eq!(x.s.get(&key).unwrap().unwrap(), mask);
        assert_eq!(x.s.get(&auth::terms_key(&w)).unwrap().unwrap(), row[37..]);
    }
}

#[test]
fn a_new_class_on_an_earlier_work_keeps_implicit_terms() {
    use chain_tx::ops::Op;
    let Op::WorkCreate(mut op) = crate::nft_builders::work(addr(1)) else { unreachable!() };
    op.mutability = no::mutability::FROZEN;
    let mut x = Run::new();
    let id = x.request(1, person(1), (CREATE.0, 1), S(op.to_fields()), 0);
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    let key = auth::terms_key(&w);
    assert!(x.s.get(&key).unwrap().is_none());
    let fields = crate::classes::extended(crate::nft_builders::terms(w, false, false));
    x.request(1, person(1), (0x1411, 3), S(fields), 0);
    let index = x.s.get(&key).unwrap().unwrap();
    assert_eq!(&index[..5], &[0x1b, 1, 0, 2, 5]);
    assert_eq!(&index[5..], &[0; 32]);
    assert!(!auth::declared(&x.s, &w).unwrap());
    assert_eq!(auth::terms_hash(&x.s, &w).unwrap(), ZERO32);
    let class = keccak256(&x.s.get(&keys::nft_class(&w, 1)).unwrap().unwrap());
    let signed = single_class(&w, &ZERO32, &class, &ZERO32, false);
    let previous = single_class(&w, &ZERO32, &class, &ZERO32, true);
    approve(&mut x, 1, w, previous, codes::STALE_VERSION);
    assert_eq!(x.s.get(&key).unwrap().unwrap(), index);
    approve(&mut x, 1, w, signed, 0);
    assert_eq!(current(&x, w).status, Work::OPEN);
    assert!(x.s.get(&key).unwrap().is_none());
    assert_eq!(auth::terms_hash(&x.s, &w).unwrap(), ZERO32);
}

pub(crate) fn first_chain_calendar() -> chain_tx::schedule::Schedule {
    daily_calendar(20)
}

pub(crate) fn first_chain_with_handles() -> chain_tx::schedule::Schedule {
    daily_calendar(21)
}

fn daily_calendar(last: u32) -> chain_tx::schedule::Schedule {
    use chain_tx::{
        schedule::{rule_entry, with_eth_start, Entry, Schedule, TEST_ETH_START},
        Rules,
    };

    // Only the dates, opening and participants are synthetic. Use the
    // ordinary schedule builder and every registered parameter unchanged.
    let network = ids::NETWORK_ID_CHAIN_1;
    let first = Rules::v1(network);
    let day = first.issuance_start_day;
    let mut rows = vec![Entry::new(1, first.params(), 0, u64::from(day) * DAY)];
    for v in 2..=last {
        let prior = Schedule::new(rows.clone(), network);
        let row = rule_entry(&prior, v, Some(day + v - 1)).unwrap();
        rows.push(if v == 13 { with_eth_start(row, &TEST_ETH_START) } else { row });
    }
    let clock = Schedule::new(rows, network);
    assert_eq!(clock.check(), Vec::<String>::new());
    clock
}

#[test]
fn the_first_chain_definition_signs_a_draft_and_pays_its_account_after_the_boundary() {
    use crate::fund::cash::{amount, vault};
    use chain_tx::beyond::{DIRECT, VERSIONS};

    let clock = crate::authority::first_chain_calendar();
    let slot = clock.entries().last().unwrap().activation_slot;
    let before = clock.rules_at(slot - 1).unwrap();
    let after = clock.rules_at(slot).unwrap();
    assert_eq!((before.version, after.version), (19, 20));
    assert!(!actions::active(before));
    assert!(actions::active(after));
    assert_eq!(before.currency_asset, after.currency_asset);
    for (op, v) in DIRECT.iter().map(|&op| (op, 1)).chain(VERSIONS.iter().copied()) {
        assert!(!before.accepts_op(op, v), "{op:04x}.{v}");
        assert!(after.accepts_op(op, v), "{op:04x}.{v}");
    }

    let mut x = Run::with_rules(4, after.clone());
    x.height = slot;
    x.now = clock.slot_start_ms(slot).unwrap();
    let party = PartyIn { kind: 1, reference: person(2), ..Default::default() };
    let signed = x.signed_request(1, person(1), CREATE, declaration(9, party.clone()));
    let bytes = signed.encode().unwrap();
    assert_eq!(SignedTx::decode_admitted(&bytes, before), Err(codes::Reject::new(codes::UNKNOWN_VERSION)));
    assert_eq!(SignedTx::decode_admitted(&bytes, after).unwrap(), signed);
    let w = draft(&mut x, 9, party);
    let asset = x.cur();
    let index = auth::terms_key(&w);
    x.pay(1, 0x1880, vault(w, asset, 255, 8));
    let pending = x.s.get(&index).unwrap().unwrap();
    assert_eq!(&pending[..5], &[0x1b, 1, 0, 2, 4]);
    assert_eq!(&pending[5..36], &[0; 31]);
    assert_eq!(pending[36], 0x80);
    let unit = 1_000_000_000_000_000_000;
    x.attempt(2, 0x1881, amount(w, 255, asset, unit), codes::WORK_NOT_OPEN);
    assert_eq!(x.principal_cash(2), BAL);
    open(&mut x, w);
    assert_eq!(x.s.get(&index).unwrap().unwrap(), pending[37..]);
    let held = ids::derived_id(&w, 255, 0x1b40);
    let balance = |x: &Run| money::balance(&x.s, HolderKind::Escrow, &held, &asset).unwrap();
    x.pay(2, 0x1881, amount(w, 255, asset, unit));
    assert_eq!((balance(&x), x.principal_cash(2)), (unit, BAL - unit));
    x.pay(3, 0x1882, S(vec![b(w), N(255), N(1), N(unit)]));
    let draw = S(vec![b(w), N(255), N(2), N(0)]);
    x.attempt(3, 0x1882, draw.clone(), 0x3888);
    x.now += 1_000;
    x.pay(3, 0x1882, draw);
    assert_eq!((balance(&x), x.principal_cash(3)), (0, BAL + unit));
}
