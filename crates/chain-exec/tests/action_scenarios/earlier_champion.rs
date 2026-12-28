//! The founder and the new Champion use different synthetic wallets.
use super::*;
use chain_tx::{champion_lifecycle as life, champions::ChampionCreate};

#[test]
fn an_amendment_moves_only_the_text_named_in_the_consent() {
    let mut x = Run::new();
    for i in [1, 2] {
        chain_exec::champions::prove(&mut x.s, &wallet(i).address()).unwrap();
    }
    let id = person(2);
    let terms = life::Charter {
        document: [3; 32],
        constitution: ZERO32,
        kind: 4,
        mutable: true,
        post_limit: 10,
        per_act: 10,
        per_day: 20,
        recipient: [5; 32],
        dissolve_at: T + DAY * 9,
        destination: [6; 32],
        elector: person(3),
    };
    let opening = life::TextOpening {
        founder_edits: true,
        donation_sale: [61; 32],
        dissolution_rule: [62; 32],
        sealed_opening: [63; 32],
        fixed_terms: [64; 32],
        original_text: [65; 32],
    };
    let cap = 50_000_000_000_000_000_000;
    let plan = opening.prepare(actions::NET, person(1), id, cap, terms).unwrap();
    let create = Op::ChampionCreate(ChampionCreate {
        champion: id,
        charter_hash: plan.creation_hash(),
        daily_out_cap: cap,
        consent: wallet(2).sign(&plan.consent_digest()).to_vec(),
    });
    x.previous(1, &create, 0);
    let reveal = Op::from_value(life::CHARTER, &plan.reveal()).unwrap();
    x.previous(1, &reveal, 0);
    let read = |x: &Run| typed::get::<typed::Champion, _>(&x.s, &keys::champion(&id)).unwrap();
    let before = read(&x);
    let edit = |rev, from, to| {
        Op::from_value(life::CONSTITUTION, &plan.text_edit(1, rev, [from; 32], [to; 32]).unwrap()).unwrap()
    };
    let first = edit(0, 65, 66);
    assert_eq!(first.version(), 2);
    let text_key = [&0xe15au16.to_be_bytes()[..], &id].concat();
    let read_text = |x: &Run| x.s.get(&text_key).unwrap();
    let check_text = |x: &Run, version: u32, digest: B32| {
        let current = read_text(x).unwrap();
        assert_eq!(current.len(), 104);
        assert_eq!(&current[..4], &[0xe1, 0x5a, 0, 1]);
        assert_eq!(&current[4..8], &version.to_be_bytes());
        assert_eq!(&current[8..40], &plan.creation_hash());
        assert_eq!(&current[40..72], &digest);
        let expected = life::constitution_text_digest(&[
            &id,
            &[1],
            &[61; 32],
            &[62; 32],
            &[6; 32],
            &(T + 9 * DAY).to_be_bytes(),
            &[63; 32],
            &[64; 32],
            &digest,
        ]);
        assert_eq!(&current[72..], &expected);
        let history = [text_key.as_slice(), &version.to_be_bytes()].concat();
        assert_eq!(x.s.get(&history).unwrap(), Some(current));
    };
    x.previous(3, &first, 0x3107);
    assert!(read_text(&x).is_none());
    x.previous(1, &first, 0);
    check_text(&x, 1, [66; 32]);
    let saved = read_text(&x);
    x.previous(1, &first, 0x3107);
    assert_eq!(read_text(&x), saved);
    let S(mut changed) = plan.text_edit(1, 1, [66; 32], [67; 32]).unwrap() else { unreachable!() };
    changed[4] = b([99; 32]);
    let new_sale = Op::from_value(life::CONSTITUTION, &S(changed)).unwrap();
    x.previous(1, &new_sale, 0x3107);
    assert_eq!(read_text(&x), saved);
    x.previous(1, &edit(1, 66, 67), 0);
    check_text(&x, 2, [67; 32]);
    assert_eq!(x.s.get(&[text_key.as_slice(), &1u32.to_be_bytes()].concat()).unwrap(), saved);
    assert_eq!(before, read(&x));
    assert_eq!(before.founder, person(1));
    assert_eq!(before.charter_hash, plan.creation_hash());
}
