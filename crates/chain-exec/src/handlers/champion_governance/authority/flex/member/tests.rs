use super::*;
use blst::min_pk::SecretKey;

pub(super) fn committee() -> Endorsement {
    let keys: Vec<_> = (1..=5u8).map(|i| SecretKey::key_gen(&[i; 32], &[]).unwrap().sk_to_pk().compress()).collect();
    draw_history::with_first(&keys, |schedule, parent, network, id, policy, evidence| {
        let policy = draw_history::Policy { seats: 32, threshold: 22, ..policy };
        let mut first = draw_history::first(schedule, &parent, &network, &id, policy, evidence).unwrap();
        // Exercise the signer projection alone with known independent counts.
        // The execution path obtains this distribution from the checked table.
        first.holders = keys
            .iter()
            .copied()
            .take(3)
            .map(|pubkey| draw_history::Holder { key_id: validator_key_id(&pubkey), pubkey, count: 0 })
            .collect();
        first.holders.sort_by_key(|v| v.key_id);
        first.seat_keys.clear();
        for (holder, n) in first.holders.iter_mut().zip([21, 1, 10]) {
            holder.count = n;
            first.seat_keys.extend(std::iter::repeat_n(holder.key_id, usize::from(n)));
        }
        Endorsement {
            role: v3::PREVIOUS,
            attempt: 7,
            digest: [9; 32],
            cohort: Cohort { first, entries: vec![], excluded: vec![0] },
            proof: v3::Proof { bits: vec![3], aggregate: [0; 96] },
        }
    })
}

#[test]
fn member_draft_counts_seats_once_per_selected_key_and_preserves_original_order() {
    let mut row = committee();
    row.proof.bits[0] = 1;
    assert!(row.signers().is_err());
    row.proof.bits[0] = 3;
    let signers = row.signers().unwrap();
    let draw = &row.cohort.first;
    assert_eq!(signers.selected, [(draw.holders[0].key_id, 21), (draw.holders[1].key_id, 1)]);
    assert_eq!(signers.keys, [draw.holders[0].pubkey, draw.holders[1].pubkey]);
    assert_eq!(signers.seats, draw.seat_keys);
    assert_eq!(signers.authority, draw.authority());
    assert_eq!((signers.term, signers.day, signers.attempt), (draw.term, draw.draw_day, 7));
    row.cohort.excluded[0] = 4;
    assert!(row.signers().is_ok());
    row.cohort.excluded[0] = 2;
    assert!(row.signers().is_err());
}

#[test]
fn member_draft_rejects_malformed_bitmaps_keys_or_authority() {
    let mut row = committee();
    for bad in [vec![], vec![0], vec![3, 0], vec![0x83]] {
        row.proof.bits = bad;
        assert!(row.signers().is_err());
    }
    row.proof.bits = vec![3];
    row.proof.aggregate[0] = 1;
    assert!(row.signers().is_err());
    row.proof.aggregate[0] = 0;
    row.cohort.first.holders.swap(0, 1);
    assert!(row.signers().is_err());
    row.cohort.first.holders.swap(0, 1);
    row.cohort.first.holders[1].count = 2;
    assert!(row.signers().is_err());
    row.cohort.first.holders[1].count = 1;
    row.cohort.first.holders[2].key_id = ZERO32;
    assert!(row.signers().is_err());
}
