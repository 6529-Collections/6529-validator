//! Whether frost-core 2.2.0's repair module does what the top-up needs:
//! three holders give a fourth seat the piece it lost, without any of them
//! learning it, and the piece it gets is the one it had and fits the key.
//!
//! Built only with the `repair-check` feature, since the signatures here
//! are from knowledge, not from the 2.2.0 source: if they differ, this
//! check alone fails to compile, and the build log's listing of the
//! library's public functions says what to change.

#![cfg(feature = "repair-check")]

use std::collections::BTreeMap;

use champion_keys::frost;
use frost::keys::{IdentifierList, KeyPackage};
use frost::{Ed25519Sha512, Identifier};
use frost_core::keys::repairable::{repair_share_step_1, repair_share_step_2, repair_share_step_3};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn id(n: u16) -> Identifier {
    Identifier::try_from(n).unwrap()
}

#[test]
fn three_holders_give_a_fourth_seat_its_lost_piece() {
    let mut rng = ChaCha20Rng::seed_from_u64(11);
    let (shares, public) = frost::keys::generate_with_dealer(5, 3, IdentifierList::Default, &mut rng).unwrap();
    let helpers = [id(1), id(2), id(3)];
    let lost = id(4);

    // Step 1: each helper splits its part of the lost piece among the
    // helpers, one value for each.
    let mut received: BTreeMap<Identifier, Vec<_>> = BTreeMap::new();
    for helper in &helpers {
        let parts = repair_share_step_1::<Ed25519Sha512, _>(&helpers, &shares[helper], &mut rng, lost).unwrap();
        assert_eq!(parts.len(), helpers.len());
        for (to, part) in parts {
            received.entry(to).or_default().push(part);
        }
    }

    // Step 2: each helper adds up what it received and sends the sum to the
    // seat.
    let sums: Vec<_> = helpers.iter().map(|helper| repair_share_step_2::<Ed25519Sha512>(&received[helper])).collect();

    // Step 3: the seat rebuilds its piece against the key's points.
    let repaired = repair_share_step_3::<Ed25519Sha512>(&sums, lost, shares[&lost].commitment());

    assert_eq!(repaired.signing_share(), shares[&lost].signing_share());
    let package = KeyPackage::try_from(repaired).expect("the repaired piece fits the key's points");
    assert_eq!(package.verifying_key(), public.verifying_key());
}
