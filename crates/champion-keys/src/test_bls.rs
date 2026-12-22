//! A stand-in for a node's roster keys, for the crate's tests. A key's
//! partial over a digest is three keccak-256 words of the key, the digest
//! and the word's number, and an aggregate is the byte-wise XOR of
//! partials. So a partial is bound to its key and digest, and a list's
//! partial to the network its digest is built on; an aggregate is bound to
//! its keys, each counted once, as a key counted twice cancels. It is no
//! signature scheme: anyone can make any key's partial.

use std::collections::BTreeMap;

use chain_tx::hash::{keccak256_parts, B32};

use crate::lists::{self, ListBody};
use crate::service::RosterBls;

/// Roster keys by keyId, signing as the module doc says.
pub struct FakeBls {
    keys: BTreeMap<B32, [u8; 48]>,
}

impl FakeBls {
    /// The stand-in for the roster keys `keys`, by keyId.
    pub fn new(keys: BTreeMap<B32, [u8; 48]>) -> FakeBls {
        FakeBls { keys }
    }
}

/// Roster key `pk`'s partial over `digest`.
pub fn partial(pk: &[u8; 48], digest: &B32) -> [u8; 96] {
    let mut sig = [0; 96];
    for (word, i) in sig.chunks_exact_mut(32).zip(0u8..) {
        word.copy_from_slice(&keccak256_parts(&[&pk[..], &digest[..], &[i][..]]));
    }
    sig
}

/// Whether `sig` is roster key `pk`'s partial over `digest`, as a
/// [`CheckRecord`](crate::service::CheckRecord) checks one.
pub fn check(pk: &[u8; 48], digest: &B32, sig: &[u8; 96]) -> bool {
    partial(pk, digest) == *sig
}

/// The byte-wise XOR of `sigs`.
fn xor(sigs: impl IntoIterator<Item = [u8; 96]>) -> [u8; 96] {
    let mut sum = [0; 96];
    for sig in sigs {
        for (byte, add) in sum.iter_mut().zip(sig) {
            *byte ^= add;
        }
    }
    sum
}

impl RosterBls for FakeBls {
    fn sign_list(&self, key_id: &B32, network_id: &B32, body: &ListBody) -> Option<[u8; 96]> {
        self.keys.get(key_id).map(|pk| partial(pk, &lists::list_digest(network_id, body)))
    }

    fn aggregate(&self, sigs: &[[u8; 96]]) -> Option<[u8; 96]> {
        (!sigs.is_empty()).then(|| xor(sigs.iter().copied()))
    }

    fn verify_counted(&self, digest: &B32, keys: &[[u8; 48]], sig: &[u8; 96]) -> bool {
        !keys.is_empty() && xor(keys.iter().map(|pk| partial(pk, digest))) == *sig
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::Step;

    /// A partial checks under its own key over its own digest only. An
    /// aggregate verifies under each of its keys once, not with one left
    /// out or counted twice, nor over another digest, nor under no key. A
    /// list's partial is over the list's digest on the network it is given,
    /// and a key the stand-in lacks gives none.
    #[test]
    fn the_stand_in_binds_keys_digests_and_networks() {
        let (one, two) = ([1; 48], [2; 48]);
        let (d, e) = ([7; 32], [8; 32]);
        assert!(check(&one, &d, &partial(&one, &d)));
        assert!(!check(&two, &d, &partial(&one, &d)));
        assert!(!check(&one, &e, &partial(&one, &d)));
        let bls = FakeBls::new(BTreeMap::from([([1; 32], one), ([2; 32], two)]));
        let sum = bls.aggregate(&[partial(&one, &d), partial(&two, &d)]).unwrap();
        assert!(bls.verify_counted(&d, &[one, two], &sum));
        assert!(!bls.verify_counted(&d, &[one], &sum));
        assert!(!bls.verify_counted(&d, &[one, two, two], &sum));
        assert!(!bls.verify_counted(&e, &[one, two], &sum));
        assert!(!bls.verify_counted(&d, &[], &[0; 96]));
        assert_eq!(bls.aggregate(&[]), None);
        let body = ListBody {
            champion: [3; 32],
            term: 1,
            seat_table: [4; 32],
            attempt: 0,
            step: Step::First,
            turn: 0,
            digest: [5; 32],
            mark: 0,
            seats: vec![1],
            out: vec![0],
            endorsers: vec![1],
            signature: [0; 96],
        };
        assert_eq!(bls.sign_list(&[1; 32], &d, &body), Some(partial(&one, &lists::list_digest(&d, &body))));
        assert_ne!(bls.sign_list(&[1; 32], &d, &body), bls.sign_list(&[1; 32], &e, &body));
        assert_eq!(bls.sign_list(&[9; 32], &d, &body), None);
    }
}
