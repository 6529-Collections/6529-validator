//! For tests only, behind the `test-utils` feature, which only
//! dev-dependencies enable: the protocol tests play every validator,
//! equivocators included, so they sign votes outside the signer state.
//! Without the feature no public function of this crate returns a secret
//! key's scalar (P53 §5.6).

use crate::bls::{SecretKey, SECRET_LEN};
use zeroize::Zeroizing;

/// The scalar of `sk`, zeroized when dropped.
pub fn secret_bytes(sk: &SecretKey) -> Zeroizing<[u8; SECRET_LEN]> {
    sk.to_bytes()
}
