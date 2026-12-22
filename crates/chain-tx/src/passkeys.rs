//! Passkeys and raw P-256 keys as wallet signers (rule version 9, Thu 3
//! Dec, proposed: "Passkeys and native wallets" on the network's
//! the reference): what the row puts in a rule version's
//! definition (`open`), and the result codes its checks give. The first
//! chain's table (`versions::FIRST_CHAIN`) holds no row for it: the
//! integration that composes rule version 9's row calls `open` from its
//! `define`, and the numbers here stay proposed until that train's spec
//! commit assigns them.
//!
//! - **Key types**: 5, raw P-256 (a recovery code, a phone's secure
//!   hardware, the devnet), and 6, a passkey (a WebAuthn assertion,
//!   ES256), each named by its key address, `ids::key_address(keyType,
//!   keyDesc)`. The checks and the bytes are `sig`'s (`verify_p256_tx`,
//!   `verify_webauthn_tx`).
//! - **Signers**: wallets only. Entry 0 with no `authRef` (header rows 3 to
//!   5, `envelope::check_header`), its keyId the address word of the
//!   wallet that acts; a joiner (role 4) and co-signers (role 2), each a
//!   key of type 1, 5 or 6 (`envelope::check_signature_list`). Session keys
//!   stay types 1 and 2: `grantee_key_types` does not change.
//! - **Prices**: `work::P256_SIG_WORK` and `work::WEBAUTHN_SIG_WORK`,
//!   135,000 each, from the lane box's bench.

use crate::codes;
use crate::versions::Definition;

/// keyType 5: a raw P-256 key. Its proof is keyDesc5, the key SEC1
/// compressed, 33 bytes.
pub const KEY_TYPE_P256: u8 = 5;
/// keyType 6: a passkey. Its proof is a WebAuthnProof (`sig::WebAuthnProof`).
pub const KEY_TYPE_WEBAUTHN: u8 = 6;

/// The key types the row opens, in the order `open` adds them.
pub const KEY_TYPES: [u8; 2] = [KEY_TYPE_P256, KEY_TYPE_WEBAUTHN];

// The row's result codes, all step 8's, each naming its signature entry,
// as `codes` registers them (rule version 9's rows of the accounts spec).

/// A keyType-6 assertion's client data the chain refuses to rebuild: its
/// origin, challenge, form or tail. P40 reserved 0x0210
/// (`codes::WEBAUTHN_CLIENT_DATA`) for it.
pub const CLIENT_DATA: u16 = codes::WEBAUTHN_CLIENT_DATA;
/// A keyType-6 assertion's authenticator flags: UP clear, UV clear on a
/// key that requires it, AT or ED set. P40 reserved 0x0211
/// (`codes::WEBAUTHN_FLAGS`) for it.
pub const AUTH_FLAGS: u16 = codes::WEBAUTHN_FLAGS;
/// A keyType-5 or keyType-6 key description that does not decode: the
/// point, `req` or the rpId.
pub const KEY_DESC: u16 = codes::KEY_DESC;

/// Puts the row's key types into `d`, over the definition before it: 5 and
/// 6 sign an envelope, as wallets. Adding them twice changes nothing; no
/// operation, fee mode or grant rule changes, and session keys keep their
/// key types.
pub fn open(d: &mut Definition) {
    for k in KEY_TYPES {
        if !d.key_types.contains(&k) {
            d.key_types.push(k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_adds_the_two_key_types_and_nothing_else() {
        let before = Definition::of(&crate::rules::Rules::multisig_preview([1; 32]));
        assert_eq!(before.key_types, [1, 2]);
        let mut d = before.clone();
        open(&mut d);
        assert_eq!(d.key_types, [1, 2, 5, 6]);
        assert_eq!(d.grantee_key_types, before.grantee_key_types, "session keys keep types 1 and 2");
        assert_eq!(Definition { key_types: before.key_types.clone(), ..d.clone() }, before);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        // Row 9 of the first chain's table opens them; no row before it.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let row = crate::versions::definition(v).unwrap();
            let open = row.key_types.contains(&KEY_TYPE_P256) && row.key_types.contains(&KEY_TYPE_WEBAUTHN);
            let none = !row.key_types.contains(&KEY_TYPE_P256) && !row.key_types.contains(&KEY_TYPE_WEBAUTHN);
            assert!(if v >= 9 { open } else { none }, "{v}");
        }
    }

    #[test]
    fn the_codes_are_step_8s_and_free_in_the_registry() {
        assert_eq!((CLIENT_DATA, AUTH_FLAGS, KEY_DESC), (0x0210, 0x0211, 0x0215));
        for c in [CLIENT_DATA, AUTH_FLAGS, KEY_DESC] {
            assert!(codes::is_inadmissible(c), "0x{c:04X}");
        }
        assert_eq!(codes::name(KEY_DESC), "KEY_DESC");
    }
}
