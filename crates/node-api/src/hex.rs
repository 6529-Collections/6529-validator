//! `0x` hex for the JSON of records and the local API, and the two short
//! forms people read: a key's code and a day's name.

use crate::B32;

/// `0x` and 64 lowercase hex digits.
pub fn h32(b: &B32) -> String {
    commit::hex32(b)
}

/// `0x` and lowercase hex digits of any length.
pub fn h(bytes: &[u8]) -> String {
    keys::hex::encode0x(bytes)
}

/// Parses `0x` and 64 hex digits.
///
/// # Errors
///
/// Anything else.
pub fn parse32(s: &str) -> Result<B32, String> {
    commit::parse32(s.trim())
}

/// The old short form of a keyId: `9F3A.2C71`, its first four bytes in
/// upper-case hex. No wallet shows a keyId, so people never compare it;
/// [`key_code`] is the form every screen, the CLI and the logs show. Kept
/// for the places that hold only a keyId.
pub fn short_key(b: &B32) -> String {
    format!("{:02X}{:02X}.{:02X}{:02X}", b[0], b[1], b[2], b[3])
}

/// A key's code (UI-SPEC §1.1 call 3, A1): the last 4 bytes of its 48-byte
/// BLS public key as 8 lowercase hex digits, no separator: `9f3a2c71`. It
/// is exactly what a wallet shows at the end of `keys[i].pubkey` in the
/// grant it signs, so it is the one thing a holder checks there. One form
/// on every screen, in the CLI and in logs.
pub fn key_code(pubkey: &[u8; 48]) -> String {
    pubkey[44..].iter().map(|b| format!("{b:02x}")).collect()
}

/// [`key_code`] of a `0x` hex public key; `None` unless it is 48 bytes.
pub fn key_code_hex(pubkey: &str) -> Option<String> {
    let b = keys::hex::decode_fixed::<48>(pubkey.trim()).ok()?;
    Some(key_code(&b))
}

/// The adjectives of [`root_name`], indexed by the root's byte 0 mod 32.
/// Frozen for network `6529-validator-1`: the page's `picture.js` holds the
/// same list (a test compares them).
pub const NAME_ADJECTIVES: [&str; 32] = [
    "Quiet", "Bright", "Slow", "Hidden", "Golden", "Silver", "Velvet", "Paper", "Copper", "Wild", "Gentle", "Northern",
    "Southern", "Open", "Patient", "Distant", "Early", "Late", "Lucky", "Honest", "Tidal", "Woven", "Painted",
    "Steady", "Clear", "Folded", "Sunlit", "Moonlit", "Salt", "Cedar", "Indigo", "Coral",
];

/// The nouns of [`root_name`], indexed by the root's byte 1 mod 64.
pub const NAME_NOUNS: [&str; 64] = [
    "Lantern",
    "Harbor",
    "Orchard",
    "Meadow",
    "Comet",
    "Anchor",
    "Ledger",
    "Compass",
    "Willow",
    "Lighthouse",
    "River",
    "Garden",
    "Atlas",
    "Beacon",
    "Canyon",
    "Delta",
    "Ember",
    "Feather",
    "Glacier",
    "Hollow",
    "Island",
    "Juniper",
    "Kestrel",
    "Lagoon",
    "Mosaic",
    "Nebula",
    "Oasis",
    "Pebble",
    "Quarry",
    "Ridge",
    "Summit",
    "Thistle",
    "Valley",
    "Window",
    "Archive",
    "Bridge",
    "Cathedral",
    "Dune",
    "Echo",
    "Fjord",
    "Grove",
    "Horizon",
    "Inlet",
    "Journal",
    "Kite",
    "Loom",
    "Mill",
    "Nest",
    "Obelisk",
    "Prism",
    "Quilt",
    "Reef",
    "Sail",
    "Tower",
    "Umbra",
    "Vessel",
    "Wharf",
    "Yarrow",
    "Zephyr",
    "Signal",
    "Spiral",
    "Fresco",
    "Tapestry",
    "Marble",
];

/// A day's name (UI-SPEC §2.4): an adjective by the cycle root's byte 0 and
/// a noun by byte 1, `0xdbc6…9273` → "Moonlit Ledger". A memorable handle
/// shown beside the hex, never the check itself: code compares bytes.
pub fn root_name(root: &B32) -> String {
    format!("{} {}", NAME_ADJECTIVES[usize::from(root[0]) % 32], NAME_NOUNS[usize::from(root[1]) % 64])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_short_form() {
        let mut b = [0u8; 32];
        b[0] = 0x9f;
        b[1] = 0x3a;
        b[2] = 0x2c;
        b[3] = 0x71;
        assert_eq!(parse32(&h32(&b)).unwrap(), b);
        assert_eq!(short_key(&b), "9F3A.2C71");
        assert!(parse32("0x12").is_err());
        assert_eq!(h(&[0xab, 0x01]), "0xab01");
    }

    #[test]
    fn the_key_code_is_the_end_of_the_public_key() {
        let mut pk = [0x11u8; 48];
        pk[44..].copy_from_slice(&[0x9f, 0x3a, 0x2c, 0x71]);
        assert_eq!(key_code(&pk), "9f3a2c71");
        assert_eq!(key_code_hex(&h(&pk)).as_deref(), Some("9f3a2c71"));
        // What a wallet prints: the last 8 characters of keys[0].pubkey.
        assert!(h(&pk).ends_with(&key_code(&pk)));
        assert_eq!(key_code_hex("0x9f3a2c71"), None, "not a public key");
        assert_eq!(key_code_hex("nope"), None);
    }

    /// The shared vectors (UI-SPEC §2.4): the release-night root and the
    /// five public days before it. `picture.js` must give the same names.
    #[test]
    fn day_names_are_frozen() {
        for (root, name) in [
            ("0xdbc6e72ece05862da5e821d30b996c34150856973b8c4668d1e4165ad56c9273", "Moonlit Ledger"),
            ("0x5c3f65cb353184e52262047a67aec62f5f102115f4f15f248773e49fcbc81edf", "Salt Marble"),
            ("0x4247b3a0fea9c3bd9c7dea3ce16f2a3066b8ab2c2a92d7337de4cfc42dc46295", "Slow Compass"),
            ("0xa24261e2a20cfa4e660105f1822c2cc36efd015c0e116ef4bd62bf127a179dd9", "Slow Orchard"),
            ("0xe6d45b1d8a427729813b34fbfe275cedc890bd119e57c8d0cc302bdcf434aba8", "Velvet Island"),
            ("0xa4202637b6d975cd29f3df36b1f92494039c516a0743232a704e057f2bd95c3c", "Golden Valley"),
        ] {
            assert_eq!(root_name(&parse32(root).unwrap()), name, "{root}");
        }
    }
}
