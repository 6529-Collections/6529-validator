//! Strings: what any CE string may hold (the network P28 §2.5), and the two
//! closed alphabets the first operations use (P40 §5.3).

/// P28 §2.5 for any string in a transaction: UTF-8 in shortest form (Rust's
/// `str` already rules out invalid sequences, overlong forms and
/// surrogates), no byte-order mark, no NUL, and no noncharacter
/// (U+FDD0-U+FDEF, and the last two code points of every plane).
pub fn is_valid_text(s: &str) -> bool {
    s.chars().all(|c| {
        let u = c as u32;
        c != '\u{feff}' && c != '\0' && !(0xFDD0..=0xFDEF).contains(&u) && (u & 0xFFFE) != 0xFFFE
    })
}

/// Shortest and longest handle, in bytes.
pub const HANDLE_MIN: usize = 3;
pub const HANDLE_MAX: usize = 15;

/// An ordinary handle (P40 §5.3) is 3–15 bytes of `[a-z0-9_]`.
/// Historical imports, anchors and corrections keep this alphabet.
pub fn is_handle(s: &str) -> bool {
    (HANDLE_MIN..=HANDLE_MAX).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Rule 21 keeps the prefix in the signed text and the Handle key.
pub const TEST_HANDLE_PREFIX: &str = "t-";
pub const TEST_HANDLE_MIN_SUFFIX: usize = 8;
pub const TEST_HANDLE_MAX_SUFFIX: usize = HANDLE_MAX - TEST_HANDLE_PREFIX.len();

/// The display prefix is T-. Signed text must already be canonical.
pub fn is_test_handle(s: &str) -> bool {
    s.strip_prefix(TEST_HANDLE_PREFIX).is_some_and(|suffix| {
        (TEST_HANDLE_MIN_SUFFIX..=TEST_HANDLE_MAX_SUFFIX).contains(&suffix.len()) && is_handle(suffix)
    })
}

/// The handle alphabet in force at the executing block's slot.
pub fn is_handle_at(s: &str, rules: &crate::rules::Rules) -> bool {
    is_handle(s) || (rules.level_handles() && is_test_handle(s))
}

/// Longest REP category name, in bytes.
pub const CATEGORY_MAX: usize = 100;

/// A REP category name (P40 §5.3, widened toward 6529.io's live rule by
/// the identity lead's ruling of 22 Nov, so imported categories keep their
/// ratings): 1-100 bytes of ASCII letters, digits, space and
/// `& ' . - _ , ! ? ( )`, starting with a letter or digit, with no trailing
/// space; spaces may repeat.
pub fn is_category_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > CATEGORY_MAX || !b[0].is_ascii_alphanumeric() {
        return false;
    }
    let allowed = |c: u8| c.is_ascii_alphanumeric() || b"&'.-_ ,!?()".contains(&c);
    b.iter().all(|&c| allowed(c)) && b[b.len() - 1] != b' '
}

/// The category key: the name in ASCII lowercase. Its ID is
/// `H("6529.RepCategory.v1", keccak256(key))` (`ids::category_id`).
pub fn category_key(name: &str) -> String {
    name.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles() {
        for ok in ["example1", "abc", "a_b", "0123456789abcde", "___"] {
            assert!(is_handle(ok), "{ok}");
        }
        for bad in ["ab", "0123456789abcdef", "Abc", "a-b", "a b", "", "abç", "ab\u{0}"] {
            assert!(!is_handle(bad), "{bad}");
        }
    }

    #[test]
    fn test_handles_have_a_distinct_canonical_spelling() {
        for ok in ["t-abcdefgh", "t-00000000", "t-________", "t-a1_b2_c3_d4_e"] {
            assert!(is_test_handle(ok), "{ok}");
            assert!(!is_handle(ok), "historical handle rules must reject {ok}");
        }
        for bad in [
            "abcdefghi",
            "t_abcdefgh",
            "T-abcdefgh",
            "t-Abcdefgh",
            "t-abcdefg",
            "t-abcdefghijklmn",
            "t-a-bcdefg",
            "t-t-abcdef",
            "t-abcdefg ",
            " t-abcdefgh",
            "t-abcdefgé",
            "t‐abcdefgh",
        ] {
            assert!(!is_test_handle(bad), "{bad}");
        }
    }

    #[test]
    fn category_names() {
        // P40's script's example, and its leading space still refused.
        assert!(is_category_name("Example Category"));
        assert!(!is_category_name(" lead"));
        // The ruling of 22 Nov: commas, ! ? ( ) and doubled spaces, which
        // P40's script refused, as 6529.io's categories hold them.
        for ok in ["two  spaces", "Buy low, sell high", "Why?", "Yes!", "Art (digital)", "10,000", "a ,!?()"] {
            assert!(is_category_name(ok), "{ok}");
        }
        // Still refused: a first character that is no letter or digit, a
        // trailing space, and anything outside the alphabet.
        for bad in ["!a", "(a)", ",a", "?", "a  ", "a#b", "a/b", "a:b", "a\"b", "caf\u{e9}"] {
            assert!(!is_category_name(bad), "{bad:?}");
        }
        for ok in ["a", "A", "9", "a&", "Rock 'n' Roll", "x.y-z_w", &"a".repeat(100)] {
            assert!(is_category_name(ok), "{ok}");
        }
        for bad in ["", "&a", "trail ", "tab\there", "é", &"a".repeat(101), "-a", "a\u{0}"] {
            assert!(!is_category_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn text_rules() {
        assert!(is_valid_text("plain text, café"));
        assert!(!is_valid_text("\u{feff}bom"));
        assert!(!is_valid_text("nul\0"));
        assert!(!is_valid_text("\u{fdd0}"));
        assert!(!is_valid_text("\u{fffe}"));
        assert!(!is_valid_text("\u{1ffff}"));
        assert!(is_valid_text("\u{fffd}"));
    }
}
