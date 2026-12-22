//! `0x`-prefixed hex, the form every 6529 wire format uses.

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Lower-case hex without a prefix.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    out
}

/// `0x` and lower-case hex.
pub fn encode_0x(bytes: &[u8]) -> String {
    format!("0x{}", encode(bytes))
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes hex of any case, with or without `0x`. `None` on odd length or a
/// non-hex digit.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    let h = s.strip_prefix("0x").unwrap_or(s).as_bytes();
    if !h.len().is_multiple_of(2) {
        return None;
    }
    h.chunks_exact(2).map(|p| Some((nibble(p[0])? << 4) | nibble(p[1])?)).collect()
}

/// Decodes `0x` hex that must be exactly `N` bytes. The prefix is required.
pub fn decode_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    if !s.starts_with("0x") {
        return None;
    }
    decode(s)?.try_into().ok()
}

/// Whether `s` is `0x` and exactly `n` bytes of lower-case hex.
pub fn is_lower_hex(s: &str, n: usize) -> bool {
    s.len() == 2 + 2 * n
        && s.starts_with("0x")
        && s[2..].bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        assert_eq!(encode_0x(&[0, 0xab, 0xff]), "0x00abff");
        assert_eq!(decode("0x00ABff"), Some(vec![0, 0xab, 0xff]));
        assert_eq!(decode("abc"), None);
        assert_eq!(decode("0xzz"), None);
        assert_eq!(decode_fixed::<2>("00ff"), None, "prefix required");
        assert_eq!(decode_fixed::<2>("0x00ff"), Some([0, 0xff]));
        assert!(is_lower_hex("0x00ff", 2));
        assert!(!is_lower_hex("0x00FF", 2));
    }
}
