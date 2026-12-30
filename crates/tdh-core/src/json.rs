//! A small JSON reader (RFC 8259), standard library only.
//!
//! Numbers keep their source text, so integers of any size survive exactly;
//! the accessors parse them on demand and reject fractions and exponents.
//! Object member order is preserved and duplicate keys are rejected.

use crate::bignum::U256;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    /// Member `key` of an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Object(members) => Some(members),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// The source text of a number.
    pub fn number_text(&self) -> Option<&str> {
        match self {
            Value::Number(s) => Some(s),
            _ => None,
        }
    }

    /// A non-negative integer literal that fits in `u128`.
    pub fn as_u128(&self) -> Option<u128> {
        let s = self.number_text()?;
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let mut v: u128 = 0;
        for c in s.bytes() {
            v = v.checked_mul(10)?.checked_add((c - b'0') as u128)?;
        }
        Some(v)
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.as_u128().and_then(|v| u64::try_from(v).ok())
    }

    pub fn as_u32(&self) -> Option<u32> {
        self.as_u128().and_then(|v| u32::try_from(v).ok())
    }

    /// A non-negative integer literal below `2^256` (a `uint256`).
    pub fn as_u256(&self) -> Option<U256> {
        U256::from_dec_str(self.number_text()?)
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.as_i128().and_then(|v| i64::try_from(v).ok())
    }

    /// An integer literal in the `i128` range. Reject `-0` as noncanonical.
    /// Unsigned readers reject either sign.
    pub fn as_i128(&self) -> Option<i128> {
        let s = self.number_text()?;
        let (neg, digits) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        if neg && digits == "0" {
            return None;
        }
        let mag = Value::Number(digits.to_string()).as_u128()?;
        let mag = i128::try_from(mag).ok()?;
        Some(if neg { -mag } else { mag })
    }
}

/// Parse a complete JSON text.
pub fn parse(text: &str) -> Result<Value, String> {
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(p.err("trailing characters"));
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn err(&self, msg: &str) -> String {
        format!("JSON error at byte {}: {}", self.i, msg)
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), String> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(self.err(&format!("expected '{}'", c as char)))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > 256 {
            return Err(self.err("nesting too deep"));
        }
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => Err(self.err("unexpected character")),
        }
    }

    fn literal(&mut self, word: &str, v: Value) -> Result<Value, String> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, String> {
        self.expect(b'{')?;
        self.ws();
        let mut members: Vec<(String, Value)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected a string key"));
            }
            let key = self.string()?;
            if members.iter().any(|(k, _)| *k == key) {
                return Err(self.err(&format!("duplicate key {:?}", key)));
            }
            self.ws();
            self.expect(b':')?;
            self.ws();
            let v = self.value(depth + 1)?;
            members.push((key, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, String> {
        self.expect(b'[')?;
        self.ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth + 1)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let end = self.i + 4;
        if end > self.s.len() {
            return Err(self.err("short \\u escape"));
        }
        let text = std::str::from_utf8(&self.s[self.i..end]).map_err(|_| self.err("bad \\u escape"))?;
        // from_str_radix also takes a leading '+'
        if !text.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(self.err("bad \\u escape"));
        }
        let v = u32::from_str_radix(text, 16).map_err(|_| self.err("bad \\u escape"))?;
        self.i = end;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if !self.s[self.i..].starts_with(b"\\u") {
                                    return Err(self.err("lone surrogate"));
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(self.err("bad surrogate pair"));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(self.err("lone surrogate"));
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or_else(|| self.err("bad code point"))?);
                        }
                        _ => return Err(self.err("bad escape")),
                    }
                }
                c if c < 0x20 => return Err(self.err("control character in string")),
                _ => {
                    let len = if c < 0x80 {
                        1
                    } else if c >> 5 == 0b110 {
                        2
                    } else if c >> 4 == 0b1110 {
                        3
                    } else if c >> 3 == 0b11110 {
                        4
                    } else {
                        return Err(self.err("invalid UTF-8"));
                    };
                    let end = self.i + len;
                    if end > self.s.len() {
                        return Err(self.err("invalid UTF-8"));
                    }
                    let piece = std::str::from_utf8(&self.s[self.i..end]).map_err(|_| self.err("invalid UTF-8"))?;
                    out.push_str(piece);
                    self.i = end;
                }
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(c) if c.is_ascii_digit() => {
                self.digits();
            }
            _ => return Err(self.err("bad number")),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if self.digits() == 0 {
                return Err(self.err("bad fraction"));
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return Err(self.err("bad exponent"));
            }
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| self.err("bad number"))?;
        Ok(Value::Number(text.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_values() {
        let v = parse(r#"{"a": [1, -2, 3.5, "x\u00e9\n"], "b": {"c": true, "d": null}}"#).unwrap();
        let a = v.get("a").unwrap().as_array().unwrap();
        assert_eq!(a[0].as_u128(), Some(1));
        assert_eq!(a[1].as_i128(), Some(-2));
        assert_eq!(a[2].as_u128(), None);
        assert_eq!(a[3].as_str(), Some("x\u{e9}\n"));
        // -0 is no integer in canonical form, signed or not
        let z = parse("[-0, 0, -1, 1e3, 1.0]").unwrap();
        let z = z.as_array().unwrap();
        assert_eq!((z[0].as_i128(), z[0].as_u128(), z[0].as_u256()), (None, None, None));
        assert_eq!((z[1].as_i128(), z[2].as_i128()), (Some(0), Some(-1)));
        assert_eq!((z[3].as_u128(), z[4].as_u128(), z[4].as_i128()), (None, None, None));
        assert_eq!(v.get("b").unwrap().get("c").unwrap().as_bool(), Some(true));
    }

    #[test]
    fn keeps_large_integers_exact() {
        let v = parse("[340282366920938463463374607431768211455, 340282366920938463463374607431768211456]").unwrap();
        let a = v.as_array().unwrap();
        assert_eq!(a[0].as_u128(), Some(u128::MAX));
        assert_eq!(a[1].as_u128(), None);
        assert_eq!(a[1].number_text(), Some("340282366920938463463374607431768211456"));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse("{\"a\":1,\"a\":2}").is_err());
        assert!(parse("[1,]").is_err());
        assert!(parse("01").is_err());
        assert!(parse("{} x").is_err());
        assert!(parse("\"\\ud800\"").is_err());
    }

    /// RFC 8259 §7: `\u` takes exactly four hex digits, so no sign.
    #[test]
    fn unicode_escapes_take_four_hex_digits() {
        for bad in [r#""\u+041""#, r#""\u-041""#, r#""\u 041""#, r#""\u004g""#, r#""\u041""#, r#""\ud83d\u+e00""#] {
            assert!(parse(bad).is_err(), "{} parsed", bad);
        }
        assert_eq!(parse(r#""\u0041\u00e9\u00E9""#).unwrap().as_str(), Some("A\u{e9}\u{e9}"));
    }

    /// I-JSON (RFC 7493 §2.1): strings hold Unicode scalar values only. A
    /// surrogate escape is a pair, high then low, or the text is no vector.
    #[test]
    fn strings_hold_scalar_values() {
        for bad in [
            r#""\ud800""#,        // a lone high surrogate
            r#""\udc00""#,        // a lone low surrogate
            r#""\udc00\ud800""#,  // a reversed pair
            r#""\ud800\u0041""#,  // a high surrogate before another escape
            r#""\ud800x""#,       // a high surrogate before a character
            r#"{"\udfff": 1}"#,   // in a member name
            r#""\ud800\ud800""#,  // two high surrogates
        ] {
            assert!(parse(bad).is_err(), "{} parsed", bad);
        }
        assert_eq!(parse(r#""\ud83d\ude00""#).unwrap().as_str(), Some("\u{1f600}"));
        assert_eq!(parse(r#""\uDBFF\uDFFF""#).unwrap().as_str(), Some("\u{10ffff}"));
        // noncharacters are scalar values: I-JSON's ban on them is not taken
        assert_eq!(parse(r#""\uffff\ufdd0""#).unwrap().as_str(), Some("\u{ffff}\u{fdd0}"));
    }
}
