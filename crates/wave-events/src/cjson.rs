//! Canonical JSON, byte-compatible with the two forms 6529 signs:
//!
//! - [`Mode::Js`]: the web's device-signing `canonicalJson`
//!   (`lib/device-signing/canonical-json.ts`): keys sorted by UTF-16 code
//!   units, no whitespace, strings and numbers exactly as ECMAScript
//!   `JSON.stringify` writes them.
//! - [`Mode::Strict`]: the RFC 8785 subset of `6529.sanctions-list.v1`
//!   (backend `specs/sanctions-list-v1.md` section 3): the same, but only
//!   safe integers are allowed; floats are errors, never coerced.
//!
//! The parser follows `JSON.parse`: a later duplicate key wins. Lone
//! surrogates are rejected (they cannot be UTF-8).

use std::fmt;

/// Which canonical form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Any finite number, written as ECMAScript does.
    Js,
    /// Safe integers only.
    Strict,
}

/// A parsed JSON value. Object members keep `JSON.parse`'s last-wins rule.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

/// Why a value has no canonical form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Syntax(usize),
    TooDeep,
    LoneSurrogate,
    NonFinite,
    /// Strict mode: a float or an integer beyond 2^53 - 1.
    NotSafeInteger,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Syntax(at) => write!(f, "JSON syntax error at byte {at}"),
            Error::TooDeep => f.write_str("JSON nested too deeply"),
            Error::LoneSurrogate => f.write_str("lone surrogate in a JSON string"),
            Error::NonFinite => f.write_str("non-finite number"),
            Error::NotSafeInteger => f.write_str("number is not a safe integer"),
        }
    }
}

impl std::error::Error for Error {}

const MAX_DEPTH: usize = 128;
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// Parses JSON text.
pub fn parse(text: &str) -> Result<Value, Error> {
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(Error::Syntax(p.i));
    }
    Ok(v)
}

/// The canonical text of `value`.
pub fn canonical(value: &Value, mode: Mode) -> Result<String, Error> {
    let mut out = String::new();
    write_value(value, mode, &mut out)?;
    Ok(out)
}

/// Parses `text` and returns its canonical form.
pub fn canonicalize_text(text: &str, mode: Mode) -> Result<String, Error> {
    canonical(&parse(text)?, mode)
}

/// Whether `text` is already in canonical form.
pub fn is_canonical(text: &str, mode: Mode) -> bool {
    canonicalize_text(text, mode).is_ok_and(|c| c == text)
}

/// The canonical text of a serde value (for bodies built in Rust).
pub fn canonical_serde(value: &serde_json::Value, mode: Mode) -> Result<String, Error> {
    canonical(&from_serde(value)?, mode)
}

fn from_serde(v: &serde_json::Value) -> Result<Value, Error> {
    Ok(match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                // Beyond 2^53 an i64 does not survive as a JS number.
                if i.unsigned_abs() > MAX_SAFE as u64 {
                    return Err(Error::NotSafeInteger);
                }
                Value::Number(i as f64)
            } else if let Some(u) = n.as_u64() {
                if u > MAX_SAFE as u64 {
                    return Err(Error::NotSafeInteger);
                }
                Value::Number(u as f64)
            } else {
                Value::Number(n.as_f64().ok_or(Error::NonFinite)?)
            }
        }
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(a) => Value::Array(a.iter().map(from_serde).collect::<Result<_, _>>()?),
        serde_json::Value::Object(o) => {
            Value::Object(o.iter().map(|(k, v)| Ok((k.clone(), from_serde(v)?))).collect::<Result<_, _>>()?)
        }
    })
}

fn write_value(v: &Value, mode: Mode, out: &mut String) -> Result<(), Error> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(x) => write_number(*x, mode, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, mode, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            // Last duplicate wins, as JSON.parse does; then sort by UTF-16.
            let mut unique: Vec<(&String, &Value)> = Vec::with_capacity(members.len());
            for (k, val) in members {
                if let Some(slot) = unique.iter_mut().find(|(uk, _)| *uk == k) {
                    slot.1 = val;
                } else {
                    unique.push((k, val));
                }
            }
            unique.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (k, val)) in unique.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(val, mode, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// ECMAScript `JSON.stringify` string escaping (well-formed variant).
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_number(x: f64, mode: Mode, out: &mut String) -> Result<(), Error> {
    if !x.is_finite() {
        return Err(Error::NonFinite);
    }
    if mode == Mode::Strict && (x.fract() != 0.0 || x.abs() > MAX_SAFE) {
        return Err(Error::NotSafeInteger);
    }
    out.push_str(&js_number(x));
    Ok(())
}

/// ECMAScript `Number.prototype.toString()` for a finite number.
pub fn js_number(x: f64) -> String {
    if x == 0.0 {
        return "0".into(); // -0 too
    }
    // Integers up to 2^53 are exact; larger ones take the shortest digits below.
    if x.fract() == 0.0 && x.abs() <= 9_007_199_254_740_992.0 {
        return format!("{x:.0}");
    }
    let neg = x < 0.0;
    // Rust's `{:e}` gives the shortest round-trip digits, as ECMAScript requires.
    let sci = format!("{:e}", x.abs());
    let (mant, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let e: i32 = exp.parse().unwrap_or(0);
    let k = digits.len() as i32;
    let n = e + 1;
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    if k <= n && n <= 21 {
        s.push_str(&digits);
        s.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        s.push_str(&digits[..n as usize]);
        s.push('.');
        s.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        s.push_str("0.");
        s.extend(std::iter::repeat_n('0', (-n) as usize));
        s.push_str(&digits);
    } else {
        s.push_str(&digits[..1]);
        if k > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        s.push('e');
        s.push(if n > 0 { '+' } else { '-' });
        s.push_str(&(n - 1).abs().to_string());
    }
    s
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &[u8]) -> Result<(), Error> {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(())
        } else {
            Err(Error::Syntax(self.i))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        match self.s.get(self.i) {
            Some(b'n') => self.eat(b"null").map(|_| Value::Null),
            Some(b't') => self.eat(b"true").map(|_| Value::Bool(true)),
            Some(b'f') => self.eat(b"false").map(|_| Value::Bool(false)),
            Some(b'"') => self.string().map(Value::String),
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Value::Array(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Value::Array(items));
                        }
                        _ => return Err(Error::Syntax(self.i)),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut members = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Value::Object(members));
                }
                loop {
                    self.ws();
                    if self.s.get(self.i) != Some(&b'"') {
                        return Err(Error::Syntax(self.i));
                    }
                    let k = self.string()?;
                    self.ws();
                    self.eat(b":")?;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    members.push((k, v));
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Value::Object(members));
                        }
                        _ => return Err(Error::Syntax(self.i)),
                    }
                }
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(Error::Syntax(self.i)),
        }
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.i;
        if self.s.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        let digits = |p: &mut Self| {
            let d = p.i;
            while p.i < p.s.len() && p.s[p.i].is_ascii_digit() {
                p.i += 1;
            }
            p.i - d
        };
        match self.s.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                digits(self);
            }
            _ => return Err(Error::Syntax(self.i)),
        }
        if self.s.get(self.i) == Some(&b'.') {
            self.i += 1;
            if digits(self) == 0 {
                return Err(Error::Syntax(self.i));
            }
        }
        if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if digits(self) == 0 {
                return Err(Error::Syntax(self.i));
            }
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| Error::Syntax(start))?;
        let x: f64 = text.parse().map_err(|_| Error::Syntax(start))?;
        Ok(Value::Number(x))
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let h = self.s.get(self.i..self.i + 4).ok_or(Error::Syntax(self.i))?;
        // Exactly four hex digits: from_str_radix alone accepts a sign ("+041").
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return Err(Error::Syntax(self.i));
        }
        let t = std::str::from_utf8(h).map_err(|_| Error::Syntax(self.i))?;
        let v = u32::from_str_radix(t, 16).map_err(|_| Error::Syntax(self.i))?;
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, Error> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.i < self.s.len() && !matches!(self.s[self.i], b'"' | b'\\') && self.s[self.i] >= 0x20 {
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[start..self.i]).map_err(|_| Error::Syntax(start))?);
            match self.s.get(self.i) {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = *self.s.get(self.i).ok_or(Error::Syntax(self.i))?;
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if !self.s[self.i..].starts_with(b"\\u") {
                                    return Err(Error::LoneSurrogate);
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(Error::LoneSurrogate);
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(Error::LoneSurrogate);
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or(Error::LoneSurrogate)?);
                        }
                        _ => return Err(Error::Syntax(self.i - 1)),
                    }
                }
                _ => return Err(Error::Syntax(self.i)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_numbers() {
        for (x, s) in [
            (1.5, "1.5"),
            (100.0, "100"),
            (1e21, "1e+21"),
            (1.5e-7, "1.5e-7"),
            (0.000001, "0.000001"),
            (123456789012345680000.0, "123456789012345680000"),
            (-0.0, "0"),
            (-2.5, "-2.5"),
            (0.1, "0.1"),
            (9007199254740993.0, "9007199254740992"),
        ] {
            assert_eq!(js_number(x), s, "{x}");
        }
    }

    #[test]
    fn web_canonical_form() {
        let text = r#"{ "b": 1.50, "a": [true, null, "x\u00e9\n"], "é": {}, "e": -0 }"#;
        assert_eq!(
            canonicalize_text(text, Mode::Js).unwrap(),
            "{\"a\":[true,null,\"x\u{e9}\\n\"],\"b\":1.5,\"e\":0,\"\u{e9}\":{}}"
        );
        assert!(!is_canonical(text, Mode::Js));
        assert!(is_canonical("{\"a\":1}", Mode::Js));
        assert!(!is_canonical("{\"a\":1,\"a\":2}", Mode::Js), "duplicates collapse");
    }

    #[test]
    fn utf16_key_order() {
        // U+1F600 (surrogates D83D DE00) sorts before U+FF61 in UTF-16,
        // though after it in UTF-8 and in code points.
        let text = "{\"\u{FF61}\":2,\"\u{1F600}\":1}";
        assert_eq!(canonicalize_text(text, Mode::Js).unwrap(), "{\"\u{1F600}\":1,\"\u{FF61}\":2}");
    }

    #[test]
    fn rejects() {
        assert_eq!(parse("[\"\\ud800\"]"), Err(Error::LoneSurrogate));
        assert!(parse("[1,]").is_err());
        assert!(parse("01").is_err());
        assert!(parse("[1] x").is_err());
        assert_eq!(canonicalize_text("[1e400]", Mode::Js), Err(Error::NonFinite));
        assert_eq!(canonicalize_text("[1.5]", Mode::Strict), Err(Error::NotSafeInteger));
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert_eq!(parse(&deep), Err(Error::TooDeep));
    }

    #[test]
    fn unicode_escapes_need_four_hex_digits() {
        assert!(parse(r#""A""#).is_ok());
        for bad in [r#""\u+041""#, r#""\u-041""#, r#""\u 041""#, r#""\u00g1""#] {
            assert!(parse(bad).is_err(), "{bad}");
            assert!(canonicalize_text(bad, Mode::Strict).is_err(), "{bad}");
        }
    }
}
