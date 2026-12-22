//! CE, the canonical encoding of P28 §2.6.
//!
//! ```text
//! uintN          N/8 bytes, big-endian
//! bool           0x00 or 0x01
//! bytesN         N bytes; address = bytes20
//! bytes, string  uint32 length || bytes        (length <= schema maximum)
//! list<T>        uint32 count || T ...         (count <= schema maximum)
//! set<T>         list<T>, strictly ascending
//! optional<T>    0x00, or 0x01 || T            (a present T is never zero)
//! enum           uint8
//! struct         fields in schema order
//! top level      uint16 schemaId || uint16 schemaVersion || body
//! ```
//!
//! Decoders reject trailing bytes, over-long lengths and counts, undefined
//! enum values, unsorted or duplicate set entries, a present optional holding
//! zero, and unknown schemas and versions. Every decoder in this crate is
//! checked by re-encoding: an accepted input re-encodes to itself.

use std::fmt;

/// Why bytes were rejected or a value could not be encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CeError {
    /// The input ended inside a value.
    Truncated,
    /// Bytes remain after the top-level value.
    Trailing,
    /// A length or count above the schema maximum.
    TooLong(&'static str),
    /// The whole encoding exceeds the schema's size bound.
    TooLarge { max: usize, got: usize },
    /// A bool byte other than 0 or 1.
    BadBool,
    /// An undefined enum value.
    BadEnum(&'static str),
    /// A set out of order or with a duplicate.
    Unsorted(&'static str),
    /// A present optional holding the zero value.
    ZeroOptional(&'static str),
    /// An unknown schema ID.
    UnknownSchema(u16),
    /// A schema ID other than the one expected.
    WrongSchema { expected: u16, got: u16 },
    /// An unknown schema version.
    UnknownVersion(u16),
    /// A field that breaks its type's rules (an invalid point, a bad string,
    /// an inconsistent duplicate field).
    Invalid(&'static str),
}

impl fmt::Display for CeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CeError::Truncated => f.write_str("truncated"),
            CeError::Trailing => f.write_str("trailing bytes"),
            CeError::TooLong(w) => write!(f, "{} over its maximum", w),
            CeError::TooLarge { max, got } => write!(f, "{} bytes over the bound of {}", got, max),
            CeError::BadBool => f.write_str("bool not 0 or 1"),
            CeError::BadEnum(w) => write!(f, "undefined {}", w),
            CeError::Unsorted(w) => write!(f, "{} not strictly ascending", w),
            CeError::ZeroOptional(w) => write!(f, "present optional {} is zero", w),
            CeError::UnknownSchema(s) => write!(f, "unknown schema 0x{:04x}", s),
            CeError::WrongSchema { expected, got } => write!(f, "schema 0x{:04x}, expected 0x{:04x}", got, expected),
            CeError::UnknownVersion(v) => write!(f, "unknown schema version {}", v),
            CeError::Invalid(w) => write!(f, "invalid {}", w),
        }
    }
}

impl std::error::Error for CeError {}

/// An append-only CE writer.
#[derive(Default, Debug)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer::default()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn bool(&mut self, v: bool) {
        self.buf.push(v as u8);
    }

    /// `bytesN`: fixed width, no length.
    pub fn fixed(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }

    /// `bytes` or `string`: a `uint32` length, then the bytes.
    pub fn bytes(&mut self, v: &[u8], max: usize, what: &'static str) -> Result<(), CeError> {
        if v.len() > max {
            return Err(CeError::TooLong(what));
        }
        self.u32(v.len() as u32);
        self.buf.extend_from_slice(v);
        Ok(())
    }

    /// The `uint32` count of a list.
    pub fn count(&mut self, n: usize, max: usize, what: &'static str) -> Result<(), CeError> {
        if n > max {
            return Err(CeError::TooLong(what));
        }
        self.u32(n as u32);
        Ok(())
    }

    /// The presence byte of an optional.
    pub fn present(&mut self, p: bool) {
        self.buf.push(p as u8);
    }
}

/// A CE reader over one input.
#[derive(Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CeError> {
        if self.remaining() < n {
            return Err(CeError::Truncated);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, CeError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, CeError> {
        Ok(u16::from_be_bytes(self.fixed::<2>()?))
    }

    pub fn u32(&mut self) -> Result<u32, CeError> {
        Ok(u32::from_be_bytes(self.fixed::<4>()?))
    }

    pub fn u64(&mut self) -> Result<u64, CeError> {
        Ok(u64::from_be_bytes(self.fixed::<8>()?))
    }

    pub fn bool(&mut self) -> Result<bool, CeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CeError::BadBool),
        }
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], CeError> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    /// `bytes` or `string` of at most `max` bytes.
    pub fn bytes(&mut self, max: usize, what: &'static str) -> Result<&'a [u8], CeError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(CeError::TooLong(what));
        }
        self.take(n)
    }

    /// A list count of at most `max`. The count is also bounded by the
    /// remaining input at `min_item` bytes per item, so a hostile count never
    /// makes a large allocation.
    pub fn count(&mut self, max: usize, min_item: usize, what: &'static str) -> Result<usize, CeError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(CeError::TooLong(what));
        }
        if n.saturating_mul(min_item.max(1)) > self.remaining() {
            return Err(CeError::Truncated);
        }
        Ok(n)
    }

    /// The presence byte of an optional.
    pub fn present(&mut self) -> Result<bool, CeError> {
        self.bool()
    }

    /// End of input: nothing may remain.
    pub fn finish(&self) -> Result<(), CeError> {
        if self.remaining() != 0 {
            return Err(CeError::Trailing);
        }
        Ok(())
    }
}

/// A CE struct.
pub trait Ce: Sized {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError>;
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError>;

    /// The struct's encoding alone, without a top-level header.
    fn ce_bytes(&self) -> Result<Vec<u8>, CeError> {
        let mut w = Writer::new();
        self.encode_to(&mut w)?;
        Ok(w.into_bytes())
    }
}

/// The version of every v1 schema that has not changed since it was first
/// written: all but the CycleReport's ([`crate::schema::version`]).
pub const SCHEMA_VERSION: u16 = 1;

/// A top-level object: `uint16 schemaId || uint16 schemaVersion || body`,
/// with its size bound (P53 §7.1).
pub trait TopLevel: Ce {
    const SCHEMA_ID: u16;
    const MAX_SIZE: usize;
    /// The one schema version encoders write and decoders accept.
    const VERSION: u16 = SCHEMA_VERSION;

    fn encode(&self) -> Result<Vec<u8>, CeError> {
        let mut w = Writer::new();
        w.u16(Self::SCHEMA_ID);
        w.u16(Self::VERSION);
        self.encode_to(&mut w)?;
        if w.len() > Self::MAX_SIZE {
            return Err(CeError::TooLarge { max: Self::MAX_SIZE, got: w.len() });
        }
        Ok(w.into_bytes())
    }

    fn decode(bytes: &[u8]) -> Result<Self, CeError> {
        if bytes.len() > Self::MAX_SIZE {
            return Err(CeError::TooLarge { max: Self::MAX_SIZE, got: bytes.len() });
        }
        let mut r = Reader::new(bytes);
        let id = r.u16()?;
        if id != Self::SCHEMA_ID {
            return Err(CeError::WrongSchema { expected: Self::SCHEMA_ID, got: id });
        }
        let v = r.u16()?;
        if v != Self::VERSION {
            return Err(CeError::UnknownVersion(v));
        }
        let out = Self::decode_from(&mut r)?;
        r.finish()?;
        Ok(out)
    }
}

/// Write an optional: absent, or present and non-zero.
pub fn put_optional<T: Ce>(
    w: &mut Writer,
    v: &Option<T>,
    is_zero: impl Fn(&T) -> bool,
    what: &'static str,
) -> Result<(), CeError> {
    match v {
        None => w.present(false),
        Some(x) => {
            if is_zero(x) {
                return Err(CeError::ZeroOptional(what));
            }
            w.present(true);
            x.encode_to(w)?;
        }
    }
    Ok(())
}

/// Read an optional, rejecting a present zero.
pub fn get_optional<T: Ce>(
    r: &mut Reader<'_>,
    is_zero: impl Fn(&T) -> bool,
    what: &'static str,
) -> Result<Option<T>, CeError> {
    if !r.present()? {
        return Ok(None);
    }
    let x = T::decode_from(r)?;
    if is_zero(&x) {
        return Err(CeError::ZeroOptional(what));
    }
    Ok(Some(x))
}

/// Check a set: strictly ascending by the given key.
pub fn strictly_ascending<T, K: Ord>(items: &[T], key: impl Fn(&T) -> K, what: &'static str) -> Result<(), CeError> {
    if items.windows(2).all(|p| key(&p[0]) < key(&p[1])) {
        Ok(())
    } else {
        Err(CeError::Unsorted(what))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_round_trip() {
        let mut w = Writer::new();
        w.u8(1);
        w.u16(0x0203);
        w.u32(0x04050607);
        w.u64(0x08090a0b0c0d0e0f);
        w.bool(true);
        w.fixed(&[9; 3]);
        w.bytes(b"abc", 3, "s").unwrap();
        assert!(w.bytes(b"abcd", 3, "s").is_err());
        let b = w.into_bytes();
        let mut r = Reader::new(&b);
        assert_eq!(r.u8().unwrap(), 1);
        assert_eq!(r.u16().unwrap(), 0x0203);
        assert_eq!(r.u32().unwrap(), 0x04050607);
        assert_eq!(r.u64().unwrap(), 0x08090a0b0c0d0e0f);
        assert!(r.bool().unwrap());
        assert_eq!(r.fixed::<3>().unwrap(), [9; 3]);
        assert_eq!(r.bytes(3, "s").unwrap(), b"abc");
        r.finish().unwrap();
    }

    #[test]
    fn rejections() {
        assert_eq!(Reader::new(&[2]).bool(), Err(CeError::BadBool));
        assert_eq!(Reader::new(&[0, 0, 0]).u32(), Err(CeError::Truncated));
        assert_eq!(Reader::new(&[0, 0, 0, 4, 1, 2, 3]).bytes(4, "s"), Err(CeError::Truncated));
        assert_eq!(Reader::new(&[0, 0, 0, 5]).bytes(4, "s"), Err(CeError::TooLong("s")));
        // A huge count with little input is truncated, not allocated.
        assert_eq!(Reader::new(&[0, 0, 0xff, 0xff]).count(1 << 20, 32, "l"), Err(CeError::Truncated));
        let r = Reader::new(&[1]);
        assert_eq!(r.finish(), Err(CeError::Trailing));
        assert!(strictly_ascending(&[1, 2, 3], |x| *x, "s").is_ok());
        assert!(strictly_ascending(&[1, 1], |x| *x, "s").is_err());
        assert!(strictly_ascending(&[2, 1], |x| *x, "s").is_err());
    }
}
