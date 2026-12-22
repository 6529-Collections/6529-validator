//! The state table: address ranges to ISO 3166-2 codes in the nine D127
//! countries, derived from DB-IP IP-to-City Lite by
//! `scripts/fetch_data.py`.
//!
//! Only this trimmed table is bundled, never the full City file. The file
//! (`dbip-city-states.bin`) is:
//!
//! ```text
//! magic        8 bytes  "GEOSTATE"
//! version      u8       1
//! code count   u16 LE   n
//! codes        n times: u8 length, then that many ASCII bytes: a bare
//!              country ("US": DB-IP gives no state, or one without an ISO
//!              3166-2 code) or a state ("US-CA")
//! v4 count     u32 LE
//! v4 segments  each: u32 BE first address, u16 LE code index
//! v6 count     u32 LE
//! v6 segments  each: 16 bytes BE first address, u16 LE code index
//! ```
//!
//! A segment runs from its first address to the next segment's, the last
//! to the end of the family's space. Code index 0 means no entry; index
//! `i` is the `i`-th code (1-based). Each family's segments start at
//! address 0, strictly increase, and never repeat the previous code. The
//! reader accepts exactly this, so a file has one valid form.

use std::net::IpAddr;

use crate::country::CountryCode;
use crate::state::{counts_by_state, StateCode};

const MAGIC: &[u8; 8] = b"GEOSTATE";
const VERSION: u8 = 1;

/// What the table says about an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    /// A country where D127 applies, without a state.
    Country(CountryCode),
    /// A state.
    State(StateCode),
}

pub(crate) struct StateDb {
    codes: Vec<Entry>,
    v4_starts: Vec<u32>,
    v4_codes: Vec<u16>,
    v6_starts: Vec<u128>,
    v6_codes: Vec<u16>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.bytes.len()).ok_or("truncated")?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16_le(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32_le(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

fn parse_code(text: &[u8]) -> Result<Entry, String> {
    let text = std::str::from_utf8(text).map_err(|_| "a code is not ASCII")?;
    if let Some(state) = text.contains('-').then(|| StateCode::new(text)).flatten() {
        if state.as_str() == text {
            return Ok(Entry::State(state));
        }
    }
    match CountryCode::new(text) {
        Some(c) if c.as_str() == text && counts_by_state(c) => Ok(Entry::Country(c)),
        _ => Err(format!(
            "code {} is neither one of the nine countries with states nor a state in the crate's table",
            text.escape_debug()
        )),
    }
}

fn segments<T: Copy + Ord + Default>(
    cur: &mut Cursor<'_>,
    width: usize,
    read: impl Fn(&[u8]) -> T,
    n_codes: usize,
) -> Result<(Vec<T>, Vec<u16>), String> {
    let count = cur.u32_le()? as usize;
    if count == 0 {
        return Err("a family has no segments".into());
    }
    if count > cur.bytes.len() / (width + 2) {
        return Err("segment count exceeds the file".into());
    }
    let mut starts = Vec::with_capacity(count);
    let mut codes = Vec::with_capacity(count);
    for i in 0..count {
        let start = read(cur.take(width)?);
        let code = cur.u16_le()?;
        if usize::from(code) > n_codes {
            return Err(format!("segment {i} names code {code} of {n_codes}"));
        }
        match (starts.last(), codes.last()) {
            (None, _) if start != T::default() => return Err("the first segment does not start at 0".into()),
            (Some(&prev), _) if start <= prev => return Err(format!("segment {i} is out of order")),
            (_, Some(&prev)) if prev == code => return Err(format!("segment {i} repeats the previous code")),
            _ => {}
        }
        starts.push(start);
        codes.push(code);
    }
    Ok((starts, codes))
}

impl StateDb {
    pub(crate) fn parse(bytes: &[u8]) -> Result<StateDb, String> {
        let mut cur = Cursor { bytes, at: 0 };
        if cur.take(8)? != MAGIC {
            return Err("not a state table (bad magic)".into());
        }
        let version = cur.u8()?;
        if version != VERSION {
            return Err(format!("version {version} is not {VERSION}"));
        }
        let n = usize::from(cur.u16_le()?);
        let mut codes = Vec::with_capacity(n);
        for _ in 0..n {
            let len = usize::from(cur.u8()?);
            let entry = parse_code(cur.take(len)?)?;
            if codes.contains(&entry) {
                return Err("a code appears twice".into());
            }
            codes.push(entry);
        }
        let (v4_starts, v4_codes) = segments(&mut cur, 4, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]), n)?;
        let (v6_starts, v6_codes) = segments(
            &mut cur,
            16,
            |b| {
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                u128::from_be_bytes(a)
            },
            n,
        )?;
        if cur.at != bytes.len() {
            return Err("trailing bytes".into());
        }
        Ok(StateDb { codes, v4_starts, v4_codes, v6_starts, v6_codes })
    }

    pub(crate) fn lookup(&self, addr: IpAddr) -> Option<Entry> {
        fn find<T: Copy + Ord>(starts: &[T], codes: &[u16], x: T) -> u16 {
            // Segment 0 starts at 0, so there is always one at or before x.
            let i = starts.partition_point(|&s| s <= x);
            codes[i.saturating_sub(1)]
        }
        let code = match addr.to_canonical() {
            IpAddr::V4(a) => find(&self.v4_starts, &self.v4_codes, u32::from(a)),
            IpAddr::V6(a) => find(&self.v6_starts, &self.v6_codes, u128::from(a)),
        };
        code.checked_sub(1).map(|i| self.codes[usize::from(i)])
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Writes a table the way the fetch script does.
    pub(crate) fn build(codes: &[&str], v4: &[(u32, u16)], v6: &[(u128, u16)]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(VERSION);
        out.extend_from_slice(&(codes.len() as u16).to_le_bytes());
        for c in codes {
            out.push(c.len() as u8);
            out.extend_from_slice(c.as_bytes());
        }
        out.extend_from_slice(&(v4.len() as u32).to_le_bytes());
        for (s, c) in v4 {
            out.extend_from_slice(&s.to_be_bytes());
            out.extend_from_slice(&c.to_le_bytes());
        }
        out.extend_from_slice(&(v6.len() as u32).to_le_bytes());
        for (s, c) in v6 {
            out.extend_from_slice(&s.to_be_bytes());
            out.extend_from_slice(&c.to_le_bytes());
        }
        out
    }

    fn v4(t: &str) -> u32 {
        u32::from(t.parse::<std::net::Ipv4Addr>().unwrap())
    }

    fn v6(t: &str) -> u128 {
        u128::from(t.parse::<std::net::Ipv6Addr>().unwrap())
    }

    fn sample() -> Vec<u8> {
        build(
            &["US-CA", "US", "IN-OD"],
            &[(0, 0), (v4("198.51.100.0"), 1), (v4("198.51.100.64"), 2), (v4("198.51.100.128"), 0)],
            &[(0, 0), (v6("2001:db8:5::"), 3), (v6("2001:db8:6::"), 0)],
        )
    }

    #[test]
    fn lookups() {
        let db = StateDb::parse(&sample()).unwrap();
        let at = |t: &str| db.lookup(t.parse().unwrap());
        let state = |c: &str| Some(Entry::State(StateCode::new(c).unwrap()));
        assert_eq!(at("198.51.100.0"), state("US-CA"));
        assert_eq!(at("198.51.100.63"), state("US-CA"));
        assert_eq!(at("198.51.100.64"), Some(Entry::Country(CountryCode::new("US").unwrap())));
        assert_eq!(at("198.51.100.128"), None);
        assert_eq!(at("192.0.2.1"), None);
        assert_eq!(at("255.255.255.255"), None);
        assert_eq!(at("0.0.0.0"), None);
        assert_eq!(at("::ffff:198.51.100.1"), state("US-CA"));
        assert_eq!(at("2001:db8:5::1"), state("IN-OD"));
        assert_eq!(at("2001:db8:5:ffff:ffff:ffff:ffff:ffff"), state("IN-OD"));
        assert_eq!(at("2001:db8:6::"), None);
        assert_eq!(at("2001:db8::1"), None);
    }

    #[test]
    fn rejects_anything_but_the_canonical_form() {
        let good = sample();
        assert!(StateDb::parse(&good).is_ok());
        for n in 0..good.len() {
            assert!(StateDb::parse(&good[..n]).is_err(), "{n}");
        }
        let mut long = good.clone();
        long.push(0);
        assert!(StateDb::parse(&long).is_err());
        let mut magic = good.clone();
        magic[0] = b'X';
        assert!(StateDb::parse(&magic).is_err());
        let mut version = good.clone();
        version[8] = 2;
        assert!(StateDb::parse(&version).is_err());
        type Case<'a> = (&'a [&'a str], &'a [(u32, u16)], &'a [(u128, u16)]);
        let bad: [Case<'_>; 9] = [
            (&["DE-BY"], &[(0, 0)], &[(0, 0)]),
            (&["DE"], &[(0, 0)], &[(0, 0)]),
            (&["us-ca"], &[(0, 0)], &[(0, 0)]),
            (&["US", "US"], &[(0, 0)], &[(0, 0)]),
            (&["US"], &[(0, 0), (5, 2)], &[(0, 0)]),
            (&["US"], &[(1, 0)], &[(0, 0)]),
            (&["US"], &[(0, 0), (5, 1), (5, 0)], &[(0, 0)]),
            (&["US"], &[(0, 0), (5, 1), (9, 1)], &[(0, 0)]),
            (&["US"], &[(0, 0)], &[]),
        ];
        for (i, (codes, a, b)) in bad.iter().enumerate() {
            assert!(StateDb::parse(&build(codes, a, b)).is_err(), "case {i}");
        }
    }

    #[test]
    fn errors_never_quote_addresses() {
        let bytes = build(&["US"], &[(0, 0), (v4("203.0.113.77"), 1), (v4("203.0.113.7"), 0)], &[(0, 0)]);
        let err = StateDb::parse(&bytes).err().unwrap();
        assert!(!err.contains("203.0.113"), "{err}");
    }
}
