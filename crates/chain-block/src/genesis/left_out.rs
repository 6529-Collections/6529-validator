//! The genesis file `left-out`: every wallet the daily grants name that
//! the first roster doesn't seat, with why, so a node can tell a validator
//! left out at genesis the reason (the release writes it beside `roster`;
//! `genesis.hashes` commits its keccak256).
//!
//! ```text
//! uint16 version (1) || uint32 tdhDay || uint32 n || n x (bytes20 wallet || uint8 reason)
//! ```
//!
//! Big-endian, wallets strictly ascending, each once. A reader refuses
//! another version, an unknown reason, wallets out of order and bytes
//! past the last entry.

/// The file's version.
pub const VERSION: u16 = 1;

/// Why a wallet with a daily grant has no seat, by its code in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// Its identity has no TDH on the day.
    ZeroWeight = 1,
    /// It has no leaf in the day's wallet list.
    NoLeaf = 2,
    /// No valid grant of it is effective at the cutoff block.
    NoGrant = 3,
    /// Its identity's pick names no key: a revocation.
    NoKey = 4,
    /// Another wallet of its identity holds the identity's pick.
    Stale = 5,
    /// A key it names is also named by another identity's pick.
    PooledKey = 6,
    /// Its identity's latest grants tie, so the identity seats none.
    Tie = 7,
    /// Two different grants on its latest `authVersion` at the cutoff.
    Void = 8,
    /// None of its grants passes P53's checks.
    Invalid = 9,
    /// Its identity is not on the daily network's roster for cycle
    /// tdhDay + 1: it voted in none of cycles tdhDay - 6 to tdhDay + 1, or
    /// it is excluded (P53 6.2).
    NotOnDailyRoster = 10,
}

impl Reason {
    pub const ALL: [Reason; 10] = [
        Reason::ZeroWeight,
        Reason::NoLeaf,
        Reason::NoGrant,
        Reason::NoKey,
        Reason::Stale,
        Reason::PooledKey,
        Reason::Tie,
        Reason::Void,
        Reason::Invalid,
        Reason::NotOnDailyRoster,
    ];

    /// The reason a code names.
    pub fn of(code: u8) -> Option<Reason> {
        Reason::ALL.into_iter().find(|r| *r as u8 == code)
    }

    /// Its name in the release's report.
    pub fn name(self) -> &'static str {
        match self {
            Reason::ZeroWeight => "zero_weight",
            Reason::NoLeaf => "no_leaf",
            Reason::NoGrant => "no_grant",
            Reason::NoKey => "no_key",
            Reason::Stale => "stale",
            Reason::PooledKey => "pooled_key",
            Reason::Tie => "tie",
            Reason::Void => "void",
            Reason::Invalid => "invalid",
            Reason::NotOnDailyRoster => "not_on_daily_roster",
        }
    }
}

/// The file's content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOutFile {
    pub tdh_day: u32,
    /// Strictly ascending by wallet.
    pub wallets: Vec<([u8; 20], Reason)>,
}

impl LeftOutFile {
    /// The file's bytes; `None` when the wallets aren't strictly ascending
    /// or more than 2^32.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.wallets.windows(2).all(|p| p[0].0 < p[1].0) {
            return None;
        }
        let n = u32::try_from(self.wallets.len()).ok()?;
        let mut out = Vec::with_capacity(10 + 21 * self.wallets.len());
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&self.tdh_day.to_be_bytes());
        out.extend_from_slice(&n.to_be_bytes());
        for (w, r) in &self.wallets {
            out.extend_from_slice(w);
            out.push(*r as u8);
        }
        Some(out)
    }

    /// The file from its bytes, as the encoding has them, or `None`.
    pub fn decode(b: &[u8]) -> Option<LeftOutFile> {
        let head = b.get(..10)?;
        if u16::from_be_bytes([head[0], head[1]]) != VERSION {
            return None;
        }
        let tdh_day = u32::from_be_bytes(head[2..6].try_into().ok()?);
        let n = u32::from_be_bytes(head[6..10].try_into().ok()?) as usize;
        let body = &b[10..];
        if body.len() != n.checked_mul(21)? {
            return None;
        }
        let wallets: Vec<([u8; 20], Reason)> = body
            .chunks_exact(21)
            .map(|e| Some((e[..20].try_into().ok()?, Reason::of(e[20])?)))
            .collect::<Option<_>>()?;
        if !wallets.windows(2).all(|p| p[0].0 < p[1].0) {
            return None;
        }
        Some(LeftOutFile { tdh_day, wallets })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file() -> LeftOutFile {
        LeftOutFile { tdh_day: 20_768, wallets: Reason::ALL.iter().map(|r| ([*r as u8; 20], *r)).collect() }
    }

    #[test]
    fn the_file_round_trips_each_reason() {
        let f = file();
        let b = f.encode().unwrap();
        assert_eq!(b.len(), 10 + 21 * Reason::ALL.len());
        assert_eq!(&b[..10], &[0, 1, 0, 0, 0x51, 0x20, 0, 0, 0, 10]);
        assert_eq!(LeftOutFile::decode(&b), Some(f));
        let names: Vec<&str> = Reason::ALL.iter().map(|r| r.name()).collect();
        assert_eq!(
            names,
            [
                "zero_weight",
                "no_leaf",
                "no_grant",
                "no_key",
                "stale",
                "pooled_key",
                "tie",
                "void",
                "invalid",
                "not_on_daily_roster"
            ]
        );
        let empty = LeftOutFile { tdh_day: 3, wallets: vec![] };
        assert_eq!(LeftOutFile::decode(&empty.encode().unwrap()), Some(empty));
    }

    #[test]
    fn a_file_out_of_its_form_does_not_read() {
        let b = file().encode().unwrap();
        let mut other = b.clone();
        other[1] = 2;
        assert_eq!(LeftOutFile::decode(&other), None, "another version");
        let mut unknown = b.clone();
        let last = unknown.len() - 1;
        unknown[last] = 11;
        assert_eq!(LeftOutFile::decode(&unknown), None, "an unknown reason");
        assert_eq!(LeftOutFile::decode(&b[..b.len() - 1]), None, "cut short");
        assert_eq!(LeftOutFile::decode(&[b.as_slice(), &[0]].concat()), None, "a byte past the end");
        let mut swapped = file();
        swapped.wallets.swap(0, 1);
        assert_eq!(swapped.encode(), None, "out of order");
        let mut twice = b.clone();
        twice[10 + 21..10 + 21 + 20].copy_from_slice(&[1; 20]);
        assert_eq!(LeftOutFile::decode(&twice), None, "a wallet twice");
    }
}
