//! The genesis file `left-out`: the wallets the first roster leaves out,
//! each with why, so a holder left out can see the reason (the API's
//! `/chain/authorization`). The release tooling writes it beside the
//! roster, and it ships the same way: in the signed package only, since it
//! holds wallet addresses. The tree commits its hash in `genesis.hashes`
//! (`leftOut`).
//!
//! The file, big-endian like the schedule:
//!
//! ```text
//! uint16 version (1) || uint32 tdhDay || uint32 n || n x (bytes20 wallet || uint8 reason)
//! ```
//!
//! The wallets are strictly ascending, each once. Reasons 1 to 10 are
//! [`Reason`]'s; 11 and up are reserved, and this reader refuses them, as
//! it refuses 0, another version and a file shorter or longer than its
//! `n` says.

use core::fmt;

/// The file's name in the genesis slot.
pub const LEFT_OUT: &str = "left-out";

/// The one version this reader takes.
pub const VERSION: u16 = 1;

/// The header's bytes: version, tdhDay and n.
const HEADER: usize = 2 + 4 + 4;

/// One wallet's bytes: the wallet and its reason.
const ENTRY: usize = 20 + 1;

/// Why the first roster leaves a wallet out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// Its weight on the TDH day is 0.
    ZeroWeight = 1,
    /// It has no leaf in the day's wallet list.
    NoLeaf = 2,
    /// No valid grant of it is at or before the cutoff block of the
    /// cycle the TDH day weighs, tdhDay + 1.
    NoGrant = 3,
    /// Its authorization names no key.
    NoKey = 4,
    /// Its authorization is older than the one that counts.
    Stale = 5,
    /// A key it names is another account's too.
    PooledKey = 6,
    /// Its identity's latest grants, two wallets', tie on
    /// (refBlockNumber, authVersion), so the identity seats none.
    Tie = 7,
    /// Its authorization was voided.
    Void = 8,
    /// Its authorization fails its checks.
    Invalid = 9,
    /// It isn't on the daily roster of the TDH day's cycle, the final one
    /// (the genesis selection's third pass).
    NotOnDailyRoster = 10,
}

impl Reason {
    /// Every reason, by code.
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

    /// The reason's code in the file.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// The reason a code names; `None` for 0, and for 11 and up, which are
    /// reserved.
    pub fn from_code(code: u8) -> Option<Reason> {
        Reason::ALL.into_iter().find(|r| r.code() == code)
    }

    /// The reason's name, as the API writes it.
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

/// One wallet's entry: why it was left out, on which TDH day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeftOut {
    pub reason: Reason,
    pub tdh_day: u32,
}

/// Why a `left-out` file doesn't read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeftOutError {
    /// Shorter than its header.
    NoHeader { len: usize },
    /// A version other than 1.
    Version(u16),
    /// The file's length isn't the header and `n` entries.
    Length { len: usize, n: u32 },
    /// Entry `at`'s wallet isn't above the one before it: out of order, or
    /// twice.
    Order { at: u32 },
    /// Entry `at`'s reason code is 0, or reserved (11 and up).
    Reason { at: u32, code: u8 },
}

impl fmt::Display for LeftOutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeftOutError::NoHeader { len } => write!(f, "{len} bytes, shorter than its {HEADER}-byte header"),
            LeftOutError::Version(v) => write!(f, "version {v}; this release reads version {VERSION}"),
            LeftOutError::Length { len, n } => {
                write!(f, "{len} bytes, where {n} wallets take {}", HEADER as u64 + u64::from(*n) * ENTRY as u64)
            }
            LeftOutError::Order { at } => write!(f, "wallet {at} isn't above the one before it"),
            LeftOutError::Reason { at, code } => write!(f, "wallet {at} has reason {code}, which no release names"),
        }
    }
}

/// A `left-out` file, read: its TDH day and its wallets, ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOutFile {
    pub tdh_day: u32,
    wallets: Vec<([u8; 20], Reason)>,
}

impl LeftOutFile {
    /// The file of `wallets` on `tdh_day`; they must be strictly
    /// ascending.
    pub fn new(tdh_day: u32, wallets: Vec<([u8; 20], Reason)>) -> Result<LeftOutFile, LeftOutError> {
        if let Some(i) = wallets.windows(2).position(|w| w[0].0 >= w[1].0) {
            return Err(LeftOutError::Order { at: i as u32 + 1 });
        }
        Ok(LeftOutFile { tdh_day, wallets })
    }

    /// Reads the file's bytes, refusing any other version, a length that
    /// isn't its `n`'s, wallets out of order or twice, and a reason no
    /// release names.
    pub fn parse(bytes: &[u8]) -> Result<LeftOutFile, LeftOutError> {
        if bytes.len() < HEADER {
            return Err(LeftOutError::NoHeader { len: bytes.len() });
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != VERSION {
            return Err(LeftOutError::Version(version));
        }
        let tdh_day = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let n = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        let want = HEADER as u64 + u64::from(n) * ENTRY as u64;
        if bytes.len() as u64 != want {
            return Err(LeftOutError::Length { len: bytes.len(), n });
        }
        let mut wallets = Vec::with_capacity(n as usize);
        for (at, e) in bytes[HEADER..].chunks_exact(ENTRY).enumerate() {
            let at = at as u32;
            let mut wallet = [0u8; 20];
            wallet.copy_from_slice(&e[..20]);
            let reason = Reason::from_code(e[20]).ok_or(LeftOutError::Reason { at, code: e[20] })?;
            if wallets.last().is_some_and(|(w, _)| *w >= wallet) {
                return Err(LeftOutError::Order { at });
            }
            wallets.push((wallet, reason));
        }
        Ok(LeftOutFile { tdh_day, wallets })
    }

    /// The file's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.wallets.len() * ENTRY);
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.extend_from_slice(&self.tdh_day.to_be_bytes());
        out.extend_from_slice(&(self.wallets.len() as u32).to_be_bytes());
        for (w, r) in &self.wallets {
            out.extend_from_slice(w);
            out.push(r.code());
        }
        out
    }

    /// Why `wallet` was left out, when it was.
    pub fn get(&self, wallet: &[u8; 20]) -> Option<LeftOut> {
        let i = self.wallets.binary_search_by(|(w, _)| w.cmp(wallet)).ok()?;
        Some(LeftOut { reason: self.wallets[i].1, tdh_day: self.tdh_day })
    }

    /// How many wallets were left out.
    pub fn len(&self) -> usize {
        self.wallets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.wallets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(b: u8) -> [u8; 20] {
        [b; 20]
    }

    fn file() -> LeftOutFile {
        LeftOutFile::new(20_770, vec![(w(1), Reason::ZeroWeight), (w(2), Reason::Tie), (w(9), Reason::Invalid)])
            .unwrap()
    }

    /// Every reason reads back, with its name; the file reads as written
    /// and each wallet is found with the file's TDH day.
    #[test]
    fn a_file_reads_as_written_and_finds_each_wallet() {
        for (code, r) in (1..=10).zip(Reason::ALL) {
            assert_eq!((r.code(), Reason::from_code(code)), (code, Some(r)));
        }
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
        let f = file();
        let bytes = f.encode();
        assert_eq!(bytes.len(), 10 + 3 * 21);
        assert_eq!(&bytes[..10], &[0, 1, 0, 0, 0x51, 0x22, 0, 0, 0, 3]);
        assert_eq!(LeftOutFile::parse(&bytes).unwrap(), f);
        assert_eq!(f.get(&w(2)), Some(LeftOut { reason: Reason::Tie, tdh_day: 20_770 }));
        assert_eq!(f.get(&w(9)).map(|l| l.reason), Some(Reason::Invalid));
        // Code 10, the genesis selection's third pass, reads back.
        let ten = LeftOutFile::new(1, vec![(w(4), Reason::NotOnDailyRoster)]).unwrap();
        let bytes = ten.encode();
        assert_eq!(bytes[30], 10);
        assert_eq!(LeftOutFile::parse(&bytes).unwrap().get(&w(4)).map(|l| l.reason), Some(Reason::NotOnDailyRoster));
        assert_eq!(f.get(&w(3)), None);
        let empty = LeftOutFile::new(20_770, vec![]).unwrap();
        assert_eq!(LeftOutFile::parse(&empty.encode()).unwrap(), empty);
        assert!(empty.is_empty());
    }

    /// The reader refuses another version, a file shorter or longer than
    /// its n, wallets out of order or twice, and a reason 0 or reserved.
    #[test]
    fn the_reader_refuses_each_fault() {
        let good = file().encode();
        let mut v2 = good.clone();
        v2[1] = 2;
        assert_eq!(LeftOutFile::parse(&v2), Err(LeftOutError::Version(2)));
        assert_eq!(LeftOutFile::parse(&good[..9]), Err(LeftOutError::NoHeader { len: 9 }));
        assert_eq!(LeftOutFile::parse(&good[..good.len() - 1]), Err(LeftOutError::Length { len: 72, n: 3 }));
        let mut long = good.clone();
        long.push(0);
        assert_eq!(LeftOutFile::parse(&long), Err(LeftOutError::Length { len: 74, n: 3 }));
        let mut many = good.clone();
        many[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(LeftOutFile::parse(&many), Err(LeftOutError::Length { .. })));
        let entry = |i: usize| 10 + i * 21;
        let mut twice = good.clone();
        twice.copy_within(entry(0)..entry(0) + 20, entry(1));
        assert_eq!(LeftOutFile::parse(&twice), Err(LeftOutError::Order { at: 1 }));
        let mut swapped = good.clone();
        swapped[entry(1)..entry(1) + 20].copy_from_slice(&w(10));
        assert_eq!(LeftOutFile::parse(&swapped), Err(LeftOutError::Order { at: 2 }));
        for code in [0u8, 11, 255] {
            let mut bad = good.clone();
            bad[entry(2) + 20] = code;
            assert_eq!(LeftOutFile::parse(&bad), Err(LeftOutError::Reason { at: 2, code }), "{code}");
        }
        assert_eq!(
            LeftOutFile::new(1, vec![(w(2), Reason::Tie), (w(1), Reason::Tie)]),
            Err(LeftOutError::Order { at: 1 })
        );
    }
}
