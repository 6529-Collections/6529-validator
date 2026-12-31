//! Two separate calendars for the first row with NFT instruments.
//! The regular calendar keeps its existing limits and parameter bytes.
//! Neither calendar can change limits after a draft or recovery exists.
use super::Rules;
#[cfg(feature = "test-clock")]
use crate::{
    params::{self, ParamError},
    schedule::{Entry, Schedule},
};
#[cfg(feature = "test-clock")]
use std::sync::OnceLock;

pub const PARTIES: u16 = 0x1070;
pub const FIELDS: u16 = 0x1071;
pub const DERIVE: u16 = 0x1072;
pub const SCOPES: u16 = 0x1080;
pub const TARGETS: u16 = 0x1081;
pub const STRIP: u16 = 0x1082;
#[cfg(feature = "test-clock")]
const KEYS: [u16; 6] = [PARTIES, FIELDS, DERIVE, SCOPES, TARGETS, STRIP];

#[cfg(feature = "test-clock")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Launch,
    Restricted,
}

/// Only an entire recognized schedule supplies these six bytes.
#[cfg(feature = "test-clock")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trial {
    profile: Profile,
    values: [u8; 6],
}

pub(crate) struct Limits {
    pub parties: u8,
    pub fields: u8,
    pub derive: u8,
    pub scopes: u8,
    pub targets: u8,
    pub strip: u8,
}

#[cfg(feature = "test-clock")]
impl Profile {
    // Keep the existing work and record reservations. The CE layouts
    // allow 16 parties, 16 fields, 64 derive rows and 32 scopes, but
    // this trial approves no increases. A machine can omit derive rows.
    fn values(self) -> [u8; 6] {
        match self {
            Self::Launch => LIMITS,
            Self::Restricted => [1, 1, 0, 1, 1, 1],
        }
    }

    fn entries(self) -> &'static [Entry] {
        static LAUNCH: OnceLock<Vec<Entry>> = OnceLock::new();
        static RESTRICTED: OnceLock<Vec<Entry>> = OnceLock::new();
        match self {
            Self::Launch => &LAUNCH,
            Self::Restricted => &RESTRICTED,
        }
        .get_or_init(|| {
            let mut rows = super::calendar(&super::clock_genesis()).entries().to_vec();
            let last = rows.last_mut().unwrap();
            last.params.extend(KEYS.into_iter().zip(self.values()).map(|(k, n)| (k, vec![n])));
            last.params.sort_unstable_by_key(|p| p.0);
            last.params_hash = params::params_hash(&last.params);
            rows
        })
    }

    pub fn calendar(self) -> Schedule {
        let schedule = Schedule::action_clock(self.entries().to_vec());
        assert!(schedule.check().is_empty());
        schedule
    }
}

#[cfg(feature = "test-clock")]
pub(crate) fn select(rows: &[Entry]) -> Option<Trial> {
    let last = rows.last()?;
    if !super::candidate(last.rule_version) || !last.params.iter().any(|(key, _)| *key == PARTIES) {
        return None;
    }
    // The pin covers the entire history, including bare predecessor
    // rows, key order and hashes. Read the values from that final row.
    let profile = [Profile::Launch, Profile::Restricted].into_iter().find(|p| p.entries() == rows)?;
    let mut values = [0; 6];
    for (value, key) in values.iter_mut().zip(KEYS) {
        let i = last.params.binary_search_by_key(&key, |p| p.0).ok()?;
        let [n] = last.params[i].1.as_slice() else { return None };
        *value = *n;
    }
    Some(Trial { profile, values })
}

#[cfg(feature = "test-clock")]
pub(crate) fn keys() -> &'static [u16] {
    static ALL: OnceLock<Vec<u16>> = OnceLock::new();
    ALL.get_or_init(|| {
        let mut keys = params::registered_keys(super::CALENDAR_ROW - 1).to_vec();
        for k in KEYS {
            let at = keys.binary_search(&k).unwrap_err();
            keys.insert(at, k);
        }
        keys
    })
}

#[cfg(feature = "test-clock")]
impl Trial {
    pub(crate) fn value(self, key: u16) -> Option<u8> {
        let i = KEYS.binary_search(&key).ok()?;
        Some(self.values[i])
    }

    /// Reapplying an identical byte is harmless. Reject a later change
    /// even when it would fit on the wire. Step 6 has no draft history.
    pub(crate) fn check(self, key: u16, raw: &[u8]) -> Option<Result<(), ParamError>> {
        let limit = self.value(key)?;
        Some(match raw {
            [] => Err(ParamError::Short(key)),
            [n] if *n == limit => Ok(()),
            [_] => Err(ParamError::BadValue(key)),
            _ => Err(ParamError::Trailing(key)),
        })
    }

    pub(crate) fn matches(self, r: &Rules) -> bool {
        static LAUNCH: OnceLock<Rules> = OnceLock::new();
        static RESTRICTED: OnceLock<Rules> = OnceLock::new();
        let pin = match self.profile {
            Profile::Launch => &LAUNCH,
            Profile::Restricted => &RESTRICTED,
        };
        r == pin.get_or_init(|| {
            let mut base = super::rules(&super::clock_genesis());
            base.nft_limits = Some(self);
            base
        })
    }
}

const LIMITS: [u8; 6] = [8, 8, 32, 8, 16, 16];

pub(crate) fn limits(r: &Rules) -> Limits {
    #[cfg(not(feature = "test-clock"))]
    let [parties, fields, derive, scopes, targets, strip] = {
        let _ = r;
        LIMITS
    };
    #[cfg(feature = "test-clock")]
    let [parties, fields, derive, scopes, targets, strip] =
        r.nft_limits.map_or_else(|| Profile::Launch.values(), |t| t.values);
    Limits { parties, fields, derive, scopes, targets, strip }
}

pub fn field_reserve(r: &Rules) -> u64 {
    5_000 + 1_000 * u64::from(limits(r).fields)
}
