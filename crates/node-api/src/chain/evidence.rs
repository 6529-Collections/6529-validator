//! Open a selected block, its results and up to four state keys together.
//! The caller pins the block root. The local tip can still change.

use super::{Amount, FinalizedKeys, FinalizedProof, Weight};
use crate::hex::{h32, parse32};
use crate::B32;
use serde::{Deserialize, Serialize};

/// A request never falls back to another height or another fork.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceAt {
    height: u64,
    root: B32,
    day: Option<u32>,
    keys: Vec<String>,
}

impl EvidenceAt {
    /// A roster needs its own proof. Include that proof once, at the
    /// requested position or after the other keys, within the same limit.
    pub fn parse<'a>(
        height: &str,
        root: &str,
        day: Option<&str>,
        keys: impl IntoIterator<Item = &'a str>,
    ) -> Option<Self> {
        let n = height.parse::<u64>().ok()?;
        let id = parse32(root).ok()?;
        if n == 0 || n.to_string() != height || id == [0; 32] || h32(&id) != root {
            return None;
        }
        let mut keys = keys.into_iter().peekable();
        let mut keys = if keys.peek().is_some() { FinalizedKeys::parse(keys)?.0 } else { Vec::new() };
        let day = match day {
            None => None,
            Some(value) => {
                let d = value.parse::<u32>().ok()?;
                if d.to_string() != value {
                    return None;
                }
                let key = format!("0x0c17{d:08x}");
                if !keys.contains(&key) {
                    if keys.len() >= FinalizedKeys::MAX {
                        return None;
                    }
                    keys.push(key);
                }
                Some(d)
            }
        };
        Some(Self { height: n, root: id, day, keys })
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn root(&self) -> B32 {
        self.root
    }

    pub fn day(&self) -> Option<u32> {
        self.day
    }

    pub fn keys(&self) -> &[String] {
        &self.keys
    }
}

/// A missing historical state cannot prove that a key was absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    Disabled,
    Pruned,
    Unavailable,
}

/// One ordered public key in the original list, including inactive keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceMember {
    pub key_id: String,
    pub pubkey: String,
    pub account: String,
    pub weight: Weight,
    pub first: bool,
    pub active: bool,
}

/// The daily list and the fields of the record that commits to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRoster {
    pub day: u32,
    pub roster_root: String,
    pub top: String,
    pub accounts: u32,
    pub w: Weight,
    pub x: Weight,
    pub f: Weight,
    pub flags: u8,
    pub entries: Vec<EvidenceMember>,
}

/// One result per signed transaction in the same order as the block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceResult {
    pub tx_id: String,
    pub code: u16,
    pub detail: u32,
    pub fee_paid: Amount,
    pub ru_used: u64,
}

/// The complete signed block, its 18 state words, transaction history
/// frontier and active ScheduleFile prefix. All byte strings are 0x hex.
/// The tip and finalized heights describe the local view at read time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceState {
    pub format: String,
    pub network_id: String,
    pub registry_domain: String,
    pub activation_id: String,
    pub anchor_root: String,
    pub genesis_files_root: String,
    pub height: u64,
    pub root: String,
    pub slot: u64,
    pub epoch: u64,
    pub time_ms: u64,
    pub cycle_day: u32,
    pub rule_version: u32,
    pub schedule_root: String,
    pub schedule_prefix: String,
    pub block: String,
    pub words: [String; 18],
    pub history: String,
    pub results: Vec<EvidenceResult>,
    pub proofs: Vec<FinalizedProof>,
    pub roster: Option<EvidenceRoster>,
    pub finalized_height: u64,
    pub finalized_root: String,
    pub tip_height: u64,
    pub tip_root: String,
}

impl EvidenceState {
    /// Covers one 1 MiB block, its results, up to 32,000 roster entries,
    /// four state proofs and their metadata, including JSON formatting.
    pub const MAX_JSON: usize = 24 * 1024 * 1024;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_daily_proof_in_request_order_within_the_limit() {
        let id = h32(&[0xad; 32]);
        let at = |day, keys: &[&str]| EvidenceAt::parse("41", &id, day, keys.iter().copied());
        let day = Some("20800");
        assert!(at(None, &[]).unwrap().keys().is_empty());
        assert_eq!(at(day, &["0x0C1A"]).unwrap().keys(), ["0x0c1a", "0x0c1700005140"]);
        assert_eq!(at(day, &["0x0C1700005140", "0x0c1a"]).unwrap().keys(), ["0x0c1700005140", "0x0c1a"]);
        assert!(at(day, &["0x0101", "0x0102", "0x0103", "0x0104"]).is_none());
        assert!(at(day, &["0x010a", "0x010A"]).is_none());
        for bad in ["", "01", "4294967296", "+3", "-1"] {
            assert!(at(Some(bad), &[]).is_none());
        }
        for bad in ["", "0", "01", "-1", "+1", "18446744073709551616"] {
            assert!(EvidenceAt::parse(bad, &id, None, []).is_none());
        }
        for bad in [id.to_uppercase(), h32(&[0; 32]), format!(" {id}"), format!("{id}&key=0x0101")] {
            assert!(EvidenceAt::parse("1", &bad, None, []).is_none());
        }
    }
}
