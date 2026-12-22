//! The decision export (P61 1.28 "Decision export", rule version 18;
//! the draft rules): the settings a wave's
//! controller gives each decision with DECISION_EXPORT_SET, kept by
//! version, and what the export (DECISION_EXPORT, the outbox's kind 8)
//! reads of a decision and its result. DECISION_EXPORT is the only reader
//! of these records: no count, vote or other step of the opening rule
//! version reads them, and nothing is stamped into a Result
//! (:13149-13151).
//!
//! - **The records**: `DecisionExport[(d, v)]` holds version v's
//!   (exportLine, exportNoticeSec, exportWindowSec, fromOccurrence), from
//!   v = 1; `DecisionExportHead[d]` the last v. No head means no version.
//!   Versions are kept for good, since a result of an earlier occurrence is
//!   exported under the version it opened with. The all-zero version (a
//!   stop from occurrence 0, set while DRAFT) is not stored and reads as
//!   zero (4.1).
//! - **The settings of occurrence k** (`settings_for`, :13131-13143) are
//!   those of the highest v with `fromOccurrence <= k`. No such version,
//!   or a zero `exportLine`, means the result of occurrence k is not
//!   exported.
//!   `fromOccurrence` never falls as v rises, so a binary search finds that
//!   version: the head, then with `lo = 1` and `hi = head + 1`, while `lo <
//!   hi`, `mid = (lo + hi) / 2`, `lo = mid + 1` when version mid's
//!   `fromOccurrence` is at or below k, else `hi = mid`; the answer is `lo -
//!   1`, none at 1, and that version is read again. Each read counts, a
//!   version read absent too, since the search cannot tell beforehand: at
//!   most `chain_tx::decisions_export::search_reads(head)`, 34.
//! - **Which results are exported** (`exported`): a FINAL, DECIDED Result
//!   of origin NATIVE. A LEGACY result's `occurrence` is its place among
//!   its decision's imported results, not the series index a version's
//!   `fromOccurrence` counts in, so it reads no version.
//!   `settings_for_result` reads a result and makes that test before the
//!   search, as the reference's `export_of_result` does: the export calls
//!   it, so it cannot search for a result the rule excludes.
//! - **`winnersHash`** (1.16, the Result record): `keccak256(CE(list<
//!   WinnerRef> winners (<= 16)))`, `WinnerRef = (bytes32 entryId, uint8
//!   rank, int128 score)`, over the Result's winners in the record's order,
//!   best first. A reader computes it; nothing stores it.

use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::{keccak256, B32};

use super::{NATIVE, RESULT_DECIDED, STAGE_FINAL};
use crate::error::ExecError;
use crate::typed::{self, DecisionExport, DecisionExportHead, ResultRecord};

/// The export settings of one version (1.28), as the lookup finds them for
/// an occurrence: never one with a zero line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The version, from 1.
    pub version: u32,
    /// The Ethereum contract the results go to: never zero here.
    pub export_line: [u8; 20],
    pub notice_sec: u32,
    pub window_sec: u32,
    /// The first occurrence the version applies to.
    pub from_occurrence: u32,
}

/// What `settings_for` found, and the records it read to find it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// `None` when the occurrence is not exported: no version covers it, or
    /// the one that does has a zero line.
    pub settings: Option<Settings>,
    /// Every record read, the head first, each version read absent
    /// included.
    pub reads: u32,
}

/// `DecisionExportHead[d]`'s v, 0 when the decision has none. One read.
pub fn head<V: StateView + ?Sized>(view: &V, decision_id: &B32) -> Result<u32, ExecError> {
    Ok(typed::get::<DecisionExportHead, _>(view, &keys::decision_export_head(decision_id))?.v)
}

/// Version `v` of a decision's settings, all zero when absent. One read.
pub fn version<V: StateView + ?Sized>(view: &V, decision_id: &B32, v: u32) -> Result<DecisionExport, ExecError> {
    typed::get(view, &keys::decision_export(decision_id, v))
}

/// The export settings of occurrence `occurrence` of decision `decision_id`
/// (1.28): the highest version whose `fromOccurrence` is at or below it, by
/// the binary search over versions 1 to the head, or `None` for no export.
pub fn settings_for<V: StateView + ?Sized>(view: &V, decision_id: &B32, occurrence: u32) -> Result<Lookup, ExecError> {
    let head = head(view, decision_id)?;
    let mut reads = 1;
    if head == 0 {
        return Ok(Lookup { settings: None, reads });
    }
    // In u64: hi is head + 1, which passes u32 at head 2^32 - 1.
    let (mut lo, mut hi) = (1u64, u64::from(head) + 1);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let probe = version(view, decision_id, mid as u32)?;
        reads += 1;
        if probe.from_occurrence <= occurrence {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 1 {
        return Ok(Lookup { settings: None, reads });
    }
    let v = (lo - 1) as u32;
    let found = version(view, decision_id, v)?;
    reads += 1;
    // Proven, not only tested: the search starts over `head` versions and
    // each probe leaves at most half of them (`hi = mid` leaves floor(n /
    // 2), `lo = mid + 1` one fewer or the same), so it probes at most
    // bit_length(head) times, and with the head and the found version the
    // reads are at most `search_reads(head)` (chain-tx's `the_bound_by_head`
    // checks the step by step worst case against it).
    debug_assert!(reads <= chain_tx::decisions_export::search_reads(head));
    let settings = (found.export_line != [0; 20]).then_some(Settings {
        version: v,
        export_line: found.export_line,
        notice_sec: found.export_notice_sec,
        window_sec: found.export_window_sec,
        from_occurrence: found.from_occurrence,
    });
    Ok(Lookup { settings, reads })
}

/// Whether a result is one the export takes (1.28): FINAL, DECIDED and of
/// origin NATIVE. A LEGACY result reads no version; a SKIPPED one and a
/// count still SCORING have nothing to export.
pub fn exported(result: &ResultRecord) -> bool {
    result.stage == STAGE_FINAL && result.status == RESULT_DECIDED && result.origin == NATIVE
}

/// What the export reads of the result of decision `decision_id` at time
/// `d_ms` (1.28; the reference's `export_of_result`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultLookup {
    /// `Result[(d, D)]`, `None` when absent.
    pub result: Option<ResultRecord>,
    /// The settings its occurrence reads, and every record read: the
    /// Result first, then `settings_for`'s, for an exported result alone.
    /// `settings` is `None` when the result is absent or not exported
    /// (`exported`), and when no version or a zero line covers its
    /// occurrence.
    pub lookup: Lookup,
}

/// The Result at (`decision_id`, `d_ms`) and the export settings it is
/// exported under (1.28): the Result read first, one read; then, for a
/// FINAL, DECIDED, NATIVE result alone, `settings_for` its `occurrence`,
/// whose reads are added. A LEGACY result, a SKIPPED one, a count still
/// SCORING and an absent result read nothing more. The export reads a
/// result through this, so it cannot search for one the rule excludes; it
/// keeps its own refusal codes, which the returned `result` lets it choose.
pub fn settings_for_result<V: StateView + ?Sized>(
    view: &V,
    decision_id: &B32,
    d_ms: u64,
) -> Result<ResultLookup, ExecError> {
    let k = keys::result(decision_id, d_ms);
    let result: Option<ResultRecord> =
        chain_state::records::exists(view, &k)?.then(|| typed::get(view, &k)).transpose()?;
    let none = Lookup { settings: None, reads: 1 };
    let lookup = match &result {
        Some(r) if exported(r) => {
            let l = settings_for(view, decision_id, r.occurrence)?;
            Lookup { settings: l.settings, reads: l.reads + 1 }
        }
        _ => none,
    };
    Ok(ResultLookup { result, lookup })
}

/// A result's `winnersHash` (1.16): `keccak256` of the CE of its winners
/// as `list<WinnerRef>`, `(bytes32 entryId, uint8 rank, int128 score)`
/// each, in the record's order. CE writes a list as its uint32 length and
/// then each item, and a struct as its fields in order with no header: 4 +
/// 49 bytes a winner. No winners (SKIPPED, or a count of no entries) hash
/// the four zero bytes of the empty list. Meaningful for a FINAL result,
/// whose winners never change.
pub fn winners_hash(result: &ResultRecord) -> B32 {
    let mut ce = Vec::with_capacity(4 + 49 * result.winners.len());
    ce.extend_from_slice(&(result.winners.len() as u32).to_be_bytes());
    for w in &result.winners {
        ce.extend_from_slice(&w.entry_id);
        ce.push(w.rank);
        ce.extend_from_slice(&w.score.to_be_bytes());
    }
    keccak256(&ce)
}

#[cfg(test)]
mod tests {
    use chain_state::State;
    use chain_tx::decisions_export::{search_reads, SEARCH_READS_MAX};
    use chain_tx::hash::{hex, unhex32};

    use super::*;
    use crate::decisions::LEGACY;
    use crate::typed::Winner;

    const D: B32 = [0x0d; 32];

    fn put_version(s: &mut State, v: u32, line: u8, from: u32) {
        let r = DecisionExport {
            export_line: [line; 20],
            export_notice_sec: if line == 0 { 0 } else { 3_600 },
            export_window_sec: if line == 0 { 0 } else { 604_800 },
            from_occurrence: from,
        };
        typed::put(s, &keys::decision_export(&D, v), &r).unwrap();
        typed::put(s, &keys::decision_export_head(&D), &DecisionExportHead { v }).unwrap();
    }

    /// 1.28's definition: every version read, the highest with
    /// `fromOccurrence <= k`, `None` for no such version or a zero line.
    fn by_definition(s: &State, k: u32) -> Option<u32> {
        let head = head(s, &D).unwrap();
        let best = (1..=head).filter(|v| version(s, &D, *v).unwrap().from_occurrence <= k).max()?;
        (version(s, &D, best).unwrap().export_line != [0; 20]).then_some(best)
    }

    fn found(s: &State, k: u32) -> (Option<u32>, u32) {
        let l = settings_for(s, &D, k).unwrap();
        (l.settings.map(|x| x.version), l.reads)
    }

    #[test]
    fn no_head_reads_the_head_alone() {
        let s = State::new();
        assert_eq!(settings_for(&s, &D, 0).unwrap(), Lookup { settings: None, reads: 1 });
        assert_eq!(head(&s, &D).unwrap(), 0);
    }

    #[test]
    fn a_version_and_its_settings() {
        let mut s = State::new();
        put_version(&mut s, 1, 0x5a, 1);
        let want = Settings {
            version: 1,
            export_line: [0x5a; 20],
            notice_sec: 3_600,
            window_sec: 604_800,
            from_occurrence: 1,
        };
        // Occurrence 0 is before it: no export, after one probe.
        assert_eq!(settings_for(&s, &D, 0).unwrap(), Lookup { settings: None, reads: 2 });
        // From occurrence 1 on: the head, one probe, the version again.
        for k in [1, 2, u32::MAX] {
            assert_eq!(settings_for(&s, &D, k).unwrap(), Lookup { settings: Some(want), reads: 3 }, "k {k}");
        }
        // A stop from occurrence 4 is a zero line: no export from there.
        put_version(&mut s, 2, 0, 4);
        assert_eq!(found(&s, 3), (Some(1), 4));
        assert_eq!(found(&s, 4), (None, 3));
    }

    /// The all-zero version (a DRAFT's stop from occurrence 0) is not
    /// stored, and its search reads it absent, as zero, and counts the read.
    #[test]
    fn an_absent_version_reads_as_zero_and_counts() {
        let mut s = State::new();
        put_version(&mut s, 1, 0x11, 0);
        put_version(&mut s, 2, 0, 0);
        assert!(
            !chain_state::records::exists(&s, &keys::decision_export(&D, 2)).unwrap(),
            "an all-zero version is not stored"
        );
        put_version(&mut s, 3, 0x22, 0);
        assert_eq!(found(&s, 0), (Some(3), 1 + 2 + 1));
        // The head at 2^32 - 1 and no version stored past 3: every version
        // reads as zero, from occurrence 0, so the search runs to the head
        // and finds its zero line, in 34 reads.
        typed::put(&mut s, &keys::decision_export_head(&D), &DecisionExportHead { v: u32::MAX }).unwrap();
        assert_eq!(found(&s, 0), (None, SEARCH_READS_MAX));
        assert_eq!(search_reads(u32::MAX), SEARCH_READS_MAX);
    }

    /// A made-up series of 300 versions, each set at an occurrence moving
    /// on by 0 to 3 from the last, with stops among them: for every
    /// occurrence the search finds what the definition does, in no more
    /// reads than `search_reads` allows for the head.
    #[test]
    fn the_search_agrees_with_the_definition() {
        let mut s = State::new();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut from = 0;
        for v in 1..=300u32 {
            from += (next() % 4) as u32;
            let line = if next() % 5 == 0 { 0 } else { (v % 255 + 1) as u8 };
            put_version(&mut s, v, line, from);
            if v % 37 == 0 || v <= 3 {
                for k in 0..=from + 2 {
                    let (got, reads) = found(&s, k);
                    assert_eq!(got, by_definition(&s, k), "head {v}, occurrence {k}");
                    assert!(reads <= search_reads(v), "head {v}, occurrence {k}: {reads} reads");
                }
            }
        }
    }

    /// The vector `winnersHash` (vectors-decisions.json `exportSettings`,
    /// the same): three winners, one scored below 0,
    /// their CE bytes and hash, and the empty list's.
    #[test]
    fn winners_hash_of_three_and_of_none() {
        let w = |e: &str, rank: u8, score: i128| Winner {
            entry_id: unhex32(e).unwrap(),
            rank,
            score,
            last_increase_time: 7,
            last_increase_height: 8,
            last_increase_index: 9,
        };
        let r = ResultRecord {
            occurrence: 0,
            status: RESULT_DECIDED,
            winners: vec![
                w("0x14cff72ecbf77e5aa3fa34f91bee42bdab3e51d06512e86362401302616b7272", 1, 100),
                w("0x258b378596bc4d8c3b8a11b3fc55107e2eda8a020f1ae8d53bd9124a61289773", 2, 10),
                w("0x37973ad31339a0fb0bb2b5e039194bc105187ed8d91e495e8b2b3fcabf7ab9c7", 3, -50),
            ],
            stage: STAGE_FINAL,
            origin: NATIVE,
            ..ResultRecord::default()
        };
        // The vector's CE bytes: the count, then each winner's entryId,
        // rank and score.
        let ce = [
            "0x00000003",
            "14cff72ecbf77e5aa3fa34f91bee42bdab3e51d06512e86362401302616b7272",
            "01",
            "00000000000000000000000000000064",
            "258b378596bc4d8c3b8a11b3fc55107e2eda8a020f1ae8d53bd9124a61289773",
            "02",
            "0000000000000000000000000000000a",
            "37973ad31339a0fb0bb2b5e039194bc105187ed8d91e495e8b2b3fcabf7ab9c7",
            "03",
            "ffffffffffffffffffffffffffffffce",
        ]
        .concat();
        assert_eq!(hex(&keccak256(&chain_tx::hash::unhex(&ce).unwrap())), hex(&winners_hash(&r)));
        assert_eq!(hex(&winners_hash(&r)), "0xf6bcfeb0f062e9aeee217e46282a695073b293e96b1c373a07f6960ba23e5731");
        let none = ResultRecord { winners: vec![], ..r.clone() };
        assert_eq!(hex(&winners_hash(&none)), "0xe8e77626586f73b955364c7b4bbf0bb7f7685ebd40e852b164633a4acbd3244c");
        // The last increase is not part of the hash.
        let mut moved = r.clone();
        moved.winners[0].last_increase_time = 99;
        assert_eq!(winners_hash(&moved), winners_hash(&r));
    }

    /// `settings_for_result`: the Result read, then the search for an
    /// exported one alone, its reads one more than `settings_for`'s; a
    /// LEGACY, SKIPPED, SCORING or absent result reads only itself.
    #[test]
    fn a_result_reads_its_settings_only_when_exported() {
        let mut s = State::new();
        put_version(&mut s, 1, 0x5a, 1);
        let native = ResultRecord {
            occurrence: 1,
            status: RESULT_DECIDED,
            stage: STAGE_FINAL,
            origin: NATIVE,
            ..ResultRecord::default()
        };
        let cases = [
            (10, native.clone(), true),
            (20, ResultRecord { origin: LEGACY, ..native.clone() }, false),
            (30, ResultRecord { status: 1, ..native.clone() }, false),
            (40, ResultRecord { stage: 1, status: 0, ..native.clone() }, false),
        ];
        for (d_ms, r, takes) in &cases {
            typed::put(&mut s, &keys::result(&D, *d_ms), r).unwrap();
            let got = settings_for_result(&s, &D, *d_ms).unwrap();
            assert_eq!(got.result.as_ref(), Some(r), "D {d_ms}");
            let want = match takes {
                true => {
                    let l = settings_for(&s, &D, r.occurrence).unwrap();
                    Lookup { settings: l.settings, reads: l.reads + 1 }
                }
                false => Lookup { settings: None, reads: 1 },
            };
            assert_eq!(got.lookup, want, "D {d_ms}");
        }
        assert_eq!(settings_for_result(&s, &D, 10).unwrap().lookup.settings.map(|x| x.version), Some(1));
        // The same occurrence in a LEGACY result: covered by version 1 by
        // the definition, read by no search.
        assert!(settings_for(&s, &D, 1).unwrap().settings.is_some());
        let absent = settings_for_result(&s, &D, 99).unwrap();
        assert_eq!((absent.result, absent.lookup), (None, Lookup { settings: None, reads: 1 }));
    }

    #[test]
    fn only_a_final_decided_native_result_is_exported() {
        let r = ResultRecord { status: RESULT_DECIDED, stage: STAGE_FINAL, origin: NATIVE, ..ResultRecord::default() };
        assert!(exported(&r));
        assert!(!exported(&ResultRecord { origin: LEGACY, ..r.clone() }), "LEGACY");
        assert!(!exported(&ResultRecord { status: 1, ..r.clone() }), "SKIPPED");
        assert!(!exported(&ResultRecord { stage: 1, status: 0, ..r.clone() }), "SCORING");
    }
}
