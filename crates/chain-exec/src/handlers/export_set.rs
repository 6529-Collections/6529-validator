//! DECISION_EXPORT_SET (0x060B, P61 1.28 "Decision export", rule version
//! 18): a wave's controller writes the next version of a decision's export
//! settings, where its results go on Ethereum (`decisions::export`). Signed
//! by a bound wallet of p (step 5's wallet-only list), never at principal
//! zero. The handler's checks and effects are the draft rules, lines 13176-13202 at
//! the reference.
//!
//! | Check, in order | On failure |
//! | --- | --- |
//! | the Wave exists | 0x1002, field 1 |
//! | it is OPEN | 0x2501, field 1 |
//! | p is the wave's controller | 0x1004, field 1 |
//! | the Decision exists, its `waveId` field 1's | 0x1002, field 2 |
//! | `expectedExportVersion` is the head's v, 0 with no head | 0x1001, field 3 |
//! | DRAFT, or PUBLISHED with `nextOccurrence` below 2^32 - 1 | 0x2606, field 2 |
//! | the three settings differ from the head's version (the zero version with no head) | 0x100C |
//!
//! Only the controller sets them, as for WAVE_CLOSE and DECISION_ARCHIVE
//! of a decision that is not DRAFT: a manager that is not the controller
//! may not choose where a wave's results go. The version comes before the
//! status, as in DECISION_ARCHIVE. An ENDED or ARCHIVED decision opens no
//! occurrence.
//!
//! **Effects:** with v the head's plus 1, `DecisionExport[(d, v)] =
//! (exportLine, exportNoticeSec, exportWindowSec, fromOccurrence)` and
//! `DecisionExportHead[d] = v`. `fromOccurrence` is 0 while the decision is
//! DRAFT, whatever `nextOccurrence` an import left, since no occurrence is
//! open and DECISION_OPEN sets it to 0; once PUBLISHED it is
//! `nextOccurrence + 1`, so the occurrence open to votes, or due and
//! waiting for its count, keeps the settings it opened with. For an
//! APPROVE decision an occurrence is an approval. The all-zero version (a
//! stop from occurrence 0) is not stored (4.1); the head moves all the
//! same. Nothing else changes: the Decision, its config, the Wave and
//! every Result stay as they were. A set that can affect no result (a
//! leaderboard's, or once the series has no later time) is accepted.
//!
//! **Work** (5.4, :43199-43206): 52,500 RU, its whole price: the Wave, the
//! Decision, the head and the head's version, four reads. It tests no
//! membership. Its new state is the meter's: DecisionExport's 138 bytes,
//! and DecisionExportHead's 106 at a decision's first set.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::wave_ops::{wave, DecisionExportSet};

use super::Cx;
use crate::decisions::export;
use crate::decisions::status;
use crate::error::{ExecError, Fail};
use crate::typed::{self, Decision, DecisionExport, DecisionExportHead, Wave};

/// DECISION_EXPORT_SET's checks and effects. Returns the version written.
pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DecisionExportSet) -> Result<u32, Fail> {
    let wk = keys::wave(&o.wave_id);
    if !records::exists(&*s, &wk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let w: Wave = typed::get(&*s, &wk)?;
    if w.status != wave::OPEN {
        return Err(Fail::field(codes::WAVE_CLOSED, 1));
    }
    if w.controller != cx.header.principal {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    let dk = keys::decision(&o.decision_id);
    let d: Option<Decision> = records::exists(&*s, &dk)?.then(|| typed::get(&*s, &dk)).transpose()?;
    let Some(d) = d.filter(|d| d.wave_id == o.wave_id) else {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    };
    let head = export::head(&*s, &o.decision_id)?;
    if o.expected_export_version != head {
        return Err(Fail::field(codes::STALE_VERSION, 3));
    }
    let opens = d.status == status::DRAFT || (d.status == status::PUBLISHED && d.next_occurrence < u32::MAX);
    if !opens {
        return Err(Fail::field(codes::DECISION_NOT_OPEN, 2));
    }
    // The head's version, all zero with no head (the zero version).
    let cur = if head == 0 { DecisionExport::default() } else { export::version(&*s, &o.decision_id, head)? };
    let new = (o.export_line, o.export_notice_sec, o.export_window_sec);
    if new == (cur.export_line, cur.export_notice_sec, cur.export_window_sec) {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    let from_occurrence = match d.status {
        status::DRAFT => 0,
        // Below 2^32 - 1 by the check above.
        _ => d.next_occurrence + 1,
    };
    // Below 2^32 - 1 by step 6, so the next version fits.
    let v = head.checked_add(1).ok_or(ExecError::Invariant("an export version past 2^32 - 1"))?;
    let rec = DecisionExport {
        export_line: o.export_line,
        export_notice_sec: o.export_notice_sec,
        export_window_sec: o.export_window_sec,
        from_occurrence,
    };
    // An all-zero version is deleted, not stored (4.1): `typed::put`.
    typed::put(s, &keys::decision_export(&o.decision_id, v), &rec)?;
    typed::put(s, &keys::decision_export_head(&o.decision_id), &DecisionExportHead { v })?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use chain_state::State;
    use chain_tx::codes::Reject;
    use chain_tx::hash::B32;

    use super::super::testkit::{cx, wallet, wallet_header, P, PARAMS};
    use super::*;
    use crate::decisions::NATIVE;
    use chain_tx::wave_ops::DecisionConfig;

    const W: B32 = [0x33; 32];
    const D: B32 = [0xd1; 32];
    const LINE: [u8; 20] = [0x5a; 20];

    fn wave_of(controller: B32, st: u8) -> Wave {
        Wave { version: 1, controller, wave_type: 1, status: st, decisions: 1, ..Wave::default() }
    }

    fn decision(st: u8, next_occurrence: u32) -> Decision {
        Decision {
            wave_id: W,
            config_version: 1,
            status: st,
            origin: NATIVE,
            config: DecisionConfig { kind: 1, first_result: 1, gaps: vec![86_400_000], ..DecisionConfig::default() },
            next_occurrence,
            ..Decision::default()
        }
    }

    fn state(d: Decision) -> State {
        let mut s = State::new();
        typed::put(&mut s, &keys::wave(&W), &wave_of(P, wave::OPEN)).unwrap();
        typed::put(&mut s, &keys::decision(&D), &d).unwrap();
        s
    }

    fn body(expected: u32, line: [u8; 20]) -> DecisionExportSet {
        let (n, w) = if line == [0; 20] { (0, 0) } else { (3_600, 604_800) };
        DecisionExportSet {
            wave_id: W,
            decision_id: D,
            expected_export_version: expected,
            export_line: line,
            export_notice_sec: n,
            export_window_sec: w,
        }
    }

    /// Runs the handler as P's wallet and keeps its writes when it succeeds.
    fn run(s: &mut State, o: &DecisionExportSet) -> Result<u32, Fail> {
        let (h, signer) = (wallet_header(), wallet());
        let mut ov = chain_state::Overlay::new(&*s);
        let r = set(&mut ov, &cx(&h, &signer, &PARAMS), o);
        let diff = ov.into_diff();
        if r.is_ok() {
            s.apply(&diff).unwrap();
        }
        r
    }

    fn refused(code: u16, field: u32) -> Result<u32, Fail> {
        Err(Fail::Rule(Reject::field(code, field, 0)))
    }

    fn rec(s: &State, v: u32) -> DecisionExport {
        typed::get(s, &keys::decision_export(&D, v)).unwrap()
    }

    #[test]
    fn the_checks_in_their_order() {
        let mut s = state(decision(status::PUBLISHED, 0));
        let other = |f: &dyn Fn(&mut DecisionExportSet)| {
            let mut b = body(0, LINE);
            f(&mut b);
            b
        };
        assert_eq!(run(&mut s, &other(&|b| b.wave_id = [9; 32])), refused(codes::NOT_FOUND, 1));
        // The wave CLOSED; then a wave P does not control.
        typed::put(&mut s, &keys::wave(&W), &wave_of(P, wave::CLOSED)).unwrap();
        assert_eq!(run(&mut s, &body(0, LINE)), refused(codes::WAVE_CLOSED, 1));
        typed::put(&mut s, &keys::wave(&W), &wave_of([0xee; 32], wave::OPEN)).unwrap();
        assert_eq!(run(&mut s, &body(0, LINE)), refused(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
        typed::put(&mut s, &keys::wave(&W), &wave_of(P, wave::OPEN)).unwrap();
        assert_eq!(run(&mut s, &other(&|b| b.decision_id = [9; 32])), refused(codes::NOT_FOUND, 2));
        // A decision of another wave, which P also controls.
        typed::put(&mut s, &keys::wave(&[0x44; 32]), &wave_of(P, wave::OPEN)).unwrap();
        assert_eq!(run(&mut s, &other(&|b| b.wave_id = [0x44; 32])), refused(codes::NOT_FOUND, 2));
        // The version before the status: an ARCHIVED decision with a stale
        // version fails 0x1001, with the right one 0x2606.
        for st in [status::ARCHIVED, status::ENDED] {
            typed::put(&mut s, &keys::decision(&D), &decision(st, 1)).unwrap();
            assert_eq!(run(&mut s, &body(1, LINE)), refused(codes::STALE_VERSION, 3), "status {st}");
            assert_eq!(run(&mut s, &body(0, LINE)), refused(codes::DECISION_NOT_OPEN, 2), "status {st}");
        }
        // PUBLISHED with no occurrence after the open one: 0x2606.
        typed::put(&mut s, &keys::decision(&D), &decision(status::PUBLISHED, u32::MAX)).unwrap();
        assert_eq!(run(&mut s, &body(0, LINE)), refused(codes::DECISION_NOT_OPEN, 2));
        // No head and a zero line: the zero version, no change.
        typed::put(&mut s, &keys::decision(&D), &decision(status::PUBLISHED, u32::MAX - 1)).unwrap();
        assert_eq!(run(&mut s, &body(0, [0; 20])), refused(codes::NO_CHANGE, 0));
        assert_eq!(run(&mut s, &body(0, LINE)), Ok(1));
        assert_eq!(rec(&s, 1).from_occurrence, u32::MAX, "nextOccurrence 2^32 - 2, plus 1");
        assert_eq!(run(&mut s, &body(0, LINE)), refused(codes::STALE_VERSION, 3));
        assert_eq!(run(&mut s, &body(1, LINE)), refused(codes::NO_CHANGE, 0));
        // Any one of the three settings changed is a change.
        let mut b = body(1, LINE);
        b.export_notice_sec = 0;
        assert_eq!(run(&mut s, &b), Ok(2));
        let mut b = body(2, LINE);
        b.export_notice_sec = 0;
        b.export_window_sec = 86_400;
        assert_eq!(run(&mut s, &b), Ok(3));
    }

    /// A set that can affect no result is accepted all the same (1.28): on a
    /// leaderboard, which has no results, and on a decision whose series
    /// has no later time, so that it ends at its open occurrence.
    #[test]
    fn a_set_that_affects_no_result_is_accepted() {
        let leaderboard = DecisionConfig { kind: 1, first_result: 0, gaps: vec![], ..DecisionConfig::default() };
        let last =
            DecisionConfig { kind: 1, first_result: 1, gaps: vec![], rolling: false, ..DecisionConfig::default() };
        for (name, cfg) in [("a leaderboard", leaderboard), ("no later time", last)] {
            let mut s = state(Decision { config: cfg, ..decision(status::PUBLISHED, 0) });
            assert_eq!(run(&mut s, &body(0, LINE)), Ok(1), "{name}");
            assert_eq!(rec(&s, 1).from_occurrence, 1, "{name}");
        }
    }

    /// A DRAFT binds from occurrence 0 whatever `nextOccurrence` an import
    /// left; a stop from 0 stores nothing and the head still moves; once
    /// PUBLISHED a set binds from the occurrence after the open one.
    #[test]
    fn a_draft_binds_from_0_and_a_published_decision_from_the_next() {
        let mut s = state(decision(status::DRAFT, 5));
        assert_eq!(run(&mut s, &body(0, LINE)), Ok(1));
        assert_eq!(rec(&s, 1).from_occurrence, 0);
        assert_eq!(run(&mut s, &body(1, [0; 20])), Ok(2));
        assert!(!records::exists(&s, &keys::decision_export(&D, 2)).unwrap(), "the all-zero version");
        assert_eq!(export::head(&s, &D).unwrap(), 2);
        assert_eq!(run(&mut s, &body(2, [0x11; 20])), Ok(3));
        let mut d = decision(status::PUBLISHED, 0);
        d.next_result_time = 1;
        typed::put(&mut s, &keys::decision(&D), &d).unwrap();
        assert_eq!(run(&mut s, &body(3, LINE)), Ok(4));
        assert_eq!(rec(&s, 4).from_occurrence, 1);
        let at = |k| export::settings_for(&s, &D, k).unwrap().settings.map(|x| x.version);
        assert_eq!((at(0), at(1), at(2)), (Some(3), Some(4), Some(4)));
        // Nothing else moved: the Decision and the Wave as they were.
        assert_eq!(typed::get::<Decision, _>(&s, &keys::decision(&D)).unwrap(), d);
        assert_eq!(typed::get::<Wave, _>(&s, &keys::wave(&W)).unwrap(), wave_of(P, wave::OPEN));
    }
}
