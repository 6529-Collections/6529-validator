//! Rule version 7's waves (P61 1.15): the membership tests every row-7
//! operation reads (`membership`), and the waves import's gate (0x2507).
//! The handlers are `handlers::groups`, `handlers::waves`,
//! `handlers::decisions` and `handlers::polls`.

pub mod membership;

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::codes::{self, Reject};
use chain_tx::ops::{Op, TARGET_WAVE};
use chain_tx::rules::Rules;

use crate::error::{ExecError, Fail};
use crate::typed::{self, WavesImport};

pub use membership::{admits_everyone, Manage, Reader};

/// Whether 1.15's gate applies to `op` under `rules`: a rule set with waves,
/// and a row-7 operation, a RATING_SET of a wave, rule version 17's
/// SUBMISSION_EDIT, whose step 9 is 1.16's operations' (submission edits),
/// or the decision export's DECISION_EXPORT_SET, whose step 9 is 1.16's
/// operations' too (P61 1.28, the draft rules in
/// draft A), or one of curation's four (P61 "Curation": step 9 "as for
/// 1.15's operations"); and under a rule set with private groups (P61
/// "Private groups") each of its operations, whose wallet forms share
/// 1.15's "What every operation here shares". The key-epoch envelope reads
/// the gate in its own order (`private_groups::run_epoch`), after its
/// group's and wave's checks.
pub fn gated(rules: &Rules, op: &Op) -> bool {
    if !rules.waves() {
        return false;
    }
    match op {
        Op::RatingSet(o) => o.target_kind == TARGET_WAVE,
        _ => {
            chain_tx::waves::ops()
                .chain(chain_tx::submission_edit::OPS)
                .chain(chain_tx::decisions_export::OPS)
                .chain(chain_tx::curation::OPS)
                .any(|c| c == op.code())
                || (rules.private_groups() && chain_tx::private_groups::OPS.contains(&op.code()))
        }
    }
}

/// Whether the waves import has completed: `WavesImport` present with
/// `next == count` (1.15).
pub fn import_completed<V: StateView + ?Sized>(view: &V) -> Result<bool, ExecError> {
    let k = keys::waves_import();
    Ok(records::exists(view, &k)? && typed::get::<WavesImport, _>(view, &k)?.completed())
}

/// Whether the waves import is under way: WavesImport present with `next`
/// below `count`. The rating scan starts no scan meanwhile (1.15).
pub fn import_running<V: StateView + ?Sized>(view: &V) -> Result<bool, ExecError> {
    let k = keys::waves_import();
    Ok(records::exists(view, &k)? && !typed::get::<WavesImport, _>(view, &k)?.completed())
}

/// Step 9's 0x2507 WAVES_IMPORT_RUNNING, right after 0x210D (1.15): a gated
/// operation before the waves import has completed, detail 0, inadmissible
/// and free. One read of WavesImport, made only for a gated operation.
pub fn gate<V: StateView + ?Sized>(view: &V, rules: &Rules, op: &Op) -> Result<(), Fail> {
    // A rule set without wavesImportFileHash (rule versions 1 to 6) gates
    // nothing and reads nothing, as `import::gate_when` without
    // importFileHash: admission there is as it was before row 7.
    if !gated(rules, op) {
        return Ok(());
    }
    if import_completed(view)? {
        return Ok(());
    }
    Err(Fail::Rule(Reject::new(codes::WAVES_IMPORT_RUNNING)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> serde_json::Value {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-waves.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// The reference's `wavesGate` (vectors-waves.json): each operation at
    /// each stage of the waves import (no file, running, completed), under
    /// a rule set with waves and without.
    #[test]
    fn the_reference_gate() {
        let v = vectors();
        let r = chain_tx::schema::registry();
        let (waves, without) = (Rules::row7_preview([1; 32]), Rules::row6_preview([1; 32]));
        let cases = v["wavesGate"].as_array().unwrap();
        assert_eq!(cases.len(), 18);
        for c in cases {
            let code = c["op"].as_u64().unwrap() as u16;
            let body = format!("{}Body", r.primary_type(code, 1).unwrap());
            let zero = r.zero(&chain_tx::schema::Ty::Struct(r.struct_names().find(|n| *n == body).unwrap()));
            let mut op = Op::from_value(code, &zero).unwrap();
            if let (Op::RatingSet(o), Some(k)) = (&mut op, c["targetKind"].as_u64()) {
                o.target_kind = k as u8;
            }
            let mut s = State::new();
            let wi = WavesImport { file_hash: [2; 32], count: 2, next: 0, start_ms: 1, done_height: 0 };
            match c["stage"].as_str().unwrap() {
                "noFile" => {}
                "running" => typed::put(&mut s, &keys::waves_import(), &WavesImport { next: 1, ..wi }).unwrap(),
                "completed" => typed::put(&mut s, &keys::waves_import(), &WavesImport { next: 2, ..wi }).unwrap(),
                other => panic!("stage {other}"),
            }
            let want = |x: &serde_json::Value| match x[0].as_u64().unwrap() {
                0 => Ok(()),
                code => Err(Fail::Rule(Reject { code: code as u16, detail: x[1].as_u64().unwrap() as u32 })),
            };
            let what = format!("0x{code:04X} {}", c["stage"]);
            assert_eq!(gated(&waves, &op), c["gated"].as_bool().unwrap(), "{what}");
            assert_eq!(gate(&s, &waves, &op), want(&c["result"]), "{what}");
            assert_eq!(gate(&s, &without, &op), want(&c["withoutWaves"]), "{what} without waves");
        }
    }

    /// The reference's `levelClause`: LEVEL at each side of its steps.
    #[test]
    fn the_reference_levels() {
        for pair in vectors()["levelClause"].as_array().unwrap() {
            let (raw, level) = (pair[0].as_i64().unwrap(), pair[1].as_u64().unwrap());
            assert_eq!(u64::from(crate::levels::level_of(i128::from(raw))), level, "{raw}");
        }
    }
    use chain_state::State;
    use chain_tx::ops::{RatingSet, TARGET_PRINCIPAL};
    use chain_tx::wave_ops as wo;

    /// A wallet or epoch operation uses the waves gate only once private groups
    /// open. The body's values do not affect this gate.
    #[test]
    fn private_groups_wait_for_the_waves_import() {
        use chain_tx::private_groups::{self, OPS};
        let registry = chain_tx::schema::registry();
        let waves = Rules::row7_preview([1; 32]);
        let groups = private_groups::opened(waves.clone());
        let mut running = State::new();
        let progress = WavesImport { file_hash: [2; 32], count: 2, next: 1, start_ms: 1, done_height: 0 };
        typed::put(&mut running, &keys::waves_import(), &progress).unwrap();
        let mut done = State::new();
        let complete = WavesImport { next: 2, done_height: 9, ..progress };
        typed::put(&mut done, &keys::waves_import(), &complete).unwrap();

        assert_eq!(OPS.len(), 6);
        for code in OPS {
            let body = format!("{}Body", registry.primary_type(code, 1).unwrap());
            let name = registry.struct_names().find(|n| *n == body).unwrap();
            let op = Op::from_value(code, &registry.zero(&chain_tx::schema::Ty::Struct(name))).unwrap();
            assert!(!gated(&waves, &op), "{body} before private groups");
            assert_eq!(gate(&running, &waves, &op), Ok(()), "{body} before private groups");
            assert!(gated(&groups, &op), "{body} with private groups");
            let wait = Err(Fail::Rule(Reject { code: codes::WAVES_IMPORT_RUNNING, detail: 0 }));
            assert_eq!(gate(&State::new(), &groups, &op), wait, "{body} with no import");
            assert_eq!(gate(&running, &groups, &op), wait, "{body} during import");
            assert_eq!(gate(&done, &groups, &op), Ok(()), "{body} after import");
        }
    }

    #[test]
    fn the_gate_holds_row_7_until_the_import_completes() {
        let rules = Rules::row7_preview([1; 32]);
        let close = Op::WaveClose(wo::WaveClose::default());
        let vote = Op::VoteSet(wo::VoteSet::default());
        let wave_rating = Op::RatingSet(RatingSet {
            matter: 1,
            target_kind: TARGET_WAVE,
            target: [1; 32],
            category: [0; 32],
            category_name: String::new(),
            value: 1,
            prior_version: 0,
        });
        let person_rating = Op::RatingSet(RatingSet {
            target_kind: TARGET_PRINCIPAL,
            ..match &wave_rating {
                Op::RatingSet(o) => o.clone(),
                _ => unreachable!(),
            }
        });
        let running = Err(Fail::Rule(Reject::new(codes::WAVES_IMPORT_RUNNING)));
        let mut s = State::new();
        for op in [&close, &vote, &wave_rating] {
            assert_eq!(gate(&s, &rules, op), running, "no WavesImport: 0x{:04X}", op.code());
        }
        assert_eq!(gate(&s, &rules, &person_rating), Ok(()), "a PRINCIPAL target is rule version 6's");
        let k = keys::waves_import();
        typed::put(&mut s, &k, &WavesImport { file_hash: [2; 32], count: 3, next: 2, start_ms: 1, done_height: 0 })
            .unwrap();
        assert_eq!(gate(&s, &rules, &close), running, "a unit left");
        typed::put(&mut s, &k, &WavesImport { file_hash: [2; 32], count: 3, next: 3, start_ms: 1, done_height: 9 })
            .unwrap();
        for op in [&close, &vote, &wave_rating, &person_rating] {
            assert_eq!(gate(&s, &rules, op), Ok(()), "completed: 0x{:04X}", op.code());
        }
        // Rule version 6 and rule set L have no waves: no gate.
        let empty = State::new();
        for r in [Rules::row6_preview([1; 32]), Rules::with_later_ops([1; 32])] {
            assert_eq!(gate(&empty, &r, &close), Ok(()));
        }
    }
}
