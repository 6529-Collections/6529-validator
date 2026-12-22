//! The hook for L2 and L3 (P53 §12 item 4).
//!
//! L2's substitution runs and L3's order enumeration over the live indexed
//! rows need the live indexed transfers and the legacy emulation, so they
//! run in analysis tooling, which publishes signed classification notes.
//! A note for cycle `N` carries live values of `N` (the live final and the
//! live record's digest), so it is live data under the blind rule: a node
//! imports notes only with a [`BlindToken`] for `N` ([`NoteSet::import`]),
//! as it opens the uploads. A note counts only if the caller's
//! [`NoteVerifier`] accepts its signature, it is for the token's cycle, its class
//! follows from its causes (P38 §3.3.1, [`check_class`]), and it names
//! exactly the record and the values the node sees: the two final values
//! and the digests ([`crate::record::record_digest`]) of both records,
//! which cover every compared field, per token included. The signature
//! format belongs to the protocol layer, so verification is the caller's.
//!
//! The engine consults notes after L1 (P38's ladder runs L1 before L2 and
//! L3): a note cannot override L1's class C or D.

use crate::blind::{BlindError, BlindToken};
use crate::class::{class_of_causes, Cause, Class};
use crate::record::{record_digest, CmpRecord, Level};
use commit::B32;
use std::collections::BTreeMap;

/// Which analysis step a note reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoteStep {
    /// L2: the switch set (P38 §3.3.2 registry keys, such as `LIVE_CLUSTERS`)
    /// that reproduced the live value.
    L2Substitution { switches: Vec<String> },
    /// L3: the legacy comparator over the same-block rows reproduced it;
    /// `bounded` when the orders were sampled, not enumerated.
    L3Order { bounded: bool },
}

/// A classification of one differing record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassificationNote {
    pub cycle_day: u32,
    pub level: Level,
    /// The identity key or the lowercase wallet address.
    pub key: String,
    /// The final TDH on each side the note explains (`None`: no record).
    pub ours_final: Option<u64>,
    pub live_final: Option<u64>,
    /// [`record_digest`] of each side's record: every compared field, per
    /// token included (`None`: no record).
    pub ours_digest: Option<B32>,
    pub live_digest: Option<B32>,
    pub step: NoteStep,
    pub class: Class,
    pub causes: Vec<Cause>,
}

/// A note as received, with its signer and signature in the protocol's
/// encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedNote {
    pub note: ClassificationNote,
    pub signer: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Checks a note's signature and whether its signer is trusted.
pub trait NoteVerifier {
    fn verify(&self, note: &SignedNote) -> Result<(), String>;
}

/// The accepted notes of one cycle.
#[derive(Clone, Debug, Default)]
pub struct NoteSet {
    cycle_day: u32,
    notes: BTreeMap<(Level, String), Vec<ClassificationNote>>,
    /// Notes refused at import, with the reason.
    pub rejected: Vec<String>,
}

impl NoteSet {
    /// No notes.
    pub fn empty(cycle_day: u32) -> NoteSet {
        NoteSet { cycle_day, ..Default::default() }
    }

    /// Import `notes` for the token's cycle: the gate must hold for that
    /// cycle, since notes carry its live values. A note for another cycle,
    /// with a signature the verifier refuses or a class its causes do not
    /// give is kept out and listed in [`NoteSet::rejected`] by level and
    /// key only.
    pub fn import(
        token: &BlindToken<'_>,
        notes: &[SignedNote],
        verifier: &dyn NoteVerifier,
    ) -> Result<NoteSet, BlindError> {
        token.check(token.cycle_day())?;
        let cycle_day = token.cycle_day();
        let mut set = NoteSet::empty(cycle_day);
        for s in notes {
            let n = &s.note;
            let label = format!("{:?} {}", n.level, n.key);
            if let Err(e) = verifier.verify(s) {
                set.rejected.push(format!("{}: signature: {}", label, e));
                continue;
            }
            if n.cycle_day != cycle_day {
                set.rejected.push(format!("{}: note for cycle {}", label, n.cycle_day));
                continue;
            }
            if let Err(e) = check_class(n.class, &n.causes) {
                set.rejected.push(format!("{}: {}", label, e));
                continue;
            }
            set.notes.entry((n.level, n.key.clone())).or_default().push(n.clone());
        }
        Ok(set)
    }

    pub fn cycle_day(&self) -> u32 {
        self.cycle_day
    }

    pub fn len(&self) -> usize {
        self.notes.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The note for this record and these values, if one was imported: the
    /// finals and the digests of both records must match.
    pub fn find(
        &self,
        level: Level,
        key: &str,
        ours: Option<&CmpRecord>,
        live: Option<&CmpRecord>,
    ) -> Option<&ClassificationNote> {
        let (of, lf) = (ours.map(|r| r.boosted_tdh), live.map(|r| r.boosted_tdh));
        let (od, ld) = (ours.map(|r| record_digest(level, r)), live.map(|r| record_digest(level, r)));
        self.notes
            .get(&(level, key.to_string()))?
            .iter()
            .find(|n| n.ours_final == of && n.live_final == lf && n.ours_digest == od && n.live_digest == ld)
    }
}

/// P38 §3.3.1: A if any cause is a deviation; B if every cause is a legacy
/// defect; C, a defect in our software, needs causes and none of them may
/// be a deviation (a deviation explains a difference, it is not a defect).
/// A note never asserts D.
pub fn check_class(class: Class, causes: &[Cause]) -> Result<(), String> {
    let any_dev = causes.iter().any(Cause::is_deviation);
    match class {
        Class::A | Class::B if class_of_causes(causes) == Some(class) => Ok(()),
        Class::A => Err("class A needs a DEV or SD cause".into()),
        Class::B => Err("class B needs legacy-defect causes only".into()),
        Class::C if causes.is_empty() => Err("class C needs its causes".into()),
        Class::C if any_dev => Err("class C cannot have a DEV or SD cause".into()),
        Class::C => Ok(()),
        Class::D => Err("a note does not assert class D".into()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::blind::BlindToken;

    /// Accepts notes signed with the bytes `ok`.
    pub struct ByteVerifier;

    impl NoteVerifier for ByteVerifier {
        fn verify(&self, note: &SignedNote) -> Result<(), String> {
            if note.signature == b"ok" {
                Ok(())
            } else {
                Err("bad signature".into())
            }
        }
    }

    pub fn note(key: &str, ours: Option<u64>, live: Option<u64>, class: Class, causes: Vec<Cause>) -> SignedNote {
        SignedNote {
            note: ClassificationNote {
                cycle_day: 10,
                level: Level::Identity,
                key: key.into(),
                ours_final: ours,
                live_final: live,
                ours_digest: ours.map(|f| record_digest(Level::Identity, &rec(f))),
                live_digest: live.map(|f| record_digest(Level::Identity, &rec(f))),
                step: NoteStep::L2Substitution { switches: vec!["LIVE_CLUSTERS".into()] },
                class,
                causes,
            },
            signer: vec![1],
            signature: b"ok".to_vec(),
        }
    }

    #[test]
    fn import_rules() {
        let mut bad_sig = note("k", Some(1), Some(2), Class::A, vec![Cause::dev(9)]);
        bad_sig.signature = b"no".to_vec();
        let mut other_cycle = note("k", Some(1), Some(2), Class::A, vec![Cause::dev(9)]);
        other_cycle.note.cycle_day = 11;
        let notes = vec![
            note("k", Some(1), Some(2), Class::A, vec![Cause::dev(9)]),
            note("b", Some(1), Some(2), Class::B, vec![Cause::bug(8)]),
            bad_sig,
            other_cycle,
            note("x", Some(1), Some(2), Class::A, vec![Cause::bug(8)]),
            note("y", Some(1), Some(2), Class::B, vec![Cause::dev(1), Cause::bug(1)]),
            note("z", Some(1), Some(2), Class::D, vec![]),
        ];
        let v = crate::blind::tests::closed_view(10);
        let set = NoteSet::import(&BlindToken::issue(&v, 10).unwrap(), &notes, &ByteVerifier).unwrap();
        assert_eq!(set.len(), 2);
        assert_eq!(set.rejected.len(), 5);
        let (r1, r2, r3) = (rec(1), rec(2), rec(3));
        assert!(set.find(Level::Identity, "k", Some(&r1), Some(&r2)).is_some());
        // Bound to the values: a stale note does not apply.
        assert!(set.find(Level::Identity, "k", Some(&r1), Some(&r3)).is_none());
        assert!(set.find(Level::Wallet, "k", Some(&r1), Some(&r2)).is_none());
        // Review finding: notes were bound to the finals only. The same
        // finals with another per-token value no longer match.
        let mut r2b = rec(2);
        r2b.tokens.values_mut().next().unwrap().raw += 1;
        assert_eq!(r2b.boosted_tdh, r2.boosted_tdh);
        assert!(set.find(Level::Identity, "k", Some(&r1), Some(&r2b)).is_none());
        // Verifier mutant `X notes ignore our digest`: the same holds for
        // our side. Our final unchanged, one of our token values another:
        // the note was made for other values of ours.
        let mut r1b = rec(1);
        r1b.tokens.values_mut().next().unwrap().balance += 1;
        assert_eq!(r1b.boosted_tdh, r1.boosted_tdh);
        assert!(set.find(Level::Identity, "k", Some(&r1b), Some(&r2)).is_none());
        // A record on one side only: the note must name that too.
        assert!(set.find(Level::Identity, "k", None, Some(&r2)).is_none());
    }

    /// Verifier probe `n2`: notes carry live values of their cycle and were
    /// imported with no token, so a node could read cycle `N`'s live finals
    /// before its own vote for `N`. Importing needs the token of `N` now.
    #[test]
    fn importing_notes_needs_the_cycles_token() {
        let n = note("k", Some(1), Some(1_115), Class::A, vec![Cause::dev(9)]);
        // Cycle 10 still open for a key: no token, so no import.
        let open = crate::blind::tests::closed_view(9);
        assert!(matches!(BlindToken::issue(&open, 10), Err(BlindError::StillOpen { .. })));
        // The previous cycle's token imports nothing of cycle 10's notes,
        // and its rejection list names no value.
        let t9 = BlindToken::issue(&open, 9).unwrap();
        let set = NoteSet::import(&t9, std::slice::from_ref(&n), &ByteVerifier).unwrap();
        assert!(set.is_empty() && set.cycle_day() == 9);
        assert!(!set.rejected[0].contains("1115"), "{}", set.rejected[0]);
        // A token whose gate no longer holds imports nothing at all.
        let v = crate::blind::tests::closed_view(10);
        let t10 = BlindToken::issue(&v, 10).unwrap();
        v.keys.borrow_mut().push([5; 32]);
        assert_eq!(
            NoteSet::import(&t10, std::slice::from_ref(&n), &ByteVerifier).unwrap_err(),
            BlindError::KeySetChanged { cycle_day: 10 }
        );
        v.keys.borrow_mut().pop();
        assert_eq!(NoteSet::import(&t10, &[n], &ByteVerifier).unwrap().len(), 1);
    }

    /// A record with final `f` and one token.
    fn rec(f: u64) -> CmpRecord {
        let mut tokens = BTreeMap::new();
        tokens.insert(
            (tdh_core::types::Collection::Memes, tdh_core::bignum::U256::from_u128(1)),
            crate::record::CmpToken {
                balance: 1,
                raw: 10,
                base: f,
                rate: crate::number::Decimal { units: 1, scale: 0 },
            },
        );
        CmpRecord {
            boost: crate::number::Decimal { units: 1, scale: 0 },
            boosted_tdh: f,
            tdh: f,
            boosted: [f, 0, 0],
            wallets: vec![tdh_core::types::Address([1; 20])],
            tokens,
        }
    }

    /// Review probe `note_class_c_accepts_any_causes`: class C with no
    /// cause, or with a DEV cause, was accepted.
    #[test]
    fn class_c_needs_non_deviation_causes() {
        assert!(check_class(Class::C, &[]).is_err());
        assert!(check_class(Class::C, &[Cause::dev(2)]).is_err());
        assert!(check_class(Class::C, &[Cause::bug(13), Cause::dev(5)]).is_err());
        assert!(check_class(Class::C, &[crate::class::SHADOW_L1_ARITHMETIC]).is_ok());
        assert!(check_class(Class::C, &[Cause::bug(13)]).is_ok());
        // A and B follow from the causes.
        assert!(check_class(Class::A, &[Cause::bug(2), Cause::dev(2)]).is_ok());
        assert!(check_class(Class::B, &[Cause::bug(1)]).is_ok());
        assert!(check_class(Class::B, &[Cause::bug(1), Cause::dev(2)]).is_err());
        assert!(check_class(Class::B, &[]).is_err());
        assert!(check_class(Class::D, &[]).is_err());
    }
}
