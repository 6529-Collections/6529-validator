//! Classes, causes, ladder steps and alerts (P38 §2.7, §3.3, §3.4).

use commit::B32;
use std::fmt;

/// P32 §2.3's classes as P38 §3.3.1 assigns them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Explained by a deliberate TDH v1.4 deviation (DEV-n) or chain rule
    /// (SD-n).
    A,
    /// Explained by known legacy defects only (BUG-n, MS, CN, RP).
    B,
    /// A defect in our software.
    C,
    /// Unexplained: the default, and AL1.
    D,
}

impl Class {
    /// `ShadowDiff`'s class byte: 1 A, 2 B, 3 C, 4 D (0 is "none").
    pub fn code(&self) -> u8 {
        match self {
            Class::A => 1,
            Class::B => 2,
            Class::C => 3,
            Class::D => 4,
        }
    }

    pub fn index(&self) -> usize {
        self.code() as usize - 1
    }
}

/// A cause code family (P38 §2.7: `family * 256 + n`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    Dev = 1,
    Bug = 2,
    Ms = 3,
    Cn = 4,
    Rp = 5,
    Sd = 6,
    /// Shadow-internal: findings of this software about itself.
    Shadow = 7,
}

impl Family {
    fn label(&self) -> &'static str {
        match self {
            Family::Dev => "DEV",
            Family::Bug => "BUG",
            Family::Ms => "MS",
            Family::Cn => "CN",
            Family::Rp => "RP",
            Family::Sd => "SD",
            Family::Shadow => "SHADOW",
        }
    }
}

/// One cause: DEV-2, BUG-15, ...
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cause {
    pub family: Family,
    pub n: u8,
}

impl Cause {
    pub const fn dev(n: u8) -> Cause {
        Cause { family: Family::Dev, n }
    }

    pub const fn bug(n: u8) -> Cause {
        Cause { family: Family::Bug, n }
    }

    pub const fn shadow(n: u8) -> Cause {
        Cause { family: Family::Shadow, n }
    }

    /// `family * 256 + n`.
    pub fn code(&self) -> u16 {
        (self.family as u16) * 256 + self.n as u16
    }

    /// A deliberate deviation (DEV) or chain rule (SD): makes a class A.
    pub fn is_deviation(&self) -> bool {
        matches!(self.family, Family::Dev | Family::Sd)
    }

    /// A known legacy defect: alone, makes a class B.
    pub fn is_legacy_defect(&self) -> bool {
        matches!(self.family, Family::Bug | Family::Ms | Family::Cn | Family::Rp)
    }
}

/// P38 §3.3.1: the class an explaining cause set gives. A if any cause is a
/// deviation (DEV, SD); B if every cause is a known legacy defect; `None`
/// for an empty set or one with other causes (an explanation made of
/// legacy defects and shadow findings is not A or B).
pub fn class_of_causes(causes: &[Cause]) -> Option<Class> {
    if causes.iter().any(Cause::is_deviation) {
        Some(Class::A)
    } else if !causes.is_empty() && causes.iter().all(Cause::is_legacy_defect) {
        Some(Class::B)
    } else {
        None
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.family.label(), self.n)
    }
}

/// SHADOW-1: L1 found that the TDH v1.4 arithmetic (P26 §8) does not
/// reproduce a live record from its own per-token inputs. TDH v1.4 keeps the
/// live arithmetic (T8: DEV-14, DEV-15), so this is class C.
pub const SHADOW_L1_ARITHMETIC: Cause = Cause::shadow(1);

/// `causesHash = keccak256(CE list<uint16>)` of the codes, ascending and
/// distinct (P38 §2.7; CE `list<T>` is `uint32 count || T...`, P28 §2.6).
pub fn causes_hash(causes: &[Cause]) -> B32 {
    let mut codes: Vec<u16> = causes.iter().map(Cause::code).collect();
    codes.sort_unstable();
    codes.dedup();
    let mut buf = Vec::with_capacity(4 + 2 * codes.len());
    buf.extend_from_slice(&(codes.len() as u32).to_be_bytes());
    for c in codes {
        buf.extend_from_slice(&c.to_be_bytes());
    }
    commit::keccak256(&buf)
}

/// The cause groups of P38 §3.3.2 that nodes classify or hint at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    /// Order and merging: two or more movements of a token in one block,
    /// and the legacy order reproduces the live value.
    T1,
    /// Cutoff: the upload's block differs from `B_N`.
    T2,
    /// Seasons: live season sets differ from the registry.
    T5,
    /// Consolidation timing: the later API equals our value and not the
    /// upload's.
    T6,
    /// The BUG-15 upload fields (never compared, so never a difference).
    T7,
    /// Behaviour TDH v1.4 keeps as live: a difference is our defect.
    T8,
}

/// The ladder step that classified a difference (P38 §3.3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// L0: equal at the live cutoff block.
    L0Cutoff,
    /// L1: recomputing the live record from its own inputs fails.
    L1Arithmetic,
    /// L2 or L3, from an imported signed classification note.
    Note(crate::notes::NoteStep),
    /// L3 on the node, group T1: the legacy order emulation reproduced the
    /// live record (`crate::legacy`), with the switch keys that did and
    /// whether any group was sampled (BOUNDED).
    T1Order { switches: Vec<String>, bounded: bool },
    /// L4: equal to the later API capture, which differs from the upload.
    L4Timing,
    /// L5: nothing explained it.
    Unexplained,
}

/// How strong the explanation is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    /// The live value was reproduced (L0, T1, L4) or the live record's own
    /// arithmetic was checked (L1).
    Reproduced,
    /// An imported signed note.
    Note,
    /// A wallet record explained through its identity (L4: the API capture
    /// is per identity).
    Inherited,
    /// Unexplained.
    None,
}

/// A cause group a difference shows the signature of, without a
/// reproduction: it suggests where to look and decides nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hint {
    pub group: Group,
    pub detail: String,
}

/// A difference's class, with what decided it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classification {
    pub class: Class,
    pub step: Step,
    pub group: Option<Group>,
    pub causes: Vec<Cause>,
    pub basis: Basis,
    /// Signatures seen on a class C or D difference (P38 §3.3.2): hints, not
    /// causes.
    pub hints: Vec<Hint>,
}

impl Classification {
    pub fn unexplained() -> Self {
        Classification {
            class: Class::D,
            step: Step::Unexplained,
            group: None,
            causes: vec![],
            basis: Basis::None,
            hints: vec![],
        }
    }

    pub fn causes_hash(&self) -> B32 {
        causes_hash(&self.causes)
    }
}

/// Alert levels of P38 §3.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlertLevel {
    /// Any class D.
    AL1,
    /// Any class C; peers that reported different files.
    AL2,
    /// The live upload is more than 24 hours late; a live upload that does
    /// not parse (a schema pause).
    AL3,
    /// The first appearance of a cause code.
    AL4,
}

/// One alert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    pub level: AlertLevel,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_hash() {
        assert_eq!(Cause::dev(2).code(), 258);
        assert_eq!(Cause::bug(15).code(), 527);
        assert_eq!(Cause::dev(2).to_string(), "DEV-2");
        assert_eq!(SHADOW_L1_ARITHMETIC.to_string(), "SHADOW-1");
        // Order and repetition do not matter.
        assert_eq!(
            causes_hash(&[Cause::dev(9), Cause::dev(2), Cause::dev(9)]),
            causes_hash(&[Cause::dev(2), Cause::dev(9)])
        );
        // The empty list is keccak256 of four zero bytes.
        assert_eq!(causes_hash(&[]), commit::keccak256(&[0, 0, 0, 0]));
        // [DEV-2] is keccak256(00000001 0102).
        assert_eq!(causes_hash(&[Cause::dev(2)]), commit::keccak256(&[0, 0, 0, 1, 1, 2]));
        assert!(Cause::dev(2).is_deviation() && !Cause::bug(2).is_deviation() && Cause::bug(2).is_legacy_defect());
        assert_eq!(Class::D.code(), 4);
    }

    #[test]
    fn class_follows_the_causes() {
        // BUG-1 to BUG-3 alone are legacy defects: class B, not A.
        for n in 1..=3 {
            assert_eq!(class_of_causes(&[Cause::bug(n)]), Some(Class::B));
        }
        assert_eq!(class_of_causes(&[Cause::bug(1), Cause::bug(2), Cause::bug(3)]), Some(Class::B));
        assert_eq!(class_of_causes(&[Cause::dev(2), Cause::bug(2)]), Some(Class::A));
        assert_eq!(class_of_causes(&[Cause { family: Family::Sd, n: 4 }]), Some(Class::A));
        assert_eq!(class_of_causes(&[]), None);
        assert_eq!(class_of_causes(&[Cause::bug(2), SHADOW_L1_ARITHMETIC]), None);
    }
}
