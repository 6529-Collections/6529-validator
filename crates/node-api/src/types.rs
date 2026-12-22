//! Values the parts exchange.

use crate::hex::h32;
use crate::B32;
use keys::digests::SourceClass;
use protocol::messages::{Diagnostics, DualRun, History, NotSignedReason};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

pub use commit::tdh::CycleHeader;
pub use keys::Address;

/// A cycle's local state (P53 §2), as the node records it.
///
/// ```text
/// OPEN       --t_N passes------------------------------> CLOSED
/// CLOSED     --B_N + 1 finalized locally----------------> COMPUTING
/// COMPUTING  --root built, checks pass-------------------> SIGNED (vote published)
/// COMPUTING  --input invalid, mismatch or signer state---> NOT_SIGNED (reason)
/// SIGNED or NOT_SIGNED --close_N + 30 min----------------> CERTIFIED (final certificate)
/// CERTIFIED  --t_N + 7 days------------------------------> FROZEN
/// ```
///
/// While CLOSED the record's `waiting` says what the node waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CycleState {
    /// `t_N` has not passed.
    Open,
    /// `t_N` passed; waiting for B_N + 1's finality, the source, the history
    /// or the weights.
    Closed,
    /// Computing and checking.
    Computing,
    /// At least one of the node's keys signed (vote published or scheduled).
    Signed,
    /// No key signed; the record says why.
    NotSigned,
    /// The final certificates are out (`close_N + 30 min`).
    Certified,
    /// `t_N + 7 days`: no supersession any more.
    Frozen,
}

/// The start of a WAITING_SOURCE wait's text when the day waits for the
/// 6529 chain, not for Ethereum: a day grouped by the chain's identities
/// (P26 6.0) until this node holds the chain's membership of that day. The
/// driver gives such a wait its own words.
pub const CHAIN_WAIT: &str = "the 6529 chain: ";

/// What a CLOSED cycle waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WaitReason {
    /// B_N + 1 is not finalized here yet (WAITING_FINALITY).
    WaitingFinality,
    /// No data server answers or passes the checks (WAITING_SOURCE).
    WaitingSource,
    /// The history is not held yet: the full check or D130's import runs.
    WaitingHistory,
    /// Cycle N-1 is not computed yet, so there are no weights for N.
    WaitingWeights,
    /// The clock is not trusted (CLOCK).
    Clock,
}

/// P53 §13.2's status code of a NOT_SIGNED reason.
pub fn reason_code(r: NotSignedReason) -> &'static str {
    match r {
        NotSignedReason::WaitingFinality => "WAITING_FINALITY",
        NotSignedReason::WaitingSource => "WAITING_SOURCE",
        NotSignedReason::UnknownFormat => "UNKNOWN_FORMAT",
        NotSignedReason::InputInvalid => "INPUT_INVALID",
        NotSignedReason::ReadsMissing => "READS_MISSING",
        NotSignedReason::DualRunMismatch => "DUAL_RUN_MISMATCH",
        NotSignedReason::SignerState => "SIGNER_STATE",
        NotSignedReason::NotGranted => "NOT_GRANTED",
        NotSignedReason::Excluded => "EXCLUDED",
        NotSignedReason::Clock => "CLOCK",
    }
}

/// The reason of a status code from [`reason_code`].
pub fn reason_of_code(code: &str) -> Option<NotSignedReason> {
    (1..=10u8).filter_map(NotSignedReason::from_code).find(|r| reason_code(*r) == code)
}

/// The record's code of a cycle, or of a key, whose window closed while
/// this validator was not running: it was off or asleep (P53 §2: on its
/// return it computes the days it missed and signs only open windows).
pub const WINDOW_CLOSED: &str = "WINDOW_CLOSED";
/// The record's code of a key whose window closed while this validator ran
/// but was still catching up: waiting for the history, for Ethereum or for
/// the day before. The cycle's own record says `WINDOW_CLOSED`; its keys
/// say which.
pub const BEHIND: &str = "BEHIND";
/// The record's code of a cycle, and of its keys, whose window closed before
/// this data directory first ran: a day this validator never could have
/// signed (its first start's day before, a devnet's weights-only day, the
/// days of a history it joined from).
pub const BEFORE_START: &str = "BEFORE_START";
/// The record's code of a cycle, and of its keys, whose window closed before
/// this validator held its history: the days before the cycle whose history
/// it took from the network's agreement (D130), or that it computed only to
/// catch up once its full check was done. It never could have signed them.
pub const BEFORE_HISTORY: &str = "BEFORE_HISTORY";
/// The record's code of a key on a cycle before the first one its
/// authorization counts in (the grant's refBlock is after that cycle's
/// cutoff block, P53 §5.3).
pub const BEFORE_GRANT: &str = "BEFORE_GRANT";
/// The record's code of a key that did not sign because the operator
/// paused signing (UI-SPEC A10).
pub const PAUSED: &str = "PAUSED";
/// The record's code of a cycle computed from an unchecked history: it is
/// recorded and never signed.
pub const UNCHECKED: &str = "UNCHECKED";
/// The record's code of a cycle whose N-1 never gave weights here.
pub const WAITING_WEIGHTS: &str = "WAITING_WEIGHTS";
/// The record's code of a key this node stopped because it was seen
/// signing on another machine (rc.7, ARCHITECTURE.md §4.1).
pub const KEY_ELSEWHERE: &str = "KEY_ELSEWHERE";

/// What a reason code ([`Reason::code`]) means, in plain words: the same
/// for `validator status` and the log. Empty for a code this build does
/// not know.
pub fn reason_words(code: &str) -> &'static str {
    match code {
        "WAITING_FINALITY" => "Ethereum didn't confirm the day's last block in time",
        "WAITING_SOURCE" => "no Ethereum server answered with data that passed the checks",
        "UNKNOWN_FORMAT" => "the day's data came in a format this release doesn't read",
        "INPUT_INVALID" => "the day's data didn't pass its checks",
        "READS_MISSING" => "a value it needed from Ethereum for the day was missing",
        "DUAL_RUN_MISMATCH" => "the two TDH programs got different results, so it held back",
        "SIGNER_STATE" => "the key's signing record stopped a second signature for the day, or the record is missing",
        "NOT_GRANTED" => "no authorization listed the key that day",
        "EXCLUDED" => "the account was excluded that day",
        "CLOCK" => "this computer's clock was off",
        // OFFLINE is the alert's code for the same event (a record from a
        // test node carries it).
        // "Signing time", the page's words (language round 5: "what
        // window?").
        WINDOW_CLOSED | "OFFLINE" => "this computer was off or asleep for the whole signing time",
        BEHIND => "the signing time ended while this validator was still catching up",
        BEFORE_START => "the signing time ended before this validator first ran",
        BEFORE_HISTORY => "the signing time ended before this validator had its history",
        BEFORE_GRANT => "the key's authorization counts from a later day",
        PAUSED => "signing was paused",
        UNCHECKED => "it is set to read the history without checking it (a developer setting), so it never signs",
        WAITING_WEIGHTS => "the day before wasn't worked out here, and a day's count needs the TDH of the day before",
        KEY_ELSEWHERE => "the key also signs on another computer, so this computer stopped signing with it",
        _ => "",
    }
}

/// Why one of this node's keys did not sign a cycle, as the node records
/// it (`KeyOutcome.reason`, `CycleRecord.not_signed`): P53 §13.2's codes,
/// and the codes for what P53 has no code for. A local code is never
/// published as such: a CycleReport carries [`Reason::wire`], and a cycle
/// missed whole publishes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// One of P53 §13.2's.
    P53(NotSignedReason),
    /// [`WINDOW_CLOSED`].
    WindowClosed,
    /// [`BEHIND`].
    Behind,
    /// [`BEFORE_START`].
    BeforeStart,
    /// [`BEFORE_HISTORY`].
    BeforeHistory,
    /// [`BEFORE_GRANT`].
    BeforeGrant,
    /// [`PAUSED`].
    Paused,
    /// [`UNCHECKED`].
    Unchecked,
    /// [`WAITING_WEIGHTS`].
    WaitingWeights,
    /// [`KEY_ELSEWHERE`].
    KeyElsewhere,
}

impl Reason {
    /// Every local reason (the P53 ones come from [`NotSignedReason`]).
    pub const LOCAL: [Reason; 9] = [
        Reason::WindowClosed,
        Reason::Behind,
        Reason::BeforeStart,
        Reason::BeforeHistory,
        Reason::BeforeGrant,
        Reason::Paused,
        Reason::Unchecked,
        Reason::WaitingWeights,
        Reason::KeyElsewhere,
    ];

    /// Its code in the record and the API.
    pub fn code(self) -> &'static str {
        match self {
            Reason::P53(r) => reason_code(r),
            Reason::WindowClosed => WINDOW_CLOSED,
            Reason::Behind => BEHIND,
            Reason::BeforeStart => BEFORE_START,
            Reason::BeforeHistory => BEFORE_HISTORY,
            Reason::BeforeGrant => BEFORE_GRANT,
            Reason::Paused => PAUSED,
            Reason::Unchecked => UNCHECKED,
            Reason::WaitingWeights => WAITING_WEIGHTS,
            Reason::KeyElsewhere => KEY_ELSEWHERE,
        }
    }

    /// The reason of a code from [`Reason::code`].
    pub fn of_code(code: &str) -> Option<Reason> {
        reason_of_code(code).map(Reason::P53).or_else(|| Reason::LOCAL.into_iter().find(|r| r.code() == code))
    }

    /// What a NOT_SIGNED CycleReport says for it, if one is published at
    /// all. A paused key's report says SIGNER_STATE (its signer declined);
    /// an unchecked history's, READS_MISSING. A closed window, a day before
    /// this validator ran, or missing weights publish nothing; a key before
    /// its grant counts is in no resolved grant, so peers could not place a
    /// report of it.
    pub fn wire(self) -> Option<NotSignedReason> {
        match self {
            Reason::P53(r) => Some(r),
            Reason::Paused => Some(NotSignedReason::SignerState),
            Reason::Unchecked => Some(NotSignedReason::ReadsMissing),
            Reason::BeforeGrant => Some(NotSignedReason::NotGranted),
            Reason::WindowClosed
            | Reason::Behind
            | Reason::BeforeStart
            | Reason::BeforeHistory
            | Reason::WaitingWeights => None,
            // A key seen signing elsewhere: this machine does not speak for it.
            Reason::KeyElsewhere => None,
        }
    }

    /// Whether the key missed a day it could have signed: the validator was
    /// off or asleep, or ran but was still catching up. A day before it
    /// first ran, before the key's grant counts, paused, or not authorized
    /// is not a missed day.
    pub fn is_miss(self) -> bool {
        matches!(self, Reason::WindowClosed | Reason::Behind)
    }
}

/// P53 §13.2's code for a source class.
pub fn class_code(c: SourceClass) -> &'static str {
    match c {
        SourceClass::OwnNode => "OWN_NODE",
        SourceClass::Verified => "VERIFIED",
    }
}

/// B_N or B_(N-1): the cutoff witness the data source checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cutoff {
    /// The cycle day it is the cutoff of.
    pub day: u32,
    /// Block number.
    pub number: u64,
    /// Block hash.
    pub hash: B32,
    /// `ts(B)`: the age reference T of P26 §4.3.
    pub timestamp: u64,
    /// hash(B + 1).
    pub next_hash: B32,
    /// ts(B + 1), at or after `t_N`.
    pub next_timestamp: u64,
}

/// How a cycle's history was obtained (P53 VA21, D118, D130).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HistoryKind {
    /// Every block from A_N's first deployment checked here (D118).
    FullCheck,
    /// A bundle accepted from the network's agreement, its cycle root
    /// reproduced here, every later day checked here (D130).
    NetworkAgreed,
    /// A recorded cycle bundle on a devnet: signable only there.
    Replay,
    /// History from `eth_getLogs` on trust: computes and reports, never
    /// signs (the development mode).
    Unchecked,
}

/// What the data source established about where the cycle's data came
/// from: the vote's class is set from this, never from configuration
/// (P53 §11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceEvidence {
    /// OWN_NODE only when the operator's consensus client was configured
    /// as its own, its finalized block matched the light client's, it
    /// reported synced, and every check passed; VERIFIED otherwise.
    pub class: SourceClass,
    /// `sourceText` (P53 §7.5): at most 64 printable ASCII bytes. OWN_NODE:
    /// the clients and versions, `reth/2.7.0+lighthouse/8.2.3`; VERIFIED:
    /// the data server's registrable domain, `publicnode.com`.
    pub source_text: String,
    /// The light client's finalized anchor the cycle was checked against.
    pub anchor_number: u64,
    /// Its hash.
    pub anchor_hash: B32,
    /// Server names (never URLs: a URL may hold an access key) that
    /// answered for the cycle.
    pub servers: Vec<String>,
}

impl SourceEvidence {
    /// Whether `source_text` is what a CycleReport may carry.
    pub fn source_text_ok(&self) -> bool {
        self.source_text.len() <= protocol::schema::SOURCE_TEXT_MAX
            && self.source_text.bytes().all(|b| (0x20..0x7f).contains(&b))
    }
}

/// The dual run's result (P53 §4.5, D125).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualRunReport {
    /// `protocol::messages::implementations` bits: which ran.
    pub implementations: u8,
    /// Agreed only when the Rust core and program B both ran and every
    /// compared value is equal (and the Python reference too, when on).
    #[serde(with = "dual_run_serde")]
    pub outcome: DualRun,
    /// The first few differences, for the operator and the alert; empty
    /// when agreed.
    pub differences: Vec<String>,
    /// Milliseconds each implementation took: core, B, Python (0 if not
    /// run).
    pub millis: [u32; 3],
}

impl DualRunReport {
    /// Both built-in implementations ran and agreed (and the optional
    /// third, when it ran).
    pub fn agreed(&self) -> bool {
        use protocol::messages::implementations::{PROGRAM_B, RUST_CORE};
        self.outcome == DualRun::Agreed && self.implementations & (RUST_CORE | PROGRAM_B) == (RUST_CORE | PROGRAM_B)
    }
}

mod dual_run_serde {
    use protocol::messages::DualRun;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(d: &DualRun, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match d {
            DualRun::NotRun => "NOT_RUN",
            DualRun::Agreed => "AGREED",
            DualRun::Mismatch => "MISMATCH",
        })
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DualRun, D::Error> {
        match String::deserialize(d)?.as_str() {
            "NOT_RUN" => Ok(DualRun::NotRun),
            "AGREED" => Ok(DualRun::Agreed),
            "MISMATCH" => Ok(DualRun::Mismatch),
            other => Err(serde::de::Error::custom(format!("dual run {other:?}"))),
        }
    }
}

/// The weights cycle N+1's votes are weighed with: this node's own TDH of
/// cycle N (P53 §6.1), from `commit::tdh::Export`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityWeights {
    /// The cycle these were computed for (N); they weigh N+1.
    pub cycle_day: u32,
    /// `cycleRoot_N` under this node's network: the certificate's
    /// `weightBasis`.
    pub weight_basis: B32,
    /// `totalTDH` of N's header: the certificate's `networkTDH`.
    pub network_tdh: u64,
    /// `final_N(c)` per non-sink identity, by cid.
    pub identity_tdh: BTreeMap<B32, u64>,
    /// The wallets of each non-sink identity, by cid, ascending.
    pub identity_wallets: BTreeMap<B32, Vec<Address>>,
}

/// The full result behind a computed cycle, for the comparison with
/// 6529.io and the CLI's record files.
#[derive(Debug)]
pub struct ComputedRecords {
    /// The Rust core's output.
    pub output: tdh_core::snapshot::CycleOutput,
    /// The canonical transfers (P26 §3.3), for T1's emulation.
    pub transfers: Vec<tdh_core::types::Transfer>,
    /// The registry it ran under.
    pub registry: tdh_core::registry::Registry,
    /// The canonical input's delegation events (P26 §6.1), for the 6529
    /// chain's TDH day ([`crate::ports::ChainDays`]): the pair and actor
    /// lists come from them. `Some` only when the input was checked (a full
    /// check, the network's agreement, a devnet's replay) and both programs
    /// agreed; `None` for an unchecked input or the agreed bundle alone,
    /// whose day the chain never takes from this node.
    pub delegation_events: Option<Arc<Vec<tdh_core::consolidation::DelegationEvent>>>,
}

/// A computed cycle: the header and root, the commitments the CycleReport
/// carries, and the weights of the next cycle.
#[derive(Clone, Debug)]
pub struct ComputedCycle {
    /// N.
    pub day: u32,
    /// The cycle header (P53 §4.2).
    pub header: CycleHeader,
    /// `cycleRoot_N` under the node's network.
    pub cycle_root: B32,
    /// How the history was obtained.
    pub history_kind: HistoryKind,
    /// `historyRoot`, `historyCount` through B_N (P53 §4.6).
    pub history: History,
    /// The history through B_(N-1).
    pub prev_history: Option<History>,
    /// P53 §4.4's diagnostics.
    pub diagnostics: Diagnostics,
    /// D125.
    pub dual_run: DualRunReport,
    /// Where the data came from.
    pub source: SourceEvidence,
    /// The weights this cycle gives cycle N+1.
    pub weights: IdentityWeights,
    /// Wall milliseconds of the whole computation.
    pub compute_millis: u32,
    /// The records, shared with the comparison.
    pub records: Arc<ComputedRecords>,
}

/// An alert level (P38 §3.4; P53 §13.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AlertLevel {
    /// A split, a root other than the STRONG one, an unexplained class D.
    AL1,
    /// No vote for a reason that needs a person: input invalid, dual-run
    /// mismatch, signer state, clock, unknown format.
    AL2,
    /// Degraded: finality or the source late, a node offline, LIVE_GAP.
    AL3,
    /// Information: not granted, excluded.
    AL4,
}

/// One alert, as the operator's log, the status API and the UI show it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// Stable within one node: `<code>:<day>` or `<code>`.
    pub id: String,
    /// Level.
    pub level: AlertLevel,
    /// A P53 §13.2 status code or one of ARCHITECTURE.md's alert codes.
    pub code: String,
    /// The cycle, when it is about one.
    pub cycle_day: Option<u32>,
    /// Plain words, in the glossary's terms (P53 §15.4).
    pub message: String,
    /// Protocol time it was raised.
    pub raised_unix: u64,
    /// Whether the operator acknowledged it.
    pub acknowledged: bool,
    /// Whether it needs the holder now (`crate::alerts::needs_you`), as the
    /// node served it. Absent from an older node and in the alerts book.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_you: Option<bool>,
    /// rc.26: the keys it is about, each with the wallet whose
    /// authorization it names (NO_TDH, NOT_COUNTED), from what it was
    /// raised about. Empty for every other alert, and from an older node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<AlertKey>,
}

/// One key an alert is about ([`Alert::keys`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertKey {
    /// The key's `keyId` (`0x` hex).
    pub key_id: String,
    /// The wallet whose authorization lists it (`0x` hex).
    pub wallet: String,
}

impl AlertKey {
    /// What the alert book keeps it as: one of the alert's subjects.
    pub fn subject(&self) -> String {
        format!("key {} wallet {}", self.key_id, self.wallet)
    }

    /// The key a subject names, when it is one of [`Self::subject`]'s.
    pub fn parse(subject: &str) -> Option<AlertKey> {
        let rest = subject.strip_prefix("key ")?;
        let (key_id, wallet) = rest.split_once(" wallet ")?;
        Some(AlertKey { key_id: key_id.to_string(), wallet: wallet.to_string() })
    }
}

/// A validator key this node holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    /// `keyId`, `0x` hex.
    pub key_id: String,
    /// The 48-byte compressed public key, `0x` hex.
    pub pubkey: String,
    /// The account its possession proof binds, once one was made.
    pub account: Option<String>,
    /// The operator's local label for the machine or key ("Closet Pi").
    /// Never published.
    pub label: Option<String>,
    /// Protocol time it was generated or imported.
    pub created_unix: u64,
}

impl KeyInfo {
    /// The view of a public key.
    pub fn of(pk: &keys::bls::PublicKey, account: Option<&Address>, label: Option<&str>, created_unix: u64) -> Self {
        KeyInfo {
            key_id: h32(&pk.key_id()),
            pubkey: crate::hex::h(pk.as_bytes()),
            account: account.map(|a| a.to_string()),
            label: label.map(str::to_string),
            created_unix,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// rc.26: an alert about a key keeps the key and the wallet among its
    /// subjects, and reads them back; any other subject is no key.
    #[test]
    fn an_alert_key_round_trips_through_its_subject() {
        let k = AlertKey { key_id: format!("0x{}", "ab".repeat(32)), wallet: format!("0x{}", "2b".repeat(20)) };
        assert_eq!(AlertKey::parse(&k.subject()), Some(k.clone()));
        assert_eq!(AlertKey::parse("a1b2c3d4"), None, "SIGNER_STATE's key code");
        assert_eq!(AlertKey::parse("key 0xab"), None);
        // Absent from an alert that has none, and from an older node's.
        let a: Alert = serde_json::from_str(
            r#"{"id":"NO_TDH:1","level":"AL4","code":"NO_TDH","cycle_day":1,"message":"m","raised_unix":0,"acknowledged":false}"#,
        )
        .unwrap();
        assert!(a.keys.is_empty());
        assert!(!serde_json::to_string(&a).unwrap().contains("keys"));
        let with = Alert { keys: vec![k.clone()], ..a };
        assert!(serde_json::to_string(&with).unwrap().contains(&format!(r#""keys":[{{"key_id":"{}""#, k.key_id)));
    }

    #[test]
    fn every_reason_has_its_p53_code() {
        for c in 1..=10u8 {
            let r = NotSignedReason::from_code(c).unwrap();
            assert_eq!(reason_of_code(reason_code(r)), Some(r));
        }
        assert_eq!(reason_code(NotSignedReason::DualRunMismatch), "DUAL_RUN_MISMATCH");
        assert_eq!(reason_of_code("NOPE"), None);
        assert_eq!(class_code(SourceClass::OwnNode), "OWN_NODE");
    }

    #[test]
    fn local_reasons_have_their_own_codes_and_never_read_as_a_second_vote() {
        for r in Reason::LOCAL {
            assert_eq!(Reason::of_code(r.code()), Some(r));
            assert_eq!(reason_of_code(r.code()), None, "{} is not a P53 code", r.code());
        }
        for c in 1..=10u8 {
            let r = NotSignedReason::from_code(c).unwrap();
            assert_eq!(Reason::of_code(reason_code(r)), Some(Reason::P53(r)));
            assert_eq!(Reason::P53(r).wire(), Some(r));
        }
        // A missed window is its own reason: it was never SIGNER_STATE.
        assert_eq!(Reason::of_code("WINDOW_CLOSED"), Some(Reason::WindowClosed));
        assert_eq!(Reason::WindowClosed.wire(), None);
        assert!(Reason::WindowClosed.is_miss() && Reason::Behind.is_miss());
        assert!(!Reason::BeforeGrant.is_miss() && !Reason::Paused.is_miss() && !Reason::BeforeStart.is_miss());
        assert!(!Reason::BeforeHistory.is_miss() && Reason::BeforeHistory.wire().is_none());
        assert!(!Reason::P53(NotSignedReason::NotGranted).is_miss());
        assert_eq!(Reason::of_code("NOPE"), None);
        // Every code has words, and none of the local ones speaks of a
        // second vote.
        for c in 1..=10u8 {
            assert!(!reason_words(reason_code(NotSignedReason::from_code(c).unwrap())).is_empty());
        }
        for r in Reason::LOCAL {
            let w = reason_words(r.code());
            assert!(!w.is_empty() && !w.contains("second vote"), "{}: {w}", r.code());
        }
        assert_eq!(reason_words("NOPE"), "");
    }

    #[test]
    fn states_serialize_as_p53_names() {
        assert_eq!(serde_json::to_string(&CycleState::NotSigned).unwrap(), "\"NOT_SIGNED\"");
        assert_eq!(serde_json::to_string(&WaitReason::WaitingFinality).unwrap(), "\"WAITING_FINALITY\"");
        assert_eq!(serde_json::to_string(&HistoryKind::NetworkAgreed).unwrap(), "\"NETWORK_AGREED\"");
    }

    #[test]
    fn the_dual_run_agrees_only_with_both_built_in_implementations() {
        use protocol::messages::implementations::{PROGRAM_B, PYTHON_REFERENCE, RUST_CORE};
        let mut d = DualRunReport {
            implementations: RUST_CORE | PROGRAM_B,
            outcome: DualRun::Agreed,
            differences: vec![],
            millis: [1, 1, 0],
        };
        assert!(d.agreed());
        d.implementations = RUST_CORE | PYTHON_REFERENCE;
        assert!(!d.agreed(), "the Python reference does not stand in for program B");
        d.implementations = RUST_CORE | PROGRAM_B;
        d.outcome = DualRun::Mismatch;
        assert!(!d.agreed());
        let json = serde_json::to_string(&d).unwrap();
        assert!(json.contains("\"MISMATCH\""));
        assert_eq!(serde_json::from_str::<DualRunReport>(&json).unwrap(), d);
    }

    #[test]
    fn source_text_is_bounded_ascii() {
        let mut e = SourceEvidence {
            class: SourceClass::Verified,
            source_text: "publicnode.com".into(),
            anchor_number: 1,
            anchor_hash: [0; 32],
            servers: vec![],
        };
        assert!(e.source_text_ok());
        e.source_text = "x".repeat(65);
        assert!(!e.source_text_ok());
        e.source_text = "caf\u{e9}".into();
        assert!(!e.source_text_ok());
    }
}
