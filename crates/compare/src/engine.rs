//! The comparison and the classification ladder (P53 §12 items 3 and 4,
//! P38 §2.4 and §3.3).
//!
//! For each level, records align by key and every compared field must be
//! equal ([`crate::record`]). Each differing or one-sided record then goes
//! down the steps a node can run on its own data and the uploads, in P38
//! §3.3.3's order; the first step that classifies it decides:
//!
//! 1. **L0, cutoff (T2).** If the upload's `block` is not `B_N` and the
//!    caller supplies a rerun of TDH v1.4 at the live block, a record equal
//!    there (or absent there and in the upload) is class A (DEV-3, BUG-6).
//!    Otherwise the rest of the ladder works against the rerun.
//! 2. **L1, arithmetic** ([`crate::l1`]): the live record recomputed from
//!    its own per-token inputs. Structural findings, or arithmetic that no
//!    implementation reproduces, are class D (a live rule outside P26);
//!    arithmetic that an independent implementation reproduces where ours
//!    does not is class C (SHADOW-1, T8). Nothing later overrides this.
//! 3. **L2 and L3, by note** ([`crate::notes`]): an imported signed note for
//!    exactly this record, its finals and the digests of both records. This
//!    is also how a D is resolved to A or B (P38 §3.5).
//! 4. **L3 on the node, group T1** ([`crate::legacy`]): if the identity
//!    moved a differing token two or more times in one block (the
//!    signature, [`crate::movement`]) and the legacy order emulation over
//!    our canonical rows reproduces the live record in every compared
//!    field, the class follows from the explaining causes (P38 §3.3.1).
//!    Each switch undoes a deviation (`ORDER_LEGACY` DEV-2, `MERGE_ROWS`
//!    DEV-1), so T1 is class A, with BUG-1 to BUG-3 listed beside the
//!    deviation where they took part. A balance or token presence
//!    difference is never T1. Without a reproduction the signature is only
//!    a hint ([`Hint`]) on the class D or C record.
//! 5. **L4, timing (T6).** With an API capture, an identity record whose
//!    differences are all record-level (the API shows no token) is class A
//!    (DEV-9) when the capture equals our `boosted_tdh` and `tdh` and
//!    differs from the upload's: the difference vanishes against the later
//!    capture but not against the upload. Its wallet records with only
//!    record-level differences inherit it. A cycle signed LATE has no
//!    capture until every key has closed the day it would be read on
//!    ([`crate::blind`]); its result says "L4 unavailable"
//!    ([`L4Status::Unavailable`]), which is not an alert.
//! 6. **L5.** Anything else is class D, and raises AL1.
//!
//! The Rules level (P38 §2.4: the snapshot block, `eligible_memes_count`
//! and the season sets of `/api/tdh/rules`, opt-in nodes) is compared too:
//! the block shift is class A (T2) when the API names the uploads' block,
//! an equal rerun at that block explains the other two (L0), anything else
//! is class D (season sets that differ carry the T5 hint).
//!
//! An API total that differs from ours is class D unless the uploads sum
//! to it and our own total is the sum of our records; then the record
//! differences account for it and it takes their worst class. Every class
//! D leaf, of a record, a total or the Rules level, is counted, raises AL1
//! and holds `TDH_CLEAN`.
//!
//! The BUG-15 fields (T7) are never compared, so they never reach the
//! ladder. Nothing here can change a vote, a root or a certificate: the
//! inputs are borrowed, and the output is a report.

use crate::api::{ApiCapture, ApiRules, ApiTotals, SeasonSet};
use crate::blind::{BlindError, BlindToken};
use crate::class::{
    causes_hash, class_of_causes, Alert, AlertLevel, Basis, Cause, Class, Classification, Group, Hint, Step,
    SHADOW_L1_ARITHMETIC,
};
use crate::fetch::{LiveSource, OpenedFile};
use crate::fields::{Field, EXCLUDED_BUG15};
use crate::l1::{self, L1Problem, L1Verdict, ReferenceArithmetic};
use crate::legacy::{self, LegacyContext};
use crate::movement::MovementIndex;
use crate::notes::NoteSet;
use crate::record::{count_presence, diff_records, CmpRecord, FieldCounts, FieldDiff, Level};
pub use crate::report::L4Status;
use crate::report::{
    diff_root, CompareResult, CompareStatus, CutoffCheck, FieldCount, LevelSummary, RecordDiff, RulesCheck, RulesDiff,
    RulesField, RulesValues, ShadowDiffLeaf, SideTotals, Totals,
};
use crate::upload::{Upload, UploadKind, UploadRow};
use commit::abi::{word_address, Abi};
use commit::B32;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use tdh_core::registry::Registry;
use tdh_core::snapshot::CycleOutput;
use tdh_core::types::{token_label, Address, TokenKey, Transfer};

/// Our TDH v1.4 result for one cycle.
#[derive(Clone, Copy, Debug)]
pub struct OurSnapshot<'a> {
    pub cycle_day: u32,
    /// `B_N`.
    pub cutoff_block: u64,
    /// `T`, the timestamp of `B_N` (P26 §4.3), which T1's emulation ages
    /// copies to.
    pub cutoff_timestamp: u64,
    pub output: &'a CycleOutput,
    /// The cycle's canonical transfers (P26 §3.3), for T1's signature and
    /// its emulation; without them that step is skipped.
    pub transfers: Option<&'a [Transfer]>,
}

/// Live data for one cycle, admitted through the blind gate.
#[derive(Clone, Debug)]
pub struct LiveInput {
    cycle_day: u32,
    consolidated: Upload,
    wallet: Upload,
    sources: Vec<LiveSource>,
    api_capture: Option<ApiCapture>,
    /// Why there is no capture, when the blind gate refused it.
    l4_unavailable: Option<String>,
    api_totals: Option<ApiTotals>,
    api_rules: Option<ApiRules>,
}

impl LiveInput {
    /// Admit both uploads of the token's cycle: files that
    /// [`FetchedFile::open`](crate::fetch::FetchedFile::open) checked against
    /// their own date, checked again here.
    pub fn admit(
        token: &BlindToken<'_>,
        consolidated: OpenedFile,
        wallet: OpenedFile,
    ) -> Result<LiveInput, BlindError> {
        let (c, cs) = consolidated.into_parts();
        let (w, ws) = wallet.into_parts();
        if c.kind() != UploadKind::Consolidated || w.kind() != UploadKind::Wallet {
            return Err(BlindError::WrongData("expected the consolidated upload and then the wallet upload".into()));
        }
        token.check(c.cycle_day())?;
        token.check(w.cycle_day())?;
        if c.block() != w.block() {
            return Err(BlindError::WrongData(format!(
                "consolidated upload at block {}, wallet upload at block {}",
                c.block(),
                w.block()
            )));
        }
        Ok(LiveInput {
            cycle_day: token.cycle_day(),
            consolidated: c,
            wallet: w,
            sources: vec![cs, ws],
            api_capture: None,
            l4_unavailable: None,
            api_totals: None,
            api_rules: None,
        })
    }

    /// Add an API capture for L4 (opt-in nodes).
    pub fn with_api_capture(
        mut self,
        token: &BlindToken<'_>,
        capture: ApiCapture,
        sources: Vec<LiveSource>,
    ) -> Result<LiveInput, BlindError> {
        token.check(self.cycle_day)?;
        token.check(capture.cycle_day())?;
        if self.l4_unavailable.is_some() {
            return Err(BlindError::WrongData("L4 was recorded as unavailable for this cycle".into()));
        }
        self.api_capture = Some(capture);
        self.sources.extend(sources);
        Ok(self)
    }

    /// Record that the API capture for L4 was refused because the cycle
    /// was signed LATE and the day it would be read on is still open for a
    /// key: [`BlindError::CurrentDayOpen`] for this cycle, from
    /// [`ApiSource`](crate::fetch::ApiSource) or
    /// [`open_saved_capture`](crate::api::open_saved_capture). The cycle is
    /// compared without L4 and the result says so
    /// ([`L4Status::Unavailable`]). Nothing was read, so it raises no
    /// alert. Any other refusal is not this case and is returned as it is.
    pub fn with_l4_unavailable(mut self, token: &BlindToken<'_>, why: &BlindError) -> Result<LiveInput, BlindError> {
        token.check(self.cycle_day)?;
        match why {
            BlindError::CurrentDayOpen { token: t, .. } if *t == self.cycle_day => {
                if self.api_capture.is_some() {
                    return Err(BlindError::WrongData("an API capture was already added for this cycle".into()));
                }
                self.l4_unavailable = Some(why.to_string());
                Ok(self)
            }
            other => Err(other.clone()),
        }
    }

    /// Whether L4 has a capture, none, or none because the gate refused it.
    pub fn l4_status(&self) -> L4Status {
        match (&self.api_capture, &self.l4_unavailable) {
            (Some(c), _) => L4Status::Captured { captured_at: c.captured_at(), identities: c.rows().len() as u64 },
            (None, Some(reason)) => L4Status::Unavailable { reason: reason.clone() },
            (None, None) => L4Status::NotCaptured,
        }
    }

    /// Add `/tdh_global_history`'s totals (opt-in nodes).
    pub fn with_api_totals(
        mut self,
        token: &BlindToken<'_>,
        totals: ApiTotals,
        source: Option<LiveSource>,
    ) -> Result<LiveInput, BlindError> {
        token.check(self.cycle_day)?;
        token.check(totals.cycle_day())?;
        self.api_totals = Some(totals);
        self.sources.extend(source);
        Ok(self)
    }

    /// Add `/tdh/rules` (opt-in nodes): the Rules level of P38 §2.4.
    pub fn with_api_rules(
        mut self,
        token: &BlindToken<'_>,
        rules: ApiRules,
        source: Option<LiveSource>,
    ) -> Result<LiveInput, BlindError> {
        token.check(self.cycle_day)?;
        token.check(rules.cycle_day())?;
        self.api_rules = Some(rules);
        self.sources.extend(source);
        Ok(self)
    }

    pub fn cycle_day(&self) -> u32 {
        self.cycle_day
    }

    pub fn consolidated(&self) -> &Upload {
        &self.consolidated
    }

    pub fn wallet(&self) -> &Upload {
        &self.wallet
    }

    pub fn sources(&self) -> &[LiveSource] {
        &self.sources
    }
}

/// Options.
#[derive(Clone)]
pub struct CompareOptions<'a> {
    /// Run L1 on every live row, not only the differing ones, and report
    /// the summary.
    pub l1_all_rows: bool,
    /// Causes seen before: a cause outside this set raises AL4 (P38 §3.4).
    /// `None` skips AL4.
    pub known_causes: Option<BTreeSet<Cause>>,
    /// An independently written P26 §8 implementation (D125), which lets
    /// L1 attribute an arithmetic mismatch to us (class C) rather than to a
    /// live rule outside P26 (class D).
    pub reference: Option<&'a dyn ReferenceArithmetic>,
}

impl Default for CompareOptions<'_> {
    fn default() -> Self {
        CompareOptions { l1_all_rows: true, known_causes: None, reference: None }
    }
}

impl fmt::Debug for CompareOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompareOptions")
            .field("l1_all_rows", &self.l1_all_rows)
            .field("known_causes", &self.known_causes)
            .field("reference", &self.reference.is_some())
            .finish()
    }
}

/// Why no comparison was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompareError {
    CycleMismatch { ours: u32, live: u32 },
    NotesCycle { notes: u32, live: u32 },
}

impl fmt::Display for CompareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompareError::CycleMismatch { ours, live } => {
                write!(f, "our result is for cycle {}, the uploads for {}", ours, live)
            }
            CompareError::NotesCycle { notes, live } => {
                write!(f, "notes are for cycle {}, the uploads for {}", notes, live)
            }
        }
    }
}

impl std::error::Error for CompareError {}

/// L0's causes (T2): DEV-3 (finalized cutoff), BUG-6 (the live search).
pub const L0_CAUSES: [Cause; 2] = [Cause::dev(3), Cause::bug(6)];
/// L4's cause (T6): DEV-9 (the graph at `B`, not when the job runs).
pub const L4_CAUSES: [Cause; 1] = [Cause::dev(9)];

fn ours_records(out: &CycleOutput) -> (BTreeMap<String, CmpRecord>, BTreeMap<String, CmpRecord>) {
    let e = &out.eligibility;
    let ids = out.identities.iter().map(|(k, r)| (k.clone(), CmpRecord::from_ours(r, e))).collect();
    let ws = out.wallets.iter().map(|(a, r)| (a.to_string(), CmpRecord::from_ours(r, e))).collect();
    (ids, ws)
}

struct Side<'a> {
    snap: OurSnapshot<'a>,
    ids: BTreeMap<String, CmpRecord>,
    wallets: BTreeMap<String, CmpRecord>,
    movement: Option<MovementIndex>,
}

impl<'a> Side<'a> {
    fn of(s: OurSnapshot<'a>, reg: &Registry) -> Side<'a> {
        let (ids, wallets) = ours_records(s.output);
        let movement = s.transfers.map(|t| MovementIndex::build(t, s.cutoff_block, &s.output.clusters, reg));
        Side { snap: s, ids, wallets, movement }
    }

    fn records(&self, level: Level) -> &BTreeMap<String, CmpRecord> {
        match level {
            Level::Identity => &self.ids,
            Level::Wallet => &self.wallets,
        }
    }

    /// The record's token values as TDH v1.4 computed them.
    fn tokens(&self, level: Level, key: &str) -> Option<&BTreeMap<TokenKey, tdh_core::holdings::TokenValues>> {
        match level {
            Level::Identity => self.snap.output.identities.get(key).map(|r| &r.tokens),
            Level::Wallet => {
                let a = Address::parse(key).ok()?;
                self.snap.output.wallets.get(&a).map(|r| &r.tokens)
            }
        }
    }

    /// The signature tokens of the record's identity.
    fn signature(&self, level: Level, rec: &CmpRecord) -> Option<&BTreeSet<TokenKey>> {
        let mov = self.movement.as_ref()?;
        match level {
            Level::Identity => mov.tokens_of_identity(&rec.wallets),
            Level::Wallet => rec.wallets.first().and_then(|w| mov.tokens_of_wallet(w)),
        }
    }
}

/// One differing or one-sided record, as the ladder sees it.
struct Subject<'s> {
    level: Level,
    key: &'s str,
    ours: Option<&'s CmpRecord>,
    live_row: Option<&'s UploadRow>,
    live: Option<&'s CmpRecord>,
    fields: &'s [FieldDiff],
}

struct Ladder<'a> {
    reg: &'a Registry,
    ours: &'a Side<'a>,
    rerun: Option<&'a Side<'a>>,
    notes: &'a NoteSet,
    capture: Option<&'a ApiCapture>,
    live_wallet_rows: &'a BTreeMap<String, &'a UploadRow>,
    reference: Option<&'a dyn ReferenceArithmetic>,
}

fn classified(class: Class, step: Step, group: Option<Group>, causes: &[Cause], basis: Basis) -> Classification {
    Classification { class, step, group, causes: causes.to_vec(), basis, hints: vec![] }
}

/// API-visible: the record-level values the API's per-identity capture can
/// stand for. A token field never is.
fn record_level_only(fields: &[FieldDiff]) -> bool {
    fields.iter().all(|f| !f.field.is_token())
}

impl Ladder<'_> {
    /// L0, L1, notes, T1 (L3), L4, L5, in that order; the first step that
    /// classifies the record decides. `l4_identities` holds the identities
    /// L4 explained, which their wallets inherit.
    fn classify(&self, s: &Subject<'_>, l4_identities: &BTreeSet<String>) -> (Classification, Vec<L1Problem>) {
        let level = s.level;
        let mut side = self.ours;
        let mut cur_ours = s.ours;
        let mut cur_fields: Vec<FieldDiff> = s.fields.to_vec();

        // L1's findings are reported whatever decides the class.
        let problems = match s.live_row {
            Some(r) => {
                let rows = if level == Level::Identity { Some(self.live_wallet_rows) } else { None };
                l1::check_row(r, level, rows, Some(&self.ours.snap.output.eligibility), self.reg, self.reference)
            }
            None => vec![],
        };

        // L0: equal (or absent on both sides) at the live block?
        if let Some(rr) = self.rerun {
            let at_live = rr.records(level).get(s.key);
            let same = match (at_live, s.live) {
                (Some(o), Some(l)) => {
                    let d = diff_records(level, o, l, &mut FieldCounts::default());
                    let same = d.is_empty();
                    cur_fields = d;
                    same
                }
                (None, None) => true,
                _ => {
                    cur_fields = vec![];
                    false
                }
            };
            if same {
                let c = classified(Class::A, Step::L0Cutoff, Some(Group::T2), &L0_CAUSES, Basis::Reproduced);
                return (c, problems);
            }
            side = rr;
            cur_ours = at_live;
        }
        let hints = self.hints(side, level, cur_ours.or(s.live), &cur_fields);
        let with_hints = |mut c: Classification| {
            if matches!(c.class, Class::C | Class::D) {
                c.hints = hints.clone();
            }
            c
        };

        // L1: the live record against its own inputs. P38 runs it before
        // L2 and L3, so no note overrides it.
        match l1::verdict(&problems) {
            L1Verdict::OutsideRule => {
                let c = classified(Class::D, Step::L1Arithmetic, None, &[], Basis::Reproduced);
                return (with_hints(c), problems);
            }
            L1Verdict::OurArithmetic => {
                let c = classified(
                    Class::C,
                    Step::L1Arithmetic,
                    Some(Group::T8),
                    &[SHADOW_L1_ARITHMETIC],
                    Basis::Reproduced,
                );
                return (with_hints(c), problems);
            }
            L1Verdict::Consistent | L1Verdict::Input => {}
        }

        // L2 and L3 from analysis tooling, by note bound to the values seen.
        if let Some(n) = self.notes.find(level, s.key, cur_ours, s.live) {
            let c = Classification {
                class: n.class,
                step: Step::Note(n.step.clone()),
                group: None,
                causes: n.causes.clone(),
                basis: Basis::Note,
                hints: vec![],
            };
            return (with_hints(c), problems);
        }

        // L3 on the node: T1's signature and the legacy order emulation.
        if let Some(c) = self.t1(side, level, s.key, cur_ours, s.live) {
            return (c, problems);
        }

        // L4: the later API equals ours and not the upload. The capture is
        // per identity and shows no token: record-level differences only.
        if record_level_only(&cur_fields) && !cur_fields.is_empty() {
            match level {
                Level::Identity => {
                    if let (Some(cap), Some(o), Some(l)) = (self.capture, cur_ours, s.live) {
                        if let Some(v) = cap.rows().get(s.key) {
                            let vanishes = v.boosted_tdh == o.boosted_tdh && v.unboosted_tdh == o.tdh;
                            let upload_differs = v.boosted_tdh != l.boosted_tdh || v.unboosted_tdh != l.tdh;
                            if vanishes && upload_differs {
                                let c = classified(
                                    Class::A,
                                    Step::L4Timing,
                                    Some(Group::T6),
                                    &L4_CAUSES,
                                    Basis::Reproduced,
                                );
                                return (c, problems);
                            }
                        }
                    }
                }
                Level::Wallet => {
                    if let Ok(a) = Address::parse(s.key) {
                        if l4_identities.contains(&side.snap.output.clusters.identity_key(&a)) {
                            let c = classified(Class::A, Step::L4Timing, Some(Group::T6), &L4_CAUSES, Basis::Inherited);
                            return (c, problems);
                        }
                    }
                }
            }
        }

        (with_hints(Classification::unexplained()), problems)
    }

    /// The T1 signature of the record's differing tokens, as hints.
    fn hints(&self, side: &Side<'_>, level: Level, rec: Option<&CmpRecord>, fields: &[FieldDiff]) -> Vec<Hint> {
        let Some(sig) = rec.and_then(|r| side.signature(level, r)) else {
            return vec![];
        };
        let toks: BTreeSet<TokenKey> = fields.iter().filter_map(|f| f.token).filter(|t| sig.contains(t)).collect();
        if toks.is_empty() {
            return vec![];
        }
        let list: Vec<String> = toks.iter().map(token_label).collect();
        vec![Hint {
            group: Group::T1,
            detail: format!(
                "two or more movements in one block for {} (a signature only: the legacy order did not reproduce the live value)",
                list.join(", ")
            ),
        }]
    }

    /// T1: the identity has signature tokens, and the legacy emulation of
    /// them reproduces the live record in every compared field. Only the
    /// signature tokens are emulated (any other keeps our value), and every
    /// emulated value keeps our balances, so a difference in a token without
    /// the signature, in a balance or in a token's presence is never
    /// reproduced: that whole-record check is the one test, with no
    /// shortcut before it.
    fn t1(
        &self,
        side: &Side<'_>,
        level: Level,
        key: &str,
        ours: Option<&CmpRecord>,
        live: Option<&CmpRecord>,
    ) -> Option<Classification> {
        let (o, l, transfers) = (ours?, live?, side.snap.transfers?);
        let sig = side.signature(level, o)?;
        let ctx = LegacyContext {
            transfers,
            cutoff_block: side.snap.cutoff_block,
            cutoff_timestamp: side.snap.cutoff_timestamp,
            clusters: &side.snap.output.clusters,
            elig: &side.snap.output.eligibility,
            reg: self.reg,
        };
        let tokens = side.tokens(level, key)?;
        let rep = legacy::reproduce(&ctx, level, tokens, &o.wallets, l, sig)?;
        let class = class_of_causes(&rep.causes)?;
        Some(classified(
            class,
            Step::T1Order {
                switches: rep.switches.iter().map(|s| s.key().to_string()).collect(),
                bounded: rep.bounded,
            },
            Some(Group::T1),
            &rep.causes,
            Basis::Reproduced,
        ))
    }
}

/// The identity keys of the registry's sinks (P26 §3.4, §10): each sink is
/// its own identity, since a sink is never consolidated (§6.1).
fn sink_keys(reg: &Registry) -> Vec<String> {
    reg.sinks.iter().map(|a| a.to_string()).collect()
}

fn live_totals(live: &LiveInput, reg: &Registry) -> SideTotals {
    let sinks = sink_keys(reg);
    let mut t = SideTotals {
        identities: live.consolidated.rows().len() as u64,
        wallets: live.wallet.rows().len() as u64,
        ..Default::default()
    };
    for r in live.consolidated.rows() {
        t.final_tdh += r.boosted_tdh;
        if !sinks.contains(&r.key.text()) {
            t.final_excluding_sinks += r.boosted_tdh;
        }
        t.base += r.tdh;
        t.raw += r.tdh_raw;
    }
    t
}

/// The final, base and raw sums of our identity records. Our totals are
/// these sums (P26 §8.5); only then can record differences account for a
/// totals difference.
fn our_record_sums(out: &CycleOutput) -> [u64; 3] {
    let u = |v: u128| u64::try_from(v).unwrap_or(u64::MAX);
    let mut t = [0u64; 3];
    for r in out.identities.values() {
        t[0] = t[0].saturating_add(u(r.final_tdh));
        t[1] = t[1].saturating_add(u(r.base));
        t[2] = t[2].saturating_add(u(r.raw));
    }
    t
}

fn our_totals(out: &CycleOutput) -> SideTotals {
    let u = |v: u128| u64::try_from(v).unwrap_or(u64::MAX);
    SideTotals {
        final_tdh: u(out.totals.final_tdh),
        final_excluding_sinks: u(out.totals.final_excluding_sinks),
        base: u(out.totals.base),
        raw: u(out.totals.raw),
        identities: out.identities.len() as u64,
        wallets: out.wallets.len() as u64,
    }
}

fn record_key_word(level: Level, ours: Option<&CmpRecord>, live: Option<&CmpRecord>) -> B32 {
    let wallets: &[Address] = ours.or(live).map(|r| r.wallets.as_slice()).unwrap_or(&[]);
    match level {
        Level::Wallet => wallets.first().map(word_address).unwrap_or([0; 32]),
        Level::Identity => commit::tdh::cid(wallets).unwrap_or([0; 32]),
    }
}

/// Our side of the Rules level.
fn our_rules(s: &OurSnapshot<'_>) -> RulesValues {
    let e = &s.output.eligibility;
    RulesValues {
        block: s.cutoff_block,
        eligible_memes_count: e.eligible_memes.len() as u64,
        season_sets: e
            .boostable
            .iter()
            .filter_map(|x| {
                let end = x.end? as u64;
                let start = x.start as u64;
                Some(SeasonSet { season: x.id as u64, start, end, count: end + 1 - start })
            })
            .collect(),
    }
}

fn compare_rules(
    ours: &OurSnapshot<'_>,
    rerun: Option<&OurSnapshot<'_>>,
    live: &ApiRules,
    upload_block: u64,
) -> RulesCheck {
    let mine = our_rules(ours);
    let at_live = rerun.filter(|r| r.cutoff_block == live.block()).map(our_rules);
    let theirs = RulesValues {
        block: live.block(),
        eligible_memes_count: live.eligible_memes_count(),
        season_sets: live.season_sets().to_vec(),
    };
    let mut diffs = Vec::new();
    let l0 = || classified(Class::A, Step::L0Cutoff, Some(Group::T2), &L0_CAUSES, Basis::Reproduced);
    if mine.block != theirs.block {
        // The shift itself is class A (T2) when it is the uploads' cutoff.
        let c = if theirs.block == upload_block { l0() } else { Classification::unexplained() };
        diffs.push(RulesDiff {
            field: RulesField::SnapshotBlock,
            ours: mine.block.to_string(),
            live: theirs.block.to_string(),
            classification: c,
        });
    }
    if mine.eligible_memes_count != theirs.eligible_memes_count {
        let c = match &at_live {
            Some(r) if r.eligible_memes_count == theirs.eligible_memes_count => l0(),
            _ => Classification::unexplained(),
        };
        diffs.push(RulesDiff {
            field: RulesField::EligibleMemesCount,
            ours: mine.eligible_memes_count.to_string(),
            live: theirs.eligible_memes_count.to_string(),
            classification: c,
        });
    }
    if mine.season_sets != theirs.season_sets {
        let c = match &at_live {
            Some(r) if r.season_sets == theirs.season_sets => l0(),
            _ => {
                let mut c = Classification::unexplained();
                c.hints.push(Hint {
                    group: Group::T5,
                    detail: "live season sets differ from the registry's (DEV-8, BUG-12): L2's LIVE_SEASONS".into(),
                });
                c
            }
        };
        let show = |v: &[SeasonSet]| {
            v.iter().map(|s| format!("{}:{}-{}", s.season, s.start, s.end)).collect::<Vec<_>>().join(" ")
        };
        diffs.push(RulesDiff {
            field: RulesField::SeasonSets,
            ours: show(&mine.season_sets),
            live: show(&theirs.season_sets),
            classification: c,
        });
    }
    RulesCheck { ours: mine, live: theirs, diffs }
}

fn season_word(v: &[SeasonSet]) -> B32 {
    let mut a = Abi::plain().uint(v.len() as u64);
    for s in v {
        a = a.uint(s.season).uint(s.start).uint(s.end).uint(s.count);
    }
    a.hash()
}

/// Compare our result for one cycle with the admitted live data.
///
/// `rerun`, when the upload's block is not `B_N`, is our TDH v1.4 result at
/// the upload's block, for L0. `notes` are the imported L2 and L3 notes.
pub fn compare(
    ours: &OurSnapshot<'_>,
    rerun: Option<&OurSnapshot<'_>>,
    live: &LiveInput,
    notes: &NoteSet,
    reg: &Registry,
    opts: &CompareOptions<'_>,
) -> Result<CompareResult, CompareError> {
    if ours.cycle_day != live.cycle_day {
        return Err(CompareError::CycleMismatch { ours: ours.cycle_day, live: live.cycle_day });
    }
    if notes.cycle_day() != live.cycle_day && !notes.is_empty() {
        return Err(CompareError::NotesCycle { notes: notes.cycle_day(), live: live.cycle_day });
    }
    let mut warnings = Vec::new();
    let live_block = live.consolidated.block();
    let our_side = Side::of(*ours, reg);
    let rerun_used = match rerun {
        Some(_) if live_block == ours.cutoff_block => {
            warnings.push("a rerun was supplied but the upload's block is B_N; it was not used".into());
            None
        }
        Some(r) if r.cutoff_block != live_block || r.cycle_day != ours.cycle_day => {
            warnings.push(format!(
                "the rerun is at block {} of cycle {}, not the upload's block {}; L0 was not run",
                r.cutoff_block, r.cycle_day, live_block
            ));
            None
        }
        Some(r) => Some(*r),
        None => {
            if live_block != ours.cutoff_block {
                warnings.push(format!(
                    "the upload's block {} is not B_N {}: L0 needs a rerun at the live block, which was not supplied",
                    live_block, ours.cutoff_block
                ));
            }
            None
        }
    };
    // The rerun's own transfers only: ours stop at B_N, so they cannot
    // stand for the history through the live block.
    let rerun_side = rerun_used.map(|r| Side::of(r, reg));
    let live_ids = live.consolidated.by_key();
    let live_ws = live.wallet.by_key();
    let ladder = Ladder {
        reg,
        ours: &our_side,
        rerun: rerun_side.as_ref(),
        notes,
        capture: live.api_capture.as_ref(),
        live_wallet_rows: &live_ws,
        reference: opts.reference,
    };

    let mut counts = FieldCounts::default();
    let mut diffs: Vec<RecordDiff> = Vec::new();
    let mut summaries = [LevelSummary::default(), LevelSummary::default()];
    // Identities explained by L4, which their wallets inherit.
    let mut l4_identities: BTreeSet<String> = BTreeSet::new();
    for (li, level) in [Level::Identity, Level::Wallet].into_iter().enumerate() {
        let ours_map = our_side.records(level);
        let live_map = match level {
            Level::Identity => &live_ids,
            Level::Wallet => &live_ws,
        };
        let s = &mut summaries[li];
        s.ours_records = ours_map.len() as u64;
        s.live_records = live_map.len() as u64;
        let keys: BTreeSet<&String> = ours_map.keys().chain(live_map.keys()).collect();
        for key in keys {
            let o = ours_map.get(key);
            let row = live_map.get(key).copied();
            let l = row.map(CmpRecord::from_live);
            let fields = match (o, &l) {
                (Some(o), Some(l)) => {
                    s.compared += 1;
                    let f = diff_records(level, o, l, &mut counts);
                    if f.is_empty() {
                        s.matched += 1;
                        continue;
                    }
                    s.differing += 1;
                    f
                }
                (Some(_), None) => {
                    s.only_ours += 1;
                    count_presence(level, &mut counts);
                    vec![]
                }
                (None, Some(_)) => {
                    s.only_live += 1;
                    count_presence(level, &mut counts);
                    vec![]
                }
                (None, None) => unreachable!("a key from one of the maps"),
            };
            let subject = Subject { level, key, ours: o, live_row: row, live: l.as_ref(), fields: &fields };
            let (classification, l1) = ladder.classify(&subject, &l4_identities);
            if level == Level::Identity && classification.step == Step::L4Timing {
                l4_identities.insert(key.clone());
            }
            s.by_class[classification.class.index()] += 1;
            diffs.push(RecordDiff {
                level,
                key: key.clone(),
                ours_final: o.map(|r| r.boosted_tdh),
                live_final: l.as_ref().map(|r| r.boosted_tdh),
                fields,
                classification,
                l1,
            });
        }
    }
    let [identity, wallet] = summaries;

    // Leaves.
    let mut leaves = Vec::new();
    for d in &diffs {
        let o = our_side.records(d.level).get(&d.key);
        let l = match d.level {
            Level::Identity => live_ids.get(&d.key).map(|r| CmpRecord::from_live(r)),
            Level::Wallet => live_ws.get(&d.key).map(|r| CmpRecord::from_live(r)),
        };
        let key = record_key_word(d.level, o, l.as_ref());
        let ch = d.classification.causes_hash();
        let class = d.classification.class.code();
        leaves.push(ShadowDiffLeaf {
            subject: d.level.subject(),
            key,
            shadow: d.ours_final.unwrap_or(0) as i64,
            live: d.live_final.unwrap_or(0) as i64,
            class,
            causes_hash: ch,
        });
        for f in d.fields.iter().filter(|f| f.field.is_token()) {
            let t = f.token.expect("token field");
            let (shadow, s_scale) = f.ours.leaf_value();
            let (live_v, l_scale) = f.live.leaf_value();
            let presence = u64::from(f.ours.is_present()) | (u64::from(f.live.is_present()) << 1);
            let fk = Abi::plain()
                .bytes32(&key)
                .uint(d.level.subject() as u64)
                .address(&reg.address_of(t.0))
                .uint256(&t.1 .0)
                .uint(f.field.code() as u64)
                .uint(s_scale as u64)
                .uint(l_scale as u64)
                .uint(presence)
                .hash();
            leaves.push(ShadowDiffLeaf { subject: 3, key: fk, shadow, live: live_v, class, causes_hash: ch });
        }
    }

    // Totals. An API total that differs from ours is accounted for by the
    // record differences only if the uploads sum to it and our total is the
    // sum of our records; it then takes the worst class of those records.
    // Otherwise it is class D. Every totals leaf counts in its class.
    let ours_t = our_totals(ours.output);
    let ours_r = our_record_sums(ours.output);
    let live_t = live_totals(live, reg);
    let worst = diffs.iter().map(|d| d.classification.class).max();
    let mut totals_by_class = [0u64; 4];
    if let Some(api) = &live.api_totals {
        let pairs = [
            (1u8, api.total_boosted_tdh(), ours_t.final_tdh, ours_r[0], live_t.final_tdh),
            (2, api.total_tdh(), ours_t.base, ours_r[1], live_t.base),
            (3, api.total_tdh_raw(), ours_t.raw, ours_r[2], live_t.raw),
            // The counts are the records themselves.
            (4, api.total_consolidated_wallets(), ours_t.identities, ours_t.identities, live_t.identities),
            (5, api.total_wallets(), ours_t.wallets, ours_t.wallets, live_t.wallets),
        ];
        for (code, api_v, ours_v, ours_records_v, upload_v) in pairs {
            if api_v == ours_v {
                continue;
            }
            if api_v != upload_v {
                warnings.push(format!("API total {} is {}, the uploads sum to {}", code, api_v, upload_v));
            }
            if ours_v != ours_records_v {
                warnings.push(format!("our total {} is {}, our records sum to {}", code, ours_v, ours_records_v));
            }
            let accounted = api_v == upload_v && ours_v == ours_records_v;
            let class = if accounted { worst.unwrap_or(Class::D) } else { Class::D };
            totals_by_class[class.index()] += 1;
            leaves.push(ShadowDiffLeaf {
                subject: 4,
                key: Abi::plain().uint(code as u64).hash(),
                shadow: ours_v as i64,
                live: api_v as i64,
                class: class.code(),
                causes_hash: causes_hash(&[]),
            });
        }
    }
    if live.api_totals.as_ref().map(|a| a.block() != live_block).unwrap_or(false) {
        warnings.push("the API totals are for another block than the uploads".into());
    }

    // The Rules level (opt-in).
    let rules = live.api_rules.as_ref().map(|r| compare_rules(ours, rerun_used.as_ref(), r, live_block));
    if let Some(rc) = &rules {
        for d in &rc.diffs {
            let (shadow, live_v, word) = match d.field {
                RulesField::SnapshotBlock => (rc.ours.block, rc.live.block, [0u8; 32]),
                RulesField::EligibleMemesCount => {
                    (rc.ours.eligible_memes_count, rc.live.eligible_memes_count, [0u8; 32])
                }
                RulesField::SeasonSets => (
                    rc.ours.season_sets.len() as u64,
                    rc.live.season_sets.len() as u64,
                    Abi::plain()
                        .bytes32(&season_word(&rc.ours.season_sets))
                        .bytes32(&season_word(&rc.live.season_sets))
                        .hash(),
                ),
            };
            leaves.push(ShadowDiffLeaf {
                subject: 5,
                key: Abi::plain().uint(d.field.code() as u64).bytes32(&word).hash(),
                shadow: shadow as i64,
                live: live_v as i64,
                class: d.classification.class.code(),
                causes_hash: d.classification.causes_hash(),
            });
        }
    }

    let mut causes: BTreeSet<Cause> = BTreeSet::new();
    for d in &diffs {
        causes.extend(d.classification.causes.iter().copied());
    }
    for d in rules.iter().flat_map(|r| r.diffs.iter()) {
        causes.extend(d.classification.causes.iter().copied());
    }
    let causes: Vec<Cause> = causes.into_iter().collect();

    // Every difference of a class, as `CompareResult::count` counts it:
    // records of both levels, API totals and the Rules level.
    let in_class = |c: Class| -> u64 {
        let rules_c = rules.iter().flat_map(|r| r.diffs.iter()).filter(|d| d.classification.class == c).count();
        identity.by_class[c.index()] + wallet.by_class[c.index()] + totals_by_class[c.index()] + rules_c as u64
    };
    let (n_d, n_c) = (in_class(Class::D), in_class(Class::C));
    let mut alerts = Vec::new();
    if n_d > 0 {
        alerts.push(Alert { level: AlertLevel::AL1, reason: format!("{} class D difference(s)", n_d) });
    }
    if n_c > 0 {
        alerts.push(Alert { level: AlertLevel::AL2, reason: format!("{} class C difference(s)", n_c) });
    }
    for s in live.sources.iter().filter(|s| !s.peer_conflicts().is_empty()) {
        let id = s.arweave_id().map(|i| i.to_string()).unwrap_or_default();
        let reason = format!(
            "{} peer-reported hash(es) name another file than {} {}",
            s.peer_conflicts().len(),
            id,
            s.served_by()
        );
        warnings.push(reason.clone());
        alerts.push(Alert { level: AlertLevel::AL2, reason });
    }
    if let Some(known) = &opts.known_causes {
        for c in causes.iter().filter(|c| !known.contains(c)) {
            alerts.push(Alert { level: AlertLevel::AL4, reason: format!("first appearance of {}", c) });
        }
    }

    let (l1_identities, l1_wallets) = if opts.l1_all_rows {
        (
            Some(l1::check_upload(
                live.consolidated.rows(),
                Level::Identity,
                Some(&live_ws),
                Some(&ours.output.eligibility),
                reg,
                opts.reference,
            )),
            Some(l1::check_upload(
                live.wallet.rows(),
                Level::Wallet,
                None,
                Some(&ours.output.eligibility),
                reg,
                opts.reference,
            )),
        )
    } else {
        (None, None)
    };

    let mut fields = Vec::new();
    for level in [Level::Identity, Level::Wallet] {
        for f in Field::ALL {
            if let Some((c, d)) = counts.0.get(&(level, f)) {
                fields.push(FieldCount { level, field: f, compared: *c, differing: *d });
            }
        }
    }
    let l4 = live.l4_status();
    if let L4Status::Unavailable { reason } = &l4 {
        warnings.push(reason.clone());
    }
    let notes_applied = diffs.iter().filter(|d| matches!(d.classification.step, Step::Note(_))).count() as u32;
    let diff_count = leaves.len() as u32;
    Ok(CompareResult {
        cycle_day: live.cycle_day,
        status: CompareStatus::Compared,
        sources: live.sources.clone(),
        cutoff: Some(CutoffCheck {
            ours: ours.cutoff_block,
            live: live_block,
            rerun: rerun_used.map(|r| r.cutoff_block),
        }),
        identity,
        wallet,
        fields,
        excluded_fields: EXCLUDED_BUG15.to_vec(),
        diffs,
        causes_hash: causes_hash(&causes),
        causes,
        diff_root: diff_root(&leaves),
        leaves,
        diff_count,
        totals: Some(Totals { ours: ours_t, live: live_t, api: live.api_totals.clone(), by_class: totals_by_class }),
        l4,
        rules,
        alerts,
        l1_identities,
        l1_wallets,
        t1_groups: our_side.movement.as_ref().map(|m| (m.groups, m.identities())),
        notes_applied,
        notes_rejected: notes.rejected.clone(),
        warnings,
    })
}
