//! One pass of the driver over every cycle in memory (ARCHITECTURE.md §2):
//! each cycle's state machine ([`node_api::sm::cycle`], moved only through
//! [`crate::sm::shell`]), signing (§2.3), the roster
//! (§2.4), what accepted gossip changes (§2.5), the outbox (§2.6),
//! certificates (§2.7), reports and the comparison (§2.8), evidence and
//! exclusion (§13.1), and the order of writes of §4.2.

use crate::core::{
    cert_roster, cert_signers, certificate_view, day_of, own_accounts, signers, Core, CycleMem, EarlyReport, Gate, Own,
    PeerCert, CERT_EVERY_SECS, DAY, KEEP_CYCLES, PEER_ROSTERS_PER_CYCLE, TOLERANCE_SECS,
};
use crate::inbound::roster_on_basis;
use crate::node::{Done, Job, Node, Purpose, Tick};
use crate::reports::{cycle_report_body, empty_compare_body, Computation};
use crate::sm::shell;
use node_api::hex::h32;
use node_api::ports::{
    CompareOutcome, ComparisonInput, Compute, ComputeOutcome, DataError, DataSource, NetEvent, ObjectKind, PeerRef,
    Prepared, ReportedUpload, SignerError, TopicKind,
};
use node_api::sm::cycle::{Event as CycleEvent, Gate as CycleGate, Phase, Stage};
use node_api::status::Outcome;
use node_api::status::{CompareView, HeaderView, SourceView};
use node_api::sync::{GrantQuery, ObjectQuery, SyncAnswer, SyncRequest};
use node_api::types::{
    class_code, reason_code, reason_words, Address, AlertKey, AlertLevel, CycleState, IdentityWeights, Reason,
    WaitReason,
};
use node_api::{PortError, B32};
use protocol::ce::TopLevel;
use protocol::certificate::{
    adopt, agreement, assemble_cycle, finalize, held_roots, merge, supersede, verify_with_local_roster,
    verify_with_peer_roster, CertError, Level, MergeOutcome, Supersession,
};
use protocol::exclusion::fault_accounts;
use protocol::messages::{
    boundary, Certificate, CompareReport, CompareStatus, CycleReport, CycleStatus, Evidence, Message, NotSignedReason,
    Roster, Vote,
};
use protocol::votes::{validate_vote, VoteError};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// What a pass leaves to do outside the lock.
pub(crate) struct Effects<I> {
    pub jobs: Vec<Job<I>>,
    pub published: u32,
}

impl<I> Default for Effects<I> {
    fn default() -> Self {
        Effects { jobs: Vec::new(), published: 0 }
    }
}

/// The record's code of a cycle that this node computed only after its
/// window had closed (P53 §2: it signs only open windows). Local: nothing
/// is published for such a cycle. Its keys say why
/// ([`crate::standing::missed_reason`]).
pub const WINDOW_CLOSED: &str = node_api::types::WINDOW_CLOSED;
/// A key's code when the window closed while the node ran but was still
/// catching up.
pub const BEHIND: &str = node_api::types::BEHIND;
/// A key's code on a cycle whose window closed before this data directory
/// first ran.
pub const BEFORE_START: &str = node_api::types::BEFORE_START;
/// The record's code of a cycle computed from an unchecked history: it is
/// recorded and never signed.
pub const UNCHECKED: &str = node_api::types::UNCHECKED;
/// The record's code of a cycle whose N-1 never gave weights here.
pub const WAITING_WEIGHTS: &str = node_api::types::WAITING_WEIGHTS;
/// The record's code of a cycle, and of its keys, whose window closed before
/// this node held its history: before the cycle whose history it took from
/// the network's agreement (D130), or computed only to catch up after its
/// first full check. It was never this node's to sign, and nothing is
/// published for it. Local, like [`WINDOW_CLOSED`]: not a P53 reason, and
/// never the holder's fault.
pub const BEFORE_HISTORY: &str = node_api::types::BEFORE_HISTORY;

/// How often the data source is polled, in protocol seconds.
const POLL_EVERY_SECS: u64 = 30;

/// Whether the data source's next poll is due at `now`. Also when the next
/// poll is further off than one interval: the clock stepped back (a time
/// sync after sleep, a VM resumed), and waiting for `next_at` would leave
/// the data source unpolled, and the validator without Ethereum's newest
/// final block, for as long as the clock went back (B132).
fn poll_due(now: u64, next_at: u64) -> bool {
    now >= next_at || next_at > now.saturating_add(POLL_EVERY_SECS)
}
/// The alert raised when no other validator has been connected for
/// [`NO_PEERS_AFTER_SECS`].
pub const NO_PEERS: &str = "NO_PEERS";

/// A key's day without a counting authorization, in its three cases: none
/// for the day, one from a wallet without TDH, one that doesn't count. Each
/// ends once a later day is fully granted.
const NOT_GRANTED_CODES: [&str; 3] = ["NOT_GRANTED", "NO_TDH", "NOT_COUNTED"];
/// Protocol seconds with no peer before `NO_PEERS` (ten minutes; on a
/// devnet at least a real minute).
pub const NO_PEERS_AFTER_SECS: u64 = 10 * 60;
/// How often a waiting cycle asks its data source again.
const INPUT_RETRY_SECS: u64 = 30;
/// How long the grant refresh before signing may take (ARCHITECTURE.md §2.3).
const GRANT_REFRESH_SECS: u64 = 30;
/// rc.8 catch-up: a wall-clock gap this long between two steps is a wake
/// from sleep (or a process that was stopped and continued).
const WAKE_GAP: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// rc.8 catch-up: protocol seconds between two rounds.
const CATCH_UP_GAP_SECS: u64 = 600;
/// rc.8 catch-up: a catch-up not done after this long (protocol seconds:
/// no peer, no history) stops; a later start, join or wake starts another.
const CATCH_UP_MAX_SECS: u64 = 12 * 3600;
/// The comparison: after `t_N + 30 min` plus up to 30 min (§2.8).
const COMPARE_AFTER_SECS: u64 = 30 * 60;
/// It retries every 30 minutes, and gives up as LIVE_GAP at `t_N + 24 h`.
const COMPARE_RETRY_SECS: u64 = 30 * 60;
const LIVE_GAP_AFTER_SECS: u64 = 24 * 3600;
/// Days that keep their records (some 220-290 MB each) for the comparison
/// at once, at most (`Node::let_go_records`): the newest and the one before
/// it, whose comparison could still wait for an external file until `t_N + 24 h`
/// when the next day is computed.
pub const COMPARE_RECORDS_HELD: usize = 2;

/// Of the days that hold records for the comparison (`held`: each day, and
/// whether it is exempt: its comparison is out, or a key can still sign
/// it), those that let them go: every day older than the newest `keep`,
/// unless exempt. The newest `keep` always keep theirs, so yesterday's
/// records stay while an older day's comparison runs.
fn records_to_let_go(held: &[(u32, bool)], keep: usize) -> Vec<u32> {
    let mut days: Vec<(u32, bool)> = held.to_vec();
    days.sort_unstable();
    let older = days.len().saturating_sub(keep);
    days[..older].iter().filter(|(_, exempt)| !exempt).map(|(d, _)| *d).collect()
}

/// A comparison's view when none was made (`SKIPPED`), with why when the
/// node let it go itself (`CompareView::skip_reason`).
fn not_compared(now: u64, skip_reason: Option<&str>) -> CompareView {
    CompareView {
        status: "SKIPPED".into(),
        identities_compared: 0,
        identities_differing: 0,
        wallets_compared: 0,
        wallets_differing: 0,
        by_class: [0; 4],
        totals: None,
        compared_unix: Some(now),
        skip_reason: skip_reason.map(str::to_string),
    }
}
/// The vote sync around the close starts this long before `close_N`.
pub const PRESYNC_BEFORE_CLOSE_SECS: u64 = 15 * 60;
/// Its rounds until `close_N + 5 min`: one every this many seconds.
pub const VOTE_SYNC_EVERY_SECS: u64 = 5 * 60;
/// Its rounds after that, until the final certificate.
pub const VOTE_SYNC_LATE_EVERY_SECS: u64 = 10 * 60;

/// Keeps a peer's CycleReport the gossip validator accepted, or one that
/// came early and was judged once its cycle's grants were resolved: the
/// first of its key, with the header it carries.
fn keep_cycle_report(
    store: &dyn node_api::Store,
    c: &mut CycleMem,
    network_id: &B32,
    r: CycleReport,
    ce: Vec<u8>,
) -> Result<(), PortError> {
    if c.reports.contains_key(&r.key_id) {
        return Ok(());
    }
    if let Some(h) = &r.body.header {
        c.headers.entry(h.root(network_id)).or_insert_with(|| h.clone());
    }
    store.put_object(r.cycle_day, ObjectKind::CycleReport, &ce)?;
    c.reports.insert(r.key_id, (r, ce));
    Ok(())
}

/// [`keep_cycle_report`] for a CompareReport.
fn keep_compare_report(
    store: &dyn node_api::Store,
    c: &mut CycleMem,
    r: CompareReport,
    ce: Vec<u8>,
) -> Result<(), PortError> {
    if c.compare_reports.contains_key(&r.key_id) {
        return Ok(());
    }
    store.put_object(r.cycle_day, ObjectKind::CompareReport, &ce)?;
    c.compare_reports.insert(r.key_id, (r, ce));
    Ok(())
}

/// Writes a cycle's record and its state, in one write, when either
/// changed since the last.
fn put_cycle(store: &dyn node_api::Store, c: &mut CycleMem, now: u64) -> Result<(), PortError> {
    shell::sync_view(c, now);
    if !c.record_changed() {
        return Ok(());
    }
    c.record.updated_unix = now;
    let state = node_api::sm::cycle::persist(&c.sm);
    store.put_cycle_with_state(&c.record, &state)?;
    c.saved = Some(c.record.clone());
    c.saved_state = Some(state);
    Ok(())
}

/// A reason that does not change is logged again after this long,
/// protocol seconds (and at least a real minute).
const JOIN_LOG_EVERY_SECS: u64 = 3_600;
/// How long after a cycle's final time a D130 attempt asks for it, protocol
/// seconds: the peers publish their FINAL certificates at the final time.
pub(crate) const JOIN_AFTER_FINAL_SECS: u64 = 120;

/// When an attempt asks for `today`'s certificate as soon as it can be
/// FINAL: its normal window's final time and [`JOIN_AFTER_FINAL_SECS`].
pub(crate) fn final_trigger(today: u32) -> u64 {
    protocol::window::Window::normal(today).final_at() + JOIN_AFTER_FINAL_SECS
}

/// The join machine's configuration for this run ([`crate::sm::join`]).
pub(crate) fn join_cfg(shared: &crate::node::Shared) -> crate::sm::join::Cfg {
    crate::sm::join::Cfg {
        network_mode: shared.config.config.ethereum.history.mode == node_api::config::HistoryChoice::Network,
        log_gap: JOIN_LOG_EVERY_SECS.max(60 * u64::from(shared.clock.scale())),
    }
}

/// One step of the join machine on `core`: the transition logged, an
/// illegal move reported, and the effects that need nothing of the driver
/// performed here (alerts, log lines); the rest are returned.
pub(crate) fn join_step_logged(
    shared: &crate::node::Shared,
    core: &mut Core,
    e: crate::sm::join::Event,
    now: u64,
) -> Vec<crate::sm::join::Effect> {
    use crate::sm::join::{step, Effect, JoinAlert, MACHINE};
    let cfg = join_cfg(shared);
    let from = core.join.clone();
    let (to, fx) = step(&cfg, from.clone(), e.clone(), now);
    if from != to || !fx.is_empty() {
        node_api::sm::transition(MACHINE, 1, now, &from, &e, &to, &fx);
    }
    if from.note != to.note || from.permille != to.permille {
        core.changed = true;
    }
    core.join = to;
    let mut rest = Vec::new();
    for f in fx {
        match f {
            Effect::Illegal { from, event } => node_api::sm::illegal(MACHINE, &from, &event),
            Effect::Log(line) => tracing::info!("{}", line.words()),
            Effect::Alert(a) => {
                let level = match a {
                    JoinAlert::ImportRefused { .. } => AlertLevel::AL2,
                    _ => AlertLevel::AL1,
                };
                core.alert(level, a.code(), a.day(), a.words());
            }
            Effect::ClearAlert { code, day } => match day {
                Some(d) => core.clear_alert(&format!("{}:{d}", code.code())),
                None => core.clear_alert(code.code()),
            },
            other => rest.push(other),
        }
    }
    rest
}

/// The data source's typed answer to a confirmation, for the join machine
/// (whose events carry their own serde form). The words are the ones the
/// note showed before the answer was typed.
fn confirm_error(r: Result<(), node_api::ports::ConfirmError>) -> Result<(), crate::sm::join::ConfirmError> {
    use crate::sm::join::ConfirmError as J;
    use node_api::ports::ConfirmError as E;
    match r {
        Ok(()) => Ok(()),
        Err(E::NotTheAgreedRoot { day }) => Err(J::NotTheAgreedRoot { day }),
        Err(E::OtherCycle { held, day }) => Err(J::OtherCycle { held, day }),
        Err(e @ E::NoAgreement { .. }) => Err(J::NoAgreement { detail: e.to_string() }),
        Err(e @ E::Store { .. }) => Err(J::Store { detail: PortError::from(e).to_string() }),
    }
}

/// Whether this node holds a lease of its own for the window of the eight
/// cycles before `today` (any account recorded live in one of them): a node
/// that was live then needs no lease or exclusion timeline from peers, and
/// asks for none (security re-review N1).
pub(crate) fn holds_own_lease(lease: &protocol::lease::LeaseBook, today: u32) -> bool {
    crate::sm::lease::holds_own_lease(lease, today)
}

/// The accounts, as this node places their keys, that must sign a
/// certificate on another roster before its roster counts for the day's
/// size or for a short lease.
pub(crate) const PEER_ROSTER_SIGNERS_MIN: usize = 2;

/// The first day the network surely ran, so a day of the week before it
/// with no lease entry is no missed day: a devnet's first, a later chain's
/// first (D168), mainnet's first; on another network the earliest history
/// checkpoint or agreed day this node knows of, else none known (0). With
/// none known, every node has missed days in such a network's first week,
/// so a certificate on a made-up roster can start a refill there: at most
/// one a day, which adds only accounts that voted.
pub(crate) fn network_ran_from(shared: &crate::node::Shared, core: &Core) -> u32 {
    let net = &shared.network;
    if let (Some(g), true) = (&shared.devnet, shared.is_devnet()) {
        return g.first_day.max(net.first_signed_day);
    }
    if net.chain >= 2 {
        return net.first_signed_day;
    }
    if net.is_mainnet_id() {
        return node_api::display::MAINNET_FIRST_DAY;
    }
    let checkpoint = shared.history_checkpoints().iter().map(|c| c.cycle_day).min();
    checkpoint.into_iter().chain(core.settings.agreed_day).min().unwrap_or(0)
}

/// The days of the week before `today` the lease holds nothing of
/// ([`crate::sm::lease_catchup::missed_days`]).
fn missed_days_now(shared: &crate::node::Shared, core: &Core, today: u32) -> Vec<u32> {
    crate::sm::lease_catchup::missed_days(&core.lease, today, network_ran_from(shared, core))
}

/// The lease catch-up's `short` ([`crate::sm::lease_catchup`]): a
/// certificate of today or yesterday checked on another validator's roster
/// showed the lease short, and the lease holds no entry for a day of the
/// week before today on which the network ran.
pub(crate) fn lease_short_now(shared: &crate::node::Shared, core: &Core, today: u32) -> bool {
    crate::sm::lease_catchup::short_now(core.lease_short, &missed_days_now(shared, core, today), today)
}

use node_api::sync::VOTE_PAGES_MAX;

/// Whether the paging of a peer's votes ends at this page (`page`, 0 for
/// the first), which says more follow: it holds no vote, its cursor stands
/// still or goes back, or it is the last of [`VOTE_PAGES_MAX`]. Such a peer
/// would otherwise be asked for pages for ever (N10); its answer counts as
/// failed.
pub(crate) fn votes_page_stuck(page: u16, request: &SyncRequest, r: &Result<SyncAnswer, PortError>) -> bool {
    match (r, request) {
        (Ok(SyncAnswer::Votes { votes, more: true, next_after, .. }), SyncRequest::Votes { after, .. }) => {
            votes.is_empty()
                || next_after.is_none_or(|n| after.is_some_and(|a| n <= a))
                || usize::from(page) + 1 >= VOTE_PAGES_MAX
        }
        _ => false,
    }
}

/// The cursor whose next page of votes starts at `key` (votes come in
/// ascending keyId): the keyId one below it, none for the lowest.
fn key_before(key: &B32) -> Option<B32> {
    let mut k = *key;
    for b in k.iter_mut().rev() {
        if *b > 0 {
            *b -= 1;
            return Some(k);
        }
        *b = 0xff;
    }
    None
}

/// The keys a certificate's bitfields mark as signers.
fn signer_count(x: &Certificate) -> usize {
    x.groups.iter().flat_map(|g| g.bitfield.iter()).map(|b| b.count_ones() as usize).sum()
}

/// What a peer's answer to the votes asked before signing tells the cycle
/// machine (B144): a peer counts once its last page is in; a page that
/// stopped ([`votes_page_stuck`]) or a failed answer is no answer in full,
/// so another peer is asked, and this one again after 30 s.
pub(crate) fn votes_ask_event(day: u32, peer: &PeerRef, r: &Result<SyncAnswer, PortError>, stuck: bool) -> CycleEvent {
    match r {
        Ok(SyncAnswer::Votes { cycle_day, more, .. }) if *cycle_day == day && !stuck => {
            CycleEvent::AskAnswered { peer: peer.0.clone(), full: !*more }
        }
        _ => CycleEvent::AskFailed { peer: peer.0.clone() },
    }
}

fn peers_for(core: &Core, n: usize, salt: u32) -> Vec<PeerRef> {
    let all: Vec<&PeerRef> = core.peers.iter().collect();
    if all.is_empty() {
        return vec![];
    }
    let start = salt as usize % all.len();
    (0..all.len().min(n)).map(|i| all[(start + i) % all.len()].clone()).collect()
}

fn base64url(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in b.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, x)| acc | (u32::from(*x) << (16 - 8 * i)));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

impl<D, C> Node<D, C>
where
    D: DataSource + 'static,
    C: Compute<Input = D::Input> + 'static,
{
    // ------------------------------------------------------------ inputs

    pub(crate) fn apply_event(
        &self,
        core: &mut Core,
        e: NetEvent,
        fx: &mut Effects<D::Input>,
    ) -> Result<(), PortError> {
        match e {
            NetEvent::PeerConnected(p) => {
                // Votes of open windows, after (re)connecting (P53 §8.3).
                let open: Vec<u32> =
                    core.cycles.iter().filter(|(_, c)| c.window.signing_open(core.now)).map(|(d, _)| *d).collect();
                for d in open {
                    core.wanted_votes.insert((d, p.clone()));
                }
                core.peers.insert(p);
                core.changed = true;
            }
            NetEvent::PeerDisconnected(p) => {
                core.peers.remove(&p);
                core.changed = true;
            }
            // The network's own alerts (`ONION_UNREACHABLE`): AL3, a
            // degraded node; cleared when the network says so.
            NetEvent::Alert { code, message: Some(m) } => core.alert(AlertLevel::AL3, &code, None, m),
            NetEvent::Alert { code, message: None } => core.clear_alert(&code),
            NetEvent::Warning(w) => {
                if !core.net_warnings.contains(&w) {
                    core.net_warnings.push(w);
                    if core.net_warnings.len() > 8 {
                        core.net_warnings.remove(0);
                    }
                    core.changed = true;
                }
            }
            NetEvent::Accepted(inb) => {
                let inb = *inb;
                self.apply_message(core, inb.message, inb.ce, &inb.from, fx)?;
            }
        }
        Ok(())
    }

    fn apply_message(
        &self,
        core: &mut Core,
        m: Message,
        ce: Vec<u8>,
        from: &PeerRef,
        fx: &mut Effects<D::Input>,
    ) -> Result<(), PortError> {
        let store = self.shared.store.clone();
        match m {
            // The validator put the vote in its cycle's set; keep its bytes.
            Message::Vote(v) => {
                if core.cycles.contains_key(&v.cycle_day) {
                    store.put_object(v.cycle_day, ObjectKind::Vote, &ce)?;
                }
            }
            // The validator kept the grant when it accepted it (checked once,
            // off this lock); nothing is validated again here.
            Message::Grant(_) | Message::DelegateGrant(_) => {}
            Message::Certificate(cert) => self.receive_certificate(core, cert, &ce, from, fx)?,
            Message::CycleReport(r) => {
                let Some(c) = core.cycles.get_mut(&r.cycle_day) else { return Ok(()) };
                keep_cycle_report(&*store, c, &self.shared.network.network_id, r, ce)?;
            }
            Message::CompareReport(r) => {
                let Some(c) = core.cycles.get_mut(&r.cycle_day) else { return Ok(()) };
                keep_compare_report(&*store, c, r, ce)?;
            }
            Message::Evidence(e) => self.receive_evidence(core, e, ce, false)?,
            Message::Roster(_) | Message::TProof(_) => {}
        }
        Ok(())
    }

    pub(crate) fn apply_done(
        &self,
        core: &mut Core,
        d: Done<D::Input>,
        fx: &mut Effects<D::Input>,
    ) -> Result<(), PortError> {
        // A job that ran without a panic ends a PANIC alert about it.
        if !matches!(d, Done::Panicked(..)) {
            let (job, day) = d.key().subject();
            core.alert_ok("PANIC", day, Some(&job));
            // The computation came back, with a result or none: one that
            // kept starting is over (a day with no result is said by its own
            // alert).
            if let Done::Computed(day, _) = &d {
                core.alert_ok("COMPUTE_STUCK", Some(*day), None);
            }
        }
        match d {
            Done::Poll(Ok(_)) => {
                // A poll that answered ends the DATA_SOURCE a failed one
                // raised.
                core.alert_ok("DATA_SOURCE", None, None);
                let now = core.now;
                poll_warning(&mut core.net_warnings, &mut core.poll_failing_since, now, None);
                core.changed = true;
            }
            Done::Poll(Err(PortError::NotYet(w))) => return Err(PortError::NotYet(w)),
            Done::Poll(Err(e)) => {
                let now = core.now;
                match poll_failure(&e, self.shared.eth_horizon_at(now), now) {
                    PollFailure::PastHorizon => {
                        tracing::info!("past the Ethereum fork horizon in force: {e}");
                        core.alert_ok("DATA_SOURCE", None, None);
                        let before = core.net_warnings.len();
                        core.net_warnings.retain(|w| !w.starts_with("the data source"));
                        core.poll_failing_since = None;
                        if core.net_warnings.len() != before {
                            core.changed = true;
                        }
                    }
                    PollFailure::Passing => {
                        if poll_warning(&mut core.net_warnings, &mut core.poll_failing_since, now, Some(&e)) {
                            core.changed = true;
                        }
                    }
                    PollFailure::Alert => {
                        core.alert(
                            AlertLevel::AL2,
                            "DATA_SOURCE",
                            None,
                            format!("the data source does not answer: {e}"),
                        );
                    }
                }
            }
            Done::Input(day, r) => self.on_input(core, day, r, fx)?,
            Done::Computed(day, o) => self.on_computed(core, day, o, &mut fx.jobs)?,
            Done::Compared(day, r) => self.on_compared(core, day, r)?,
            Done::Answer(purpose, peer, request, r) => self.on_answer(core, purpose, peer, request, r, fx)?,
            Done::Grants(purpose, peer, checked) => {
                Self::refresh_answered(core, &purpose);
                let now = core.now;
                let crate::grantsync::Checked { kept, missed } = checked;
                let brought: Vec<B32> = kept.iter().map(|g| g.grant_hash()).collect();
                let capped = crate::grantsync::keep(core, kept, now);
                if matches!(purpose, Purpose::Grants) {
                    crate::grantsync::answered(core, &peer, &brought, &capped, missed);
                }
                if purpose == Purpose::GrantBook {
                    use crate::sm::grant_reask::{step, Event};
                    core.reask = step(core.reask, Event::Answered, now).0;
                }
            }
            Done::Joined(seq, r) => self.on_joined(core, seq, r, fx)?,
            Done::Chained(r) => self.on_chained(core, r),
            Done::Leased(lease, seeded, served) => {
                use crate::sm::lease_catchup::{away_at_week_start, missed_days, LeaseEvent, Part};
                let now = core.now;
                let asked = core.lease_catchup.certs == Part::Running || core.lease_catchup.refill == Part::Running;
                self.lease_step(core, LeaseEvent::Ended { seed: seeded, served }, now);
                // A lease seen short was judged before these entries: the
                // next certificate checked on another roster judges it
                // again. One no peer served stays short, for the retry.
                if asked && served {
                    core.lease_short = None;
                }
                let today = day_of(now);
                let ran_from = network_ran_from(&self.shared, core);
                let missed_before = missed_days(&core.lease, today, ran_from);
                // A lease seeded from a checkpoint is not this node's own:
                // it was not live then, so it takes the network's exclusion
                // timeline as a joining node does (P53 §13.1), also when the
                // seed came with one peer and the timeline's second came
                // later.
                let walked = !matches!(
                    core.timeline.run,
                    crate::sm::timeline::Run::Idle | crate::sm::timeline::Run::Retry { .. }
                );
                if seeded == crate::sm::lease_catchup::SeedOutcome::Done && !walked {
                    crate::sm::timeline_shell::joined(core);
                }
                let mut changed = false;
                for (cid, d) in lease {
                    if core.lease.last_vote(&cid, d) != Some(d) {
                        core.lease.record(cid, d);
                        changed = true;
                    }
                }
                if changed {
                    core.dirty.lease = true;
                    for c in core.cycles.values_mut() {
                        c.roster_dirty = true;
                    }
                }
                // Peers' certificates filled in days of the week this node
                // heard nothing of, the week's first among them: it is new
                // this week or back after days away, so the exclusions of
                // those days are not its own either. It takes their timeline
                // from the certificates as a joining node does (P53 §13.1),
                // unless its book holds a fault it recorded or a walk runs.
                let filled = missed_before.len() - missed_days(&core.lease, today, ran_from).len();
                let walking = matches!(core.timeline.run, crate::sm::timeline::Run::Running { .. });
                let away = away_at_week_start(&missed_before, today, ran_from);
                if asked && filled > 0 && away && !walking && !core.exclusions.holds_faults() {
                    tracing::info!(
                        cycle = today,
                        days = filled,
                        "lease: peers' certificates filled in {filled} day(s) of the week this validator heard \
                         nothing of; it also takes the exclusion timeline of those days from them"
                    );
                    crate::sm::timeline_shell::joined(core);
                }
            }
            Done::Timeline(t) => self.on_timeline(core, t)?,
            Done::Backfilled(day, outcome) => {
                let now = core.now;
                if let Some((warn, line)) = core.backfill.took(day, outcome, now) {
                    if warn {
                        tracing::warn!(cycle = day, "{line}");
                    } else {
                        tracing::info!(cycle = day, "{line}");
                    }
                }
            }
            Done::Panicked(key, msg) => {
                use crate::node::JobKey;
                let (what, day) = match &key {
                    JobKey::Poll => ("the data source's poll".to_string(), None),
                    JobKey::Input(d) => (format!("cycle {d}'s input"), Some(*d)),
                    JobKey::Compute(d) => (format!("cycle {d}'s computation"), Some(*d)),
                    JobKey::Compare(d) => (format!("cycle {d}'s comparison"), Some(*d)),
                    JobKey::Request(..) => ("a sync request".to_string(), None),
                    JobKey::Join => {
                        let now = core.now;
                        // Only the machine's own walk is lost: a given-up
                        // walk's job is no walk of the machine's.
                        if core.walk_watch.lost().current {
                            let lost = crate::sm::join::Event::WalkLost { detail: msg.clone() };
                            let rest = join_step_logged(&self.shared, core, lost, now);
                            self.join_effects(core, rest, None, &mut fx.jobs)?;
                        }
                        self.release_walk(core, &mut fx.jobs);
                        ("taking the network's history".to_string(), None)
                    }
                    JobKey::Chain => {
                        self.on_chained(core, Err("the run panicked".into()));
                        ("checking the network's recent days from the checkpoint".to_string(), None)
                    }
                    JobKey::Lease => {
                        let now = core.now;
                        self.lease_step(core, crate::sm::lease_catchup::LeaseEvent::Lost, now);
                        ("the lease from peers' certificates".to_string(), None)
                    }
                    JobKey::Timeline => {
                        crate::sm::timeline_shell::walked(core, None);
                        ("the exclusion timeline from peers' certificates".to_string(), None)
                    }
                    JobKey::Backfill(d) => {
                        let now = core.now;
                        let refused = crate::backfill::Outcome::Refused("its job panicked".into());
                        let _ = core.backfill.took(*d, refused, now);
                        (format!("working chain TDH day {d} out again"), Some(*d))
                    }
                };
                // A computation that failed is tried again: its input is
                // asked for anew.
                if let (JobKey::Compute(_), Some(d)) = (&key, day) {
                    self.compute_lost(core, d);
                }
                core.alert_about(
                    AlertLevel::AL1,
                    "PANIC",
                    day,
                    &key.subject().0,
                    // It tries that part again (a computation's input is
                    // asked for anew above; every other job runs again on
                    // a later pass).
                    // One sentence and the one action (docs/ui-words.md).
                    format!(
                        "Part of the validator hit a program error and is trying that part again. If it shows two \
                         days in a row, report it on 6529.io/validator. ({what}: {msg})"
                    ),
                );
            }
        }
        shell::drain(core);
        Ok(())
    }

    /// D130 step 5: the walk ended. With the history imported, the agreed
    /// cycle M is computed next, from M on, and its root confirmed in
    /// `on_computed`; the cycles before M are this node's no more
    /// ([`Self::close_before_history`]). The shell of [`crate::sm::join`].
    ///
    /// `seq` is the walk's number: a walk the shell gave up
    /// ([`crate::sm::walk_watch`]) is not the machine's any more
    /// ([`Self::on_given_up_walk`]).
    fn on_joined(
        &self,
        core: &mut Core,
        seq: u64,
        r: Result<crate::node::JoinFound, crate::sm::join::Why>,
        fx: &mut Effects<D::Input>,
    ) -> Result<(), PortError> {
        if core.walk_watch.ended(seq).current {
            self.walk_ended(core, r, fx)?;
        } else {
            self.on_given_up_walk(core, r, fx)?;
        }
        self.release_walk(core, &mut fx.jobs);
        Ok(())
    }

    /// The machine's walk ended: `WalkEnded`, and its effects.
    fn walk_ended(
        &self,
        core: &mut Core,
        r: Result<crate::node::JoinFound, crate::sm::join::Why>,
        fx: &mut Effects<D::Input>,
    ) -> Result<(), PortError> {
        use crate::sm::join::{Agreed, Event, Found, Hist};
        let now = core.now;
        let result = match &r {
            Ok(f) => Ok(Found {
                day: f.agreed.cycle_day,
                cycle_root: f.agreed.cycle_root,
                how: Agreed {
                    agreed: u32::try_from(f.agreed.peers_agreed).unwrap_or(u32::MAX),
                    asked: u32::try_from(f.agreed.peers_asked).unwrap_or(u32::MAX),
                    checkpoint: f.sources.checkpoint,
                },
            }),
            Err(why) => Err(why.clone()),
        };
        let hist = Hist::from(&self.shared.chain.history_state());
        let peers = u32::try_from(core.peers.len()).unwrap_or(u32::MAX);
        let rest = join_step_logged(&self.shared, core, Event::WalkEnded { result, hist, peers }, now);
        self.join_effects(core, rest, r.ok(), &mut fx.jobs)
    }

    /// A walk given up ([`crate::sm::walk_watch`]) ended after all. Its
    /// failure is nobody's: the machine's walk, if any, is a newer one. A
    /// history it found is used: it ends the machine's walk (one held while
    /// this job ran), or with none running its lease, grants and sources are
    /// kept as `RecordJoin` keeps them (the pass already took the imported
    /// history to the machine). A given-up walk stops before the import and
    /// is never given up at it (`Worker::join`), so one finds a history only
    /// when it was given up after its import while the node still sought
    /// its history: the data source not yet saying it holds the import.
    fn on_given_up_walk(
        &self,
        core: &mut Core,
        r: Result<crate::node::JoinFound, crate::sm::join::Why>,
        fx: &mut Effects<D::Input>,
    ) -> Result<(), PortError> {
        use crate::sm::join::Hist;
        use crate::sm::walk_watch::hhmm;
        let at = core.walk_watch.given_up.map_or_else(|| "earlier".to_string(), |g| format!("at {}", hhmm(g.at)));
        match r {
            Err(why) => {
                tracing::info!("history: the walk given up {at} ended ({}); its answer is not used", why.words());
                Ok(())
            }
            Ok(found) => {
                let day = found.agreed.cycle_day;
                tracing::info!("history: the walk given up {at} took the history of cycle {day} after all; it is used");
                if core.join.walk_running() {
                    core.walk_watch.supersede();
                    return self.walk_ended(core, Ok(found), fx);
                }
                let imported = Hist::from(&self.shared.chain.history_state()) == Hist::Imported { day };
                let now = core.now;
                self.record_join(core, found, imported, now)
            }
        }
    }

    /// The machine's walk held while a given-up walk's job ran: its job goes
    /// out once no walk job is out.
    fn release_walk(&self, core: &mut Core, jobs: &mut Vec<Job<D::Input>>) {
        // Today as it is now, not as it was when the walk was held: the
        // given-up job can end after midnight.
        if let Some((_, seq)) = core.walk_watch.release(core.now) {
            tracing::info!("history: the walk given up has stopped; asking peers again");
            jobs.push(Job::Join(day_of(core.now), seq));
        }
    }

    /// The shell's watch over the machine's walk ([`crate::sm::walk_watch`]),
    /// before each pass: its progress, and a walk with nothing new for ten
    /// minutes while the node seeks its history given up, as a failed walk
    /// (`WalkEnded` with an error, row 16). The machine is unchanged: its
    /// retry ladder asks again.
    fn watch_walk(
        &self,
        core: &mut Core,
        now: u64,
        hist: crate::sm::join::Hist,
        peers: u32,
        jobs: &mut Vec<Job<D::Input>>,
    ) -> Result<(), PortError> {
        use crate::sm::join::{Event, Phase, Why};
        use crate::sm::walk_watch::{given_up_detail, given_up_line, Progress};
        let leaves = || {
            let h = self.shared.history.lock().unwrap_or_else(|p| p.into_inner()).clone();
            h.and_then(|h| h.bundle_progress()).map(|(taken, _)| taken)
        };
        let progress = core.join.walk.as_ref().map(|w| Progress {
            stage: w.stage.clone(),
            leaves: leaves(),
            steps: self.shared.walk_steps.load(Ordering::SeqCst),
        });
        core.walk_watch.observe(now, progress);
        if !matches!(core.join.phase, Phase::Seeking { .. }) {
            return Ok(());
        }
        let scale = self.shared.clock.scale();
        let Some(c) = core.walk_watch.stalled(now, scale).cloned() else { return Ok(()) };
        let Some(seq) = core.walk_watch.give_up(now) else { return Ok(()) };
        // Under the core lock, as the walk reads it (`Worker::join_stage`).
        self.shared.walk_given_up.fetch_max(seq, Ordering::SeqCst);
        tracing::info!("{}", given_up_line(&c, scale, now));
        let result = Err(Why::Unavailable { detail: given_up_detail(&c, scale, now) });
        let rest = join_step_logged(&self.shared, core, Event::WalkEnded { result, hist, peers }, now);
        self.join_effects(core, rest, None, jobs)
    }

    /// After each pass: a retry the machine's ladder made due that did not
    /// start is logged with why, when the reason changes and every ten
    /// minutes while it lasts ([`crate::sm::walk_watch::Watch::skip_line`]).
    fn log_skipped_retry(&self, core: &mut Core, now: u64, hist: crate::sm::join::Hist, need: u32, ready: bool) {
        use crate::sm::join::{Hist, Note, Phase};
        use crate::sm::walk_watch::{hhmm, skip_log_secs, Skip};
        let due = match core.join.phase {
            Phase::Seeking { next_at } if now >= next_at => Some(next_at),
            _ => None,
        };
        let connected = u32::try_from(core.peers.len()).unwrap_or(u32::MAX);
        let skip = due.and_then(|_| {
            let w = &core.walk_watch;
            match (&core.join.walk, w.held, w.given_up) {
                (Some(_), Some(_), Some(g)) => Some(Skip::Held { at: g.at }),
                (Some(run), _, _) => {
                    let moved = w.current.as_ref().map_or(run.at, |c| c.moved_at);
                    Some(Skip::Running { since: run.at, stage: run.stage.clone(), quiet: now.saturating_sub(moved) })
                }
                (None, ..) if hist == Hist::Checking => Some(Skip::Checking),
                (None, ..) if !ready => Some(Skip::NotReady),
                (None, ..) if connected < need.max(1) => Some(Skip::Peers { connected, need: need.max(1) }),
                (None, ..) => None,
            }
        });
        let said = matches!(core.join.note, Some(Note::PeersWaiting { .. }));
        let scale = self.shared.clock.scale();
        if core.walk_watch.skip_line(now, skip.as_ref(), skip_log_secs(scale), said) {
            if let (Some(s), Some(at)) = (&skip, due) {
                // A start's first attempt is due from protocol time 0.
                let due = match at {
                    0 => "an attempt is due and".to_string(),
                    at => format!("the attempt due at {}", hhmm(at)),
                };
                tracing::info!("history: {due} waits: {}", s.words(scale));
            }
        }
    }

    /// Performs the join machine's effects that need the driver, in order.
    /// `found`: the walk's whole result, which `RecordJoin` keeps.
    fn join_effects(
        &self,
        core: &mut Core,
        effects: Vec<crate::sm::join::Effect>,
        mut found: Option<crate::node::JoinFound>,
        jobs: &mut Vec<Job<D::Input>>,
    ) -> Result<(), PortError> {
        use crate::sm::join::Effect;
        use crate::sm::walk_watch::hhmm;
        let now = core.now;
        for e in effects {
            match e {
                // One walk job at a time: a walk started while a given-up
                // walk's job runs is held until it ends (`release_walk`).
                Effect::StartWalk { today } => match core.walk_watch.start(today, now) {
                    Some(seq) => jobs.push(Job::Join(today, seq)),
                    None => {
                        let at = core.walk_watch.given_up.map_or_else(String::new, |g| format!(" at {}", hhmm(g.at)));
                        tracing::info!("history: the next walk starts once the one given up{at} stops");
                    }
                },
                Effect::CloseBefore { day } => self.close_before_history(core, day)?,
                Effect::Joined => crate::sm::timeline_shell::joined(core),
                Effect::RecordJoin { day, imported } => {
                    if let Some(f) = found.take() {
                        self.record_join(core, f, imported, now)?;
                    }
                    let _ = day;
                }
                // The grants lane's machine asks for the agreed roster's
                // grants once this node has weights (`grantsync::want_for_join`
                // in `record_join`).
                Effect::AskJoinGrants => {}
                Effect::HeldFrom => {
                    if core.settings.history_from_unix.is_none() {
                        core.settings.history_from_unix = Some(now);
                        core.dirty.settings = true;
                    }
                    core.history_from_checked = true;
                }
                // Performed where the data source answers (`confirm_history`).
                Effect::Confirm { .. } | Effect::Drop { .. } => {}
                // Performed by `join_step_logged`.
                Effect::Alert(_) | Effect::ClearAlert { .. } | Effect::Log(_) | Effect::Illegal { .. } => {}
            }
        }
        Ok(())
    }

    /// What the walk brought besides the agreement (the machine's
    /// `RecordJoin`): the catch-up "the join", the agreed roster's grants,
    /// who served the history (D156), the lease of the days before; with the
    /// history imported, the agreed cycle's record and the node's first day.
    fn record_join(
        &self,
        core: &mut Core,
        found: crate::node::JoinFound,
        imported: bool,
        now: u64,
    ) -> Result<(), PortError> {
        let crate::node::JoinFound { agreed: a, lease, grants, sources } = found;
        let m = a.cycle_day;
        // rc.8: what the network holds of today, once joined.
        core.catch_up = Some(crate::core::CatchUp::new("the join", now));
        // Kept in the settings book, and asked for once this node
        // has weights to check them by.
        crate::grantsync::want_for_join(core, grants);
        // D156: who served the history, kept across restarts.
        if core.settings.history_sources.as_ref() != Some(&sources) {
            tracing::info!(
                cycle = m,
                machines = sources.machines.len(),
                "history: {}",
                crate::sources::note(&sources).unwrap_or_else(|| "no machine served it".into())
            );
            core.settings.history_sources = Some(sources);
            core.dirty.settings = true;
        }
        // The lease the walk rebuilt from the certificates it verified. It
        // can come after rosters were built (the agreed root may be
        // reproduced while the walk still takes it, over Tor): those not yet
        // certified are built again.
        let mut leased = false;
        for (cid, d) in lease {
            if core.lease.last_vote(&cid, d) != Some(d) {
                core.lease.record(cid, d);
                leased = true;
            }
        }
        if leased {
            core.dirty.lease = true;
            for c in core.cycles.values_mut() {
                c.roster_dirty = true;
            }
        }
        if !imported {
            // The data source took the bundle when the walk handed it over,
            // and the node already reproduced the agreed root (or the root
            // differed and the bundle is dropped): only the lease was still
            // to come.
            tracing::info!(cycle = m, "history: the signers of the cycles up to the agreed one are in");
            return Ok(());
        }
        tracing::info!(
            cycle = m,
            peers_agreed = a.peers_agreed,
            peers_asked = a.peers_asked,
            history_root = %h32(&a.history.root),
            history_count = a.history.count,
            cycle_root = %h32(&a.cycle_root),
            "history: the agreed bundle is imported; reproducing the agreed cycle's root"
        );
        let first = core.cycles.keys().next().copied().unwrap_or(m + 1);
        for d in m..first {
            let mut c = CycleMem::new_closed(d, now);
            put_cycle(&*self.shared.store, &mut c, now)?;
            core.cycles.insert(d, c);
        }
        if core.settings.first_day != Some(m) {
            core.settings.first_day = Some(m);
            core.dirty.settings = true;
        }
        core.changed = true;
        Ok(())
    }

    /// The cycles before `m`, the cycle whose history the node took from the
    /// network's agreement, that it has not computed: closed for good, with
    /// [`BEFORE_HISTORY`], and the node's first day becomes `m`. The data
    /// source holds no history before the agreed cycle and cycles are
    /// computed strictly in order, so one of them left open would hold up the
    /// agreed cycle and every cycle after it: round 1's blocker, a node set
    /// up before the network's first STRONG cycle, or whose agreement took
    /// days (Tor), waited at "reproducing it now" for good. Run when the
    /// agreement arrives, and on every pass while the data source holds an
    /// agreement not yet reproduced (a node that restarted, or that an
    /// earlier release left waiting).
    fn close_before_history(&self, core: &mut Core, m: u32) -> Result<(), PortError> {
        let now = core.now;
        let store = self.shared.store.clone();
        let days: Vec<u32> = core
            .cycles
            .range(..m)
            .filter(|(_, c)| c.own.is_none() && matches!(c.sm.stage, Stage::Closed { .. } | Stage::Computing { .. }))
            .map(|(d, _)| *d)
            .collect();
        let reading = core.reading(now);
        for day in &days {
            // Before this data directory first ran is the first reason (the
            // node README): its days were never this validator's at all.
            let before_start =
                core.cycles.get(day).is_some_and(|c| crate::standing::before_start(core, *day, c.window.closes));
            let Some(c) = core.cycles.get_mut(day) else { continue };
            shell::apply(c, CycleEvent::BeforeHistory { before_start }, now, reading);
            put_cycle(&*store, c, now)?;
            for code in ["WAITING_FINALITY", "WAITING_SOURCE", "WAITING_HISTORY", "WAITING_WEIGHTS", "OFFLINE"] {
                core.clear_alert(&format!("{code}:{day}"));
            }
        }
        if let (Some(first), Some(last)) = (days.first(), days.last()) {
            tracing::info!(
                first = *first,
                last = *last,
                agreed = m,
                "history: the cycles before the agreed one are closed, not signed: this node holds no history for them"
            );
            core.changed = true;
        }
        if core.settings.first_day.is_none_or(|f| f < m) {
            core.settings.first_day = Some(m);
            core.dirty.settings = true;
        }
        Ok(())
    }

    /// Once a pass: a new data directory notes when it first held its
    /// history (`Settings::history_from_unix`).
    fn history_due(&self, core: &mut Core, now: u64) -> Result<(), PortError> {
        use node_api::ports::HistoryState;
        match self.shared.chain.history_state() {
            // Not while an agreement waits for its root (the join closes the
            // days before it, `join_pass`).
            HistoryState::Held { .. } if !core.history_from_checked && !core.join.reproducing() => {
                core.history_from_checked = true;
                // A data directory that never computed a cycle holds its
                // history from now (a full check just done, a replay, a
                // first start). One that computed before keeps no date: its
                // missed days stay missed days.
                let fresh = core.cycles.values().all(|c| c.record.cycle_root.is_none());
                if core.settings.history_from_unix.is_none() && fresh {
                    core.settings.history_from_unix = Some(now);
                    core.dirty.settings = true;
                    tracing::info!("history: held; this node signs every cycle whose window is still open");
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The certificate the network agreed on (D130, [`Core::agreed_cert`])
    /// on its cycle's record, once the record exists, and marked this
    /// node's own once it reproduced that root. Only on a cycle this node
    /// builds no roster of (a joiner's agreed cycle, weighed by a history it
    /// did not hold): any other cycle's certificates are its own pass's.
    /// With the Roster object the walk kept with it ([`Core::agreed_roster`]),
    /// so the record has each account's weight, not a total only (B93).
    fn show_agreed_cert(&self, core: &mut Core) -> Result<(), PortError> {
        let Some(cert) = core.agreed_cert.clone() else { return Ok(()) };
        // Kept with the certificate, of its root (`hold_agreed_certificate`).
        let roster = core.agreed_roster.clone();
        let own_keys = core.key_ids.clone();
        let nid = self.shared.network.network_id;
        let now = core.now;
        let day = cert.cycle_day;
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        if c.build.is_some() || !c.certs.is_empty() {
            return Ok(());
        }
        let view = certificate_view(&cert, &nid, c.own_root().as_ref(), roster.as_deref(), &own_keys);
        let first = c.record.certificate.is_none();
        let same_root = c.record.certificate.as_ref().is_none_or(|v| v.cycle_root == view.cycle_root);
        if !same_root || c.record.certificate.as_ref() == Some(&view) {
            return Ok(());
        }
        c.record.certificate = Some(view);
        put_cycle(&*self.shared.store, c, now)?;
        core.changed = true;
        if first {
            tracing::info!(
                cycle = day,
                "history: cycle {day}'s certificate, the one the network agreed on, is held here ({} of {} keys)",
                cert.groups.iter().flat_map(|g| g.bitfield.iter()).map(|b| b.count_ones()).sum::<u32>(),
                cert.roster_count
            );
        }
        Ok(())
    }

    /// Whether this node takes its history from the network (D130) and
    /// does not hold it yet: no agreement, or one not yet reproduced.
    fn history_pending(&self) -> bool {
        use node_api::config::HistoryChoice;
        use node_api::ports::HistoryState;
        self.shared.config.config.ethereum.history.mode == HistoryChoice::Network
            && matches!(
                self.shared.chain.history_state(),
                HistoryState::Empty | HistoryState::AwaitingAgreement | HistoryState::Imported { .. }
            )
    }

    /// The join machine's pass (D130; [`crate::sm::join`]): what the data
    /// source holds, the peers, whether a checkpoint pins the history. It
    /// starts a walk when one is due, and closes the days before an
    /// imported agreement, also after a restart.
    fn join_pass(&self, core: &mut Core, now: u64, jobs: &mut Vec<Job<D::Input>>) -> Result<(), PortError> {
        use crate::sm::join::{Event, Hist, Phase};
        let state = self.shared.chain.history_state();
        // Off, or held with nothing left to watch: no pass needed (and no
        // checkpoint list read every pass for good).
        let held = matches!(state, node_api::ports::HistoryState::Held { .. });
        if core.join.phase == Phase::Off || (held && matches!(core.join.phase, Phase::Held { .. })) {
            return Ok(());
        }
        let checkpoints = self.shared.history_checkpoints();
        // One peer is enough with a checkpoint (D156), two without one.
        let need = if checkpoints.is_empty() { protocol::reports::HISTORY_PEERS_MIN } else { 1 };
        let peers = u32::try_from(core.peers.len()).unwrap_or(u32::MAX);
        let need = u32::try_from(need).unwrap_or(u32::MAX);
        let hist = Hist::from(&state);
        // A store that isn't open can take no history: a walk would fetch
        // the whole bundle for nothing.
        let source_ready = self.ports.data.store_ready();
        self.watch_walk(core, now, hist, peers, jobs)?;
        let newest_checkpoint = checkpoints.last().map(|c| c.cycle_day);
        let e = Event::Pass { peers, need, hist, newest_checkpoint, source_ready };
        let rest = join_step_logged(&self.shared, core, e, now);
        self.join_effects(core, rest, None, jobs)?;
        self.log_skipped_retry(core, now, hist, need, source_ready);
        Ok(())
    }

    /// B93: while the node has no history, the checkpoint chain runs
    /// ([`Job::Chain`], apart from D130's walk): as soon as a peer connects;
    /// again when more connect while no day is checked yet; once each day's
    /// certificate is final ([`final_trigger`]); and, after a run that
    /// failed or came up short, after a few real seconds
    /// ([`crate::chain::RETRY_REAL_SECS`]). Not without a history
    /// checkpoint: a devnet whose operator set none takes nothing from it.
    fn chain_due(&self, core: &mut Core, now: u64, fx: &mut Effects<D::Input>) {
        // A store that isn't open can take no history, and its facts say
        // nothing of the history it holds.
        if core.chain_runs.running || !self.history_pending() || !self.ports.data.store_ready() {
            return;
        }
        let n = core.peers.len();
        let runs = &mut core.chain_runs;
        runs.peers = runs.peers.min(n);
        if n == 0 {
            return;
        }
        let first = runs.last_at.is_none();
        let more = core.chain.days.is_empty() && n > runs.peers;
        let t = final_trigger(day_of(now));
        let at_final = runs.last_at.is_some_and(|l| l < t) && now >= t;
        let retry = runs.retry_at.is_some_and(|at| now >= at);
        if !(first || more || at_final || retry) || self.shared.history_checkpoints().is_empty() {
            return;
        }
        runs.running = true;
        runs.last_at = Some(now);
        runs.peers = n;
        runs.retry_at = None;
        fx.jobs.push(Job::Chain(day_of(now)));
    }

    /// What a run of the checkpoint chain checked: kept in [`Core::chain`],
    /// with one log line when it reaches a newer day. A run that failed, or
    /// left a day no peer answered for or a FINAL certificate past the
    /// chain's end, runs again within seconds; nothing is logged per retry.
    fn on_chained(&self, core: &mut Core, r: Result<crate::chain::ChainFound, String>) {
        let now = core.now;
        core.chain_runs.running = false;
        let ok = match r {
            Ok(found) => {
                let short = found.short();
                if let Some(day) = core.chain.take(found) {
                    core.changed = true;
                    let cp = core.chain.checkpoint_day.unwrap_or(day);
                    // Weighed with the checkpoint's roster, as the page
                    // shows it (`core::endorsed_view`).
                    if let (Some((_, x)), Some(r)) = (core.chain.newest(), core.chain.checkpoint_roster.as_deref()) {
                        let excl = protocol::exclusion::ExclusionBook::new();
                        let signed = protocol::checkpoint::endorsed_weight(r, day, &x.signers, &excl);
                        let w = r.root().map_or(0, |(_, w)| w);
                        let level = crate::core::level_name(protocol::certificate::level(signed, w));
                        tracing::info!(
                            cycle = day,
                            "the network agreed on cycle {day} (checked from this node's checkpoint of cycle {cp}): \
                             {level}, {} of {} keys",
                            x.signers.iter().filter(|k| r.index_of(k).is_some()).count(),
                            r.entries.len()
                        );
                    }
                }
                !short && !core.chain.days.is_empty()
            }
            Err(e) => {
                tracing::debug!("the checkpoint chain: {e}");
                false
            }
        };
        let runs = &mut core.chain_runs;
        if ok {
            runs.failures = 0;
            runs.retry_at = None;
        } else {
            runs.failures = runs.failures.saturating_add(1);
            let wait = crate::chain::retry_real_secs(runs.failures) * u64::from(self.shared.clock.scale().max(1));
            runs.retry_at = Some(now + wait);
        }
    }

    /// Conformance I14: once a process, when the node has its first
    /// weights (the identities its accounts map to) and two peers, the
    /// lease of the eight cycles before today from peers' FINAL
    /// certificates. A node that was live through them already holds it;
    /// one that was not (new with the full check, back after days away)
    /// would otherwise start with an empty or stale lease and a roster
    /// that is no one else's for up to seven cycles. On a later chain the
    /// days before its first come from its checkpoint (D168). The shell of
    /// [`crate::sm::lease_catchup`].
    ///
    /// A node that holds a lease of its own can still lack most of the
    /// week (a new computer that heard one day before it had weights): a
    /// certificate it checks on another validator's roster shows it
    /// ([`Self::peer_roster_certs`]), and the same job runs again, at most
    /// once a day apart from trying again one that was lost or that no
    /// peer served.
    fn lease_due(&self, core: &mut Core, today: u32, now: u64, fx: &mut Effects<D::Input>) {
        use crate::sm::lease_catchup::{LeaseEffect, LeaseEvent, Part};
        let short = lease_short_now(&self.shared, core, today);
        if core.lease_catchup.done() && !short {
            return;
        }
        let net = &self.shared.network;
        // Only a later chain's first week reads the checkpoints and the day
        // before the chain's first: on chain 1 this costs what it did.
        let seeding = net.chain >= 2 && core.lease_catchup.seed != Part::Done;
        let before_first = net.first_signed_day.saturating_sub(1);
        // On a later chain, only its own days: the seed of the days before
        // its first never stands in for them.
        let floor = if net.chain >= 2 { net.first_signed_day } else { 0 };
        let from = today.saturating_sub(keys::provisional::LEASE_CYCLES + 1).max(floor);
        let holds_own = from >= today || core.lease.iter().any(|(_, days)| days.range(from..today).next().is_some());
        let e = LeaseEvent::Pass {
            today,
            holds_own,
            voted_day_before_first: seeding && core.lease.iter().any(|(_, days)| days.contains(&before_first)),
            weights: core.latest_weights.is_some(),
            peers: u32::try_from(core.peers.len()).unwrap_or(u32::MAX),
            reproducing: core.join.under_way(),
            newest_checkpoint: if seeding {
                self.shared.history_checkpoints().last().map(|c| c.cycle_day)
            } else {
                None
            },
            short,
        };
        for effect in self.lease_step(core, e, now) {
            if let LeaseEffect::Rebuild { today, certs_from, seed } = effect {
                fx.jobs.push(Job::Lease { today, certs: certs_from, seed });
            }
        }
    }

    /// One step of [`crate::sm::lease_catchup`]; an illegal move is reported.
    fn lease_step(
        &self,
        core: &mut Core,
        e: crate::sm::lease_catchup::LeaseEvent,
        now: u64,
    ) -> Vec<crate::sm::lease_catchup::LeaseEffect> {
        use crate::sm::lease_catchup::{step, LeaseCfg, LeaseEffect, MACHINE};
        let net = &self.shared.network;
        let cfg = LeaseCfg { chain: net.chain, first_day: net.first_signed_day };
        let from = core.lease_catchup;
        let (to, fx) = step(&cfg, from, e, now);
        if from != to || !fx.is_empty() {
            node_api::sm::transition(MACHINE, 1, now, &from, &e, &to, &fx);
        }
        for f in &fx {
            if let LeaseEffect::Illegal { from, event } = f {
                node_api::sm::illegal(MACHINE, from, event);
            }
        }
        core.lease_catchup = to;
        fx
    }

    /// Conformance I14, C8.14, C13.9: once a process, with two peers and an
    /// exclusion book that holds no fault (a new node, or one back from
    /// days away that knows of none), the exclusion timeline of the cycles
    /// before today from peers' FINAL certificates (P53 §8.3, §13.1
    /// "Joining nodes"). Evidence the network proved while this node was
    /// not live is then timed by the certificates that list the account,
    /// not by when it reaches this node, so old evidence re-gossiped to it
    /// opens no fresh incident here.
    fn timeline_due(&self, core: &mut Core, today: u32, fx: &mut Effects<D::Input>) {
        // Not before a joiner holds its history: the walk shares D130's
        // thread, and through Tor it can run for minutes, holding up the
        // next attempt to take the history.
        let gates = crate::sm::timeline::Gates {
            peers_ok: core.peers.len() >= protocol::reports::HISTORY_PEERS_MIN,
            joining: core.join.reproducing(),
            join_running: core.join.walk_running(),
            holds_faults: core.exclusions.holds_faults(),
            history_pending: self.history_pending(),
            holds_own_lease: holds_own_lease(&core.lease, today),
        };
        if crate::sm::timeline_shell::check(core, gates) {
            fx.jobs.push(Job::Timeline(today));
        }
    }

    /// The timeline peers served: the exclusion book becomes a joining
    /// node's, live from today, unless a fault was recorded meanwhile (then
    /// the node keeps the book it has). Then the double votes the walk
    /// fetched and checked are recorded, as synced before the first live
    /// cycle, so the certificates time them (D162: they, and only they,
    /// open incidents), and kept, so this node serves them in turn.
    fn on_timeline(&self, core: &mut Core, t: Option<crate::node::Timeline>) -> Result<(), PortError> {
        // A walk that could not run, or found no final certificate, is
        // tried again; one that found them pays what is owed.
        let Some(crate::node::Timeline { asked, served, faults }) = t else {
            crate::sm::timeline_shell::walked(core, None);
            return Ok(());
        };
        crate::sm::timeline_shell::walked(core, Some(!asked.is_empty()));
        // The network's first day as its peers record it (round 2: a node
        // that joined later called its own first certificate the network's
        // first, on its most shareable screen).
        if let Some(first) = crate::node::network_first_day(&served) {
            if core.settings.first_certified_day.is_none_or(|d| d > first) {
                tracing::info!(cycle = first, "history: the network's first certificate, as its peers record it");
                core.settings.first_certified_day = Some(first);
                core.dirty.settings = true;
                core.changed = true;
            }
        }
        if core.exclusions.holds_faults() || asked.is_empty() {
            return Ok(());
        }
        // Live from today, or from yesterday when this node holds evidence
        // that arrived yesterday: the certificate that would show that
        // exclusion is not out yet, so the evidence keeps the arrival a node
        // that ran through gives it. Older evidence is timed by the
        // certificates, as everything before the first live cycle is.
        let held = core.evidence_sm.pieces.values().filter_map(|p| p.arrival).filter(|a| a + 1 >= asked.end).min();
        let first_live = held.map_or(asked.end, |a| a.clamp(asked.start, asked.end));
        core.exclusions = crate::books::Exclusions::joining(first_live, asked, &served);
        core.dirty.exclusions = true;
        for c in core.cycles.values_mut() {
            c.roster_dirty = true;
        }
        let today = day_of(core.now);
        for f in faults {
            let (day, key) = (f.evidence.cycle_day(), f.evidence.key_id());
            // The named cycle's weights, when this node has them: the
            // account's member wallets (I5).
            let wallets = self
                .weights_for(day)
                .ok()
                .flatten()
                .and_then(|w| w.identity_wallets.get(&f.cid).cloned())
                .unwrap_or_default();
            let account = protocol::exclusion::FaultAccount { grant_keys: f.grant_keys.clone(), wallets };
            // Before the first live cycle (the certificates time it), never
            // before the cycle it names.
            let r = core.exclusions.record_with(f.cid, key, day, first_live.saturating_sub(1).max(day), &account);
            if !r.belongs() {
                continue;
            }
            // The grants that prove the key, checked by the walk, so the
            // evidence checks again after a restart; as grants from a
            // peer's answer are kept.
            for g in f.grants {
                if core.grants.insert(g) {
                    core.dirty.grants = true;
                    core.changed = true;
                }
            }
            let book = core.exclusions.book.clone();
            let grants = core.grants.book.clone();
            if let Ok(true) = core.evidence.insert_stored(f.evidence, &grants, today, &book) {
                self.shared.store.put_object(day, ObjectKind::Evidence, &f.ce)?;
            }
            let short = node_api::hex::short_key(&key);
            tracing::info!(cycle = day, "a double vote of key {short} for cycle {day}, from peers, checked: its account's exclusion is timed by their certificates");
        }
        Ok(())
    }

    // -------------------------------------------------------------- step

    /// Reads the clock once, at the top of each round, before its events
    /// and results: its trust (the clock-trust machine) and the days' own
    /// time (`shell::day_offset`). Everything the round does goes by this
    /// one reading, so a clock set between rounds can't be applied as
    /// trusted at its new time before it is checked.
    pub(crate) fn read_clock(&self, core: &mut Core, now: u64) {
        let health = self.shared.clock.health();
        let trusted = health.may_sign();
        let cfg = node_api::sm::clock_trust::Cfg::default();
        let event = node_api::sm::clock_trust::Event::Reading { trusted };
        let from = std::mem::take(&mut core.clock_trust);
        let (to, sfx) = node_api::sm::clock_trust::step(&cfg, from.clone(), event.clone(), now);
        node_api::sm::transition(node_api::sm::clock_trust::MACHINE, 1, now, &from, &event, &to, &sfx);
        core.clock_trust = to;
        // The hold, the days' time and the LATE rule's finality time
        // (`shell::read`): one pure step, which the Lean model replays.
        let reading = shell::ClockRead {
            now,
            mono: self.shared.clock.mark().map(|m| m.mono_ms / 1000),
            health,
            vouched: self.shared.clock.vouched_now(),
            servers_asked: self.shared.clock.servers_asked(),
        };
        let keep = shell::Keep {
            clock_unknown_since: core.clock_unknown_since,
            clock_asked_since: core.clock_asked_since,
            vouch_anchor: core.vouch_anchor,
            day_offset: core.day_offset,
            finality_offset: core.finality_offset,
        };
        let next = shell::read(&keep, &reading);
        core.clock_unknown_since = next.clock_unknown_since;
        core.clock_asked_since = next.clock_asked_since;
        core.vouch_anchor = next.vouch_anchor;
        core.finality_offset = next.finality_offset;
        let offset = next.day_offset;
        if offset != core.day_offset {
            tracing::info!(
                "the days' own time {}",
                match offset {
                    Some(0) => "follows this computer's clock".to_string(),
                    Some(o) => format!("follows the time the references vouch for, {o} s from this computer's clock"),
                    None => "holds until the clock has a reference".to_string(),
                }
            );
        }
        core.day_offset = offset;
    }

    pub(crate) fn step(
        &self,
        core: &mut Core,
        now: u64,
        fx: &mut Effects<D::Input>,
        out: &mut Tick,
    ) -> Result<(), PortError> {
        let today = day_of(now);
        if poll_due(now, core.next_poll_at) {
            fx.jobs.push(Job::Poll(now));
            core.next_poll_at = now + POLL_EVERY_SECS;
        }
        // The clock was read at the top of this round (`read_clock`): the
        // events and results before this step went by the same reading.
        let trusted = core.trusted();
        let reading = core.reading(now);
        for c in core.cycles.values_mut() {
            shell::tick(c, reading);
            // A day's time, its window's end and a held close are saved
            // when they move, not only with the next other change.
            put_cycle(&*self.shared.store, c, now)?;
        }
        if trusted {
            // A day's own CLOCK alert, which releases before this one raised
            // beside the validator's: the clock is right again.
            let stale: Vec<String> = core
                .alerts
                .by_id
                .values()
                .filter(|a| a.code == "CLOCK" && a.cycle_day.is_some())
                .map(|a| a.id.clone())
                .collect();
            for id in stale {
                core.clear_alert(&id);
            }
        }
        self.ensure_cycles(core, today, now)?;
        self.join_pass(core, now, &mut fx.jobs)?;
        self.history_due(core, now)?;
        self.show_agreed_cert(core)?;
        crate::standing::refresh(core, today);
        crate::account::remember(core, today);
        // The record of who signed rc.25 kept, checked once (rc.26).
        if crate::members::check_signers(core) {
            core.dirty.settings = true;
            core.changed = true;
        }
        // The sure first signed days, kept (rc.26), every ten minutes at
        // most: each key not yet kept looks through its grants.
        if now >= core.first_sure_at {
            core.first_sure_at = now + 600;
            let first_day = match crate::api::network_first_day(&self.shared, core) {
                (Some(d), true) => Some(d),
                _ => None,
            };
            if crate::members::remember_first_signed(core, today, first_day) {
                core.dirty.settings = true;
                core.changed = true;
            }
        }
        self.chain_due(core, now, fx);
        self.lease_due(core, today, now, fx);
        self.timeline_due(core, today, fx);
        self.make_evidence(core)?;
        self.frontier(core, now, fx);
        let days: Vec<u32> = core.cycles.keys().copied().collect();
        for day in days {
            let before = core.cycles[&day].record.state;
            self.prepare_cycle(core, day)?;
            watch_grant(core, day, now);
            self.judge_pending(core, day)?;
            self.judge_early_reports(core, day)?;
            let signed_before = core.cycles.get(&day).map(|c| c.own_votes.len());
            self.sign_cycle(core, day, now, fx)?;
            if self.crashed.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.vote_sync(core, day, now);
            self.peer_roster_certs(core, day);
            self.close_cycle(core, day, now)?;
            // A vote signed in this step can grow the roster (the account's
            // first vote): built again before the certificate pass, so the
            // record shows the key in the certificate from this step on.
            // Likewise votes read back after a restart: the certificates
            // read back with them wait for the roster they mark stale, and
            // a Signed cycle past its final time would otherwise make its
            // FINAL certificate from its votes alone, before they count.
            let signed = core.cycles.get(&day).map(|c| c.own_votes.len()) != signed_before;
            let restoring = core.cycles.get(&day).is_some_and(|c| {
                c.roster_dirty
                    && !c.stored_certs.is_empty()
                    && !matches!(c.record.state, CycleState::Open | CycleState::Closed | CycleState::Frozen)
            });
            if signed || restoring {
                self.prepare_cycle(core, day)?;
            }
            self.certify_cycle(core, day, now, fx)?;
            let after = core.cycles[&day].record.state;
            if after != before {
                // One line per step of the day, for an operator watching
                // the journal (round 1: the node logged nothing after start).
                let r = &core.cycles[&day].record;
                match (&r.not_signed, &r.certificate) {
                    (Some(why), _) => tracing::info!(cycle = day, "cycle {day}: {before:?} -> {after:?} ({why})"),
                    (None, Some(c)) => tracing::info!(
                        cycle = day,
                        "cycle {day}: {before:?} -> {after:?}, certificate {} with {} accounts",
                        c.level,
                        c.signing_accounts
                    ),
                    (None, None) => tracing::info!(cycle = day, "cycle {day}: {before:?} -> {after:?}"),
                }
                out.changed.push((day, after));
                core.changed = true;
            }
        }
        fx.published += self.outbox(core, now)?;
        self.compare_due(core, now, fx)?;
        self.attribute_evidence(core, now)?;
        self.catch_up_due(core, now, fx);
        self.backfill_due(core, now, fx);
        Self::reask_grants(core, now, fx);
        self.requests(core, fx);
        self.prune(core, today)?;
        self.clock_alert(core);
        // A store of Ethereum data that won't open: DATA_STORE says so, in
        // the source's words, while it lasts, and goes the pass it opens.
        match self.ports.data.trouble() {
            Some(words) => core.alert(AlertLevel::AL2, DATA_STORE, None, words),
            None => core.clear_alert(DATA_STORE),
        }
        self.chain_alert(core);
        self.unplanned_alert(core);
        self.turns_alert(core);
        self.tdh_alerts(core);
        self.update_alerts(core);
        self.local_alerts(core);
        Self::not_granted_alerts(core);
        // rc.27: a key of the account on another computer that stopped
        // signing (crate::other_keys).
        crate::other_keys::alerts(core);
        self.peers_alert(core, now);
        core.alerts_pass();
        self.send_own_grants(core, now);
        self.note_agreed(core);
        shell::drain(core);
        Ok(())
    }

    /// `NO_PEERS` (AL3, [`crate::sm::no_peers`]): no other validator has
    /// been connected for [`NO_PEERS_AFTER_SECS`] (on a devnet, at least a
    /// real minute). With no peer this validator cannot send its vote or
    /// hear anyone's, and round 2's operator saw only "Peers: 0" at the
    /// bottom of a status that led with "Signed". Its words say what the
    /// network's dials met; cleared as soon as a peer connects.
    fn peers_alert(&self, core: &mut Core, now: u64) {
        use crate::sm::no_peers;
        let alone = core.peers.is_empty();
        let cause = if alone { self.shared.net.alone_cause() } else { None };
        let tor_stuck = alone && self.shared.net.tor_stuck();
        let cfg = no_peers::Cfg { after: NO_PEERS_AFTER_SECS.max(60 * u64::from(self.shared.clock.scale())) };
        let event = no_peers::Event::Tick { peers: core.peers.len(), cause, tor_stuck };
        let before = core.no_peers;
        let (state, effects) = no_peers::step(&cfg, before, event, now);
        node_api::sm::transition("no_peers", no_peers::VERSION, now, &before, &event, &state, &effects);
        core.no_peers = state;
        for effect in effects {
            match effect {
                no_peers::Effect::Raise(words) => {
                    core.alert(AlertLevel::AL3, NO_PEERS, None, words);
                    // New words for a raised alert are saved too.
                    core.dirty.alerts = true;
                    core.changed = true;
                }
                no_peers::Effect::Clear => core.clear_alert(NO_PEERS),
            }
        }
        // With a peer, or while Tor is stuck, the alert is down, one
        // reloaded from before a restart too (clearing an alert that isn't
        // raised does nothing).
        if !alone || tor_stuck {
            core.clear_alert(NO_PEERS);
        }
    }

    /// Grants submitted here that no peer has had yet (signed while this
    /// machine had no peer, or the publish failed): sent again once a peer
    /// is connected, at most once a minute (round 2: such a grant never
    /// reached the network, and the node's next accounts stayed short).
    fn send_own_grants(&self, core: &mut Core, now: u64) {
        if core.peers.is_empty() || now < core.next_grant_send_at {
            return;
        }
        let unsent: Vec<String> =
            core.settings.own_grants.iter().filter(|(_, o)| o.sent_to == 0).map(|(h, _)| h.clone()).collect();
        if unsent.is_empty() {
            return;
        }
        core.next_grant_send_at = now + 60;
        let peers = core.peers.len() as u32;
        for id in unsent {
            let Ok(hash) = node_api::hex::parse32(&id) else { continue };
            let Some(ce) = core.grants.held.get(&hash).map(|g| g.ce.clone()) else { continue };
            if self.shared.net.publish(TopicKind::Grants, ce).is_ok() {
                tracing::info!("grant {id} sent to {peers} peers, now that this validator has some");
                if let Some(o) = core.settings.own_grants.get_mut(&id) {
                    o.sent_to = peers;
                }
                core.dirty.settings = true;
                core.changed = true;
            }
        }
    }

    /// Keeps the cycle whose agreed history this node took (D130): the
    /// network had a STRONG certificate by then, which the API says
    /// (`NetworkView.latest_certified_day`) also after the join, and after
    /// a restart, while this node holds no certificate of its own yet.
    fn note_agreed(&self, core: &mut Core) {
        let Some(m) = core.join.reproducing_day() else { return };
        if core.settings.agreed_day.is_none_or(|d| d < m) {
            core.settings.agreed_day = Some(m);
            core.dirty.settings = true;
            core.changed = true;
        }
    }

    fn start_day(&self, today: u32) -> u32 {
        let mut s = today.saturating_sub(1);
        if let (Some(g), true) = (&self.shared.devnet, self.shared.is_devnet()) {
            s = s.max(g.first_day.saturating_sub(1));
        }
        // A later chain (D168) starts from the day before its first signed
        // day, computed only for the weights its first day is weighed with.
        s.max(self.shared.network.first_signed_day.saturating_sub(1))
    }

    fn ensure_cycles(&self, core: &mut Core, today: u32, now: u64) -> Result<(), PortError> {
        let start = match core.settings.first_day {
            Some(d) => d,
            None => {
                let s = self.start_day(today);
                core.settings.first_day = Some(s);
                core.settings.started_unix.get_or_insert(now);
                core.dirty.settings = true;
                s
            }
        };
        let from = core.cycles.keys().next_back().map_or(start, |d| d + 1).max(start);
        for day in from..=today {
            let c = match self.shared.store.cycle_with_state(day) {
                Ok(Some((r, state))) => CycleMem::from_stored(r, state),
                _ => {
                    let mut c = CycleMem::new_closed(day, now);
                    put_cycle(&*self.shared.store, &mut c, now)?;
                    c
                }
            };
            core.cycles.insert(day, c);
            core.changed = true;
        }
        Ok(())
    }

    /// The weights cycle `day` is weighed with: this node's TDH of
    /// `day - 1`, borrowed by the genesis's identities on a devnet.
    fn weights_for(&self, day: u32) -> Result<Option<Arc<IdentityWeights>>, PortError> {
        let Some(w) = self.shared.store.weights(day.saturating_sub(1))? else { return Ok(None) };
        Ok(Some(Arc::new(self.proxied(w)?)))
    }

    fn proxied(&self, w: IdentityWeights) -> Result<IdentityWeights, PortError> {
        match (&self.shared.devnet, self.shared.is_devnet()) {
            (Some(g), true) => crate::devnet::proxy_weights(&w, g).map_err(PortError::Invalid),
            _ => Ok(w),
        }
    }

    // ---------------------------------------------------------- frontier

    fn needs_own(&self, c: &CycleMem, keys: &[B32], now: u64) -> bool {
        if c.own.is_some() || c.sm.reason().is_some() || matches!(c.sm.stage, Stage::Closed { .. }) {
            return false;
        }
        let signing = c.sm.may_sign(now)
            && keys
                .iter()
                .any(|k| !c.sm.is_refused(&h32(k)) && c.outcome(k).is_none_or(|o| o.outcome != Outcome::Signed));
        // A day halted by a second root computes nothing more.
        let comparing = self.ports.comparator.is_some()
            && !c.sm.halted
            && !c.compare_done
            && now < boundary(c.day()) + LIVE_GAP_AFTER_SECS
            && matches!(c.record.state, CycleState::Signed | CycleState::NotSigned);
        signing || comparing
    }

    fn frontier(&self, core: &mut Core, now: u64, fx: &mut Effects<D::Input>) {
        let keys = core.key_ids.clone();
        let agreed = self.agreed_pending(core);
        let held = core.day_offset.is_none();
        let mut first_open = true;
        for (day, c) in core.cycles.iter_mut() {
            let first_time = matches!(c.sm.stage, Stage::Closed { .. } | Stage::Computing { .. });
            let wanted = if first_time {
                // Strictly in order: only the lowest cycle not computed yet.
                let go = first_open && c.own.is_none();
                if c.own.is_none() {
                    first_open = false;
                }
                go
            } else if Some(*day) == agreed && c.own.is_none() {
                // D130: the agreed cycle's root must be reproduced in this
                // process before any later cycle is computed, whatever its
                // record says (a node that restarted between the import and
                // the confirmation recorded it already, and would otherwise
                // never confirm the history).
                first_open = false;
                true
            } else {
                self.needs_own(c, &keys, now)
            };
            // A day not worked out yet waits for the days' time to move
            // (`on_input` takes no input while it holds): its input is asked
            // for once the hold ends, not prepared and thrown away every
            // 30 s.
            let held = held && first_time;
            if wanted && !held && !c.sm.compute.pending && now >= c.next_input_at {
                c.next_input_at = now + INPUT_RETRY_SECS;
                fx.jobs.push(Job::Input(*day));
            }
        }
    }

    /// The cycle whose agreed root this node must still reproduce (D130):
    /// the one it agreed on in this process, or the one the data source holds
    /// an imported agreement of.
    fn agreed_pending(&self, core: &Core) -> Option<u32> {
        use node_api::ports::HistoryState;
        core.join.reproducing_day().or(match self.shared.chain.history_state() {
            HistoryState::Imported { day } => Some(day),
            _ => None,
        })
    }

    fn on_input(
        &self,
        core: &mut Core,
        day: u32,
        r: Result<Prepared<D::Input>, DataError>,
        fx: &mut Effects<D::Input>,
    ) -> Result<(), PortError> {
        let now = core.now;
        let reading = core.reading(now);
        let (day_offset, finality_offset) = (core.day_offset, core.finality_offset);
        let store = self.shared.store.clone();
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        match r {
            Ok(prep) => {
                // While the days' time holds (no clock reference at all yet:
                // ten minutes from the first ask of the beacon servers, an
                // hour at most from a start) a day's input waits: its window would
                // be chosen from a finality time nothing can correct yet, and
                // nothing is worked out meanwhile anyway. It is asked for
                // again once the time moves (`frontier`).
                let Some(finalized_unix) = shell::input_time(
                    day_offset,
                    finality_offset,
                    reading.trusted || !prep.finality_raw,
                    prep.finalized_unix,
                ) else {
                    return Ok(());
                };
                if matches!(c.sm.stage, Stage::Closed { .. }) {
                    // The machine chooses the window (P53 §10.2's LATE rule,
                    // `node_api::sm::cycle::choose_window`) from when B_N + 1
                    // finalized here, its timestamp, and the "not final" this
                    // node saw on a trusted clock. The finality time is the
                    // source's stamp of when it first saw the block final. It
                    // is the time the clock vouched for then
                    // (`Clock::stamp_now`): the clock's own while trusted,
                    // else what the references vouch for or carry. It is
                    // taken as it is. A clock set right, set again or
                    // restarted before this input changes nothing, and nor
                    // does one server's low head now. Only a raw stamp, taken
                    // while nothing vouched for the time, is corrected here,
                    // on a clock that can't be checked
                    // (`shell::finality_offset`, `shell::input_time`).
                    let e = CycleEvent::Input { finalized_unix, next_timestamp: prep.cutoff.next_timestamp };
                    shell::apply(c, e, now, reading);
                    c.record.finalized_unix = Some(prep.finalized_unix);
                    c.record.history_kind = Some(prep.kind);
                    c.b_n = Some(prep.cutoff.number);
                    put_cycle(&*store, c, now)?;
                    for code in ["WAITING_FINALITY", "WAITING_SOURCE", "WAITING_HISTORY"] {
                        core.clear_alert(&format!("{code}:{day}"));
                    }
                } else if c.b_n.is_none() {
                    c.b_n = Some(prep.cutoff.number);
                }
                // One computation at a time: an input asked for again while
                // the first one's computation ran (the retry is every 30
                // protocol seconds, some 30 ms on a devnet) does not compute
                // the cycle a second time. The log showed every devnet cycle
                // computed twice.
                // Not while the days' time holds (no clock reference at all
                // yet, `shell::hold_for`): the result is
                // judged against the day's own time, which doesn't move then,
                // and no key can sign meanwhile anyway. The next input after
                // the hold starts it.
                let held = reading.day.is_none();
                if let Some(c) = core.cycles.get_mut(&day).filter(|c| c.own.is_none() && !c.sm.compute.pending && !held)
                {
                    if shell::apply(c, CycleEvent::ComputeStarted, now, reading) {
                        // The attempt is on disk before the job runs: a
                        // computation that takes the process down is counted.
                        put_cycle(&*store, c, now)?;
                        fx.jobs.push(Job::Compute(day, prep));
                    }
                }
            }
            Err(DataError::Waiting(reason, msg)) => {
                if !matches!(c.sm.stage, Stage::Closed { .. }) {
                    return Ok(());
                }
                let before = c.record.waiting;
                shell::apply(c, CycleEvent::Wait { reason, trusted: reading.trusted }, now, reading);
                let since = shell::waiting_since(c, now).unwrap_or(now);
                // A day grouped by the 6529 chain's identities waits for the
                // chain, not for Ethereum: its own words (P26 6.0).
                let chain_wait = reason == WaitReason::WaitingSource && msg.starts_with(node_api::types::CHAIN_WAIT);
                if before != Some(reason) {
                    // Plain words in the log, once per change; the data
                    // source's own text (block numbers, Unix times) at debug
                    // (round 3: "B_N + 1 is final at 1792541700").
                    let words = if chain_wait { CHAIN_WAIT_WORDS } else { wait_words(reason) };
                    tracing::info!("cycle {day} waits {words}");
                    tracing::debug!("cycle {day}: the data source says: {msg}");
                }
                // Written when the wait or the LATE judgement changed.
                put_cycle(&*store, c, now)?;
                let t = boundary(day);
                let (level, code, after, what) = match reason {
                    WaitReason::WaitingFinality => {
                        (AlertLevel::AL3, "WAITING_FINALITY", t + 2 * 3600, "Ethereum to confirm the day's last block")
                    }
                    WaitReason::WaitingSource if chain_wait => (
                        AlertLevel::AL3,
                        "WAITING_SOURCE",
                        since + 3600,
                        "the 6529 chain to finalize the first block of the day, whose identities group this \
                         day's wallets: check that the chain is running and caught up here",
                    ),
                    WaitReason::WaitingSource => (
                        AlertLevel::AL3,
                        "WAITING_SOURCE",
                        since + 3600,
                        "an Ethereum server whose answers pass the checks",
                    ),
                    // A new validator waits for its history by design: a note,
                    // not "Degraded" (round 3: release night's status listed
                    // "Degraded ... waits for the contracts' history"). At
                    // least a real minute: on a devnet an hour is seconds,
                    // less than Tor takes to reach its first peer.
                    WaitReason::WaitingHistory => (
                        AlertLevel::AL4,
                        "WAITING_HISTORY",
                        since + 3600u64.max(60 * u64::from(self.shared.clock.scale())),
                        "the history, which a new validator gets and checks before it signs",
                    ),
                    WaitReason::WaitingWeights => {
                        (AlertLevel::AL3, "WAITING_WEIGHTS", since + 3600, "the day before to be worked out here")
                    }
                    WaitReason::Clock => (AlertLevel::AL2, "CLOCK", since, "this computer's clock to be right"),
                };
                // A node taking its history from the network before the
                // network's first certificate, or while its newest one is
                // still being signed (release night), waits by design: its
                // join note says what for, and when (round 3: the status read
                // "Degraded ... waits for the contracts' history" all
                // evening). Any other wait for the history (no peers, no
                // agreement) is an alert after an hour.
                let joining =
                    reason == WaitReason::WaitingHistory && self.history_pending() && core.join.waits_for_the_network();
                // Past the fork horizon in force (mainnet) the day never
                // comes from Ethereum here: no wait blamed on Ethereum or its
                // servers, after a restart too, when the light client sets
                // no anchor (rc.25). The page and validator status add the
                // step, to update.
                let past = self.shared.eth_horizon_at(now).is_some_and(|h| u64::from(day) * 86_400 >= h)
                    && matches!(reason, WaitReason::WaitingFinality | WaitReason::WaitingSource)
                    && !chain_wait;
                if now >= after && !joining {
                    let words = if past {
                        node_api::chain_off::PAST_HORIZON_DAY.to_string()
                    } else {
                        format!("Waiting for {what}.")
                    };
                    core.alert(level, code, Some(day), words);
                }
                // The days after this one are not asked for (strictly in
                // order, `frontier`), yet past the horizon in force they wait
                // as it does (`hold_past_horizon`), each written and with the
                // same past-horizon line.
                let held = self.shared.eth_horizon_at(now).filter(|_| reason == WaitReason::WaitingFinality);
                if let Some(h) = held {
                    for d in hold_past_horizon(&mut core.cycles, day, h, now, reading) {
                        if let Some(later) = core.cycles.get_mut(&d) {
                            put_cycle(&*store, later, now)?;
                        }
                        if now >= boundary(d) + 2 * 3600 {
                            core.alert(
                                AlertLevel::AL3,
                                "WAITING_FINALITY",
                                Some(d),
                                node_api::chain_off::PAST_HORIZON_DAY.to_string(),
                            );
                        }
                    }
                }
            }
            Err(DataError::NoResult(reason, msg)) => {
                if matches!(c.sm.stage, Stage::Closed { .. } | Stage::Computing { .. }) {
                    shell::apply(c, CycleEvent::NoResult { reason }, now, reading);
                    put_cycle(&*store, c, now)?;
                    core.alert(
                        AlertLevel::AL2,
                        reason_code(reason),
                        Some(day),
                        format!("This validator had no result for the day, so it didn't sign. ({msg})"),
                    );
                }
            }
            Err(DataError::Port(PortError::NotYet(w))) => return Err(PortError::NotYet(w)),
            Err(DataError::Port(e)) => {
                if matches!(c.sm.stage, Stage::Closed { .. }) && c.record.waiting != Some(WaitReason::WaitingSource) {
                    shell::apply(
                        c,
                        CycleEvent::Wait { reason: WaitReason::WaitingSource, trusted: reading.trusted },
                        now,
                        reading,
                    );
                    put_cycle(&*store, c, now)?;
                }
                let _ = e;
            }
        }
        Ok(())
    }

    fn on_computed(
        &self,
        core: &mut Core,
        day: u32,
        o: ComputeOutcome,
        jobs: &mut Vec<Job<D::Input>>,
    ) -> Result<(), PortError> {
        let now = core.now;
        let reading = core.reading(now);
        let store = self.shared.store.clone();
        let computed = match o {
            ComputeOutcome::NoResult(reason, msg) => {
                let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
                let computing = matches!(c.sm.stage, Stage::Computing { .. });
                shell::apply(c, CycleEvent::NoResult { reason }, now, reading);
                // The computation's own no-result, beside the reason the
                // reports carry: only the record shows it.
                c.record.compute_failed_unix = Some(now);
                put_cycle(&*store, c, now)?;
                // COMPUTE_STUCK ends in `apply_done`: the computation came back.
                if computing {
                    core.alert(
                        AlertLevel::AL2,
                        reason_code(reason),
                        Some(day),
                        format!("This validator couldn't work out the day, so it didn't sign. ({msg})"),
                    );
                }
                return Ok(());
            }
            ComputeOutcome::Computed(b) => b,
        };
        // The job is back: whatever fails below (a store write), the cycle is
        // not left waiting for it, and is computed again if nothing is kept.
        self.compute_lost(core, day);
        let cyc = &computed.cycle;
        if cyc.day != day || cyc.header.cycle_day != day {
            core.alert(
                AlertLevel::AL2,
                "COMPUTE",
                Some(day),
                format!(
                    "Part of the validator gave a result for the wrong day, so it was set aside and nothing was \
                     signed. (day {} for day {day})",
                    cyc.day
                ),
            );
            return Ok(());
        }
        log_computed(day, cyc);
        // D130 step 6: the agreed cycle's root, reproduced here, confirms the
        // imported history; another root drops it (AL1), and nothing computed
        // from it is kept: not its weights, not its root.
        if self.agreed_pending(core) == Some(day) && !self.confirm_history(core, day, &cyc.cycle_root, jobs)? {
            return Ok(());
        }
        // The 6529 chain's TDH day: handed over once, never waited for, a
        // panic caught (crate::chain_days). Nothing below reads it.
        if let Some(days) = &self.ports.chain_days {
            // A day computed with no B_(N-1) would carry an actor window from
            // block 0: off a devnet (whose first recorded day has none), it
            // is never handed over. (A day the chain never takes from this
            // node, with no delegation events, is skipped as before.)
            if cyc.records.delegation_events.is_some()
                && cyc.prev_history.is_none()
                && self.shared.network.kind != node_api::network::NetworkKind::Devnet
            {
                tracing::warn!(cycle = day, "chain: the computed day has no B_(N-1), so it isn't handed to the chain");
            } else {
                crate::chain_days::hand_over(&**days, cyc, self.shared.network.sinks());
            }
        }
        store.put_weights(&cyc.weights)?;
        let next = Arc::new(self.proxied(cyc.weights.clone())?);
        core.set_latest_weights(next.clone());
        if let Some(n) = core.cycles.get_mut(&(day + 1)) {
            if n.weights.is_none() {
                n.weights = Some(next);
                n.roster_dirty = true;
            }
        }
        let gate = match &computed.signable {
            Ok(r) => Gate::Signable(Box::new(r.clone())),
            Err(Some(r)) => Gate::Refused(*r),
            Err(None) => Gate::Unchecked,
        };
        let root = cyc.cycle_root;
        let signable = matches!(gate, Gate::Signable(_));
        let refused = match &gate {
            Gate::Refused(r) => Some(*r),
            _ => None,
        };
        let own = Own {
            comp: Computation {
                header: cyc.header.clone(),
                source: cyc.source.clone(),
                dual_run: cyc.dual_run.clone(),
                history: cyc.history,
                diagnostics: cyc.diagnostics,
                compute_millis: cyc.compute_millis,
            },
            root,
            gate: gate.clone(),
            // Only the historical comparison fixtures need these records.
            // A running validator keeps no extra reference for this purpose.
            records: self.ports.comparator.is_some().then(|| cyc.records.clone()),
        };
        let history_from = core.settings.history_from_unix;
        // A window that closed before this data directory first ran was
        // never one this validator could sign: BEFORE_START, not a miss.
        let before_start =
            core.cycles.get(&day).is_some_and(|c| crate::standing::before_start(core, day, c.window.closes));
        let weights_held = match core.cycles.get(&day) {
            Some(c) if c.weights.is_some() => true,
            _ => self.shared.store.weights(day.saturating_sub(1))?.is_some(),
        };
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        // A cycle whose window closed before this node held its history was
        // never its to sign: computed now only to catch up (its weights).
        let before_history = history_from.is_some_and(|t| c.window.closes <= t);
        let was = c.sm.stage.clone();
        let event = CycleEvent::Computed {
            root: h32(&root),
            gate: match gate {
                Gate::Signable(_) => CycleGate::Signable,
                Gate::Refused(r) => CycleGate::Refused(r),
                Gate::Unchecked => CycleGate::Unchecked,
            },
            weights_held,
            before_start,
            before_history,
        };
        shell::apply(c, event, now, reading);
        // The day's root is the first one computed: a second, different one
        // (NONDETERMINISM, its alert from the machine) is not kept, and the
        // record goes on showing the root this node may have signed.
        if c.sm.root.as_deref() == Some(h32(&root).as_str()) {
            c.headers.insert(root, cyc.header.clone());
            c.b_n = Some(cyc.header.cutoff_number);
            c.record.header = Some(HeaderView::of(&cyc.header));
            c.record.cycle_root = Some(h32(&root));
            c.record.history_root = Some(h32(&cyc.history.root));
            c.record.history_count = Some(cyc.history.count);
            c.record.history_kind = Some(cyc.history_kind);
            c.record.source = Some(SourceView {
                class: class_code(cyc.source.class).into(),
                source_text: cyc.source.source_text.clone(),
                servers: cyc.source.servers.clone(),
                anchor_number: cyc.source.anchor_number,
            });
            c.record.dual_run = Some(cyc.dual_run.clone());
            c.record.compute_millis = Some(cyc.compute_millis);
            c.record.computed_unix = Some(now);
            c.own = Some(own);
            // The record's certificate says whether it holds this root
            // (`ours`): worked out again in this step, as the root is new.
            c.next_cert_at = now;
        }
        // §4.2 step 1: the header and the root on disk before any key signs.
        put_cycle(&*store, c, now)?;
        let settled_now = matches!(was, Stage::Computing { .. }) && !c.sm.halted;
        if settled_now && signable && shell::missed(c) {
            tracing::info!("cycle {day}: computed after its window closed; nothing to sign");
        }
        if let Some(r) = refused.filter(|r| settled_now && c.sm.reason() == Some(Reason::P53(*r))) {
            core.alert(
                AlertLevel::AL2,
                reason_code(r),
                Some(day),
                "The two TDH programs got different results, so this validator didn't sign. It tries again tomorrow."
                    .to_string(),
            );
        }
        Ok(())
    }

    /// A computation handed out that gave nothing to keep (a panic, a result
    /// for another day, an agreed root the data source did not confirm): the
    /// cycle is computed again.
    fn compute_lost(&self, core: &mut Core, day: u32) {
        let now = core.now;
        let reading = core.reading(now);
        if let Some(c) = core.cycles.get_mut(&day).filter(|c| c.sm.compute.pending) {
            shell::apply(c, CycleEvent::ComputeLost, now, reading);
        }
    }

    /// Confirms the agreed history of cycle `day` with the root this node
    /// reproduced from it: the join machine compares it with the agreed root
    /// it holds, then the data source compares it with the agreement (and
    /// drops the bundle when they differ, so the node asks again). Returns
    /// whether the computation may be kept: only when the history is held
    /// now.
    fn confirm_history(
        &self,
        core: &mut Core,
        day: u32,
        root: &B32,
        jobs: &mut Vec<Job<D::Input>>,
    ) -> Result<bool, PortError> {
        use crate::sm::join::{Effect, Event, Phase};
        let now = core.now;
        // A pass first, so the machine has seen what the data source holds
        // (the computation can end before the next pass).
        self.join_pass(core, now, jobs)?;
        // The data source dropped or replaced the history meanwhile: this
        // computation confirms nothing, and is not kept.
        if core.join.reproducing_day() != Some(day) {
            return Ok(false);
        }
        let rest = join_step_logged(&self.shared, core, Event::Reproduced { day, root: *root }, now);
        let mut after = Vec::new();
        for e in rest {
            match e {
                Effect::Confirm { day, root } => {
                    let result = confirm_error(self.ports.data.confirm_agreed(day, &root));
                    if result.is_ok() {
                        tracing::info!(
                            cycle = day,
                            root = %h32(&root),
                            "history: the agreed cycle's root is reproduced here; the history is held, and the node \
                             signs from the next cycle whose window is open"
                        );
                    }
                    after.extend(join_step_logged(&self.shared, core, Event::Confirmed { day, result }, now));
                }
                // The data source drops the bundle; its answer counts for
                // nothing (the machine already took the mismatch).
                Effect::Drop { day, root } => {
                    let _ = self.ports.data.confirm_agreed(day, &root);
                }
                other => after.push(other),
            }
        }
        self.join_effects(core, after, None, jobs)?;
        Ok(core.join.phase == Phase::Held { day: Some(day) })
    }

    // ----------------------------------------------------------- roster

    fn prepare_cycle(&self, core: &mut Core, day: u32) -> Result<(), PortError> {
        let need_weights = core.cycles.get(&day).is_some_and(|c| c.weights.is_none());
        if need_weights {
            let w = self.weights_for(day)?;
            if let Some(c) = core.cycles.get_mut(&day) {
                c.weights = w;
            }
        }
        self.load_cycle(core, day)?;
        let book = core.grants.book.clone();
        let Core { cycles, lease, exclusions, groups, .. } = core;
        let Some(c) = cycles.get_mut(&day) else { return Ok(()) };
        if c.record.state == CycleState::Frozen {
            return Ok(());
        }
        // Once a cycle's FINAL certificates are out, its Roster_N stays the
        // one they were assembled against: a grant that arrives later counts
        // from the next cycle not yet final, even when its refBlock is at or
        // below this B_N (P53 §5.3 alone would let it count here), and a
        // later lease or exclusion does not rebuild it either (void signers
        // leave the certificates by supersession, which needs this roster).
        // The stage-B devnet found an account's grant with an old refBlock,
        // and a late joiner's lease from peers, rewriting certified rosters,
        // after which their FINAL certificates no longer matched them and
        // the record showed a certificate without FINAL. (After a restart
        // the roster is built once again from the books.)
        if c.record.state == CycleState::Certified && c.build.is_some() {
            // The day's roster is there: a ROSTER retry about it is over.
            core.alert_ok("ROSTER", Some(day), None);
            return Ok(());
        }
        let resolved_now = c.resolved.is_some();
        // Again when a grant arrives, or a bar (VA8) since the last time.
        // A cycle's parent may become final after the first resolution.
        let available = self.shared.delegates.get().is_some_and(|v| v.has_cycle(day));
        let epoch = (book.len(), exclusions.book.bar_count(), available);
        if !resolved_now || c.resolved_epoch != epoch {
            c.resolve(self.shared.delegate_view(), &book, &exclusions.book);
            if c.resolved.is_some() {
                c.resolved_epoch = epoch;
            }
        }
        let failed = match c.rebuild_roster(lease, &exclusions.book, groups) {
            Ok(true) => {
                let mut own_waits = false;
                if let Some(b) = &c.build {
                    if let Ok(ce) = b.roster.encode() {
                        self.shared.store.put_roster(&b.root, &ce)?;
                    }
                    // A vote of this node's key that the old roster lacked
                    // (the account's first vote, or a lease that lapsed): the
                    // certificate takes it in this step, so the record does
                    // not show the key outside it for 15 minutes.
                    own_waits = c.record.keys.iter().any(|o| {
                        !o.in_certificate
                            && node_api::hex::parse32(&o.key_id)
                                .is_ok_and(|k| c.own_votes.contains_key(&k) && b.roster.index_of(&k).is_some())
                    });
                }
                // Once for each own vote the roster takes in: a key that
                // stays outside (void, or not assembled) does not make a
                // pass per vote.
                if own_waits && c.own_forced != c.own_votes.len() {
                    c.own_forced = c.own_votes.len();
                    c.next_cert_at = 0;
                }
                None
            }
            Ok(false) => None,
            // Words a holder reads in History (node-ui shows a code's
            // message when it has none of its own): what it can't do,
            // and that it tries again on the next pass.
            Err(e) => Some(format!("This validator couldn't work out who signs for the day, and tries again. ({e})")),
        };
        let built = c.build.is_some();
        match failed {
            Some(msg) => core.alert(AlertLevel::AL2, "ROSTER", Some(day), msg),
            None if built => core.alert_ok("ROSTER", Some(day), None),
            None => {}
        }
        Ok(())
    }

    /// After a restart, what the store holds for a cycle comes back: votes
    /// (judged again with their window's opening as receipt time: they were
    /// valid when kept), CycleReports and CompareReports, certificates
    /// (judged against Roster_N again before they count). Evidence comes
    /// back when the node opens, for every day it keeps.
    fn load_cycle(&self, core: &mut Core, day: u32) -> Result<(), PortError> {
        let store = self.shared.store.clone();
        let nid = self.shared.network.network_id;
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        if c.loaded {
            return Ok(());
        }
        c.loaded = true;
        if c.record.state == CycleState::Frozen {
            return Ok(());
        }
        let read = |kind| -> Vec<Vec<u8>> { store.objects(day, kind).unwrap_or_default() };
        let receipt = c.window.opens;
        let own_root = c.own_root();
        for ce in read(ObjectKind::Vote) {
            if let Ok(v) = Vote::decode(&ce) {
                if v.cycle_day == day {
                    if own_root == Some(v.cycle_root)
                        && c.outcome(&v.key_id).is_some_and(|o| o.outcome == Outcome::Signed)
                    {
                        c.own_votes.insert(v.key_id, v.clone());
                    }
                    c.pending.push((v, ce, receipt, PeerRef("store".into())));
                }
            }
        }
        for ce in read(ObjectKind::CycleReport) {
            if let Ok(r) = protocol::messages::CycleReport::decode(&ce) {
                if r.cycle_day == day && !c.reports.contains_key(&r.key_id) {
                    if let Some(h) = &r.body.header {
                        c.headers.entry(h.root(&nid)).or_insert_with(|| h.clone());
                    }
                    c.reports.insert(r.key_id, (r, ce));
                }
            }
        }
        for ce in read(ObjectKind::CompareReport) {
            if let Ok(r) = protocol::messages::CompareReport::decode(&ce) {
                if r.cycle_day == day && !c.compare_reports.contains_key(&r.key_id) {
                    c.compare_reports.insert(r.key_id, (r, ce));
                }
            }
        }
        // Received ones first, then this node's own: of each root, its own
        // newest is taken up again before any peer's.
        for (kind, own) in [(ObjectKind::ReceivedCertificate, false), (ObjectKind::Certificate, true)] {
            for ce in read(kind) {
                if let Ok(x) = Certificate::decode(&ce) {
                    if x.cycle_day == day {
                        c.headers.entry(x.root(&nid)).or_insert_with(|| x.header.clone());
                        c.stored_certs.push((x, own));
                    }
                }
            }
        }
        Ok(())
    }

    /// Votes that arrived before their cycle could be judged.
    fn judge_pending(&self, core: &mut Core, day: u32) -> Result<(), PortError> {
        let nid = self.shared.network.network_id;
        let excl = core.exclusions.book.clone();
        let store = self.shared.store.clone();
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        let Some(resolved) = c.resolved.clone() else { return Ok(()) };
        if c.pending.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut c.pending);
        c.pending_unknown = 0;
        let book = core.grants.book.clone();
        let mut keep = Vec::new();
        let mut accepted = Vec::new();
        let mut ask = Vec::new();
        let mut checked: BTreeMap<B32, u32> = BTreeMap::new();
        for (v, ce, receipt, from) in pending {
            match validate_vote(&v, &nid, &c.window, &resolved, &excl, receipt) {
                // When it arrived, for the page; none for one read back from
                // the store.
                Ok(acc) => accepted.push((acc, ce, (from.0 != "store").then_some(receipt))),
                Err(VoteError::NotGranted | VoteError::WrongGrant)
                    if book.get(&v.grant_hash).is_none() && receipt + DAY > core.now =>
                {
                    // Its signature is checked only for a grant the
                    // machine would want: a vote past its bounds stays
                    // held without a BLS check on every pass (security review H2).
                    let hash = node_api::hex::h32(&v.grant_hash);
                    let tracked = crate::sm::grantfetch::tracks(&core.grant_fetch, &hash, v.cycle_day);
                    let admits = crate::sm::grantfetch::admits(
                        crate::grantsync::cfg(),
                        &core.grant_fetch,
                        &hash,
                        &node_api::hex::h32(&v.key_id),
                        v.cycle_day,
                    );
                    // At most as many per key in this pass as the machine
                    // takes in a cycle, so a pass checks a bounded number of
                    // signatures.
                    let room = checked.get(&v.key_id).copied().unwrap_or(0) < crate::grantsync::cfg().hashes_per_key;
                    if !tracked && admits && room {
                        // Its signature first when a held grant proves the
                        // key: a forged vote is dropped, never asked for.
                        // Only a check made counts against the key's room:
                        // a key no held grant proves costs no check, so its
                        // votes don't use up the room of a later one.
                        let sig = crate::grantsync::vote_signature(&book, &v, &nid);
                        if sig.is_some() {
                            *checked.entry(v.key_id).or_default() += 1;
                        }
                        match sig {
                            Some(false) => continue,
                            // A key no held grant proves: once the machine
                            // has the hash in hand, telling it again adds
                            // nothing.
                            None if crate::sm::grantfetch::holds(&core.grant_fetch, &hash, v.cycle_day) => {}
                            known => ask.push((v.clone(), from.clone(), known.is_some(), receipt)),
                        }
                    }
                    keep.push((v, ce, receipt, from));
                }
                Err(_) => {}
            }
        }
        // The bound on held votes of keys no held grant proves counts those
        // still held.
        c.pending_unknown = keep.iter().filter(|p| book.proven_key(&p.0.key_id).is_none()).count() as u32;
        c.pending = keep;
        // Wanted within the grant fetch machine's bounds, which also keep a
        // held vote from making the node ask on every pass (security review H2).
        for (v, from, known, receipt) in ask {
            crate::grantsync::want(core, &v, &from, known, receipt);
        }
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        for (acc, ce, seen) in accepted {
            let cid = acc.cid();
            if let Ok((kept, e)) = c.insert_vote(acc, ce.clone(), seen) {
                if kept {
                    store.put_object(day, ObjectKind::Vote, &ce)?;
                }
                core.lease.record(cid, day);
                core.dirty.lease = true;
                if let Some(e) = e {
                    core.conflicts_evidence.push(e);
                }
            }
        }
        Ok(())
    }

    /// Reports that came before their cycle's grants were resolved, their
    /// signatures checked then against the key a held grant proves: kept
    /// once the resolution places their key for the cycle, dropped if it
    /// does not.
    fn judge_early_reports(&self, core: &mut Core, day: u32) -> Result<(), PortError> {
        let nid = self.shared.network.network_id;
        let store = self.shared.store.clone();
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        if c.early_reports.is_empty() {
            return Ok(());
        }
        let Some(resolved) = c.resolved.clone() else { return Ok(()) };
        for e in std::mem::take(&mut c.early_reports) {
            match e {
                EarlyReport::Cycle(r, ce) if resolved.key(&r.key_id).is_some() => {
                    keep_cycle_report(&*store, c, &nid, *r, ce)?;
                }
                EarlyReport::Compare(r, ce) if resolved.key(&r.key_id).is_some() => {
                    keep_compare_report(&*store, c, *r, ce)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    // ----------------------------------------------------------- signing

    fn sign_cycle(&self, core: &mut Core, day: u32, now: u64, fx: &mut Effects<D::Input>) -> Result<(), PortError> {
        let nid = self.shared.network.network_id;
        let keys = core.key_ids.clone();
        let reading = core.reading(now);
        if keys.is_empty() {
            let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
            if matches!(c.sm.stage, Stage::Computing { .. }) && c.own.is_some() && c.sm.may_sign(now) {
                // A node without keys computes and certifies: nothing to sign.
                shell::apply(c, CycleEvent::NoKeys, now, reading);
                put_cycle(&*self.shared.store, c, now)?;
            }
            return Ok(());
        }
        let book = core.grants.book.clone();
        let accounts = own_accounts(&book, &keys);
        let peers = peers_for(core, 2, day);
        // B144: every connected peer, for the votes asked before signing.
        let all_peers = peers_for(core, usize::MAX, day);
        let paused = core.settings.signing_paused;
        let elsewhere: BTreeSet<B32> =
            keys.iter().filter(|k| core.settings.key_elsewhere.contains_key(&h32(k))).copied().collect();
        let process_started = core.process_started;
        // The pass's one reading of the clock (`step`).
        let clock_ok = core.trusted();
        let excl = core.exclusions.book.clone();
        let labels = core.labels.clone();
        let software_id = core.software_id;
        let store = self.shared.store.clone();
        // Each key's authorization on the day, by its wallets' grants: one
        // that counts from a later cycle is BEFORE_GRANT, not NOT_GRANTED
        // (it is authorized; this day is before it).
        let auth: BTreeMap<B32, crate::standing::Auth> = match core.cycles.get(&day) {
            Some(c) if c.own.is_some() && c.window.signing_open(now) => {
                keys.iter().map(|k| (*k, crate::standing::authorized_on(core, k, day))).collect()
            }
            _ => BTreeMap::new(),
        };
        // A key whose authorization's wallet joined its account after the
        // cutoff this day's list is weighed from counts from the next list
        // (crate::standing::counts_later): BEFORE_GRANT, never "sign again".
        let joined: BTreeSet<B32> = auth
            .iter()
            .filter_map(|(k, a)| match a {
                crate::standing::Auth::Yes(a) => crate::standing::counts_later(core, day, k, a).map(|_| *k),
                _ => None,
            })
            .collect();
        let later = |k: &B32| matches!(auth.get(k), Some(crate::standing::Auth::Later(_))) || joined.contains(k);
        let codes: BTreeMap<B32, String> = keys.iter().map(|k| (*k, core.key_code(k))).collect();
        let code = |k: &B32| codes.get(k).cloned().unwrap_or_else(|| node_api::hex::short_key(k));
        // Keys whose every authorization is from a wallet this node knows
        // holds no TDH: authorized, but it does not count. Said as that,
        // not as "no grant" (round 2: a wallet in no account was taken on
        // release night, before the history could check it).
        let no_tdh: BTreeMap<B32, Address> = if core.latest_weights.is_some() {
            keys.iter()
                .filter_map(|k| {
                    let wallets: BTreeSet<Address> = core.grants.book.grants_listing(k).map(|g| g.wallet()).collect();
                    let first = *wallets.iter().next()?;
                    wallets.iter().all(|w| !core.has_positive_tdh(w)).then_some((*k, first))
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        // rc.26: keys no authorization of this computer's accounts lists now
        // (replaced by a newer one, or listed only by wallets that left).
        // They can't count for the account again without a new one, and
        // Keys offers to retire them: no daily note about them.
        let left: BTreeSet<B32> = match crate::account::own_account(core, day) {
            Some(o) => keys.iter().filter(|k| crate::account::unlisted(core, &o, k)).copied().collect(),
            None => BTreeSet::new(),
        };
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        let Some(own) = c.own.as_ref() else { return Ok(()) };
        let Gate::Signable(root) = own.gate.clone() else { return Ok(()) };
        // Computed, inside the window by a clock whose time moved only
        // forward, the close not run, no second root: the machine says.
        if !c.sm.may_sign(now) {
            return Ok(());
        }
        let Some(resolved) = c.resolved.clone() else { return Ok(()) };
        let started_late = process_started > c.window.opens;
        let pending_keys: Vec<B32> = keys
            .iter()
            .filter(|k| !c.sm.is_refused(&h32(k)) && c.outcome(k).is_none_or(|o| o.outcome != Outcome::Signed))
            .copied()
            .collect();
        if pending_keys.is_empty() {
            // A day computed again under the identity switch's rule
            // (`crate::stale_rule`) whose keys signed its first result and
            // keep that outcome: it shows signed, as it did, not computing
            // until its window closes. No other day comes here computing
            // with a key signed: the pass that signs one moves it on.
            let signed = keys.iter().any(|k| c.outcome(k).is_some_and(|o| o.outcome == Outcome::Signed));
            if signed && matches!(c.sm.stage, Stage::Computing { .. }) {
                shell::apply(c, CycleEvent::Signed, now, reading);
                put_cycle(&*store, c, now)?;
            }
            return Ok(());
        }
        // Before the first key signs: the grants of this node's accounts
        // from two peers (30 s at most; a failure does not block).
        if c.grant_refresh.is_none() {
            if accounts.is_empty() || peers.is_empty() {
                c.grant_refresh = Some((now, true));
            } else {
                c.grant_refresh = Some((now, false));
                for p in &peers {
                    for a in &accounts {
                        let min = book.latest_auth_version(a).unwrap_or(0);
                        fx.jobs.push(Job::Request(
                            Purpose::GrantRefresh(day, *a),
                            p.clone(),
                            SyncRequest::Grants(GrantQuery::ByAccount { account: *a, min_auth_version: min }),
                        ));
                    }
                }
                return Ok(());
            }
        }
        if let Some((asked, false)) = c.grant_refresh {
            if now < asked + GRANT_REFRESH_SECS {
                return Ok(());
            }
        }
        // rc.7: a process that started after the day's window opened missed
        // the votes gossiped before it. Before its first key signs it asks
        // peers for the day's votes, so a vote of a key of this node that
        // this node never made stops the key first (`crate::elsewhere`: a
        // copied data folder started after the original signed). A node
        // that ran through the window heard them as they came.
        // B144: it signs only once a peer has answered in full. With no
        // peer connected it waits: its vote could not go out anyway, and
        // would meet the original's once it did. A failed answer does not
        // count; another peer is asked, and the same one again after 30 s.
        // Only the window's close ends the wait. A node whose keys are the
        // whole roster has nobody to ask.
        let solo = resolved.by_key.keys().all(|k| keys.contains(k));
        if started_late && !solo && !c.sm.ask_heard() {
            for p in shell::ask_targets(c, &all_peers, now, 2, GRANT_REFRESH_SECS) {
                if shell::apply(c, CycleEvent::AskSent { peer: p.0.clone() }, now, reading) {
                    fx.jobs.push(Job::Request(
                        Purpose::Votes(day, 0),
                        p,
                        SyncRequest::Votes { cycle_day: day, after: None },
                    ));
                }
            }
            return Ok(());
        }
        let comp = own.comp.clone();
        let mut alerts: Vec<(AlertLevel, &'static str, String)> = Vec::new();
        // Notes about one key and the wallet whose authorization it names
        // (NO_TDH, NOT_COUNTED), raised about that key and wallet, so the
        // page names both (rc.26).
        let mut about_keys: Vec<(&'static str, String, String)> = Vec::new();
        // Keys whose signing record failed for a reason that passes (it was
        // busy, the disk failed): SIGNER_STATE about each, until it signs.
        let mut retried: Vec<(String, String)> = Vec::new();
        let mut any = false;
        let mut lease_added = Vec::new();
        let mut signed_now: Vec<B32> = Vec::new();
        let mut signed_codes: Vec<String> = Vec::new();
        for key in pending_keys {
            // A key with no grant for the day says so, paused or not: round
            // 5's CLI said "not signed: signing was paused" of a new key whose
            // grant counted from the next day.
            let barred = resolved.barred.get(&key).and_then(|cid| resolved.accounts.get(cid));
            let account = resolved.key(&key).map(|(a, _)| a).or(barred);
            let reason = if account.is_none() {
                Some(if later(&key) { Reason::BeforeGrant } else { Reason::P53(NotSignedReason::NotGranted) })
            } else if elsewhere.contains(&key) {
                // Stopped: seen signing on another machine; its alert says so.
                Some(Reason::KeyElsewhere)
            } else if paused {
                Some(Reason::Paused)
            } else if !clock_ok {
                // The key's reason; the CLOCK alert has one writer, for the
                // whole validator (clock_alert).
                Some(Reason::P53(NotSignedReason::Clock))
            } else {
                // A key of an excluded grant is barred for its account (VA8):
                // `resolve_cycle_with` lists it apart from the valid keys.
                match account {
                    None => None,
                    // Its own incident, or one its wallets carry (I5).
                    Some(acct) if excl.excludes(&acct.cid, &acct.wallets, day) => {
                        alerts.push((
                            AlertLevel::AL1,
                            "KEY_EXCLUDED",
                            format!("Key {}'s account is excluded on this day, so the key didn't sign.", code(&key)),
                        ));
                        Some(Reason::P53(NotSignedReason::Excluded))
                    }
                    Some(_) if barred.is_some() => {
                        alerts.push((
                            AlertLevel::AL1,
                            "KEY_BARRED",
                            format!(
                                "Key {} was in the authorization of an excluded account, so it never counts for \
                                 that account again. Make a new key and authorize it.",
                                code(&key)
                            ),
                        ));
                        Some(Reason::P53(NotSignedReason::NotGranted))
                    }
                    Some(_) => None,
                }
            };
            if let Some(r) = reason {
                let o = c.outcome_mut(&key);
                o.outcome = Outcome::NotSigned;
                if o.reason.as_deref() != Some(r.code()) {
                    tracing::info!("cycle {day}: key {} does not sign: {}", code(&key), reason_words(r.code()));
                }
                o.reason = Some(r.code().into());
                // A note only where the holder can act on it: a wallet with
                // no TDH, a grant that lists the key but does not count
                // (another wallet of the account signed a newer one, or
                // another account lists the same key), or no grant for any
                // key here. A key replaced or stopped by its wallet's newer
                // grant, or a new one beside a key that signs (its grant on
                // its way), is what the holder did (round 5: "key b99009ef
                // has no grant for cycle 20760" after a normal replace); its
                // standing says so.
                let another_signs = keys.iter().any(|k| *k != key && resolved.key(k).is_some());
                // rc.26: none about a key no authorization of this
                // computer's accounts lists now; Keys offers to retire it.
                if r == Reason::P53(NotSignedReason::NotGranted)
                    && !resolved.barred.contains_key(&key)
                    && !left.contains(&key)
                {
                    let message = match (no_tdh.get(&key), auth.get(&key)) {
                        (Some(w), _) => Some((
                            "NO_TDH",
                            Some(*w),
                            format!(
                                "Key {}'s authorization came from {w}, a wallet that holds no TDH, so it does not \
                             count. Sign again with another wallet: any of the wallets in the consolidated account \
                             that holds your TDH.",
                                code(&key)
                            ),
                        )),
                        // In an authorization that doesn't count (replaced, or
                        // another account lists the key): the holder signs again.
                        (None, Some(crate::standing::Auth::Yes(a))) => Some((
                            "NOT_COUNTED",
                            Some(a.wallet),
                            format!(
                                "Key {} is in {}'s authorization, but that authorization does not count for the day. \
                             Either a newer authorization from another wallet of the account replaced it, or \
                             another account lists the same key.",
                                code(&key),
                                a.wallet
                            ),
                        )),
                        (None, Some(crate::standing::Auth::No) | None) if !another_signs => Some((
                            "NOT_GRANTED",
                            None,
                            format!("Key {} isn't in your authorization for the day.", code(&key)),
                        )),
                        _ => None,
                    };
                    match message {
                        Some((which, Some(w), message)) => {
                            let subject = AlertKey { key_id: h32(&key), wallet: w.to_string() }.subject();
                            about_keys.push((which, subject, message));
                        }
                        Some((which, None, message)) => alerts.push((AlertLevel::AL4, which, message)),
                        None => {}
                    }
                }
                continue;
            }
            let (acct, _) = resolved.key(&key).expect("checked above");
            let grant_hash = acct.grant_hash;
            match self.shared.signer.sign_vote(&key, &root, &grant_hash) {
                Ok(vote) => {
                    if self.crash_due(day) {
                        // §4.2 between steps 2 and 3: the signer record is on
                        // disk, the vote is not.
                        return Ok(());
                    }
                    let ce = vote.encode().map_err(|e| PortError::Invalid(e.to_string()))?;
                    // §4.2 step 3: the vote in the store, then its outcome.
                    store.put_object(day, ObjectKind::Vote, &ce)?;
                    match validate_vote(&vote, &nid, &c.window, &resolved, &excl, now) {
                        Ok(acc) => {
                            let cid = acc.cid();
                            if let Ok((_, Some(e))) = c.insert_vote(acc, ce, Some(now)) {
                                core_push_evidence(&mut c.pending_evidence_local, e);
                            }
                            // The account is live for the cycle (P53 §6.2),
                            // and the roster takes it.
                            lease_added.push(cid);
                        }
                        // The vote stays in own_votes and goes out (the
                        // outbox sends every SIGNED key's), and the signing
                        // record keeps it: other validators refuse it, and
                        // this key signs again the next day.
                        Err(e) => alerts.push((
                            AlertLevel::AL1,
                            "OWN_VOTE",
                            format!(
                                "This validator caught a fault in its own signature for the day, so the signature \
                                 doesn't count. It signs again tomorrow. ({e})"
                            ),
                        )),
                    }
                    let body = cycle_report_body(CycleStatus::Signed, Some(&comp), &labels, software_id);
                    match self.shared.signer.sign_cycle_report(&key, day, body) {
                        Ok(r) => {
                            let rce = r.encode().map_err(|e| PortError::Invalid(e.to_string()))?;
                            store.put_object(day, ObjectKind::CycleReport, &rce)?;
                            c.reports.insert(key, (r, rce));
                        }
                        Err(e) => alerts.push((
                            AlertLevel::AL2,
                            "REPORT_UNSIGNED",
                            format!(
                                "This validator couldn't sign its daily report, so the report wasn't sent. Its \
                                 signature for the day isn't affected. ({e})"
                            ),
                        )),
                    }
                    c.own_votes.insert(key, vote);
                    let o = c.outcome_mut(&key);
                    o.outcome = Outcome::Signed;
                    o.reason = None;
                    o.signed_unix = Some(now);
                    o.grant_hash = Some(h32(&grant_hash));
                    any = true;
                    signed_now.push(key);
                    signed_codes.push(code(&key));
                    tracing::info!("cycle {day}: key {} signed root {}", code(&key), h32(root.root()));
                    // The certificate pass runs in this step, not up to 15
                    // minutes later: until it does, the record shows the key
                    // signed but not in the certificate, and the page reads
                    // that as "Your key isn't in it".
                    c.next_cert_at = now;
                }
                Err(SignerError::KeyElsewhere(_)) => {
                    // The signer's stop: the key was seen signing elsewhere.
                    let o = c.outcome_mut(&key);
                    o.outcome = Outcome::NotSigned;
                    o.reason = Some(Reason::KeyElsewhere.code().into());
                }
                Err(e) => {
                    let permanent = matches!(e, SignerError::DoubleVote(_) | SignerError::UnknownKey);
                    if permanent {
                        let double_vote = matches!(e, SignerError::DoubleVote(_));
                        shell::apply(c, CycleEvent::Refused { key: h32(&key), double_vote }, now, reading);
                    }
                    let o = c.outcome_mut(&key);
                    o.outcome = Outcome::NotSigned;
                    o.reason = Some(reason_code(NotSignedReason::SignerState).into());
                    let message = format!(
                        "Key {} didn't sign that day, because its signing record is missing or says it signed \
                         another result. That record keeps a key from signing two results for one day. ({e})",
                        code(&key)
                    );
                    if permanent {
                        alerts.push((AlertLevel::AL1, "SIGNER_STATE", message));
                    } else {
                        retried.push((code(&key), message));
                    }
                }
            }
        }
        // The keys were tried while a key could sign (the check above), so
        // the machine allows either step.
        shell::apply(c, if any { CycleEvent::Signed } else { CycleEvent::NoneSigned }, now, reading);
        // Every key of this node signed or is authorized for this cycle: a
        // NOT_GRANTED note of an earlier day, from before the grant counted,
        // no longer holds.
        let granted_now =
            any && about_keys.is_empty() && alerts.iter().all(|(_, code, _)| !NOT_GRANTED_CODES.contains(code));
        // §4.2 step 4.
        put_cycle(&*store, c, now)?;
        let local_evidence = std::mem::take(&mut c.pending_evidence_local);
        for cid in lease_added {
            core.lease.record(cid, day);
            core.dirty.lease = true;
        }
        // The first day each key signed, kept (KeyView.first_signed_day).
        for key in signed_now {
            let first = core.settings.first_signed.entry(h32(&key)).or_insert(day);
            if *first > day {
                *first = day;
            }
            core.dirty.settings = true;
        }
        core.conflicts_evidence.extend(local_evidence);
        for (l, code, m) in alerts {
            core.alert(l, code, Some(day), m);
        }
        for (code, subject, m) in about_keys {
            // A second key named on a note already held is saved too, so a
            // restart keeps it (the book saves only a new alert's).
            let named = core
                .alerts
                .by_id
                .get(&node_api::sm::alerts::id_of(code, Some(day)))
                .is_some_and(|a| !a.subjects.contains(&subject));
            core.alert_about(AlertLevel::AL4, code, Some(day), &subject, m);
            core.dirty.alerts |= named;
        }
        for (key, m) in retried {
            core.alert_about(AlertLevel::AL2, "SIGNER_STATE", Some(day), &key, m);
        }
        for key in &signed_codes {
            core.alert_ok("SIGNER_STATE", Some(day), Some(key));
        }
        if granted_now {
            let stale: Vec<String> = core
                .alerts
                .by_id
                .values()
                .filter(|a| NOT_GRANTED_CODES.contains(&a.code.as_str()) && a.cycle_day.is_some_and(|d| d < day))
                .map(|a| a.id.clone())
                .collect();
            for id in stale {
                core.clear_alert(&id);
            }
        }
        Ok(())
    }

    /// The devnet fault `crash_after_signer_write_days`: once per cycle. A
    /// marker in the data directory records that it fired, so the node
    /// restarted with the same configuration resends its vote instead of
    /// crashing again (S2 of the devnet test plan: "restart it; it signs D
    /// exactly once").
    fn crash_due(&self, day: u32) -> bool {
        if !self.shared.is_devnet() || !self.ctx.faults.crash_after_signer_write_days.contains(&day) {
            return false;
        }
        let marker = self.shared.data_dir.root().join("devnet").join(format!("crashed-after-signer-write-{day}"));
        if marker.exists() {
            return false;
        }
        let written = marker
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&marker, format!("the devnet fault fired for cycle {day}\n")));
        if written.is_err() {
            // Without the marker a restart would crash again: do not fire.
            return false;
        }
        self.crashed.store(true, Ordering::SeqCst);
        match &*self.crash_hook.lock().unwrap_or_else(|p| p.into_inner()) {
            Some(h) => h(day),
            None => {
                tracing::error!(
                    cycle = day,
                    "Test network: the devnet fault crash-after-signer-write fired, so the process exits (86)"
                );
                std::process::exit(86)
            }
        }
        true
    }

    // ------------------------------------------------------------ closing

    /// Anti-entropy around the close (P53 §2, §8.3; conformance I3, C2.9,
    /// G9): rounds of `sync/votes`, each from three peers (a different three
    /// each round, as far as the node has peers), from
    /// [`PRESYNC_BEFORE_CLOSE_SECS`] before `close_N` until the final
    /// certificate at `close_N + 30 min`: every [`VOTE_SYNC_EVERY_SECS`]
    /// until `close_N + 5 min`, while what a round brings counts as
    /// received, then every [`VOTE_SYNC_LATE_EVERY_SECS`], when a fetched
    /// vote counts only if a certificate that verified on this node's roster
    /// already carries it ([`Self::synced_votes`]; P53 §9.3). A peer that
    /// does not answer one round is not the only one asked, and the next
    /// round asks again: votes a gossip mesh missed no longer hang on one
    /// round that must answer within the five minutes after the close.
    fn vote_sync(&self, core: &mut Core, day: u32, now: u64) {
        let Some(c) = core.cycles.get(&day) else { return };
        let due = now >= c.next_vote_sync_at
            && now + PRESYNC_BEFORE_CLOSE_SECS >= c.window.closes
            && now < c.window.final_at()
            && matches!(c.sm.stage, Stage::Computing { .. } | Stage::Signed | Stage::NotSigned { .. })
            && !shell::missed(c);
        if !due {
            return;
        }
        let round = c.vote_sync_rounds;
        let peers = peers_for(core, 3, day.wrapping_add(7).wrapping_add(round.wrapping_mul(3)));
        if peers.is_empty() {
            return;
        }
        let Some(c) = core.cycles.get_mut(&day) else { return };
        c.vote_sync_rounds = round.saturating_add(1);
        let every =
            if now < c.window.closes + TOLERANCE_SECS { VOTE_SYNC_EVERY_SECS } else { VOTE_SYNC_LATE_EVERY_SECS };
        c.next_vote_sync_at = now + every;
        for p in peers {
            core.wanted_votes.insert((day, p));
        }
    }

    fn close_cycle(&self, core: &mut Core, day: u32, now: u64) -> Result<(), PortError> {
        let keys = core.key_ids.clone();
        let labels = core.labels.clone();
        let software_id = core.software_id;
        let peers = peers_for(core, 3, day);
        let store = self.shared.store.clone();
        // Why each key that did not sign has no vote, should the window
        // close on it (worked out before the cycle is borrowed).
        let reading = core.reading(now);
        let missed_reasons: BTreeMap<B32, Reason> = match core.cycles.get(&day) {
            Some(c) if c.sm.close_due() => {
                keys.iter().map(|k| (*k, crate::standing::missed_reason(core, k, day, c.window.closes))).collect()
            }
            _ => BTreeMap::new(),
        };
        let codes: BTreeMap<B32, String> = keys.iter().map(|k| (*k, core.key_code(k))).collect();
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        // The close is due once the window closed on a trusted clock, for a
        // day the machine has past CLOSED; a COMPUTING day only once this
        // process computed it (the reports carry its computation).
        if !c.sm.close_due() || (matches!(c.sm.stage, Stage::Computing { .. }) && c.own.is_none()) {
            return Ok(());
        }
        shell::apply(c, CycleEvent::Close { weights_held: c.weights.is_some() }, now, reading);
        let missed = shell::missed(c);
        // A key with no reason yet gets the cycle's own (a dual-run
        // mismatch, an unchecked history); for a window that closed before
        // it signed, the key's own: off or asleep, still catching up, before
        // this validator first ran, before the key's grant counts, or not
        // authorized at all. Never SIGNER_STATE, which is the signer's
        // refusal of a second vote.
        // A day halted by a second root: the keys that didn't sign say why.
        let cycle_reason =
            if c.sm.halted { Some(Reason::P53(NotSignedReason::DualRunMismatch)) } else { c.sm.reason() };
        let mut alerts = Vec::new();
        let mut offline = false;
        for key in &keys {
            let o = c.outcome_mut(key);
            if o.outcome == Outcome::Signed {
                continue;
            }
            o.outcome = Outcome::NotSigned;
            if o.reason.is_none() {
                let r = match cycle_reason {
                    Some(Reason::WindowClosed | Reason::BeforeStart) | None => {
                        missed_reasons.get(key).copied().unwrap_or(Reason::WindowClosed)
                    }
                    Some(r) => r,
                };
                offline |= r == Reason::WindowClosed;
                let name = codes.get(key).cloned().unwrap_or_else(|| node_api::hex::short_key(key));
                tracing::info!("cycle {day}: key {name} did not sign: {}", reason_words(r.code()));
                o.reason = Some(r.code().to_string());
            }
        }
        // NOT_SIGNED CycleReports, now the outcome is settled, for keys peers
        // can place (in a resolved grant); nothing for a missed cycle.
        let computed = c.own.as_ref().map(|o| o.comp.clone());
        if !missed {
            let resolved = c.resolved.clone();
            for key in &keys {
                let o = c.outcome(key).cloned();
                let Some(o) = o.filter(|o| o.outcome == Outcome::NotSigned) else { continue };
                if c.reports.contains_key(key) || resolved.as_ref().is_none_or(|r| r.key(key).is_none()) {
                    continue;
                }
                // A key the comparison didn't wait for, authorized since (a
                // grant that came late, a key moved here): its NOT_GRANTED
                // is this node's, not the network's; nothing is published.
                if c.sm.unwaited.contains(&h32(key)) {
                    continue;
                }
                // A local reason without a P53 code publishes nothing.
                let Some(reason) = o.reason.as_deref().and_then(Reason::of_code).and_then(Reason::wire) else {
                    continue;
                };
                let body = cycle_report_body(CycleStatus::NotSigned(reason), computed.as_ref(), &labels, software_id);
                match self.shared.signer.sign_cycle_report(key, day, body) {
                    Ok(r) => {
                        let rce = r.encode().map_err(|e| PortError::Invalid(e.to_string()))?;
                        store.put_object(day, ObjectKind::CycleReport, &rce)?;
                        if self.shared.net.publish(TopicKind::Reports, rce.clone()).is_ok() {
                            c.outcome_mut(key).published_unix = Some(now);
                        }
                        c.reports.insert(*key, (r, rce));
                    }
                    Err(e) => alerts.push((
                        AlertLevel::AL2,
                        "REPORT_UNSIGNED",
                        format!("This validator couldn't sign its daily report. ({e})"),
                    )),
                }
            }
        }
        put_cycle(&*store, c, now)?;
        // Anti-entropy at close (P53 §2, §8.3): votes received by `close +
        // 5 min` still count.
        if now <= c.window.closes + TOLERANCE_SECS && !missed {
            for p in peers {
                core.wanted_votes.insert((day, p));
            }
        }
        // A missed day only for a key that could have signed it: never for
        // a day before this validator first ran or before the key's grant
        // counts (conformance: release night's first screen said "off or
        // asleep" on a node that was neither).
        if offline {
            // When it closed and when this validator ran again, so an
            // operator can tell a crash from a sleep (round 6's operator:
            // "Degraded" with no time, while the run log knew).
            let closes = c.window.closes;
            let back = (core.process_started > closes).then_some(core.process_started);
            let hhmm = |t: u64| format!("{:02}:{:02} UTC", (t % 86_400) / 3600, (t % 3600) / 60);
            let again = match back {
                Some(t) if t / 86_400 == closes / 86_400 => format!(" It started again at {}.", hhmm(t)),
                Some(t) if t / 86_400 == closes / 86_400 + 1 => {
                    format!(" It started again the next day, at {}.", hhmm(t))
                }
                Some(t) => format!(" It started again {} days later, at {}.", t / 86_400 - closes / 86_400, hhmm(t)),
                None => String::new(),
            };
            alerts.push((
                AlertLevel::AL3,
                "OFFLINE",
                format!(
                    "This computer was off or asleep for the whole signing time, which ended at {}, so it didn't \
                     sign. Being offline is never a fault.{again}",
                    hhmm(closes)
                ),
            ));
        }
        for (l, code, m) in alerts {
            core.alert(l, code, Some(day), m);
        }
        Ok(())
    }

    // ------------------------------------------------------- certificates

    fn certify_cycle(&self, core: &mut Core, day: u32, now: u64, fx: &mut Effects<D::Input>) -> Result<(), PortError> {
        let nid = self.shared.network.network_id;
        let store = self.shared.store.clone();
        let excl = core.exclusions.book.clone();
        let book = core.grants.book.clone();
        let peers = peers_for(core, 3, day);
        let own_keys = core.key_ids.clone();
        let reading = core.reading(now);
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        let state = c.record.state;
        // A cycle this node holds no certificate of (the devnet's
        // weights-only start cycle, a window closed before it was computed)
        // is never CERTIFIED: it stays NOT_SIGNED and freezes from there.
        let holds_cert = shell::cert_view(c).holds_any;
        match state {
            CycleState::Frozen | CycleState::Open | CycleState::Closed => return Ok(()),
            _ if c.sm.freeze_due() => {
                shell::apply(c, CycleEvent::Freeze, now, reading);
                if let Some(o) = c.own.as_mut() {
                    o.records = None;
                }
                c.pending.clear();
                c.early_reports.clear();
                c.peer_rosters.clear();
                c.peer_certs.clear();
                c.wrapped.clear();
                put_cycle(&*store, c, now)?;
                return Ok(());
            }
            _ => {}
        }
        let missed = shell::missed(c);
        // The final time on any clock: the day's result on the network
        // never waits for this node's clock (the cycle machine's time
        // never goes back).
        let final_now = c.sm.phase >= Phase::Final;
        let to_final = |c: &mut crate::core::CycleMem| -> Result<(), PortError> {
            if c.sm.final_due() {
                shell::apply(c, CycleEvent::Final { holds_cert }, now, reading);
                put_cycle(&*store, c, now)?;
            }
            Ok(())
        };
        let Some(build) = c.build.clone() else {
            return to_final(c);
        };
        // A window this node missed has no certificate of its own to make;
        // a final one peers served (it was off at the final time) is still
        // the day's record.
        if missed && c.certs.is_empty() && c.stored_certs.is_empty() {
            return to_final(c);
        }
        // Certificates read back after a restart count again once they
        // verify against Roster_N. B61 (rc.4, live): on a CERTIFIED cycle
        // they never did. A vote read back from the store, judged after the
        // roster was built, marked the roster stale, and a CERTIFIED
        // cycle's roster is not built again (`prepare_cycle`), so they
        // waited for good; and past the final time `adopt` takes no signer
        // (P53 §9.3), so a final certificate held before the restart was
        // dropped. A CERTIFIED cycle's roster is the one built at the
        // restart, and a final certificate this node held, which verifies,
        // is held again as it is. Of each root the newest stored (the
        // store keeps every partial certificate, oldest first).
        // Not while the days' time holds and the day is not final by it
        // (a start before the clock has a reference): a FINAL certificate
        // taken back then would be judged as of before its final time and
        // lose FINAL. They are taken back once the time moves.
        let held_short = reading.day.is_none() && c.sm.phase < Phase::Final;
        if !c.stored_certs.is_empty() && (!c.roster_dirty || state == CycleState::Certified) && !held_short {
            // Of each root, its own newest comes back before a peer's. A
            // data folder written before received certificates were kept
            // apart holds peers' final certificates in its own folder too:
            // of its own FINAL ones, the one its saved record shows comes
            // back (root, weight, signers and flags).
            let record = c
                .record
                .certificate
                .as_ref()
                .map(|v| (v.cycle_root.clone(), v.signed_weight, v.signed_keys, v.flags.clone()));
            let signed_keys = |x: &Certificate| -> u32 {
                x.groups.iter().flat_map(|g| g.bitfield.iter()).map(|b| b.count_ones()).sum()
            };
            let mut stored: BTreeMap<B32, (Certificate, bool)> = BTreeMap::new();
            let mut as_recorded: BTreeSet<B32> = BTreeSet::new();
            for (x, own) in std::mem::take(&mut c.stored_certs) {
                let root = x.root(&nid);
                if as_recorded.contains(&root) {
                    continue;
                }
                let recorded = own
                    && x.has(protocol::messages::flags::FINAL)
                    && record.as_ref().is_some_and(|(r, w, k, f)| {
                        *r == h32(&root)
                            && *w == x.signed_weight
                            && *k == signed_keys(&x)
                            && *f == crate::core::flag_names(&x)
                    });
                if recorded {
                    as_recorded.insert(root);
                }
                stored.insert(root, (x, own));
            }
            // A day this node missed: the heaviest FINAL certificate read
            // back that verifies is the day's record, as when it came (it may
            // have been stored as this node's own when published again), and
            // no other. One already held stays unless this one is heavier.
            // Tried heaviest first; ties go to the lower root.
            let take_whole = final_now && missed && c.certs.keys().all(|r| c.taken_whole.contains(r));
            let held_weight = c.certs.values().map(|x| x.signed_weight).max();
            let mut order: Vec<(B32, (Certificate, bool))> = stored.into_iter().collect();
            order.sort_by_key(|(r, (x, _))| {
                (!x.has(protocol::messages::flags::FINAL), std::cmp::Reverse(x.signed_weight), *r)
            });
            let votes = &c.votes;
            let held = held_roots(&build, &excl, votes, &c.verified);
            let ctx = c.cert_context(nid, &build, &excl, &held, now);
            let mut adopted: BTreeMap<B32, Certificate> = BTreeMap::new();
            let mut whole: BTreeSet<B32> = BTreeSet::new();
            let mut partial: BTreeSet<B32> = BTreeSet::new();
            for (root, (x, own)) in order {
                let fin = x.has(protocol::messages::flags::FINAL);
                // The roster it was made on, when not Roster_N: one this
                // node built before (a late lease, a new account's first
                // vote), as stored.
                let older = (x.roster_root != build.root)
                    .then(|| store.roster(&x.roster_root).ok().flatten())
                    .flatten()
                    .and_then(|b| protocol::messages::Roster::decode(&b).ok());
                // Past the final time no signer joins (P53 §9.3), so a
                // certificate this node held is held again as it is: its own
                // FINAL one, and its own partial one, of any root and on any
                // roster it built. Its signers joined before the final time;
                // built again from the votes alone, the ones merged from
                // peers' certificates would be lost. In a data folder written
                // before received certificates were kept apart, the newest
                // file of a root can be a peer's partial: of a root this node
                // voted for, its own holds every signature this node made for
                // that root. A peer's only on a day it missed (`take_whole`).
                let made_on = match &older {
                    Some(r) => Some(r),
                    None if x.roster_root == build.root => Some(&build.roster),
                    None => None,
                };
                let own_partial = own
                    && !fin
                    && !missed
                    && made_on.is_some_and(|r| {
                        let held_by = crate::core::signers_in(&x, r);
                        c.own_votes
                            .iter()
                            .filter(|(k, v)| v.cycle_root == root && r.index_of(k).is_some())
                            .all(|(k, _)| held_by.contains(k))
                    });
                let candidate =
                    take_whole && fin && whole.is_empty() && held_weight.is_none_or(|w| x.signed_weight > w);
                if missed && final_now && !candidate {
                    continue;
                }
                let as_is = final_now && ((own && fin && !missed) || own_partial || candidate);
                let local = c.certs.get(&root);
                let out = if x.roster_root != build.root {
                    // Made on a roster this node built before (one a late
                    // lease changed since): checked against that roster
                    // as stored, and held as it is past the final time.
                    match &older {
                        Some(r) if as_is && local.is_none() && verify_with_peer_roster(&x, r, &book, &nid).is_ok() => {
                            MergeOutcome::Replace(x)
                        }
                        _ => MergeOutcome::Incompatible("another roster".into()),
                    }
                } else {
                    match local {
                        Some(l) => merge(&ctx, l, &x, votes, &c.fetched),
                        None => match adopt(&ctx, &x, votes, &c.fetched) {
                            MergeOutcome::SignersClosed if as_is => MergeOutcome::Replace(x),
                            o => o,
                        },
                    }
                };
                if let MergeOutcome::Replace(y) | MergeOutcome::Combined(y) = out {
                    if candidate {
                        whole.insert(root);
                    }
                    if own_partial && final_now {
                        partial.insert(root);
                    }
                    adopted.insert(root, y);
                }
            }
            if !whole.is_empty() {
                c.certs.clear();
                c.taken_whole.clear();
            }
            c.certs.extend(adopted);
            c.taken_whole.extend(whole);
            c.restored_partial.extend(partial);
        }
        // The rosters this node's certificates name, when not today's: one
        // it built before a new account's first vote grew the roster, or one
        // a certificate held before a restart was made on. A certificate's
        // bits are read against its own roster.
        let others: BTreeMap<B32, Arc<protocol::messages::Roster>> = c
            .certs
            .values()
            .map(|x| x.roster_root)
            .filter(|r| *r != build.root)
            .collect::<BTreeSet<B32>>()
            .into_iter()
            .filter_map(|r| {
                let held = c.peer_rosters.get(&r).cloned().or_else(|| {
                    let bytes = store.roster(&r).ok().flatten()?;
                    protocol::messages::Roster::decode(&bytes).ok().map(Arc::new)
                });
                held.map(|x| (r, x))
            })
            .collect();
        // AGREE-02 (rc.8): such a certificate is superseded, and a vote
        // fetched to subtract from it is checked, against the build it was
        // made on: kept as built, or after a restart made again from its
        // stored roster (`core::stored_build`), never against Roster_N built
        // since. A restarted node kept a FINAL certificate on its roster and
        // left a signer that turned void in it.
        let named: BTreeSet<B32> = c.certs.values().map(|x| x.roster_root).filter(|r| *r != build.root).collect();
        c.cert_builds.retain(|r, _| named.contains(r));
        for (r, roster) in &others {
            if c.cert_builds.contains_key(r) {
                continue;
            }
            let x = c.certs.values().find(|x| x.roster_root == *r);
            let made = x.zip(c.weights.as_deref()).and_then(|(x, w)| crate::core::stored_build(roster, x, w, &book));
            if let Some(b) = made {
                c.cert_builds.insert(*r, Arc::new(b));
            }
        }
        let void_signers =
            c.certs.values().any(|cert| cert_signers(cert, &build, &others).iter().any(|k| excl.is_void(day, k)));
        // Once the day may be finalized (SIGNED or NOT_SIGNED; a day still
        // computing waits), and once a process for a NOT_SIGNED day with no
        // certificate: again only when a certificate arrives.
        let due_final = final_now && c.sm.final_due() && !c.final_ran;
        // Not while the days' time holds (a start before the clock has a
        // reference): a partial certificate then could be one of a day
        // whose final time has passed.
        let due_partial = !final_now && reading.day.is_some() && now >= c.next_cert_at && now >= c.window.opens;
        // A heavier final certificate replaced the one a missed day held
        // (`receive_certificate`): the record and the store follow it.
        let replaced = std::mem::take(&mut c.record_stale);
        if !(due_final || due_partial || replaced || (void_signers && now < c.window.frozen_at())) {
            return Ok(());
        }
        let held = held_roots(&build, &excl, &c.votes, &c.verified);
        let ctx = c.cert_context(nid, &build, &excl, &held, now);
        let mut next: BTreeMap<B32, Certificate> = BTreeMap::new();
        let mut need_votes = false;
        let votes = &c.votes;
        let mut put_together = false;
        if state != CycleState::Certified {
            let assembled = match assemble_cycle(&ctx, &c.headers, votes) {
                Ok(a) => {
                    put_together = true;
                    a
                }
                Err(e) => {
                    // Under rule version 5 the chain applies the day and the
                    // certificate is display only: TDH_DAY_LATE says when
                    // the chain's day is late, so no CERTIFICATE.
                    if self.daily_display_only() {
                        tracing::debug!("cycle {day}: the daily certificate wasn't put together: {e}");
                        return Ok(());
                    }
                    let msg =
                        format!("This validator couldn't put the day's certificate together, and tries again. ({e})");
                    core.alert(AlertLevel::AL2, "CERTIFICATE", Some(day), msg);
                    return Ok(());
                }
            };
            for a in assembled {
                let root = a.root(&nid);
                let chosen = match c.certs.get(&root) {
                    None => a,
                    Some(old) => {
                        let (sa, so) = (signers(&a, &build), cert_signers(old, &build, &others));
                        if so.is_subset(&sa) {
                            a
                        } else if ctx.accepts_new_signers() {
                            match merge(&ctx, &a, old, votes, &c.fetched) {
                                MergeOutcome::Replace(x) | MergeOutcome::Combined(x) => x,
                                // The votes it needs are asked of peers, so
                                // the next pass can merge (P53 §9.1: fetch
                                // the missing votes and rebuild).
                                MergeOutcome::NeedVotes(_) => {
                                    need_votes = true;
                                    finalize(&ctx, old, votes).unwrap_or_else(|_| old.clone())
                                }
                                _ => finalize(&ctx, old, votes).unwrap_or_else(|_| old.clone()),
                            }
                        } else if c.restored_partial.contains(&root) {
                            // Held again after a restart past the final time:
                            // its signers and the votes this node held all
                            // came before the final time, so both count.
                            let before = c.window.final_at().saturating_sub(1);
                            let pre = c.cert_context_at(nid, &build, &excl, &held, before);
                            match merge(&pre, &a, old, votes, &c.fetched) {
                                MergeOutcome::Replace(x) | MergeOutcome::Combined(x) => {
                                    finalize(&ctx, &x, votes).unwrap_or(x)
                                }
                                _ => finalize(&ctx, old, votes).unwrap_or_else(|_| old.clone()),
                            }
                        } else {
                            finalize(&ctx, old, votes).unwrap_or_else(|_| old.clone())
                        }
                    }
                };
                next.insert(root, chosen);
            }
            // Certificates of roots this node holds no votes for (adopted).
            for (root, old) in &c.certs {
                if !next.contains_key(root) {
                    let x = finalize(&ctx, old, votes).unwrap_or_else(|_| old.clone());
                    next.insert(*root, x);
                }
            }
        } else {
            next = c.certs.clone();
        }
        // Supersession: void votes leave, until frozen (P53 §9.3), each
        // certificate against the build it was made on (AGREE-02).
        if now < c.window.frozen_at() {
            let roots: Vec<B32> = next.keys().copied().collect();
            for root in roots {
                let cert = next[&root].clone();
                let (other_held, other_build);
                let ctx = if cert.roster_root == build.root {
                    ctx
                } else {
                    let Some(b) = c.cert_builds.get(&cert.roster_root) else { continue };
                    other_build = b.clone();
                    other_held = held_roots(&other_build, &excl, votes, &c.verified);
                    c.cert_context(nid, &other_build, &excl, &other_held, now)
                };
                match supersede(&ctx, &cert, votes, &c.fetched) {
                    Ok(Supersession::Superseded(x)) => {
                        next.insert(root, *x);
                    }
                    Ok(Supersession::Empty) => {
                        next.remove(&root);
                    }
                    Ok(Supersession::NeedVotes(_)) => need_votes = true,
                    Ok(Supersession::Unchanged) | Err(_) => {}
                }
            }
        }
        // Publish what gained signers, and every certificate at the final
        // time.
        let mut published = 0;
        for (root, cert) in &next {
            let s = cert_signers(cert, &build, &others);
            let changed = c.published.get(root) != Some(&s);
            let changed_final =
                due_final && c.certs.get(root).is_none_or(|o| o != cert || !o.has(protocol::messages::flags::FINAL));
            if changed || changed_final || c.certs.get(root) != Some(cert) && due_final {
                let ce = cert.encode().map_err(|e| PortError::Invalid(e.to_string()))?;
                store.put_object(day, ObjectKind::Certificate, &ce)?;
                // Bytes the network already carries (a peer's certificate
                // taken as it came, or this node's own sent before) are not
                // sent again: gossip drops them, and logged a WARN for each
                // (round 3's operator: one every cycle).
                if c.seen_ce.insert(keys::keccak256(&ce)) && self.shared.net.publish(TopicKind::Certs, ce).is_ok() {
                    published += 1;
                }
                c.published.insert(*root, s);
            }
        }
        fx.published += published;
        c.certs = next;
        c.next_cert_at = now + CERT_EVERY_SECS;
        if need_votes {
            for p in &peers {
                core_wanted_votes(&mut c.wanted_local, day, p);
            }
        }
        // The record.
        let own_root = c.own_root();
        let own_cert = own_root.and_then(|r| c.certs.get(&r));
        let heaviest = c.certs.values().max_by_key(|x| x.signed_weight);
        let main = own_cert.or(heaviest);
        let before = c.record.certificate.clone();
        let view =
            |x: &Certificate| certificate_view(x, &nid, own_root.as_ref(), cert_roster(x, &build, &others), &own_keys);
        c.record.certificate = main.map(view);
        // When the day's result first reached Strong here (the page's
        // timeline): the time already kept for this root, else now.
        if let Some(v) = c.record.certificate.as_mut().filter(|v| v.level == "STRONG") {
            let kept = before.as_ref().filter(|b| b.cycle_root == v.cycle_root).and_then(|b| b.strong_unix);
            v.strong_unix = kept.or(Some(now));
        }
        let main_root = main.map(|x| x.root(&nid));
        c.record.other_roots = c.certs.iter().filter(|(r, _)| Some(**r) != main_root).map(|(_, x)| view(x)).collect();
        let in_cert: BTreeSet<B32> = main.map(|x| cert_signers(x, &build, &others)).unwrap_or_default();
        // The network's record of who signed (NetworkView.members, Keys):
        // the signers of the heaviest FINAL certificate among the roster's
        // keys, only when it is STRONG (rc.26: FINAL is the final time's
        // stamp, so a node that held no other vote then stamps its
        // one-signer certificate FINAL, and every other key would read as
        // missing the day).
        let lead_signers: Option<BTreeSet<B32>> = c
            .certs
            .values()
            .filter(|x| x.has(protocol::messages::flags::FINAL))
            .max_by_key(|x| x.signed_weight)
            .filter(|x| crate::members::strong_final(x))
            .map(|x| cert_signers(x, &build, &others));
        let roster_keys: Vec<B32> = build.roster.entries.iter().map(|e| e.key_id).collect();
        for o in c.record.keys.iter_mut() {
            o.in_certificate = node_api::hex::parse32(&o.key_id).is_ok_and(|k| in_cert.contains(&k));
        }
        let mine = c.record.keys.iter().any(|o| o.in_certificate);
        if let Some(v) = c.record.certificate.as_ref().filter(|v| {
            before.as_ref().is_none_or(|b| {
                (b.level.as_str(), b.signed_keys, b.signed_weight) != (v.level.as_str(), v.signed_keys, v.signed_weight)
            })
        }) {
            if !due_final {
                tracing::info!("cycle {day}: certificate {}", cert_words(v, mine));
            }
        }
        let split = c.certs.len() > 1;
        let certs: Vec<Certificate> = c.certs.values().cloned().collect();
        // The signers of this node's FINAL certificates, all on its own
        // roster (its votes and the certificates it adopted, verified), were
        // live in the cycle whether or not their votes reached it (P53 §6.6;
        // conformance I13): the lease records them.
        let mut lease_signers: Vec<B32> = Vec::new();
        if due_final {
            c.final_ran = true;
            // Its merge as of before the final time is done.
            c.restored_partial.clear();
            if c.sm.final_due() {
                let holds_cert = shell::cert_view(c).holds_any;
                shell::apply(c, CycleEvent::Final { holds_cert }, now, reading);
            }
            match c.record.certificate.as_ref() {
                Some(v) => tracing::info!("cycle {day}: final, {}", cert_words(v, mine)),
                None => tracing::info!("cycle {day}: final, with no certificate here"),
            }
            for cert in c.certs.values() {
                for k in cert_signers(cert, &build, &others) {
                    if let Some(i) = build.roster.index_of(&k) {
                        lease_signers.push(build.roster.entries[i].cid);
                    }
                }
            }
        }
        let certified = c.record.certificate.is_some();
        put_cycle(&*store, c, now)?;
        // The machine's record (StatusSnapshot.record): the days whose final
        // certificate holds each key's signature, as supersession leaves it.
        if c.record.certificate.as_ref().is_some_and(|v| v.flags.iter().any(|f| f == "FINAL")) {
            for o in &c.record.keys {
                let days = core.settings.certified.entry(o.key_id.clone()).or_default();
                if if o.in_certificate { days.insert(day) } else { days.remove(&day) } {
                    core.dirty.settings = true;
                }
            }
            if lead_signers.as_ref().is_some_and(|s| core.settings.record_signers(day, &roster_keys, s)) {
                core.dirty.settings = true;
            }
        }
        let wanted = std::mem::take(&mut c.wanted_local);
        core.wanted_votes.extend(wanted);
        if put_together {
            core.alert_ok("CERTIFICATE", Some(day), None);
        }
        if certified && core.settings.first_certified_day.is_none_or(|d| d > day) {
            core.settings.first_certified_day = Some(day);
            core.dirty.settings = true;
        }
        for cid in lease_signers {
            if core.lease.last_vote(&cid, day) != Some(day) {
                core.lease.record(cid, day);
                core.dirty.lease = true;
            }
        }
        // Under rule version 5 the daily certificate is display only:
        // TDH_DISAGREE says when the chain's result differs from this
        // node's, so no SPLIT and no ROOT_NOT_STRONG (`daily_display_only`).
        let display_only = (split || due_final) && self.daily_display_only();
        if split && !display_only {
            core.alert(
                AlertLevel::AL1,
                "SPLIT",
                Some(day),
                format!(
                    "Validators signed {} different results for the day, and both stay public. That isn't a fault.",
                    certs.len()
                ),
            );
        }
        if due_final && !display_only {
            if let (Some(a), Some(own)) = (agreement(&certs, &nid), own_root) {
                if a.level == Level::Strong && a.root != own {
                    core.alert(
                        AlertLevel::AL1,
                        "ROOT_NOT_STRONG",
                        Some(day),
                        "Another result reached Strong and this validator's didn't. That isn't a fault.".to_string(),
                    );
                }
            }
        }
        Ok(())
    }

    fn receive_certificate(
        &self,
        core: &mut Core,
        cert: Certificate,
        ce: &[u8],
        from: &PeerRef,
        _fx: &mut Effects<D::Input>,
    ) -> Result<(), PortError> {
        let nid = self.shared.network.network_id;
        let now = core.now;
        let excl = core.exclusions.book.clone();
        let day = cert.cycle_day;
        let own_ids = core.key_ids.clone();
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        let Some(build) = c.build.clone() else { return Ok(()) };
        if cert.roster_root != build.root {
            // Another roster (conformance I12): the gossip validator accepted
            // it against a fetched Roster object; its signers count here
            // through their votes (P53 §9.1: fetch the missing votes and
            // rebuild), fetched from the peer.
            // One whose roster is held is checked in this call; the others
            // wait for theirs within the cap.
            let pc = PeerCert { cert, ce: ce.to_vec(), from: from.clone(), forward: false };
            if c.peer_rosters.contains_key(&pc.cert.roster_root) {
                c.peer_certs.push(pc);
            } else {
                c.keep_peer_cert(pc);
            }
            self.peer_roster_certs(core, day);
            return Ok(());
        }
        let verified = match verify_with_local_roster(&cert, &build, &nid) {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        let root = verified.cycle_root;
        let own_signers: Vec<B32> = verified.signers.iter().filter(|k| own_ids.contains(k)).copied().collect();
        c.wrapped.extend(verified.signers.iter().map(|k| (root, *k)));
        // rc.26: a peer's FINAL certificate, STRONG on this node's roster,
        // of a day whose own FINAL one here is not STRONG (it held no other
        // vote at the final time, and after it no signer joins one): the
        // record of who signed takes its signers, so Network and Keys know
        // the day. The certificate held here stays as it is.
        if cert.has(protocol::messages::flags::FINAL)
            && verified.level == Level::Strong
            && !c.certs.values().any(crate::members::strong_final)
        {
            let roster_keys: Vec<B32> = build.roster.entries.iter().map(|e| e.key_id).collect();
            let signed: BTreeSet<B32> = verified.signers.iter().copied().collect();
            if core.settings.record_signers(day, &roster_keys, &signed) {
                core.dirty.settings = true;
            }
        }
        c.seen_ce.insert(keys::keccak256(ce));
        self.shared.store.put_object(day, ObjectKind::ReceivedCertificate, ce)?;
        // The signers of a FINAL certificate that verified against this
        // node's own roster were live in the cycle, whether or not their
        // votes reached this node (P53 §6.6; conformance I13): the lease
        // records their accounts, so rosters do not drift apart.
        let lease_from_cert: Vec<B32> = if cert.has(protocol::messages::flags::FINAL) {
            verified
                .signers
                .iter()
                .filter_map(|k| build.roster.index_of(k).map(|i| build.roster.entries[i].cid))
                .collect()
        } else {
            vec![]
        };
        c.headers.entry(root).or_insert_with(|| cert.header.clone());
        if !c.verified.iter().any(|v| v.cycle_root == verified.cycle_root && v.signers == verified.signers) {
            c.verified.push(verified);
        }
        let votes = &c.votes;
        let held = held_roots(&build, &excl, votes, &c.verified);
        let ctx = c.cert_context(nid, &build, &excl, &held, now);
        let outcome = match c.certs.get(&root) {
            Some(local) => merge(&ctx, local, &cert, votes, &c.fetched),
            None => adopt(&ctx, &cert, votes, &c.fetched),
        };
        // After the final time no signer joins a certificate (P53 §9.3), but
        // a node that holds none of the day takes the network's final one as
        // it verified here: the day's record. It was off then, joined after
        // it, or holds none of its own any more (its key's double vote
        // voided them): a joiner checks that day's evidence against the
        // certificate it serves. Of those, it keeps the heaviest, a
        // lower root on a tie, as the restore does: peers serve a day's
        // roots in ascending order, so the first that comes is as likely a
        // split day's minority.
        let taken_only = c.certs.keys().all(|r| c.taken_whole.contains(r));
        let heavier = c
            .certs
            .iter()
            .all(|(r, x)| (cert.signed_weight, std::cmp::Reverse(root)) > (x.signed_weight, std::cmp::Reverse(*r)));
        let outcome = match outcome {
            MergeOutcome::SignersClosed
                if taken_only
                    && heavier
                    && cert.has(protocol::messages::flags::FINAL)
                    && c.sm.phase >= Phase::Final =>
            {
                c.certs.clear();
                c.taken_whole.clear();
                c.taken_whole.insert(root);
                c.record_stale = true;
                MergeOutcome::Replace(cert.clone())
            }
            o => o,
        };
        match outcome {
            MergeOutcome::Replace(x) | MergeOutcome::Combined(x) => {
                // Stored as this node's own at once, not only at the next
                // pass: a restart in between would lose the signers it took.
                // Published with the next partial certificate; a day past its
                // final time takes it in at the next pass (a day this node
                // missed gets the network's final certificate this way).
                match x.encode() {
                    Ok(ce) => {
                        self.shared.store.put_object(day, ObjectKind::Certificate, &ce)?;
                    }
                    Err(e) => tracing::warn!(
                        cycle = day,
                        "a certificate merged with a peer's can't be encoded, so it is stored at the next pass: {e}"
                    ),
                }
                c.certs.insert(root, x);
                c.final_ran = false;
            }
            MergeOutcome::NeedVotes(_) => {
                core.wanted_votes.insert((day, from.clone()));
            }
            MergeOutcome::KeepLocal | MergeOutcome::SignersClosed | MergeOutcome::Incompatible(_) => {}
        }
        for cid in lease_from_cert {
            if core.lease.last_vote(&cid, day) != Some(day) {
                core.lease.record(cid, day);
                core.dirty.lease = true;
            }
        }
        // rc.7: this node's key in a certificate of a day its record never
        // signed: the key signs on another machine (`crate::elsewhere`).
        for k in own_signers {
            let seen = crate::elsewhere::record(&self.shared, &k).and_then(|r| crate::elsewhere::judge_signed(day, r));
            if let Some(e) = seen {
                crate::elsewhere::stop(&self.shared, core, k, day, e, None);
            }
        }
        Ok(())
    }

    /// Certificates on another roster (P53 §8.2, §9.1; conformance I12),
    /// each kept until the Roster object it names, and the grants proving
    /// that roster's set keys, are here. One that verifies against it:
    /// - its signers' votes are fetched from the peer that sent it, and
    ///   count until the final certificate as votes a certificate carries
    ///   ([`Self::synced_votes`]), so this node's own certificate, on its own
    ///   roster, gains them (§9.1: "fetch the missing votes and rebuild");
    /// - the signers of a FINAL one renew the lease of the accounts this
    ///   node's own resolution gives their keys (never the peer's roster
    ///   entries), so rosters converge;
    /// - one the gossip validator could not judge (its roster was not held
    ///   yet) is forwarded when it adds signers or a root this node's own
    ///   certificates lack (§8.2);
    /// - its roster, read with this node's own resolution, is the day's
    ///   size as other validators hold it ([`CycleMem::peer_heaviest`]),
    ///   and, for today or yesterday, says whether this node's lease is
    ///   short ([`crate::sm::lease_catchup::Beside::short`]): then, if the
    ///   lease also holds nothing of a day of the week, the lease catch-up
    ///   asks peers for the week's certificates again ([`Self::lease_due`]).
    ///
    /// A certificate that fails is dropped; one still waiting is dropped at
    /// the final certificate.
    fn peer_roster_certs(&self, core: &mut Core, day: u32) {
        let nid = self.shared.network.network_id;
        let now = core.now;
        let book = core.grants.book.clone();
        let Some(c) = core.cycles.get_mut(&day) else { return };
        if c.peer_certs.is_empty() {
            return;
        }
        if c.build.is_none() {
            return;
        }
        let done = c.sm.phase >= Phase::Final;
        // A day this node missed (off at its final time): the network's
        // final certificate on the roster it was made on is still worth
        // checking, for the signers' lease and so for the day's record.
        let missed = shell::missed(c);
        let ask_again = now >= c.next_roster_ask_at;
        let mut keep = Vec::new();
        let mut forward = Vec::new();
        let mut fetch_from = Vec::new();
        let mut ask = Vec::new();
        let mut lease = Vec::new();
        // Each roster a certificate verified against, its accounts as this
        // node's resolution places its keys, with their TDH here.
        let mut placed: BTreeMap<B32, Vec<(B32, u64)>> = BTreeMap::new();
        let own_basis = c.build.as_ref().map(|b| b.roster.weight_basis);
        for p in std::mem::take(&mut c.peer_certs) {
            let Some(roster) = c.peer_rosters.get(&p.cert.roster_root).cloned() else {
                if !done || (missed && p.cert.has(protocol::messages::flags::FINAL)) {
                    if ask_again {
                        ask.push((p.cert.roster_root, p.from.clone()));
                    }
                    keep.push(p);
                }
                continue;
            };
            // On the certificate's own basis, as gossip checks it
            // (`inbound::roster_on_basis`); one on another basis than this
            // node's own is neither counted nor forwarded, as in gossip.
            match verify_with_peer_roster(&p.cert, &roster_on_basis(&roster, p.cert.weight_basis), &book, &nid) {
                Ok(_) if own_basis.is_some_and(|b| b != p.cert.weight_basis) => {}
                Ok(v) => {
                    let root = v.cycle_root;
                    let ours = c.certs.get(&root).map(|x| c.signers_of(x)).unwrap_or_default();
                    if p.forward && v.signers.iter().any(|k| !ours.contains(k)) {
                        forward.push(p.ce.clone());
                    }
                    c.wrapped.extend(v.signers.iter().map(|k| (root, *k)));
                    c.headers.entry(root).or_insert_with(|| p.cert.header.clone());
                    if p.cert.has(protocol::messages::flags::FINAL) {
                        if let Some(r) = c.resolved.as_ref() {
                            lease.extend(v.signers.iter().filter_map(|k| r.key(k).map(|(a, _)| a.cid)));
                        }
                    }
                    // Only a certificate signed by accounts, as this node
                    // places their keys: one signed by none or one is no
                    // day's agreement (made-up rosters are what
                    // `sm::lease_catchup::missed_days` keeps out).
                    let signed_by = c.resolved.as_ref().map_or(0, |r| {
                        v.signers.iter().filter_map(|k| r.key(k).map(|(a, _)| a.cid)).collect::<BTreeSet<B32>>().len()
                    });
                    if let (Some(r), true) = (c.resolved.as_ref(), signed_by >= PEER_ROSTER_SIGNERS_MIN) {
                        let accounts = placed.entry(p.cert.roster_root).or_insert_with(|| {
                            let tdh = |cid: &B32| {
                                c.weights.as_ref().and_then(|w| w.identity_tdh.get(cid).copied()).unwrap_or(0)
                            };
                            let mut by: BTreeMap<B32, u64> = BTreeMap::new();
                            for e in &roster.entries {
                                if let Some((a, _)) = r.key(&e.key_id) {
                                    by.insert(a.cid, tdh(&a.cid));
                                }
                            }
                            by.into_iter().collect()
                        });
                        let keys = roster.entries.iter().filter(|e| r.key(&e.key_id).is_some()).count();
                        let seen = crate::core::PeerRosterSeen {
                            roster_root: p.cert.roster_root,
                            signers: u32::try_from(v.signers.len()).unwrap_or(u32::MAX),
                            keys: u32::try_from(keys).unwrap_or(u32::MAX),
                            accounts: u32::try_from(accounts.len()).unwrap_or(u32::MAX),
                        };
                        if c.peer_heaviest.as_ref().is_none_or(|h| seen.above(h)) {
                            c.peer_heaviest = Some(seen);
                        }
                    }
                    fetch_from.push(p.from);
                }
                Err(CertError::UnprovenKey(_)) if !done || missed => keep.push(p),
                Err(_) => {}
            }
        }
        // What waits stays within the cap and each peer's share, also the
        // certificates on a roster held whose keys no held grant proves
        // yet (they came past the cap to be checked at once).
        c.peer_certs.clear();
        for p in keep {
            c.keep_peer_cert(p);
        }
        if !ask.is_empty() {
            // A roster asked for and not had (the peer did not answer):
            // asked again, at most once a minute.
            c.next_roster_ask_at = now + 60;
        }
        for (root, from) in ask {
            core.wanted_rosters.insert((day, root, from));
        }
        for ce in forward {
            let _ = self.shared.net.publish(TopicKind::Certs, ce);
        }
        for p in fetch_from {
            core.wanted_votes.insert((day, p));
        }
        let mut changed = false;
        for cid in lease {
            if core.lease.last_vote(&cid, day) != Some(day) {
                core.lease.record(cid, day);
                changed = true;
            }
        }
        if changed {
            core.dirty.lease = true;
            for c in core.cycles.values_mut() {
                c.roster_dirty = true;
            }
            // A missed day's roster now holds its signers: its final
            // certificate is asked for again at once, to verify here.
            if let Some(c) = core.cycles.get_mut(&day) {
                c.final_asked_at = None;
            }
        }
        // Today's or yesterday's: the days whose lease the catch-up's eight
        // days refill. Judged with the signers just recorded.
        let today = day_of(now);
        // A node that heard something every day of the week is never short
        // (`sm::lease_catchup::short_now`): a certificate wrapping the day's
        // votes in a made-up roster flags nothing there.
        if core.lease_short.is_none_or(|d| d < day)
            && day <= today
            && day.saturating_add(1) >= today
            && !placed.is_empty()
            && !missed_days_now(&self.shared, core, today).is_empty()
        {
            for (root, accounts) in &placed {
                let b = crate::sm::lease_catchup::Beside::of(&core.lease, day, accounts);
                if b.short() {
                    tracing::info!(
                        cycle = day,
                        roster = %h32(root),
                        accounts = b.accounts,
                        missing = b.missing,
                        "lease: another validator's certificate of cycle {day} is on a roster of {} accounts, {} of \
                         them not live in this validator's lease; it asks peers for the week's certificates again",
                        b.accounts,
                        b.missing
                    );
                    core.lease_short = Some(day);
                    break;
                }
            }
        }
    }

    /// A peer's Roster object, asked for by `rosterRoot` (conformance I12):
    /// kept when it is of the cycle and hashes to the root asked for; then
    /// the grants of its keys this node lacks are asked for, and the
    /// certificates that wait for it are judged.
    fn peer_roster(&self, core: &mut Core, day: u32, root: B32, objects: Vec<Vec<u8>>, from: &PeerRef) {
        let Some(c) = core.cycles.get_mut(&day) else { return };
        if c.peer_rosters.contains_key(&root) || c.peer_rosters.len() >= PEER_ROSTERS_PER_CYCLE {
            return;
        }
        let Some(r) = objects
            .iter()
            .filter_map(|b| Roster::decode(b).ok())
            .find(|r| r.cycle_day == day && r.root().is_ok_and(|x| x.0 == root))
        else {
            return;
        };
        let want: Vec<B32> = r
            .entries
            .iter()
            .filter(|e| core.grants.book.proven_key(&e.key_id).is_none())
            .map(|e| e.grant_hash)
            .filter(|h| core.grants.book.get(h).is_none())
            .take(node_api::sync::GRANTS_MAX)
            .collect();
        let until = c.window.frozen_at();
        c.peer_rosters.insert(root, Arc::new(r));
        crate::grantsync::want_for_roster(core, day, want, from, until);
        self.peer_roster_certs(core, day);
    }

    // ------------------------------------------------------------- outbox

    /// Publishes every vote this node signed and has not sent yet, with its
    /// key's CycleReport, as soon as it is signed, in every mode (D161). A
    /// send gossip refuses (no peer takes it yet) is tried again on the
    /// next pass.
    fn outbox(&self, core: &mut Core, now: u64) -> Result<u32, PortError> {
        let store = self.shared.store.clone();
        let codes: BTreeMap<B32, String> = core.key_ids.iter().map(|k| (*k, core.key_code(k))).collect();
        let mut published = 0;
        for c in core.cycles.values_mut() {
            if !matches!(
                c.record.state,
                CycleState::Signed | CycleState::NotSigned | CycleState::Computing | CycleState::Certified
            ) {
                continue;
            }
            let due: Vec<B32> = c
                .record
                .keys
                .iter()
                .filter(|o| o.outcome == Outcome::Signed && o.published_unix.is_none())
                .filter_map(|o| node_api::hex::parse32(&o.key_id).ok())
                .collect();
            let mut wrote = false;
            for key in due {
                let Some(vote) = c.own_votes.get(&key).cloned().or_else(|| {
                    let root = c.own_root()?;
                    c.votes.of_key(&key).iter().map(|a| a.vote().clone()).find(|v| v.cycle_root == root)
                }) else {
                    continue;
                };
                let vce = vote.encode().map_err(|e| PortError::Invalid(e.to_string()))?;
                if self.shared.net.publish(TopicKind::Votes, vce).is_err() {
                    continue;
                }
                published += 1;
                if let Some((_, rce)) = c.reports.get(&key) {
                    if self.shared.net.publish(TopicKind::Reports, rce.clone()).is_ok() {
                        published += 1;
                    }
                }
                c.outcome_mut(&key).published_unix = Some(now);
                wrote = true;
                let name = codes.get(&key).cloned().unwrap_or_else(|| node_api::hex::short_key(&key));
                tracing::info!("cycle {}: key {name}'s vote published", c.day());
            }
            if wrote {
                // §4.2 step 5.
                put_cycle(&*store, c, now)?;
            }
        }
        Ok(published)
    }

    // ------------------------------------------------------------- compare

    fn compare_due(&self, core: &mut Core, now: u64, fx: &mut Effects<D::Input>) -> Result<(), PortError> {
        // An older release may already have seen an external result. A key added
        // after that point must still wait for a fresh day before signing.
        let reading = core.reading(now);
        let store = self.shared.store.clone();
        for c in core.cycles.values_mut() {
            if c.sm.compare_sent && c.sm.may_sign(now) && latch_newcomers(c, &core.key_ids, now, reading) {
                put_cycle(&*store, c, now)?;
            }
        }
        if self.ports.comparator.is_none() {
            for c in core.cycles.values_mut() {
                if let Some(o) = c.own.as_mut() {
                    o.records = None;
                }
            }
            return Ok(());
        }
        let keys = core.key_ids.clone();
        let comparing = self.comparing();
        self.let_go_records(core, &keys, &comparing, now)?;
        // One comparison at a time (ARCHITECTURE.md §2.1): a job holds its
        // day's records until it ends, and the jobs of days worked out back
        // to back would otherwise wait in the lane's queue, each with its
        // day's records. The newest day due first: the days the cap lets go
        // are the oldest, so a comparison out is seldom one of them. None
        // starts while days are still to be worked out (a new validator's
        // catch-up, or one back after days off): any day before the newest
        // not computed yet, or the newest itself once its input is not
        // waiting (today's, before its block is final, waits, and doesn't
        // hold yesterday's comparison up). The first is then of one of the
        // two newest days, and a catch-up holds the records of two days at
        // most, never a third whose comparison runs (on 22 Nov a machine
        // killed for want of memory held three days' records while it
        // computed a fourth).
        let newest = core.cycles.keys().next_back().copied().unwrap_or_default();
        let catching_up = core.cycles.iter().any(|(d, c)| {
            c.own.is_none()
                && matches!(c.sm.stage, Stage::Closed { .. } | Stage::Computing { .. })
                && (*d < newest || c.record.waiting.is_none())
        });
        let mut out = !comparing.is_empty() || catching_up;
        for (day, c) in core.cycles.iter_mut().rev() {
            if c.compare_done
                || !matches!(c.record.state, CycleState::Signed | CycleState::NotSigned | CycleState::Certified)
            {
                continue;
            }
            let t = boundary(*day);
            let due = *c.compare_due.get_or_insert_with(|| {
                let mut r = [0u8; 8];
                let _ = getrandom::getrandom(&mut r);
                t + COMPARE_AFTER_SECS + u64::from_be_bytes(r) % (COMPARE_AFTER_SECS + 1)
            });
            if now < due || c.keys_open(&keys, now) {
                continue;
            }
            let Some(own) = c.own.as_ref() else { continue };
            if out {
                continue;
            }
            let Some(records) = own.records.clone() else { continue };
            let uploads: Vec<ReportedUpload> = c
                .compare_reports
                .values()
                .flat_map(|(r, _)| r.body.live_sources.iter())
                .map(|s| ReportedUpload { arweave_id: base64url(&s.arweave_id), file_hash: s.file_hash })
                .fold(Vec::new(), |mut v: Vec<ReportedUpload>, u| {
                    if !v.contains(&u) {
                        v.push(u);
                    }
                    v
                });
            let input = ComparisonInput { day: *day, header: own.comp.header.clone(), records };
            // The keys the comparison doesn't wait for (no authorization
            // lists them now) never sign this day, before it runs: an
            // authorization that arrives later would let a key sign a day
            // whose comparison it has seen. Kept with the day's state.
            let unwaited: Vec<B32> = keys
                .iter()
                .filter(|k| !c.authorizes(k) && c.outcome(k).is_none_or(|o| o.outcome != Outcome::Signed))
                .copied()
                .collect();
            if !unwaited.is_empty() {
                let ids: BTreeSet<String> = unwaited.iter().map(h32).collect();
                if ids.iter().any(|k| !c.sm.unwaited.contains(k)) {
                    shell::apply(c, CycleEvent::Unwaited { keys: ids }, now, reading);
                    for k in &unwaited {
                        let o = c.outcome_mut(k);
                        o.outcome = Outcome::NotSigned;
                        o.reason.get_or_insert_with(|| reason_code(NotSignedReason::NotGranted).to_string());
                    }
                }
            }
            // From now no key signs the day, one added to this node later
            // included (a key moved here, or one made after the comparison
            // and authorized from before the cutoff). Every key that could
            // still sign holds the comparison, so this refuses only those.
            if !c.sm.compare_sent {
                shell::apply(c, CycleEvent::CompareSent, now, reading);
            }
            // Saved before the job goes out, every time: a write that failed
            // on an earlier pass is made again, and a restart keeps the
            // refusals. Nothing is written when nothing changed.
            put_cycle(&*store, c, now)?;
            // Only a latched day is compared.
            if !c.sm.compare_sent {
                continue;
            }
            c.compare_due = Some(now + COMPARE_RETRY_SECS);
            fx.jobs.push(Job::Compare(*day, input, uploads));
            out = true;
        }
        Ok(())
    }

    /// At most [`COMPARE_RECORDS_HELD`] days keep their records for the
    /// comparison. A day keeps its records (some 220-290 MB) until its
    /// comparison ends or the day freezes, seven days after it began, and a
    /// new validator works out the days since its history back to back,
    /// seconds apart: on 22 Nov a 3.8 GB machine computing eight days in a row
    /// held three days' records, and was computing a fourth day, when it was
    /// killed for want of memory. The newest [`COMPARE_RECORDS_HELD`] days
    /// that hold records keep them; an older one lets them go, and its record
    /// says it was not compared (`SKIPPED`), unless its comparison is out or
    /// a key of this node can still sign it ([`records_to_let_go`]).
    fn let_go_records(
        &self,
        core: &mut Core,
        keys: &[B32],
        comparing: &BTreeSet<u32>,
        now: u64,
    ) -> Result<(), PortError> {
        let held: Vec<(u32, bool)> = core
            .cycles
            .iter()
            .filter(|(_, c)| c.own.as_ref().is_some_and(|o| o.records.is_some()))
            .map(|(d, c)| (*d, comparing.contains(d) || c.keys_open(keys, now)))
            .collect();
        let store = self.shared.store.clone();
        for day in records_to_let_go(&held, COMPARE_RECORDS_HELD) {
            let Some(c) = core.cycles.get_mut(&day) else { continue };
            if let Some(o) = c.own.as_mut() {
                o.records = None;
            }
            c.compare_done = true;
            c.record.compare = Some(not_compared(now, Some(node_api::status::SKIP_CATCH_UP)));
            put_cycle(&*store, c, now)?;
            tracing::info!(
                "Skipped external comparison for cycle {day} while catching up. Only the latest \
                 {COMPARE_RECORDS_HELD} days retain comparison data."
            );
        }
        Ok(())
    }

    fn on_compared(&self, core: &mut Core, day: u32, r: Result<CompareOutcome, PortError>) -> Result<(), PortError> {
        let now = core.now;
        let keys = core.key_ids.clone();
        let store = self.shared.store.clone();
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        let (body, view) = match r {
            // Shut by a race the driver's own check didn't see: the next
            // try is already set (`compare_due`).
            Ok(CompareOutcome::GateShut(why)) => {
                tracing::info!(cycle = day, "the comparison waits: {why}");
                return Ok(());
            }
            Ok(CompareOutcome::Compared(x)) => {
                let mut view = x.view.clone();
                view.compared_unix.get_or_insert(now);
                (Some(x.body.clone()), view)
            }
            Ok(CompareOutcome::Pending) | Err(_) if now < boundary(day) + LIVE_GAP_AFTER_SECS => return Ok(()),
            Ok(CompareOutcome::Pending) | Err(_) => (
                Some(empty_compare_body(CompareStatus::LiveGap)),
                CompareView {
                    status: "LIVE_GAP".into(),
                    identities_compared: 0,
                    identities_differing: 0,
                    wallets_compared: 0,
                    wallets_differing: 0,
                    by_class: [0; 4],
                    totals: None,
                    compared_unix: Some(now),
                    skip_reason: None,
                },
            ),
            Ok(CompareOutcome::Skipped(_)) => (None, not_compared(now, None)),
        };
        let live_gap = view.status == "LIVE_GAP";
        c.record.compare = Some(view);
        c.compare_done = true;
        if let Some(o) = c.own.as_mut() {
            o.records = None;
        }
        if let Some(body) = body {
            // Each key the cycle authorizes reports it; one the cycle
            // leaves out, or the comparison didn't wait for (authorized
            // since), has nothing to report for.
            let keys: Vec<B32> =
                keys.iter().copied().filter(|k| c.authorizes(k) && !c.sm.unwaited.contains(&h32(k))).collect();
            for key in &keys {
                if c.compare_reports.contains_key(key) {
                    continue;
                }
                if let Ok(r) = self.shared.signer.sign_compare_report(key, day, body.clone()) {
                    let ce = r.encode().map_err(|e| PortError::Invalid(e.to_string()))?;
                    store.put_object(day, ObjectKind::CompareReport, &ce)?;
                    let _ = self.shared.net.publish(TopicKind::Reports, ce.clone());
                    c.compare_reports.insert(*key, (r, ce));
                }
            }
        }
        put_cycle(&*store, c, now)?;
        if live_gap {
            core.alert(
                AlertLevel::AL3,
                "LIVE_GAP",
                Some(day),
                "No external result was available for this day. Signing is unaffected.".to_string(),
            );
        }
        Ok(())
    }

    // ---------------------------------------------------------- evidence

    fn make_evidence(&self, core: &mut Core) -> Result<(), PortError> {
        let conflicts = std::mem::take(&mut core.conflicts);
        let now = core.now;
        for (acc, ce) in conflicts {
            let day = acc.vote().cycle_day;
            let Some(c) = core.cycles.get_mut(&day) else { continue };
            if let Ok((_, Some(e))) = c.insert_vote(acc, ce.clone(), Some(now)) {
                self.shared.store.put_object(day, ObjectKind::Vote, &ce)?;
                core.conflicts_evidence.push(e);
            }
        }
        let made = std::mem::take(&mut core.conflicts_evidence);
        for e in made {
            let ce = e.encode().map_err(|x| PortError::Invalid(x.to_string()))?;
            self.receive_evidence(core, e, ce, true)?;
        }
        Ok(())
    }

    fn receive_evidence(&self, core: &mut Core, e: Evidence, ce: Vec<u8>, publish: bool) -> Result<(), PortError> {
        let today = day_of(core.now);
        // Only for a key the named cycle lists, as this node holds the
        // cycle (protocol::exclusion::named_key; the security review's M4).
        let named = self.named_key(core, e.cycle_day(), &e.key_id());
        if let Ok(true) = core.evidence.insert(e.clone(), named.as_ref(), today) {
            // Listed, and the list written, before the piece is stored: a
            // crash in between leaves a listed piece that comes again, never
            // a stored one no list names.
            let key = crate::books::pending_evidence_key(&e.key_id(), e.cycle_day());
            let today = core.trusted().then_some(today);
            if crate::sm::evidence_shell::received(core, key, e.cycle_day(), today) {
                self.persist_settings_now(core)?;
            }
            self.shared.store.put_object(e.cycle_day(), ObjectKind::Evidence, &ce)?;
            if publish {
                let _ = self.shared.net.publish(TopicKind::Evidence, ce);
            }
        }
        Ok(())
    }

    /// Writes the settings at once, not at the end of the pass.
    fn persist_settings_now(&self, core: &mut Core) -> Result<(), PortError> {
        // The alerts first, as `Node::persist` writes them: a grant watch
        // saved before the GRANT_CHANGED it raised would lose the alert in
        // a crash between the two.
        if core.dirty.alerts {
            let json = serde_json::to_vec(&core.alerts).map_err(|e| PortError::Io(e.to_string()))?;
            self.shared.store.put_book(node_api::ports::BookKind::Alerts, &json)?;
            core.dirty.alerts = false;
        }
        let json = serde_json::to_vec(&core.settings).map_err(|e| PortError::Io(e.to_string()))?;
        self.shared.store.put_book(node_api::ports::BookKind::Settings, &json)?;
        core.dirty.settings = false;
        Ok(())
    }

    /// The roster of `day` as this node holds it (P53 §13.1, "Whose
    /// fault"): the one built in memory, else the one it stored for the day
    /// ([`crate::history::stored_roster`]), which evidence naming a cycle
    /// up to 730 cycles back needs once the cycle has left memory, at age 9
    /// or on a restart (B105).
    fn roster_of(&self, core: &Core, day: u32) -> Option<Roster> {
        let c = core.cycles.get(&day);
        if let Some(b) = c.and_then(|c| c.build.as_ref()) {
            return Some(b.roster.clone());
        }
        crate::history::stored_roster(&*self.shared.store, day, c.map(|c| c.record.clone()))
    }

    /// The key `day` lists under `key_id`, as this node holds the day: its
    /// roster or resolution in memory, else [`Self::roster_of`]. The same
    /// answer as the inbound validator's (B105).
    fn named_key(&self, core: &Core, day: u32, key_id: &B32) -> Option<keys::bls::PublicKey> {
        match core.cycles.get(&day) {
            Some(c) if c.build.is_some() || c.resolved.is_some() => {
                protocol::exclusion::named_key(c.build.as_ref().map(|b| &b.roster), c.resolved.as_deref(), key_id)
            }
            _ => self.roster_of(core, day).and_then(|r| protocol::exclusion::named_key(Some(&r), None, key_id)),
        }
    }

    fn attribute_evidence(&self, core: &mut Core, now: u64) -> Result<(), PortError> {
        if core.trusted() {
            crate::sm::evidence_shell::trusted(core, day_of(now));
        }
        if core.evidence_sm.pieces.is_empty() {
            return Ok(());
        }
        let nid = self.shared.network.network_id;
        let today = day_of(now);
        let own: BTreeSet<B32> = core.key_ids.iter().copied().collect();
        // A named cycle in memory is closed once its window and tolerance
        // passed by the day's own time (`phase`); one that left memory
        // closed long ago.
        let closed = |d: u32| {
            core.cycles
                .get(&d)
                .is_none_or(|c| c.sm.phase >= Phase::Closed && !matches!(c.sm.stage, Stage::Closed { .. }))
        };
        let owed = crate::sm::timeline_shell::owed(core);
        let due: Vec<(String, u32, u32)> = crate::sm::evidence::due(&core.evidence_sm, closed, owed)
            .filter_map(|(k, p)| p.arrival.map(|a| (k.clone(), p.named, a)))
            .collect();
        let pieces: Vec<(String, Evidence, u32)> = core
            .evidence
            .iter()
            .filter_map(|e| {
                let k = crate::books::pending_evidence_key(&e.key_id(), e.cycle_day());
                due.iter().find(|(d, _, _)| *d == k).map(|(_, _, a)| (k, e.clone(), *a))
            })
            .collect();
        for (key, e, arrival) in pieces {
            let named = e.cycle_day();
            let Some(roster) = self.roster_of(core, named) else {
                if !(named + protocol::exclusion::REPEAT_WINDOW_CYCLES >= today && core.cycles.contains_key(&named)) {
                    tracing::info!(
                        cycle = named,
                        "evidence: the double vote of key {} for cycle {named} names a cycle whose roster this \
                         validator lacks; set aside",
                        node_api::hex::short_key(&e.key_id())
                    );
                    crate::sm::evidence_shell::dropped(core, key, crate::sm::evidence::Drop::NoRoster);
                }
                continue;
            };
            let Ok(cids) = fault_accounts(&e, &roster, &nid) else {
                tracing::info!(
                    cycle = named,
                    "evidence: the double vote of key {} for cycle {named} is by a key not on that cycle's \
                     roster; set aside",
                    node_api::hex::short_key(&e.key_id())
                );
                crate::sm::evidence_shell::dropped(core, key, crate::sm::evidence::Drop::NotAttributable);
                continue;
            };
            // Already in the book (a start took it back): nothing new.
            if cids.iter().all(|cid| core.exclusions.book.fault(cid, named, &e.key_id()).is_some()) {
                crate::sm::evidence_shell::attributed(core, key);
                continue;
            }
            // The named cycle's weights: the account's member wallets (I5).
            let weights = match core.cycles.get(&named).and_then(|c| c.weights.clone()) {
                Some(w) => Some(w),
                None => self.weights_for(named).ok().flatten(),
            };
            for cid in cids {
                // VA8: every key of the grant the named cycle's roster lists
                // for the account is barred for it from the exclusion's start.
                let account = protocol::exclusion::FaultAccount {
                    grant_keys: protocol::exclusion::grant_keys_of(&roster, &cid, &core.grants.book),
                    wallets: weights.as_ref().and_then(|w| w.identity_wallets.get(&cid).cloned()).unwrap_or_default(),
                };
                let r = core.exclusions.record_with(cid, e.key_id(), named, arrival, &account);
                if !r.belongs() {
                    tracing::info!(
                        cycle = named,
                        "evidence: the double vote of key {} for cycle {named} is not recorded for one of its \
                         accounts (too old, or after the current cycle)",
                        node_api::hex::short_key(&e.key_id())
                    );
                    continue;
                }
                core.dirty.exclusions = true;
                for c in core.cycles.values_mut() {
                    c.roster_dirty = true;
                }
                let key = node_api::hex::short_key(&e.key_id());
                if own.contains(&e.key_id()) {
                    core.alert(
                        AlertLevel::AL1,
                        "KEY_EXCLUDED",
                        Some(named),
                        // One step (language round 5): a new authorization
                        // lists only new keys, so it ends the old ones (P53
                        // §5.4), which are barred for the account anyway
                        // (VA8, above).
                        format!(
                            "Key {key} signed two different results for one day, so the network doesn't count your \
                             account's signatures for 30 days or more. Make a new key on each computer and authorize \
                             it."
                        ),
                    );
                } else {
                    core.alert(
                        AlertLevel::AL4,
                        "EVIDENCE",
                        Some(named),
                        format!(
                            "Another account's key {key} signed two different results for one day, so that account \
                             is excluded."
                        ),
                    );
                }
            }
            crate::sm::evidence_shell::attributed(core, key);
        }
        Ok(())
    }

    // ------------------------------------------------------------ requests

    /// The shell of [`crate::sm::grant_reask`]: once weights and a peer are
    /// here and no catch-up is still to ask, two peers are asked for every
    /// grant they hold when one may have been left for want of weights.
    fn reask_grants(core: &mut Core, now: u64, fx: &mut Effects<D::Input>) {
        use crate::core::CatchUp;
        use crate::sm::grant_reask::{step, Effect, Event, Left};
        let catch_up_asks = core.catch_up.as_ref().is_some_and(|cu| cu.parts[CatchUp::GRANTS].rounds < CatchUp::ROUNDS);
        let pass = Event::Pass { weights: core.latest_weights.is_some(), peers: !core.peers.is_empty(), catch_up_asks };
        let (next, effects) = step(core.reask, pass, now);
        core.reask = next;
        for Effect::Ask { peers, why } in effects {
            let salt = u32::try_from(now / crate::sm::grant_reask::GAP_SECS).unwrap_or(u32::MAX);
            let asked = peers_for(core, peers as usize, salt);
            for p in &asked {
                fx.jobs.push(Job::Request(Purpose::GrantBook, p.clone(), SyncRequest::Grants(GrantQuery::After(None))));
            }
            let because = match why {
                Left::Gossip => "one came before this node had weights to check it by",
                Left::Start => "no peer has answered such a request since the start",
            };
            let whom = if asked.len() == 1 { "a peer".to_string() } else { format!("{} peers", asked.len()) };
            tracing::info!("grants: asked {whom} for every grant they hold: {because}");
        }
    }

    /// The next 6529 chain TDH day this node lacks, worked out again from its
    /// own stored Ethereum data, once its pause is over and the store's
    /// history is held ([`crate::backfill`]): one day's job at a time, on
    /// the compute lane. The days run through the newest this node computed.
    fn backfill_due(&self, core: &mut Core, now: u64, fx: &mut Effects<D::Input>) {
        let Some(days) = &self.ports.chain_days else { return };
        // The chain coming to trust the release's checkpoint changes the days
        // it lacks: they are looked at again at once.
        core.backfill.old_days(days.old_days(), now);
        if core.backfill.running.is_some() || now < core.backfill.next_at {
            return;
        }
        if !crate::backfill::history_held(&self.ports.data.history_state()) {
            core.backfill.next_at = now.saturating_add(crate::backfill::FIRST_WAIT);
            return;
        }
        // Not before the engine has read its head: the chain's days can't
        // say what they lack yet.
        if !days.read_yet() {
            core.backfill.next_at = now.saturating_add(crate::backfill::FIRST_WAIT);
            return;
        }
        // The newest day computed too, once its hand-over has had time to
        // reach the chain's days: an older release's hand-over of it may
        // have been kept pending and moved aside, and the daily path never
        // hands it over again.
        let newest = core.cycles.iter().rev().find(|(_, c)| c.record.cycle_root.is_some());
        let through = crate::backfill::through(newest.map(|(d, c)| (*d, c.record.computed_unix)), now);
        // A halted engine's read of its head panics: the backfill waits.
        let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            through.map_or_else(Vec::new, |t| days.wanted(t, crate::backfill::DAYS_ASKED))
        }));
        let Ok(wanted) = asked else {
            core.backfill.next_at = now.saturating_add(crate::backfill::FIRST_WAIT);
            return;
        };
        // It follows the chain's TDH days once every day it lacked is held;
        // not while a day it lacks was refused this run.
        let (follows, missing) = crate::backfill::follows(&wanted, &core.backfill.refused, core.backfill.old);
        days.set_follows(follows, missing);
        // With every day held, this node's own days are checked, once each.
        let wanted = if core.backfill.next_of(&wanted).is_some() {
            wanted
        } else {
            let checks = through.map_or_else(Vec::new, |t| days.to_verify(t, crate::backfill::DAYS_ASKED));
            core.backfill.checks.extend(checks.iter().copied());
            checks
        };
        match core.backfill.next_of(&wanted) {
            Some(day) => {
                core.backfill.running = Some(day);
                fx.jobs.push(Job::Backfill(day));
            }
            None => core.backfill.next_at = now.saturating_add(crate::backfill::IDLE_RECHECK),
        }
    }

    /// rc.8 catch-up (validator-v1 §6.6): after a start, a join or a wake
    /// from sleep, gossip it missed comes by sync. Two peers each round,
    /// others the next: today's votes in full (`wanted_votes`, paged), the
    /// final certificates of the last eight days it holds a roster of and no
    /// final certificate for, every grant they hold once it holds weights
    /// to check them by (`GrantQuery::After`, paged on the job's thread,
    /// checked as any grant answer, H2), and the evidence naming today once
    /// it holds today's roster. Two rounds of each part, ten minutes apart;
    /// one line in the log per round; at most twelve hours.
    fn catch_up_due(&self, core: &mut Core, now: u64, fx: &mut Effects<D::Input>) {
        let wall = std::time::SystemTime::now();
        if let Some(gap) = core.last_step_wall.and_then(|t| wall.duration_since(t).ok()).filter(|g| *g >= WAKE_GAP) {
            tracing::info!(
                minutes = gap.as_secs() / 60,
                "catch-up: {} minutes since the last step (a wake from sleep)",
                gap.as_secs() / 60
            );
            core.catch_up = Some(crate::core::CatchUp::new("a wake from sleep", now));
        }
        core.last_step_wall = Some(wall);
        let Some(mut cu) = core.catch_up.take() else { return };
        if cu.since == 0 {
            cu.since = now;
        }
        if now >= cu.since + CATCH_UP_MAX_SECS {
            tracing::info!("catch-up after {}: stopped after 12 hours, not done (no peer or no history)", cu.reason);
            return;
        }
        if core.peers.is_empty() {
            core.catch_up = Some(cu);
            return;
        }
        use crate::core::CatchUp;
        let today = day_of(now);
        let round = cu.parts.iter().map(|p| p.rounds).max().unwrap_or(0);
        let peers = peers_for(core, 2, today.wrapping_add(2 * u32::from(round)));
        let mut asked: Vec<String> = Vec::new();
        let list = |days: &[u32]| days.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
        // The votes of a window that opened before the trigger (a node
        // there at its opening hears them by gossip), once its roster is
        // resolved: votes count only against one (`synced_votes`).
        if cu.due(CatchUp::VOTES, now) {
            let missed: Vec<(u32, bool)> = core
                .cycles
                .iter()
                .filter(|(_, c)| c.window.opens <= cu.since && c.window.signing_open(now))
                .map(|(d, c)| (*d, c.resolved.is_some()))
                .collect();
            let open: Vec<u32> = missed.iter().filter(|(_, r)| *r).map(|(d, _)| *d).collect();
            if missed.is_empty() {
                cu.parts[CatchUp::VOTES].rounds = CatchUp::ROUNDS;
            } else if !open.is_empty() {
                for d in &open {
                    for p in &peers {
                        core.wanted_votes.insert((*d, p.clone()));
                    }
                }
                asked.push(format!("the votes of cycle {}", list(&open)));
                cu.ran(CatchUp::VOTES, now, CATCH_UP_GAP_SECS);
            }
        }
        // The final certificates of the network's days whose final time
        // passed before the trigger.
        let first = core.settings.first_certified_day.or(core.network_first_day);
        if cu.due(CatchUp::FINALS, now) {
            let lacking: Vec<u32> = core
                .cycles
                .range(today.saturating_sub(8)..today)
                .filter(|(d, c)| {
                    first.is_some_and(|f| **d >= f)
                        && c.build.is_some()
                        && c.window.final_at() < cu.since
                        && now >= c.window.final_at() + 300
                        && c.record.state != CycleState::Frozen
                        // rc.26: a FINAL one this node made alone, weak,
                        // says nothing of who signed: asked for too.
                        && !c.certs.values().any(crate::members::strong_final)
                })
                .map(|(d, _)| *d)
                .collect();
            for d in &lacking {
                for p in &peers {
                    fx.jobs.push(Job::Request(
                        Purpose::Finals(*d),
                        p.clone(),
                        SyncRequest::Objects(ObjectQuery::Certificates(*d)),
                    ));
                }
            }
            if !lacking.is_empty() {
                asked.push(format!("the final certificates of cycle {}", list(&lacking)));
            }
            cu.ran(CatchUp::FINALS, now, CATCH_UP_GAP_SECS);
        }
        // Grants are checked against the weights (H2): none before them.
        if cu.due(CatchUp::GRANTS, now) && core.latest_weights.is_some() {
            for p in &peers {
                fx.jobs.push(Job::Request(Purpose::GrantBook, p.clone(), SyncRequest::Grants(GrantQuery::After(None))));
            }
            asked.push(format!("every grant they hold (this node holds {})", core.grants.held.len()));
            cu.ran(CatchUp::GRANTS, now, CATCH_UP_GAP_SECS);
        }
        // Evidence names a key of the cycle's roster (M4): today's, once
        // its roster is here, if its window opened before the trigger.
        let todays =
            core.cycles.get(&today).map(|c| (c.window.opens <= cu.since, c.build.is_some() || c.resolved.is_some()));
        if cu.due(CatchUp::EVIDENCE, now) && todays.is_some_and(|(missed, _)| !missed) {
            cu.parts[CatchUp::EVIDENCE].rounds = CatchUp::ROUNDS;
        }
        if cu.due(CatchUp::EVIDENCE, now) && todays.is_some_and(|(missed, held)| missed && held) {
            for p in &peers {
                fx.jobs.push(Job::Request(
                    Purpose::Evidence(today),
                    p.clone(),
                    SyncRequest::Objects(ObjectQuery::Evidence(today)),
                ));
            }
            asked.push("today's evidence".into());
            cu.ran(CatchUp::EVIDENCE, now, CATCH_UP_GAP_SECS);
        }
        if !asked.is_empty() {
            let who: Vec<&str> = peers.iter().map(|p| p.0.as_str()).collect();
            tracing::info!("catch-up after {}: asked {} for {}", cu.reason, who.join(" and "), asked.join("; "));
        }
        if cu.done() {
            tracing::info!("catch-up after {}: done", cu.reason);
        } else {
            core.catch_up = Some(cu);
        }
    }

    fn requests(&self, core: &mut Core, fx: &mut Effects<D::Input>) {
        // Unknown grants: the grant fetch machine says what is due, and of
        // whom (`crate::sm::grantfetch`).
        for (p, hashes) in crate::grantsync::asks_due(core) {
            fx.jobs.push(Job::Request(Purpose::Grants, p, SyncRequest::Grants(GrantQuery::ByHash(hashes))));
        }
        // A process started in a day's signing time missed the votes and
        // certificates gossiped before it, also when its keys had signed
        // already (the ask before signing is not made then). It asks two
        // peers a round, others each round, for both, while votes still
        // count, until a quorum answered in full and the votes it holds
        // cover the best certificate it holds, or for 33 rounds at most
        // (`core::StartCatchUp`). Its certificate takes them in at the next
        // pass.
        let (now, started, connected) = (core.now, core.process_started, core.peers.len());
        let ids: Vec<u32> = core.cycles.keys().copied().collect();
        for day in ids {
            let Some(c) = core.cycles.get_mut(&day) else { continue };
            // Its window is known (a day not worked out since the start has
            // one from its record) and opened before this process started.
            let open = c.window.opens > 0 && c.sm.phase < Phase::Closed && started > c.window.opens;
            if !open || c.start_votes.done || connected == 0 {
                continue;
            }
            let held: BTreeSet<B32> = c.votes.votes().map(|v| v.vote().key_id).collect();
            let best = c.certs.values().max_by_key(|x| signer_count(x)).map(|x| c.signers_of(x)).unwrap_or_default();
            let quorum = crate::core::START_QUORUM.min(connected);
            let heard = c.start_votes.answered.len() >= quorum && best.is_subset(&held);
            if heard || c.start_votes.tries >= crate::core::START_ROUNDS {
                c.start_votes.done = true;
                continue;
            }
            let waits = crate::core::START_WAITS;
            let wait = waits[(c.start_votes.tries.saturating_sub(1) as usize).min(waits.len() - 1)];
            if c.start_votes.asked_at.is_some_and(|t| now < t + wait) {
                continue;
            }
            let salt = day.wrapping_add(c.start_votes.tries.wrapping_mul(2));
            c.start_votes.asked_at = Some(now);
            c.start_votes.tries += 1;
            for p in peers_for(core, 2, salt) {
                core.wanted_votes.insert((day, p.clone()));
                fx.jobs.push(Job::Request(
                    Purpose::StartCerts(day),
                    p,
                    SyncRequest::Objects(ObjectQuery::Certificates(day)),
                ));
            }
        }
        // A grant that came for a key whose two hashes were taken that day
        // (votes replayed with made-up ones, security review H2): the key's
        // real vote may have been left out, so this node asks two peers
        // once for the page of the day's votes that starts at that key.
        let arrived = std::mem::take(&mut core.grants.arrived);
        if !arrived.is_empty() {
            let cap = crate::grantsync::cfg().hashes_per_key as usize;
            let mut asks: Vec<(u32, B32)> = Vec::new();
            for key in arrived {
                let id = h32(&key);
                for (day, c) in core.cycles.iter_mut() {
                    let full =
                        core.grant_fetch.per_key.get(day).and_then(|m| m.get(&id)).is_some_and(|h| h.len() >= cap);
                    let open = c.sm.phase < Phase::Closed;
                    if full && open && c.votes.of_key(&key).is_empty() && c.key_vote_asked.insert(key) {
                        asks.push((*day, key));
                    }
                }
            }
            for (day, key) in asks {
                let after = key_before(&key);
                for p in peers_for(core, 2, day ^ u32::from(key[31])) {
                    fx.jobs.push(Job::Request(Purpose::KeyVote(day), p, SyncRequest::Votes { cycle_day: day, after }));
                }
            }
        }
        let wanted = std::mem::take(&mut core.wanted_votes);
        for (day, peer) in wanted {
            if core.cycles.contains_key(&day) && core.peers.contains(&peer) {
                fx.jobs.push(Job::Request(
                    Purpose::Votes(day, 0),
                    peer,
                    SyncRequest::Votes { cycle_day: day, after: None },
                ));
            }
        }
        // The final certificate of a recent cycle this node holds none of
        // although its final time has passed: it was off then (round 3: a
        // day missed whole showed hollow beads for everyone, its
        // certificate still missing 18 hours later). Two peers, once an
        // hour, until one comes or the cycle freezes.
        let now = core.now;
        let today = day_of(now);
        let mut asks = Vec::new();
        for (day, c) in core.cycles.range_mut(today.saturating_sub(7)..=today) {
            // Days it was off or still catching up, or before it held its
            // history; not the days before it first ran (round 3's
            // conformance: no past certificates asked of a live node).
            let off = matches!(c.sm.reason(), Some(Reason::WindowClosed | Reason::BeforeHistory | Reason::Behind));
            // rc.26: or a day whose FINAL certificate here is not STRONG,
            // which a node that held no other vote at the final time made
            // alone: the network's says who signed, and the record of who
            // signed takes it when it comes (`receive_certificate`).
            let weak = c.certs.values().any(|x| x.has(protocol::messages::flags::FINAL))
                && !c.certs.values().any(crate::members::strong_final)
                && !core.settings.signers.values().any(|s| s.contains(day));
            let missing = (weak || (off && c.record.certificate.is_none() && c.certs.is_empty()))
                && c.build.is_some()
                && c.record.state != CycleState::Frozen
                && now >= c.window.final_at() + 300
                && now < c.window.frozen_at();
            if missing && c.final_asked_at.is_none_or(|t| now >= t + 3600) {
                c.final_asked_at = Some(now);
                asks.push(*day);
            }
        }
        for day in asks {
            for p in peers_for(core, 2, day) {
                fx.jobs.push(Job::Request(
                    Purpose::Finals(day),
                    p,
                    SyncRequest::Objects(ObjectQuery::Certificates(day)),
                ));
            }
        }
        // A day this node cannot check yet that one peer says is final:
        // what two more hold of it, once an hour. Gossip carries the final
        // certificate's bytes once however many validators hold them (the
        // same bytes are not sent again), so a joiner hears "final" from
        // one peer and the page needs two.
        // The same for a day one peer reports at all, final or not: the
        // page says how many validators report it (B41).
        let unchecked: Vec<u32> = core
            .heard
            .iter()
            .filter(|(d, peers)| {
                let finals = peers.values().filter(|h| h.final_).count();
                (peers.len() < 2 || (finals > 0 && finals < 2))
                    && core.cycles.get(d).is_none_or(|c| c.build.is_none())
                    && core.heard_asked.get(d).is_none_or(|t| now >= t + 3600)
            })
            .map(|(d, _)| *d)
            .collect();
        for day in unchecked {
            core.heard_asked.insert(day, now);
            for p in peers_for(core, 3, day) {
                fx.jobs.push(Job::Request(
                    Purpose::Heard(day),
                    p,
                    SyncRequest::Objects(ObjectQuery::Certificates(day)),
                ));
            }
        }
        core.heard_asked.retain(|d, _| *d + crate::core::HEARD_DAYS >= today);
        // Roster objects certificates on another roster name (I12).
        let wanted = std::mem::take(&mut core.wanted_rosters);
        for (day, root, peer) in wanted {
            let held = core.cycles.get(&day).is_none_or(|c| {
                c.peer_rosters.contains_key(&root)
                    || c.peer_rosters.len() >= PEER_ROSTERS_PER_CYCLE
                    || c.build.as_ref().is_some_and(|b| b.root == root)
            });
            if !held && core.peers.contains(&peer) {
                fx.jobs.push(Job::Request(
                    Purpose::Roster(day, root),
                    peer,
                    SyncRequest::Objects(ObjectQuery::Roster(root)),
                ));
            }
        }
    }

    fn on_answer(
        &self,
        core: &mut Core,
        purpose: Purpose,
        peer: PeerRef,
        request: SyncRequest,
        r: Result<SyncAnswer, PortError>,
        fx: &mut Effects<D::Input>,
    ) -> Result<(), PortError> {
        Self::refresh_answered(core, &purpose);
        let page = match purpose {
            Purpose::Votes(_, page) => page,
            _ => 0,
        };
        let stuck = votes_page_stuck(page, &request, &r);
        if stuck {
            tracing::info!(
                peer = %peer.0,
                "a peer's pages of votes stopped: a page with no vote, a cursor that did not move on, or too many \
                 pages"
            );
        }
        // An ask for unknown grants that failed, or that the peer refused
        // (busy, or any answer but a list of grants; a list goes to
        // `Done::Grants`): asked again on the machine's schedule, and a
        // relayer that answered so goes back in line.
        if let (Purpose::Grants, SyncRequest::Grants(GrantQuery::ByHash(asked))) = (&purpose, &request) {
            crate::grantsync::failed(core, &peer, asked);
        }
        // B144: what the votes asked before signing came to. A peer counts
        // once its last page is in; a failed answer is no answer.
        if let Purpose::Votes(day, _) = &purpose {
            let now = core.now;
            let reading = core.reading(now);
            if let Some(c) = core.cycles.get_mut(day) {
                let event = votes_ask_event(*day, &peer, &r, stuck);
                if matches!(event, CycleEvent::AskAnswered { full: true, .. }) {
                    c.start_votes.answered.insert(peer.clone());
                }
                shell::apply(c, event, now, reading);
            }
        }
        let Ok(answer) = r else { return Ok(()) };
        match (purpose, answer) {
            // Grants come checked, as `Done::Grants` (security review H2).
            (Purpose::Votes(day, page), SyncAnswer::Votes { cycle_day, votes, more, next_after })
                if cycle_day == day =>
            {
                self.synced_votes(core, day, votes, &peer)?;
                if more && !stuck {
                    if let (Some(after), SyncRequest::Votes { .. }) = (next_after, &request) {
                        fx.jobs.push(Job::Request(
                            Purpose::Votes(day, page + 1),
                            peer,
                            SyncRequest::Votes { cycle_day: day, after: Some(after) },
                        ));
                    }
                }
            }
            (Purpose::Roster(day, root), SyncAnswer::Objects(objects)) => {
                self.peer_roster(core, day, root, objects, &peer)
            }
            // rc.8 catch-up: evidence naming today, checked and kept as
            // gossiped evidence is, and passed on.
            (Purpose::Evidence(day), SyncAnswer::Objects(objects)) => {
                for ce in objects.into_iter().take(64) {
                    let Ok(e) = Evidence::decode(&ce) else { continue };
                    if e.cycle_day() == day {
                        self.receive_evidence(core, e, ce, true)?;
                    }
                }
            }
            // The page of a day's votes that starts at a key whose vote
            // was asked for again: judged as other synced votes, no more
            // pages asked.
            (Purpose::KeyVote(day), SyncAnswer::Votes { cycle_day, votes, .. }) if cycle_day == day => {
                self.synced_votes(core, day, votes, &peer)?;
            }
            // The certificates of a day whose signing time this process
            // started in: each checked and merged as a gossiped one is.
            (Purpose::StartCerts(day), SyncAnswer::Objects(objects)) => {
                for ce in objects.into_iter().take(8) {
                    let Ok(cert) = Certificate::decode(&ce) else { continue };
                    if cert.cycle_day == day {
                        self.receive_certificate(core, cert, &ce, &peer, fx)?;
                    }
                }
            }
            // A missed cycle's final certificates: each checked against this
            // node's roster as a gossiped one is.
            (Purpose::Finals(day), SyncAnswer::Objects(objects)) => {
                for ce in objects.into_iter().take(8) {
                    let Ok(cert) = Certificate::decode(&ce) else { continue };
                    if cert.cycle_day == day && cert.has(protocol::messages::flags::FINAL) {
                        self.receive_certificate(core, cert, &ce, &peer, fx)?;
                    }
                }
            }
            // What the peer holds of a day this node cannot check: hearsay
            // for the page, as a gossiped one is (Core::note_heard).
            (Purpose::Heard(day), SyncAnswer::Objects(objects)) => {
                let today = day_of(core.now);
                let nid = self.shared.network.network_id;
                if core.cycles.get(&day).is_none_or(|c| c.build.is_none()) {
                    for ce in objects.into_iter().take(8) {
                        let Ok(cert) = Certificate::decode(&ce) else { continue };
                        if cert.cycle_day == day {
                            core.note_heard(&cert, &peer, today, &nid);
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The grant refresh before signing has its answer (or its failure).
    fn refresh_answered(core: &mut Core, purpose: &Purpose) {
        if let Purpose::GrantRefresh(day, _) = purpose {
            if let Some(c) = core.cycles.get_mut(day) {
                if let Some((asked, _)) = c.grant_refresh {
                    c.grant_refresh = Some((asked, true));
                }
            }
        }
    }

    /// Votes a peer served (P53 §8.3): valid ones count as received now;
    /// a void signer's vote is kept apart to subtract (P53 §9.3).
    ///
    /// After `close_N + 5 min` a bare vote no longer counts by its receipt,
    /// but one that a certificate that verified (on this node's roster, or
    /// on a peer's fetched one with every set key proven: I12) already
    /// carries, for the same root, still counts until the final certificate
    /// at `close_N + 30 min`: P53 §9.3 merges a vote wrapped in a
    /// certificate until then, and the merge of two certificates whose
    /// signers overlap, or on two rosters, needs the bare votes
    /// (conformance I3, G9). Such a vote is judged as received at the
    /// tolerance's edge.
    fn synced_votes(&self, core: &mut Core, day: u32, votes: Vec<Vec<u8>>, from: &PeerRef) -> Result<(), PortError> {
        let nid = self.shared.network.network_id;
        let now = core.now;
        let excl = core.exclusions.book.clone();
        let store = self.shared.store.clone();
        let book = core.grants.book.clone();
        let mut unknown_grant: Vec<Vote> = Vec::new();
        // rc.7: a vote of this node's own key that it never made stops the
        // key (`crate::elsewhere`), also before the cycle is resolved here.
        let own: Vec<(Vote, keys::bls::PublicKey)> = votes
            .iter()
            .take(node_api::sync::VOTES_PAGE_MAX)
            .filter_map(|ce| Vote::decode(ce).ok())
            .filter(|v| v.cycle_day == day)
            .filter_map(|v| crate::elsewhere::own_key(core, &v.key_id).map(|pk| (v, pk)))
            .collect();
        for (v, pk) in own {
            if let Some(e) = crate::elsewhere::vote_seen(&self.shared, &v, &pk) {
                crate::elsewhere::stop(&self.shared, core, v.key_id, v.cycle_day, e, None);
            }
        }
        let Some(c) = core.cycles.get_mut(&day) else { return Ok(()) };
        let Some(resolved) = c.resolved.clone() else { return Ok(()) };
        let mut lease = Vec::new();
        let mut evidence = Vec::new();
        let edge = c.window.closes + TOLERANCE_SECS;
        let wrapped_still_count = now > edge && now < c.window.final_at();
        for ce in votes.into_iter().take(node_api::sync::VOTES_PAGE_MAX) {
            let Ok(v) = Vote::decode(&ce) else { continue };
            if v.cycle_day != day {
                continue;
            }
            let wrapped = wrapped_still_count && c.wrapped.contains(&(v.cycle_root, v.key_id));
            let receipt = if wrapped { edge } else { now };
            match validate_vote(&v, &nid, &c.window, &resolved, &excl, receipt) {
                Ok(acc) => {
                    let cid = acc.cid();
                    if let Ok((kept, e)) = c.insert_vote(acc, ce.clone(), Some(now)) {
                        if kept {
                            store.put_object(day, ObjectKind::Vote, &ce)?;
                        }
                        lease.push(cid);
                        if let Some(e) = e {
                            evidence.push(e);
                        }
                    }
                }
                Err(_) if excl.is_void(day, &v.key_id) => {
                    // Each certificate's own build (AGREE-02): a vote to
                    // subtract is checked against the roster it leaves.
                    let held = BTreeSet::new();
                    let certs: Vec<Certificate> = c.certs.values().cloned().collect();
                    for cert in certs {
                        let Some(build) = c.build_of(&cert) else { continue };
                        let ctx = protocol::certificate::CertContext {
                            network_id: nid,
                            build: &build,
                            network_tdh: c.weights.as_ref().map_or(0, |w| w.network_tdh),
                            window: c.window,
                            now,
                            exclusions: &excl,
                            held_roots: &held,
                        };
                        let _ = c.fetched.insert(&ctx, &cert, v.clone());
                    }
                }
                Err(VoteError::NotGranted | VoteError::WrongGrant) if book.get(&v.grant_hash).is_none() => {
                    unknown_grant.push(v);
                }
                Err(_) => {}
            }
        }
        for cid in lease {
            core.lease.record(cid, day);
            core.dirty.lease = true;
        }
        core.conflicts_evidence.extend(evidence);
        // An unknown grant is asked for only within `grantsync::want`'s
        // bounds, and only for a vote whose signature verifies when a held
        // grant proves its key (security review H2).
        for v in unknown_grant {
            match crate::grantsync::vote_signature(&book, &v, &nid) {
                Some(false) => {}
                known => {
                    crate::grantsync::want(core, &v, from, known.is_some(), now);
                }
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------- upkeep

    fn prune(&self, core: &mut Core, today: u32) -> Result<(), PortError> {
        // What the prune drops is gone for good: only on a trusted clock.
        if core.settings.pruned_day == Some(today) || !core.trusted() {
            return Ok(());
        }
        core.settings.pruned_day = Some(today);
        core.dirty.settings = true;
        self.shared.store.prune(today.saturating_sub(KEEP_CYCLES))?;
        core.exclusions.prune(today);
        core.dirty.exclusions = true;
        let book = core.exclusions.book.clone();
        core.evidence.prune(today, &book);
        crate::sm::evidence_shell::pruned(core, today.saturating_sub(KEEP_CYCLES));
        core.lease.prune(today.saturating_sub(keys::provisional::LEASE_CYCLES + 1));
        core.dirty.lease = true;
        let floor = today.saturating_sub(8);
        core.cycles.retain(|d, c| *d >= floor || c.record.state != CycleState::Frozen);
        core.cert_rate.retain(|(_, d), _| *d >= floor);
        core.grant_rate.retain(|(_, d), _| *d >= floor);
        crate::grantsync::prune(core, floor);
        Ok(())
    }

    /// What the process meets outside the node (`Shared::local_problems`):
    /// an alert for each (AL2, or [`crate::node::local_level`]'s), cleared
    /// once it holds no more.
    fn local_alerts(&self, core: &mut Core) {
        let probe = self.shared.local_problems.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let Some(probe) = probe else { return };
        let now_problems = probe();
        for code in crate::node::LOCAL_CODES {
            match now_problems.iter().find(|(c, _)| c == code) {
                Some((_, words)) => {
                    core.alert(crate::node::local_level(code), code, None, words.clone());
                }
                None => core.clear_alert(code),
            }
        }
    }

    /// CHAIN_OFF while the 6529 chain is stopped on this computer
    /// ([`node_api::chain_off`]): raised each pass at the level and in the
    /// words the stop and automatic updates give, raised afresh when either
    /// changes (automatic updates turned on or off, or unable to install),
    /// and cleared the pass the chain runs. The stop's detail goes to the
    /// log once, at warn, when the alert is first raised. The chain's
    /// report is read inside `catch_unwind`: a report that panics changes
    /// nothing this pass, and nothing the chain does stops the daily pass.
    fn chain_alert(&self, core: &mut Core) {
        use node_api::chain_off::{alert, CHAIN_OFF};
        let Some(stopped) = self.shared.chain_stop.lock().unwrap_or_else(|p| p.into_inner()).clone() else {
            core.clear_alert(CHAIN_OFF);
            return;
        };
        let Ok(stop) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| stopped())) else { return };
        let Some(stop) = stop else {
            core.clear_alert(CHAIN_OFF);
            return;
        };
        let updates = self.shared.updates.lock().unwrap_or_else(|p| p.into_inner()).clone();
        // No release check wired (`validator run` always wires one): nothing
        // installs by itself.
        let automatic = updates.map_or(node_api::status::Automatic::ByHand, |u| u.view().automatic());
        let (level, words) = alert(&stop, automatic);
        // Past the fork horizon in force (mainnet) no daily signatures go
        // on: never "Daily TDH signing goes on" then (rc.25).
        let past = self.shared.eth_horizon_at(core.now).is_some_and(|h| core.now >= h);
        let words = if past { node_api::chain_off::past_horizon_daily(&words) } else { words };
        let held = core.alerts.message_of(CHAIN_OFF).map(str::to_string);
        if held.is_none() {
            tracing::warn!("chain: {}; the daily path goes on", stop.detail);
        }
        let same = held.as_deref() == Some(words.as_str()) && core.alerts.level_of(CHAIN_OFF) == Some(level);
        if held.is_some() && !same {
            core.clear_alert(CHAIN_OFF);
        }
        core.alert(level, CHAIN_OFF, None, words);
    }

    /// CHAIN_UNPLANNED while the current epoch's chain duties can't be
    /// worked out on this computer (`chain_engine::unplanned`): raised each
    /// pass in its one wording, so its raise time stands and it needs the
    /// holder once it has lasted an hour, and cleared the pass a plan comes
    /// or the failure goes stale. Never beside CHAIN_OFF: a stopped chain
    /// has no duties to miss. Read inside `catch_unwind`, as the stop is.
    fn unplanned_alert(&self, core: &mut Core) {
        use node_api::chain_off::{CHAIN_OFF, CHAIN_UNPLANNED};
        let Some(unplanned) = self.shared.chain_unplanned.lock().unwrap_or_else(|p| p.into_inner()).clone() else {
            return;
        };
        if core.alerts.level_of(CHAIN_OFF).is_some() {
            core.clear_alert(CHAIN_UNPLANNED);
            return;
        }
        let Ok(words) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unplanned())) else { return };
        match words {
            Some(words) => core.alert(node_api::types::AlertLevel::AL2, CHAIN_UNPLANNED, None, words),
            None => core.clear_alert(CHAIN_UNPLANNED),
        }
    }

    /// The chain's alerts (`chain_engine::run::ChainRun::turn_alerts_fn`):
    /// each raised the pass the chain gives it, in its words and level, and
    /// cleared the pass it doesn't. CHAIN_TURNS_MISSED, CHAIN_DAY_MISSING,
    /// CHAIN_RECORD_UNCHECKED, CHAIN_KEY_WAITING and CHAIN_KEY_IDLE never
    /// stand beside CHAIN_OFF, a stopped chain having no turns, no block
    /// waiting and no key signing; CHAIN_KEY_ELSEWHERE does, as the other
    /// computer signs on. Read inside `catch_unwind`, as the stop is: a
    /// report that panics changes nothing that pass.
    fn turns_alert(&self, core: &mut Core) {
        use node_api::chain_off::{
            CHAIN_DAY_MISSING, CHAIN_KEY_ELSEWHERE, CHAIN_KEY_IDLE, CHAIN_KEY_WAITING, CHAIN_OFF,
            CHAIN_RECORD_UNCHECKED, CHAIN_TURNS_MISSED, ETH_HEAD_DIFFERS,
        };
        let Some(alerts) = self.shared.chain_turn_alerts.lock().unwrap_or_else(|p| p.into_inner()).clone() else {
            return;
        };
        let Ok(raised) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| alerts())) else { return };
        let off = core.alerts.level_of(CHAIN_OFF).is_some();
        let codes = [
            CHAIN_TURNS_MISSED,
            CHAIN_KEY_ELSEWHERE,
            CHAIN_DAY_MISSING,
            CHAIN_RECORD_UNCHECKED,
            CHAIN_KEY_WAITING,
            CHAIN_KEY_IDLE,
            ETH_HEAD_DIFFERS,
        ];
        for code in codes {
            match raised.iter().find(|(c, _, _)| *c == code) {
                Some((_, level, words)) if !(off && code != CHAIN_KEY_ELSEWHERE) => {
                    // CHAIN_DAY_MISSING says what this node's own daily path
                    // does for the day, which only the daily side knows.
                    // Past the fork horizon in force it names the release
                    // to update to; with none listed yet it is a note, as
                    // nothing waits on the holder (round 5).
                    let mut level = *level;
                    let words = if code == CHAIN_DAY_MISSING {
                        let horizon = self.shared.eth_horizon_at(core.now);
                        let newer = self.newer_release();
                        let words = crate::chain_engine::import_log::with_own_day(
                            &core.cycles,
                            words,
                            horizon,
                            newer.as_deref(),
                        );
                        if newer.is_none() && node_api::chain_off::missing_past_horizon(&words) {
                            level = AlertLevel::AL4;
                        }
                        words
                    } else {
                        words.clone()
                    };
                    core.alert(level, code, None, words)
                }
                _ => core.clear_alert(code),
            }
        }
    }

    /// The TDH days' alerts under rule version 5 (`node_api::tdh_alerts`,
    /// `chain_engine::run::ChainRun::tdh_fn`): each raised the pass the
    /// chain gives it, in its words and level, and each id the chain no
    /// longer gives cleared (`TDH_DAY_LATE:20781`). The chain judges
    /// ATTEST_MISSED and TDH_DAY_LATE against what the daily path waits for
    /// on each day, from its cycles: a day waiting for Ethereum to finalize
    /// it, or for a data server, raises neither. None stands beside
    /// CHAIN_OFF, a stopped chain having no head to judge. Read inside
    /// `catch_unwind`, as the stop is: a read that panics, or finds the
    /// chain's view held, changes nothing that pass.
    fn tdh_alerts(&self, core: &mut Core) {
        use node_api::tdh_alerts::CODES;
        let Some(tdh) = self.shared.chain_tdh.lock().unwrap_or_else(|p| p.into_inner()).clone() else { return };
        let raised = if core.alerts.level_of(node_api::chain_off::CHAIN_OFF).is_some() {
            Vec::new()
        } else {
            let cycles = &core.cycles;
            let waiting = |day: u32| cycles.get(&day).and_then(|c| c.record.waiting);
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (tdh.alerts)(&waiting))) {
                Ok(Some(raised)) => raised,
                Ok(None) | Err(_) => return,
            }
        };
        let ids: BTreeSet<String> = raised.iter().map(|a| node_api::sm::alerts::id_of(a.code, a.day)).collect();
        let gone: Vec<String> = core
            .alerts
            .by_id
            .values()
            .filter(|a| CODES.contains(&a.code.as_str()) && !ids.contains(&a.id))
            .map(|a| a.id.clone())
            .collect();
        for id in gone {
            core.clear_alert(&id);
        }
        for a in raised {
            core.alert(a.level, a.code, a.day, a.words);
        }
    }

    /// Whether the 6529 chain applies TDH days by attestation at its clock
    /// now (rule version 5 in force, `ChainRun::tdh_fn`). The daily
    /// certificate is then display only: CERTIFICATE, SPLIT and
    /// ROOT_NOT_STRONG aren't raised, and TDH_DAY_LATE and TDH_DISAGREE say
    /// what the chain does instead. One held from before stays until it
    /// ends as it would have. False with no chain, before rule version 5,
    /// and when the read panics: the daily alerts as rule versions 1 to 4
    /// raise them.
    fn daily_display_only(&self) -> bool {
        let Some(tdh) = self.shared.chain_tdh.lock().unwrap_or_else(|p| p.into_inner()).clone() else { return false };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (tdh.agrees)())).unwrap_or(false)
    }

    /// The newer release the release check lists, to install: none when
    /// the list names none, or names one unsafe itself.
    fn newer_release(&self) -> Option<String> {
        let updates = self.shared.updates.lock().unwrap_or_else(|p| p.into_inner()).clone()?;
        let v = updates.view();
        v.latest.filter(|l| v.newer && v.latest_unsafe.is_none() && !l.is_empty())
    }

    /// The release check's alerts (`crate::updates`): a newer release, an
    /// urgent one, this release listed unsafe, a deadline near. Only with a
    /// release check wired (`validator run` always wires one).
    fn update_alerts(&self, core: &mut Core) {
        let updates = self.shared.updates.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let Some(u) = updates else { return };
        let horizon = self.shared.eth_horizon_at(core.now);
        crate::updates::apply(core, &u.view(), horizon);
    }

    /// rc.5 known issue 12: a `NOT_GRANTED` note raised before the holder
    /// authorized the key stayed until the key first signed, the next day
    /// at the earliest, and the app's logo said "Needs you" all that time.
    /// It clears as soon as every key of this node that didn't sign that
    /// day (every key, once the day's record is gone) is in an
    /// authorization this node holds that counts after the note's day
    /// ([`crate::standing::authorized_after`]); Keys says from which day.
    /// A note about a wallet with no TDH, or about a grant another wallet's
    /// replaced, stays until a new authorization from a wallet with TDH
    /// arrives, or the key counts today or from a later day by its
    /// standing (a wallet that joined its account after a cutoff:
    /// [`crate::standing::counts_later`]).
    ///
    /// rc.26: a note raised about named keys (NO_TDH, NOT_COUNTED) is about
    /// those keys alone. It clears once each is retired, counts as above, or
    /// no authorization of this computer's accounts lists it now
    /// ([`crate::account::unlisted`]: Keys offers to retire it).
    fn not_granted_alerts(core: &mut Core) {
        let today = day_of(core.now);
        let notes: Vec<(String, u32, Vec<B32>)> = core
            .alerts
            .by_id
            .values()
            .filter(|a| NOT_GRANTED_CODES.contains(&a.code.as_str()))
            .filter_map(|a| {
                let named = a
                    .subjects
                    .iter()
                    .filter_map(|s| AlertKey::parse(s))
                    .filter_map(|k| node_api::hex::parse32(&k.key_id).ok())
                    .collect();
                a.cycle_day.map(|d| (a.id.clone(), d, named))
            })
            .collect();
        if notes.is_empty() {
            return;
        }
        let left: BTreeSet<B32> = match crate::account::own_account(core, today) {
            Some(o) => core.key_ids.iter().filter(|k| crate::account::unlisted(core, &o, k)).copied().collect(),
            None => BTreeSet::new(),
        };
        for (id, day, named) in notes {
            let about: Vec<B32> = if !named.is_empty() {
                // A key retired since is no longer this computer's.
                named.into_iter().filter(|k| core.key_ids.contains(k)).collect()
            } else {
                match core.cycles.get(&day) {
                    Some(c) => core
                        .key_ids
                        .iter()
                        .filter(|k| c.outcome(k).is_none_or(|o| o.outcome != Outcome::Signed))
                        .copied()
                        .collect(),
                    None => core.key_ids.clone(),
                }
            };
            let counts = |k: &B32| {
                left.contains(k)
                    || crate::standing::authorized_after(core, k, day).is_some()
                    || matches!(
                        crate::standing::standing(core, today, k).standing,
                        node_api::status::STANDING_AUTHORIZED | node_api::status::STANDING_LATER
                    )
            };
            if about.iter().all(counts) {
                core.clear_alert(&id);
            }
        }
    }

    fn clock_alert(&self, core: &mut Core) {
        let trust = node_api::sm::clock_trust::view(&Default::default(), &core.clock_trust, core.now);
        let signs = !core.key_ids.is_empty();
        match clock_alert_change(self.shared.clock.view().alert, trust.hold_alert_due, signs) {
            AlertChange::Raise(level, words) => core.alert(level, "CLOCK", None, words),
            AlertChange::Clear => core.clear_alert("CLOCK"),
            AlertChange::Keep => {}
        }
    }
}

/// What happens to an alert.
#[derive(Debug, PartialEq)]
enum AlertChange {
    /// Raised, or kept with these words.
    Raise(AlertLevel, String),
    /// Cleared.
    Clear,
    /// Left as it is.
    Keep,
}

/// CLOCK's words while the steps that need a trusted clock have waited
/// long enough to say so ([`node_api::sm::clock_trust`]).
pub const CLOCK_HOLD_WORDS: &str =
    "This validator can't check its clock, so it doesn't sign and holds the end of its own \
     signing time. The day's result on the network isn't affected.";

/// The CLOCK alert from what the clock's book says
/// ([`node_api::sm::clock`]) and whether this validator's steps have waited
/// on an untrusted clock long enough to say so (`hold_due`). A validator
/// with keys (`signs`) hears that its clock is off, with the offset, or
/// that it is checked again after it was set; every validator hears of a
/// hold, a sentry too, at AL3 on its own and appended to the signing words
/// otherwise. Cleared once the clock is synchronized; otherwise left as it
/// is.
fn clock_alert_change(alert: node_api::sm::clock::ClockAlert, hold_due: bool, signs: bool) -> AlertChange {
    use node_api::sm::clock::{off_words, ClockAlert, UNCHECKED_WORDS};
    let with_hold = |words: String| if hold_due { format!("{words} {CLOCK_HOLD_WORDS}") } else { words };
    match alert {
        ClockAlert::Off { offset_secs } if signs => {
            AlertChange::Raise(AlertLevel::AL2, with_hold(off_words(offset_secs)))
        }
        ClockAlert::Unchecked if signs => AlertChange::Raise(AlertLevel::AL2, with_hold(UNCHECKED_WORDS.into())),
        _ if hold_due => AlertChange::Raise(AlertLevel::AL3, CLOCK_HOLD_WORDS.into()),
        ClockAlert::Clear => AlertChange::Clear,
        _ => AlertChange::Keep,
    }
}

/// The alert raised while the store of Ethereum data won't open
/// ([`DataSource::trouble`]): the holder may have another validator or
/// program using its folder.
pub const DATA_STORE: &str = "DATA_STORE";

/// How long the data source's polls fail, every server with them, before
/// the status warns: ten minutes, twenty polls.
const DATA_SOURCE_WARN_SECS: u64 = 600;

/// What a poll that failed puts in the status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PollFailure {
    /// A passing failure past the fork horizon in force: the light client
    /// reads no further by design, and each day says so in plain words
    /// (`PAST_HORIZON_DAY`). The poll's words go to the log alone; no
    /// warning or alert says the data source does not answer, and one
    /// raised before goes. A failure that is not passing still alerts, so
    /// a node catching up on the days before the horizon hears of it.
    PastHorizon,
    /// A passing failure: the warning once the polls have failed for
    /// [`DATA_SOURCE_WARN_SECS`] ([`poll_warning`]).
    Passing,
    /// The DATA_SOURCE alert.
    Alert,
}

/// What a poll that failed with `e` at `now` puts in the status, with the
/// fork horizon in force `horizon` (mainnet's; `None` on a devnet, whose
/// own Ethereum has no fork date).
fn poll_failure(e: &PortError, horizon: Option<u64>, now: u64) -> PollFailure {
    if !e.is_transient() {
        PollFailure::Alert
    } else if horizon.is_some_and(|h| now >= h) {
        PollFailure::PastHorizon
    } else {
        PollFailure::Passing
    }
}

/// The days after `day`, the one asked for, that its wait for finality
/// holds past the fork horizon in force `horizon`: each CLOSED cycle whose
/// t_N is at or past it gets the same wait, on the same reading, so it
/// shows the past-horizon line and, held past t_N + 18 h, has the "not
/// final" the LATE window needs (P53 §10.2), at its own late time. Without
/// it such a day would take its normal window, long closed, and be lost.
/// Their days, to write and to alert.
fn hold_past_horizon(
    cycles: &mut BTreeMap<u32, CycleMem>,
    day: u32,
    horizon: u64,
    now: u64,
    reading: shell::Reading,
) -> Vec<u32> {
    let mut held = Vec::new();
    for (d, c) in cycles.range_mut(day.saturating_add(1)..) {
        // Past the horizon in force this node cannot read B_N + 1: this is
        // the wait the source gives if asked.
        if boundary(*d) >= horizon && matches!(c.sm.stage, Stage::Closed { .. }) {
            let wait = CycleEvent::Wait { reason: WaitReason::WaitingFinality, trusted: reading.trusted };
            shell::apply(c, wait, now, reading);
            held.push(*d);
        }
    }
    held
}

/// The status's warning about the data source after a poll at `now` that
/// failed with `failure`, or answered (`None`); `failing_since` is when
/// the polls began to fail. A failure is a log line; the warning comes only
/// once the polls have failed for [`DATA_SOURCE_WARN_SECS`], and it goes
/// with the first poll that answers (rc.5 known issue 14: one poll's
/// "light-client updates ... unavailable" stayed in the status while every
/// later poll answered). Whether the warnings changed.
fn poll_warning(
    warnings: &mut Vec<String>,
    failing_since: &mut Option<u64>,
    now: u64,
    failure: Option<&PortError>,
) -> bool {
    let before = warnings.len();
    warnings.retain(|w| !w.starts_with("the data source"));
    let Some(e) = failure else {
        if failing_since.take().is_some() {
            tracing::info!("the data source answers again");
        }
        return warnings.len() != before;
    };
    let since = *failing_since.get_or_insert(now);
    if since == now {
        tracing::info!("the data source does not answer: {e}");
    }
    if now.saturating_sub(since) >= DATA_SOURCE_WARN_SECS {
        warnings.push(format!("the data source does not answer: {e}"));
    }
    true
}

/// The log's words for a day that waits for the 6529 chain's membership.
const CHAIN_WAIT_WORDS: &str =
    "for the 6529 chain to finalize the first block of the day, whose identities group this day's wallets";

/// What a cycle waits for, in the log's plain words.
fn wait_words(reason: WaitReason) -> &'static str {
    match reason {
        WaitReason::WaitingFinality => "for Ethereum to finalize the block after its cutoff block",
        WaitReason::WaitingSource => "for an Ethereum server that answers and passes the checks",
        WaitReason::WaitingHistory => "for this validator's copy of the history",
        WaitReason::WaitingWeights => "for the cycle before it to be computed",
        WaitReason::Clock => "for a trusted clock",
    }
}

/// The log's line for a computed cycle and its dual run (ARCHITECTURE.md
/// §2.10: the node logs its day, one line per step).
fn log_computed(day: u32, cyc: &node_api::types::ComputedCycle) {
    tracing::info!(
        "cycle {day} computed: root {}, {} identities, total TDH {}, {:.1} s",
        h32(&cyc.cycle_root),
        cyc.header.identity_count,
        cyc.header.total_tdh,
        f64::from(cyc.compute_millis) / 1000.0
    );
    let d = &cyc.dual_run;
    let [core_ms, b_ms, py_ms] = d.millis;
    let python = if py_ms > 0 { format!(", Python {py_ms} ms") } else { String::new() };
    if d.agreed() {
        tracing::info!("cycle {day}: the two TDH programs agree (core {core_ms} ms, program B {b_ms} ms{python})");
    } else if d.outcome == protocol::messages::DualRun::Mismatch {
        tracing::warn!("cycle {day}: the two TDH programs disagree: {}", d.differences.join("; "));
    } else {
        tracing::warn!("cycle {day}: the dual run did not run both programs; nothing will be signed");
    }
}

/// A certificate in the log's words: its level ("so far" until final), the
/// accounts and weight signed, and whether this node's key is in it.
fn cert_words(v: &node_api::status::CertificateView, mine: bool) -> String {
    let fin = v.flags.iter().any(|f| f == "FINAL");
    let pct = if v.w == 0 { 0.0 } else { v.signed_weight as f64 * 100.0 / v.w as f64 };
    let accounts =
        if v.signing_accounts == 1 { "1 account".to_string() } else { format!("{} accounts", v.signing_accounts) };
    format!(
        "{}{}, {accounts}, {pct:.1}% of the weight signed{}",
        v.level,
        if fin { "" } else { " so far" },
        if mine { "; this node's key is in it" } else { "" }
    )
}

fn core_push_evidence(v: &mut Vec<Evidence>, e: Evidence) {
    v.push(e);
}

fn core_wanted_votes(v: &mut BTreeSet<(u32, PeerRef)>, day: u32, p: &PeerRef) {
    v.insert((day, p.clone()));
}

/// On a day whose comparison went out and that can still sign: each key of
/// this node with no outcome yet came after (a keystore moved here, a key
/// made later). Every key that was here held the comparison until it
/// signed, and has an outcome; the comparison could go out with such a day
/// still signing only then. Each newcomer is recorded as one the
/// comparison didn't wait for. It never
/// signs the day ([`node_api::sm::cycle::Cycle::is_refused`] already says
/// so), signs no CompareReport of it, and its record says NOT_GRANTED, never
/// a missed day.
fn latch_newcomers(c: &mut CycleMem, keys: &[B32], now: u64, reading: shell::Reading) -> bool {
    let came: Vec<B32> =
        keys.iter().filter(|k| c.outcome(k).is_none() && !c.sm.unwaited.contains(&h32(k))).copied().collect();
    if came.is_empty() {
        return false;
    }
    shell::apply(c, CycleEvent::Unwaited { keys: came.iter().map(h32).collect() }, now, reading);
    for k in &came {
        let o = c.outcome_mut(k);
        o.outcome = Outcome::NotSigned;
        o.reason = Some(reason_code(NotSignedReason::NotGranted).to_string());
    }
    true
}

/// GRANT_CHANGED ([`crate::grant_watch`]): on a day this node can still sign
/// (its window not closed), the authorization that counts for each account
/// of this node against the one watched. A change this computer didn't
/// submit raises the alert about the day. It looks once each time the
/// day's resolution, weights or this node's keys change.
fn watch_grant(core: &mut Core, day: u32, now: u64) {
    use crate::grant_watch::{
        absorb_all, added_to, assign, first_base, in_account, latest_of, settle, split_is_said, split_words, step,
        words, Accounts, Counted, Looked, Own, Part, Place, Seen, Settled, Verdict, WalletLatest, OWN_RECENT_SECS,
    };
    use protocol::grants::WalletGrant;
    let Some(c) = core.cycles.get(&day) else { return };
    if now >= c.window.closes || core.key_ids.is_empty() {
        return;
    }
    let (Some(resolved), Some(weights)) = (c.resolved.clone(), c.weights.clone()) else { return };
    if core.grant_looked.get(&day).is_some_and(|l| l.same(&resolved, &weights, &core.key_ids)) {
        return;
    }
    // A late day open beside a later one already looked at: its look would
    // change nothing a watch keeps, and its clusters are older.
    if core.settings.grant_watches.iter().any(|w| w.day > day) {
        return;
    }
    core.grant_looked.retain(|d, _| *d + 2 >= day);
    core.grant_looked
        .insert(day, Looked { resolved: resolved.clone(), weights: weights.clone(), keys: core.key_ids.clone() });
    let own_keys: BTreeSet<B32> = core.key_ids.iter().copied().collect();
    let book = core.grants.book.clone();
    // This computer's own grants, for a first look's comparison.
    let own: Vec<Own> = core
        .settings
        .own_grants
        .iter()
        .filter_map(|(h, o)| {
            let hash = node_api::hex::parse32(h).ok()?;
            let g = book.get(&hash)?;
            Some(Own {
                held_unix: o.held_unix,
                hash,
                wallet: g.wallet(),
                keys: g.key_ids().iter().copied().collect(),
                rank: (g.grant().ref_block_number, g.grant().auth_version),
            })
        })
        .collect();
    // The accounts of this node: those whose authorization lists a key of
    // it (valid, or barred for that account), and those holding the wallet
    // of a grant it submitted lately, whatever counts there now (the
    // thief's own keys, or none, before its own first counted).
    let lately: BTreeSet<Address> =
        own.iter().filter(|o| o.held_unix.saturating_add(OWN_RECENT_SECS) >= now).map(|o| o.wallet).collect();
    let mut listing_own: BTreeSet<B32> =
        own_keys.iter().filter_map(|k| resolved.by_key.get(k).or_else(|| resolved.barred.get(k))).copied().collect();
    listing_own.extend(
        weights.identity_wallets.iter().filter(|(_, ws)| ws.iter().any(|w| lately.contains(w))).map(|(cid, _)| *cid),
    );
    // The alerts the holder dismissed take their wallets off the suspects.
    let mut watches = core.settings.grant_watches.clone();
    let alerts = &core.alerts;
    let state = |d: u32| match alerts.by_id.get(&node_api::sm::alerts::id_of("GRANT_CHANGED", Some(d))) {
        Some(a) if a.acknowledged => Settled::Dismissed,
        Some(a) if node_api::sm::alerts::served(a, now).needs_you == Some(true) => Settled::Open,
        _ => Settled::Over,
    };
    for w in &mut watches {
        settle(w, &state);
    }
    let accounts = Accounts { identities: &weights.identity_wallets, listing_own: &listing_own };
    let (places, new) = assign(&watches, &accounts);
    // A watch dropped for another going on as its account (two joined, or
    // a part of a split linked back to another): that one takes in what it
    // knows.
    absorb_all(&mut watches, &places);
    let seen_of = |cid: &B32| -> Seen {
        let wallets: BTreeSet<Address> = weights.identity_wallets.get(cid).into_iter().flatten().copied().collect();
        let counted = match resolved.accounts.get(cid) {
            Some(a) => {
                let g = book.get(&a.grant_hash);
                Counted::Grant {
                    hash: a.grant_hash,
                    wallet: a.wallet,
                    keys: g.map(|g| g.key_ids().iter().copied().collect()).unwrap_or_default(),
                    rank: g.map_or((0, 0), |g| (g.grant().ref_block_number, g.grant().auth_version)),
                }
            }
            None => {
                let b_n = resolved.cutoff_number;
                let per_wallet: Vec<(Address, WalletLatest)> = wallets
                    .iter()
                    .filter_map(|w| match book.grant_for_wallet(w, b_n) {
                        WalletGrant::Grant(g) => Some((
                            *w,
                            WalletLatest::Grant(g.grant().ref_block_number, g.grant().auth_version, g.grant_hash()),
                        )),
                        WalletGrant::Voided(v) => Some((
                            *w,
                            WalletLatest::Voided(
                                core.grants
                                    .held
                                    .iter()
                                    // Every grant of the version, whatever its
                                    // block: one naming a block after B_N voids
                                    // it too (`GrantBook::is_voided`).
                                    .filter(|(_, g)| g.grant.account == *w && g.grant.auth_version == v)
                                    .map(|(h, _)| *h)
                                    .collect(),
                            ),
                        )),
                        WalletGrant::None => None,
                    })
                    .collect();
                Counted::Nothing { latest: latest_of(&per_wallet) }
            }
        };
        let own_lately = wallets.iter().any(|w| lately.contains(w));
        Seen { day, wallets, counted, own_lately }
    };
    let made_here = |h: &B32| core.settings.own_grants.contains_key(&h32(h));
    let code = |k: &B32| {
        if own_keys.contains(k) {
            return core.key_code(k);
        }
        book.proven_key(k).map_or_else(|| node_api::hex::short_key(k), |pk| node_api::hex::key_code(&pk.to_bytes()))
    };
    let mut next: Vec<crate::grant_watch::Watch> = Vec::new();
    // What to say, in order: a split's words, or a look's verdict with the
    // wallets of its account (named once all the watches are known, and
    // always after a split's words).
    let mut said: Vec<(Option<String>, Verdict, BTreeSet<Address>, bool)> = Vec::new();
    for (w, place) in watches.iter().zip(places) {
        match place {
            Place::Merged(_) => {}
            Place::Keep => next.push(w.clone()),
            Place::At(cid) => {
                let seen = seen_of(&cid);
                let (after, verdict) = step(Some(w), &seen, &made_here, &own_keys);
                next.push(after.unwrap_or_else(|| w.clone()));
                said.push((None, verdict, seen.wallets, false));
            }
            // The account split: said part by part, then each watched part's
            // own look. A wallet leaving is not said again: the split's words
            // name every part.
            Place::Split { parts, follow, .. } => {
                let mut info: Vec<Part> = Vec::new();
                let mut looks: Vec<(Verdict, BTreeSet<Address>)> = Vec::new();
                for cid in &parts {
                    let seen = seen_of(cid);
                    let own: BTreeSet<B32> = match &seen.counted {
                        Counted::Grant { keys, .. } => keys.intersection(&own_keys).copied().collect(),
                        Counted::Nothing { .. } => BTreeSet::new(),
                    };
                    let counts = matches!(seen.counted, Counted::Grant { .. });
                    info.push(Part { wallets: seen.wallets.clone(), own, counts });
                    if follow.contains(cid) {
                        let (after, verdict) = step(Some(w), &seen, &made_here, &own_keys);
                        next.push(after.unwrap_or_else(|| w.clone()));
                        looks.push((verdict, seen.wallets));
                    }
                }
                let lately_here = info.iter().any(|p| p.wallets.iter().any(|x| lately.contains(x)));
                let verdicts: Vec<Verdict> = looks.iter().map(|(v, _)| v.clone()).collect();
                if split_is_said(w, &own_keys, &info, lately_here, &verdicts) {
                    said.push((Some(split_words(&info, day)), Verdict::Quiet, BTreeSet::new(), false));
                    // A wallet leaving, or none counting with no wallet of
                    // the part to name, is in the split's words already.
                    said.extend(
                        looks
                            .into_iter()
                            .filter(|(v, _)| !matches!(v, Verdict::Left { .. } | Verdict::Gone { wallet: None, .. }))
                            .map(|(v, ws)| (None, v, ws, true)),
                    );
                }
            }
        }
    }
    // An account of this node no watch covered: its first look, against
    // this computer's own authorization for it if it submitted one lately.
    for cid in new {
        let seen = seen_of(&cid);
        let base = first_base(&seen, &own, now);
        // None counts yet, and this computer's own grant names a block
        // after the day's cutoff, so it counts from a later day: a new
        // validator's first authorization. No watch yet; the look comes
        // again the day it can count (the sixth review: this said "no
        // authorization counts" to every new holder who looked again the
        // same day). A thief's grant that counts today still compares.
        let pending = base.as_ref().and_then(|b| b.rank).is_some_and(|(r, _)| r > resolved.cutoff_number);
        if pending && matches!(seen.counted, Counted::Nothing { .. }) {
            continue;
        }
        let (after, verdict) = step(base.as_ref(), &seen, &made_here, &own_keys);
        next.extend(after);
        said.push((None, verdict, seen.wallets, false));
    }
    // More than one account watched (a split's parts, or keys in two
    // accounts), a split said in the same alert, or a part's look after its
    // split's words: each change names its account by its wallets. A wallet
    // leaving names the account already.
    let several = next.len() > 1 || said.iter().any(|(text, ..)| text.is_some());
    let said: Vec<String> = said
        .into_iter()
        .filter_map(|(text, verdict, wallets, part)| {
            text.or_else(|| {
                let s = words(&verdict, day, &own_keys, &code)?;
                let name = (several || part) && !matches!(verdict, Verdict::Left { .. });
                Some(if name { in_account(s, &wallets) } else { s })
            })
        })
        .collect();
    if next != core.settings.grant_watches {
        core.settings.grant_watches = next;
        core.dirty.settings = true;
    }
    if !said.is_empty() {
        tracing::warn!(cycle = day, "an account's authorization changed, and this computer didn't submit it");
        // A second change of the same day: the day's alert goes and comes
        // back unacknowledged, so a dismissal never hides it. Words not yet
        // dismissed stay, the later change added.
        let id = node_api::sm::alerts::id_of("GRANT_CHANGED", Some(day));
        let later = said.join(" ");
        let message = match core.alerts.by_id.get(&id).filter(|a| !a.acknowledged) {
            Some(a) => added_to(&a.message, &later),
            None => later,
        };
        core.clear_alert(&id);
        core.alert(AlertLevel::AL1, "GRANT_CHANGED", Some(day), message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The newest two days keep their records; an older one lets them go
    /// unless its comparison is out or a key can still sign it (rc.26: an
    /// older day's comparison out used to make yesterday let go).
    #[test]
    fn the_newest_two_days_keep_their_records_and_an_exempt_day_its_own() {
        // Days worked out back to back, nothing exempt: the oldest go.
        assert_eq!(records_to_let_go(&[(1, false), (2, false), (3, false), (4, false)], 2), vec![1, 2]);
        // The oldest day's comparison is out: it stays, and so do the newest
        // two; the day between them goes.
        assert_eq!(records_to_let_go(&[(1, true), (2, false), (3, false), (4, false)], 2), vec![2]);
        // Yesterday and today with an older day's comparison out: none goes.
        assert_eq!(records_to_let_go(&[(5, true), (8, false), (9, false)], 2), Vec::<u32>::new());
        // A day a key can still sign stays whatever its age.
        assert_eq!(records_to_let_go(&[(1, false), (2, true), (3, false), (4, false)], 2), vec![1]);
        // At or under the cap, and in any order: nothing, or the oldest.
        assert_eq!(records_to_let_go(&[(9, false), (8, false)], 2), Vec::<u32>::new());
        assert_eq!(records_to_let_go(&[(4, false), (1, false), (3, false)], 2), vec![1]);
        assert_eq!(records_to_let_go(&[], 2), Vec::<u32>::new());
    }

    /// DATA_STORE's words say how often the store is tried again: the
    /// poll's period.
    #[test]
    fn data_stores_words_say_the_poll_period() {
        let words = node_compute::sm::poll::STORE_TROUBLE_WORDS;
        assert!(words.contains(&format!("every {POLL_EVERY_SECS} seconds")), "{words}");
    }

    /// N10: a page of votes whose cursor stands still, goes back, or holds
    /// no vote while saying more follow ends the paging; before, the driver
    /// asked for the next page whatever the cursor did.
    #[test]
    fn a_votes_cursor_that_does_not_move_on_ends_the_paging() {
        let ask = |after: Option<[u8; 32]>| SyncRequest::Votes { cycle_day: 1, after };
        let page = |n: usize, more: bool, next: Option<[u8; 32]>| -> Result<SyncAnswer, PortError> {
            Ok(SyncAnswer::Votes { cycle_day: 1, votes: vec![vec![0u8; 4]; n], more, next_after: next })
        };
        assert!(!votes_page_stuck(0, &ask(None), &page(3, true, Some([5; 32]))), "a first page");
        assert!(!votes_page_stuck(1, &ask(Some([5; 32])), &page(3, true, Some([6; 32]))), "moves on");
        assert!(votes_page_stuck(1, &ask(Some([5; 32])), &page(3, true, Some([5; 32]))), "stands still");
        assert!(votes_page_stuck(1, &ask(Some([5; 32])), &page(3, true, Some([4; 32]))), "goes back");
        assert!(votes_page_stuck(1, &ask(Some([5; 32])), &page(0, true, Some([9; 32]))), "no vote, more");
        assert!(votes_page_stuck(0, &ask(None), &page(2, true, None)), "more with no cursor");
        assert!(!votes_page_stuck(1, &ask(Some([5; 32])), &page(0, false, None)), "the last page");
        // A cursor that moves on by one each page still ends at the cap.
        let last = (VOTE_PAGES_MAX - 1) as u16;
        assert!(!votes_page_stuck(last - 1, &ask(Some([5; 32])), &page(1, true, Some([6; 32]))));
        assert!(votes_page_stuck(last, &ask(Some([5; 32])), &page(1, true, Some([6; 32]))), "too many pages");
        assert!(!votes_page_stuck(last, &ask(Some([5; 32])), &page(1, false, None)), "the cap's own last page");
    }

    /// B144 with N10: a stuck page is a failed ask, so another peer is
    /// asked; a page with more to come keeps the peer asked; the last page
    /// counts; a failed answer or another day's votes is no answer.
    #[test]
    fn a_stuck_votes_page_is_a_failed_ask() {
        let p = PeerRef("p".into());
        let ask = SyncRequest::Votes { cycle_day: 1, after: Some([5; 32]) };
        let page = |n: usize, more: bool, next: Option<[u8; 32]>| -> Result<SyncAnswer, PortError> {
            Ok(SyncAnswer::Votes { cycle_day: 1, votes: vec![vec![0u8; 4]; n], more, next_after: next })
        };
        let event =
            |no: u16, r: &Result<SyncAnswer, PortError>| votes_ask_event(1, &p, r, votes_page_stuck(no, &ask, r));
        let failed = CycleEvent::AskFailed { peer: "p".into() };
        assert_eq!(event(1, &page(3, true, Some([5; 32]))), failed, "stands still");
        assert_eq!(event(1, &page(0, true, Some([9; 32]))), failed, "no vote, more");
        assert_eq!(event(1, &page(2, true, None)), failed, "more with no cursor");
        let last = (VOTE_PAGES_MAX - 1) as u16;
        assert_eq!(event(last, &page(1, true, Some([6; 32]))), failed, "too many pages");
        assert_eq!(event(1, &page(3, true, Some([6; 32]))), CycleEvent::AskAnswered { peer: "p".into(), full: false });
        assert_eq!(event(1, &page(3, false, None)), CycleEvent::AskAnswered { peer: "p".into(), full: true });
        assert_eq!(event(1, &Err(PortError::Unavailable("gone".into()))), failed);
        let other = Ok(SyncAnswer::Votes { cycle_day: 2, votes: vec![], more: false, next_after: None });
        assert_eq!(votes_ask_event(1, &p, &other, false), failed, "another day's votes");
    }

    /// CLOCK follows the clock's book: raised with the offset while off,
    /// with words that say the clock is checked again once it was set
    /// right, cleared when synchronized, and left as it is otherwise.
    #[test]
    fn the_clock_alert_follows_the_clock_book() {
        use node_api::sm::clock::{ClockAlert, UNCHECKED_WORDS};
        let off = ClockAlert::Off { offset_secs: -10_800 };
        let off_words = "This computer's clock is off by 10800 seconds, so it won't sign. Turn on automatic time.";
        let raise = |level, words: &str| AlertChange::Raise(level, words.into());
        let both = |words: &str| raise(AlertLevel::AL2, &format!("{words} {CLOCK_HOLD_WORDS}"));
        // (the book's alert, a hold due, a validator with keys) -> CLOCK
        let table = [
            (off, false, true, raise(AlertLevel::AL2, off_words)),
            (off, true, true, both(off_words)),
            (ClockAlert::Unchecked, false, true, raise(AlertLevel::AL2, UNCHECKED_WORDS)),
            (ClockAlert::Unchecked, true, true, both(UNCHECKED_WORDS)),
            (ClockAlert::Keep, false, true, AlertChange::Keep),
            (ClockAlert::Keep, true, true, raise(AlertLevel::AL3, CLOCK_HOLD_WORDS)),
            (ClockAlert::Clear, false, true, AlertChange::Clear),
            // A sentry: no signing words, but its days wait too.
            (off, false, false, AlertChange::Keep),
            (off, true, false, raise(AlertLevel::AL3, CLOCK_HOLD_WORDS)),
            (ClockAlert::Unchecked, true, false, raise(AlertLevel::AL3, CLOCK_HOLD_WORDS)),
            (ClockAlert::Keep, true, false, raise(AlertLevel::AL3, CLOCK_HOLD_WORDS)),
            (ClockAlert::Keep, false, false, AlertChange::Keep),
            (ClockAlert::Clear, false, false, AlertChange::Clear),
        ];
        for (alert, hold, signs, want) in table {
            assert_eq!(clock_alert_change(alert, hold, signs), want, "{alert:?} hold {hold} signs {signs}");
        }
        let hold = [
            "This validator can't check its clock, so it doesn't sign and holds the end of its own signing time.",
            "The day's result on the network isn't affected.",
        ];
        assert_eq!(CLOCK_HOLD_WORDS, hold.join(" "));
    }

    /// B132: a clock that steps back an hour doesn't leave the data source
    /// unpolled for that hour.
    #[test]
    fn a_clock_that_steps_back_still_polls() {
        let at = 1_000_000 + POLL_EVERY_SECS;
        assert!(!poll_due(1_000_000, at), "not before the interval");
        assert!(poll_due(at, at));
        assert!(poll_due(1_000_000 - 3600, at), "an hour back: polled now, not in an hour");
        assert!(!poll_due(at - 1, at));
    }

    /// Past the fork horizon in force (mainnet's), a passing failed poll is
    /// the light client stopping by design: no warning or alert that the
    /// data source does not answer, as the days say the one past-horizon
    /// line. A failure that is not passing alerts there too. Before it, and
    /// on a devnet, a failure is a passing one or the alert, as it was.
    /// Must fail: the horizon not looked at.
    #[test]
    fn past_the_horizon_a_failed_poll_is_no_data_source_failure() {
        let h = node_api::UPDATE_BY_UNIX - 10 * 86_400;
        let stopped = PortError::Unavailable("the light client's finalized block is at or past the horizon".into());
        let refused = PortError::Refused("a server refused".into());
        assert!(stopped.is_transient() && !refused.is_transient());
        for now in [h, h + 86_400] {
            assert_eq!(poll_failure(&stopped, Some(h), now), PollFailure::PastHorizon, "at {now}");
            assert_eq!(poll_failure(&refused, Some(h), now), PollFailure::Alert, "at {now}");
        }
        assert_eq!(poll_failure(&stopped, Some(h), h - 1), PollFailure::Passing);
        assert_eq!(poll_failure(&refused, Some(h), h - 1), PollFailure::Alert);
        assert_eq!(poll_failure(&stopped, None, h), PollFailure::Passing, "a devnet");
        assert_eq!(poll_failure(&refused, None, h), PollFailure::Alert, "a devnet");
    }

    /// Past the fork horizon in force the days after the one asked for are
    /// not asked for, yet wait as it does: each CLOSED day whose t_N is at
    /// or past the horizon gets the wait for finality, so it shows the
    /// past-horizon line and, at its own late time, has the "not final"
    /// the LATE window needs. The day asked, a later day before the
    /// horizon and a day already given its input are left as they are.
    /// Must fail: the later days left without the wait.
    #[test]
    fn past_the_horizon_the_later_days_wait_as_the_first() {
        let (day, h) = (20_740, boundary(20_742));
        let mut cycles: BTreeMap<u32, CycleMem> = (day..=day + 4).map(|d| (d, CycleMem::new_closed(d, 0))).collect();
        let given = cycles.get_mut(&(day + 4)).unwrap();
        let opens = given.window.opens;
        let input = CycleEvent::Input { finalized_unix: opens + 60, next_timestamp: opens + 12 };
        assert!(shell::apply(given, input, opens + 100, shell::Reading { trusted: true, day: Some(opens + 100) }));
        assert!(!matches!(given.sm.stage, Stage::Closed { .. }));
        // The late time of the first day past the horizon.
        let now = boundary(day + 2) + 18 * 3600;
        let reading = shell::Reading { trusted: true, day: Some(now) };
        assert_eq!(hold_past_horizon(&mut cycles, day, h, now, reading), vec![day + 2, day + 3]);
        for d in [day, day + 1, day + 4] {
            assert_ne!(cycles[&d].record.waiting, Some(WaitReason::WaitingFinality), "day {d}");
            assert_eq!(cycles[&d].sm.unfinal_seen, None, "day {d}");
        }
        for d in [day + 2, day + 3] {
            assert_eq!(cycles[&d].record.waiting, Some(WaitReason::WaitingFinality), "day {d}");
        }
        assert!(cycles[&(day + 2)].sm.unfinal_seen.is_some(), "at its late time: the LATE window's evidence");
        assert_eq!(cycles[&(day + 3)].sm.unfinal_seen, None, "before its own late time");
    }

    /// Round 2: the network's first day for a node that was not live then
    /// is the earliest cycle a strict majority of the peers asked served a
    /// FINAL certificate for; one peer cannot move it earlier.
    /// rc.5 known issue 14: one poll that no server answered left "the
    /// data source does not answer" in the status until the next failure,
    /// while every later poll worked. A failure is a log line; the status
    /// warns only after ten minutes of failures, and the next answer
    /// clears it.
    #[test]
    fn the_data_source_warning_waits_ten_minutes_and_goes_with_the_next_answer() {
        let e = PortError::Unavailable("UNAVAILABLE: light-client updates from period 1898 to 1899".into());
        let (mut w, mut since) = (vec!["a peer warning".to_string()], None);
        poll_warning(&mut w, &mut since, 1_000, Some(&e));
        assert_eq!(w, ["a peer warning"], "one failure is a log line");
        poll_warning(&mut w, &mut since, 1_000 + 570, Some(&e));
        assert_eq!(w.len(), 1);
        poll_warning(&mut w, &mut since, 1_000 + 600, Some(&e));
        assert_eq!(
            w[1],
            "the data source does not answer: unavailable: UNAVAILABLE: light-client updates from period 1898 to 1899"
        );
        poll_warning(&mut w, &mut since, 1_000 + 630, Some(&e));
        assert_eq!(w.len(), 2, "said once");
        assert!(poll_warning(&mut w, &mut since, 1_000 + 660, None));
        assert_eq!((w, since), (vec!["a peer warning".to_string()], None), "gone with the first answer");
        // Failures that stop within ten minutes never warn.
        let (mut w, mut since) = (Vec::new(), None);
        for t in (0..600).step_by(30) {
            poll_warning(&mut w, &mut since, 5_000 + t, Some(&e));
        }
        poll_warning(&mut w, &mut since, 5_600, None);
        assert!(w.is_empty());
    }

    #[test]
    fn the_networks_first_day_is_what_most_peers_record() {
        use crate::node::network_first_day;
        let peer = |days: &[u32]| days.iter().map(|d| (*d, Vec::new())).collect::<BTreeMap<u32, Vec<B32>>>();
        assert_eq!(network_first_day(&[]), None);
        assert_eq!(network_first_day(&[peer(&[20_758, 20_759]), peer(&[20_758, 20_759])]), Some(20_758));
        // One of three claims an earlier day: not a majority.
        let served = [peer(&[20_700, 20_758, 20_759]), peer(&[20_758, 20_759]), peer(&[20_759])];
        assert_eq!(network_first_day(&served), Some(20_758));
        // One of two is not a strict majority either.
        assert_eq!(network_first_day(&[peer(&[20_758]), peer(&[])]), None);
    }

    #[test]
    fn base64url_matches_known_values() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
        assert_eq!(base64url(&[0u8; 32]).len(), 43);
    }

    /// Security re-review N1, 2: only a node that holds no lease of its own
    /// for the eight cycles before today rebuilds it from peers.
    #[test]
    fn a_node_with_its_own_lease_for_the_window_rebuilds_nothing() {
        let today = 20_760;
        let mut lease = protocol::lease::LeaseBook::new();
        assert!(!holds_own_lease(&lease, today), "a new node");
        lease.record([1; 32], today);
        assert!(!holds_own_lease(&lease, today), "today's votes are not the window");
        lease.record([1; 32], today - 9);
        assert!(!holds_own_lease(&lease, today), "back after more than eight cycles away");
        lease.record([2; 32], today - 8);
        assert!(holds_own_lease(&lease, today), "live within the window");
    }

    /// Security re-review N1, 5: the walks over peers run on their own
    /// thread, never on the one that sends sync requests.
    #[test]
    fn the_walks_over_peers_never_share_the_sync_thread() {
        use crate::node::{lane_of, Lane};
        let job = |j: Job<()>| lane_of(&j);
        assert_eq!(job(Job::Lease { today: 1, certs: Some(0), seed: false }), Lane::History);
        assert_eq!(job(Job::Join(1, 1)), Lane::History);
        assert_eq!(job(Job::Timeline(1)), Lane::History);
        // B93: the checkpoint chain never waits behind D130's walk.
        assert_eq!(job(Job::Chain(1)), Lane::Chain);
        let req =
            Job::Request(Purpose::Votes(1, 0), PeerRef("p".into()), SyncRequest::Votes { cycle_day: 1, after: None });
        assert_eq!(job(req), Lane::Aux);
        assert!(crate::node::HISTORY_JOB_DEADLINE <= std::time::Duration::from_secs(3_600));
        // Through Tor a request gets the time an onion circuit needs (round
        // 1: a devnet's protocol half-minute timed out grant and vote
        // requests), and a walk still ends within its deadline.
        assert!(crate::node::SYNC_TIMEOUT_TOR >= std::time::Duration::from_secs(30));
        assert!(crate::node::PEER_WALK_TIMEOUT_TOR >= crate::node::SYNC_TIMEOUT_TOR);
        assert!(crate::node::PEER_WALK_TIMEOUT_TOR * 10 <= crate::node::HISTORY_JOB_DEADLINE);
    }

    /// Security re-review N1, 4 (the fetch before it): only Roster objects a
    /// strict majority of the peers asked serve have their grants fetched;
    /// a roster one peer serves makes this node ask for nothing.
    #[test]
    fn only_majority_rosters_have_their_grants_fetched() {
        use protocol::messages::{Roster, RosterEntry};
        use protocol::reports::Served;
        let key = keys::bls::SecretKey::from_ikm(&[7; 32]).unwrap().public_key();
        let roster = |grant: u8| Roster {
            cycle_day: 5,
            weight_basis: [0; 32],
            entries: vec![RosterEntry {
                key_id: key.key_id(),
                pubkey: key,
                cid: [1; 32],
                weight: 10,
                grant_hash: [grant; 32],
            }],
        };
        let (a, b) = (roster(0xa), roster(0xb));
        let served = |r: Vec<Roster>| Served { rosters: r, certificates: vec![], reports: vec![] };
        // Three peers asked: two serve A, one serves B.
        let all = vec![served(vec![a.clone()]), served(vec![a.clone()]), served(vec![b])];
        let kept = crate::node::majority_rosters(&all);
        let left: Vec<B32> = kept.iter().flat_map(|s| s.rosters.iter().map(|r| r.entries[0].grant_hash)).collect();
        assert_eq!(left, vec![[0xa; 32], [0xa; 32]], "A, by two of three; B, by one, is left out");
        // A peer that served nothing counts against: one of two is no majority.
        let two = vec![served(vec![a]), served(vec![])];
        assert!(crate::node::majority_rosters(&two).iter().all(|s| s.rosters.is_empty()));
    }
}
