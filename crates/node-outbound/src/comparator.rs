//! The comparison with 6529.io (P53 §12; ARCHITECTURE.md §2.8, §3.6) over
//! the compare crate, its uploads fetched through [`OutboundFetcher`].
//!
//! One run for cycle N:
//!
//! 1. **The blind gate.** A `compare::BlindToken` from the node's signer
//!    view, or nothing is read: the comparison is `Skipped` with the gate's
//!    reason (a key that has not voted or recorded NOT_SIGNED for N).
//! 2. **Finding the uploads.** The Arweave ids peers' CompareReports
//!    carried, with the file hashes they reported, then the uploader's
//!    transactions mined in the day after `t_N` from a gateway's index
//!    (`compare::api::uploads_for_cycle`).
//! 3. **Fetching them** by id from the gateways in a random order, with the
//!    compare crate's random delay and generic User-Agent, through Tor when
//!    `tor.fetches` is on. A file is accepted when it verifies against the
//!    uploader's signed transaction, or, unverified, only when every hash
//!    peers reported for its id names it (`compare::ArweaveSource::fetch`).
//! 4. **Opening them** under the token: a file whose `date` is not cycle N
//!    is refused before anything else in it is read. Files that are not one
//!    of the two uploads (another CSV of the day, a peer's mistake) are
//!    passed over. A file the uploader signed, peers reported, and that
//!    does not parse is a schema pause (`Skipped`, AL3 for node-core); an
//!    unsigned one never is, so a peer cannot stop the comparison.
//! 5. **Comparing** with `compare::compare` over the node's own records
//!    (tdh-core's output, the canonical transfers, the registry), the
//!    classification ladder each node runs, and mapping the result to the
//!    CompareReport body (P53 §7.5) and the UI's summary.
//!
//! 6. **The opt-in API** (`compare.api_opt_in`, off by default; P53 §12
//!    item 2, P38 §2.6). Only an opted-in node, and only once both uploads
//!    are admitted, reads 6529.io's API under the same token, through the
//!    same fetcher (so through Tor when `tor.fetches` is on), with the
//!    project's User-Agent and P38's pace ([`Politeness::opt_in`]): the
//!    cycle's totals (`/tdh_global_history`), the Rules level
//!    (`/tdh/rules`) and L4's capture of the live values
//!    (`/tdh/consolidated_metrics`). Each is fed to the comparison when it
//!    reads; one that fails is left out and the comparison runs without it.
//!    A cycle signed LATE whose current day is still open gets "L4
//!    unavailable" (`LiveInput::with_l4_unavailable`). A node that has not
//!    opted in never sends the API a request.
//!
//! Until both uploads are found the outcome is `Pending`; node-core retries
//! every 30 minutes and signs LIVE_GAP at `t_N + 24 h`, for which
//! [`ArweaveComparator::not_compared`] builds the body.

use crate::fetcher::OutboundFetcher;
use compare::blind::{BlindError, BlindToken};
use compare::engine::{compare, CompareOptions, LiveInput, OurSnapshot};
use compare::fetch::{
    ApiConfig, ApiSource, ArweaveId, ArweaveSource, FetchError, Fetcher, Gateways, OpenError, OpenedFile, Pause,
    Politeness, ProcessRandom, RandomSource, ThreadPause,
};
use compare::hash::ReportedHash;
use compare::notes::NoteSet;
use compare::report::{CompareResult, CompareStatus as Status};
use compare::upload::UploadKind;
use compare::ArweaveAddress;
use node_api::ports::{Comparator, CompareOutcome, Compared, ComparisonInput, ReportedUpload};
use node_api::status::CompareView;
use node_api::{Clock, PortError};
use protocol::messages::{CompareReportBody, CompareStatus, LiveSource, RecordCounts};
use std::sync::Arc;

/// Transactions asked of a gateway's index: a day's uploads are a handful.
const INDEX_FIRST: u32 = 50;

/// 6529.io's public API root (P38 §2.6), read only by nodes that opt in.
pub const API_BASE: &str = "https://api.6529.io/api";
/// Pages of `/tdh_global_history` searched for the cycle's totals row.
const API_TOTALS_PAGES: u32 = 2;
/// L4's capture of `/tdh/consolidated_metrics`: identities per page.
const API_CAPTURE_PAGE: u32 = 500;
/// ... and at most this many pages (20,000 identities).
const API_CAPTURE_PAGES: u32 = 40;

/// The comparison with 6529.io over the compare crate.
pub struct ArweaveComparator {
    fetcher: OutboundFetcher,
    uploader: ArweaveAddress,
    enabled: bool,
    gateways: Gateways,
    politeness: Politeness,
    clock: Arc<dyn Clock>,
    /// `compare.api_opt_in`: read 6529.io's API too (off by default).
    api_opt_in: bool,
}

impl ArweaveComparator {
    /// Over `fetcher`: on, the compare crate's gateways, its generic
    /// politeness (a generic User-Agent, 2-30 s before each request), the
    /// system clock, the API not read.
    pub fn new(fetcher: OutboundFetcher) -> Self {
        ArweaveComparator {
            fetcher,
            uploader: ArweaveAddress::known_uploader(),
            enabled: true,
            gateways: Gateways::default_list(),
            politeness: Politeness::generic(),
            clock: Arc::new(node_api::SystemClock::new()),
            api_opt_in: false,
        }
    }

    /// `[compare]`: `enabled`, `gateways` (empty: the compare crate's
    /// list) and `api_opt_in`.
    ///
    /// # Errors
    ///
    /// A gateway that is not an `https://` URL.
    pub fn with_config(self, section: &node_api::config::CompareSection) -> Result<Self, String> {
        let gateways = if section.gateways.is_empty() {
            Gateways::default_list()
        } else {
            Gateways::new(&section.gateways).map_err(|e| e.to_string())?
        };
        Ok(ArweaveComparator { enabled: section.enabled, gateways, api_opt_in: section.api_opt_in, ..self })
    }

    /// Whether this comparator reads 6529.io's API (`compare.api_opt_in`).
    pub fn api_opt_in(&self) -> bool {
        self.api_opt_in
    }

    /// Protocol time, for the summary's time.
    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self {
        ArweaveComparator { clock, ..self }
    }

    /// The delay and User-Agent of each request.
    pub fn with_politeness(self, politeness: Politeness) -> Self {
        ArweaveComparator { politeness, ..self }
    }

    /// On a devnet, whose day lasts minutes: about a second between
    /// requests (P38 §2.6's pace) instead of 2 to 30 s, with the same
    /// generic User-Agent. With the mainnet pauses a run's index and file
    /// requests outlasted the devnet's `t_N + 24 h` and every cycle ended
    /// LIVE_GAP before its uploads were fetched (the stage-B devnet, S9).
    pub fn for_devnet(self) -> Self {
        let pace = Politeness::opt_in();
        let politeness = Politeness { min_delay: pace.min_delay, max_delay: pace.max_delay, ..Politeness::generic() };
        self.with_politeness(politeness)
    }

    /// The delay and User-Agent of each request.
    pub fn politeness(&self) -> &Politeness {
        &self.politeness
    }

    /// The fetcher.
    pub fn fetcher(&self) -> &OutboundFetcher {
        &self.fetcher
    }

    /// The CompareReport body and summary of a cycle that was not compared:
    /// LIVE_GAP (the uploads still missing at `t_N + 24 h`) or SKIPPED.
    pub fn not_compared(day: u32, status: CompareStatus, now_unix: u64) -> Compared {
        let s = match status {
            CompareStatus::Compared | CompareStatus::PendingLive => Status::PendingLive,
            CompareStatus::LiveGap => Status::LiveGap,
            CompareStatus::Skipped => Status::Skipped,
        };
        let mut c = report(&CompareResult::not_compared(day, s), now_unix);
        c.body.status = status;
        c.view.status = status_name(status).into();
        c
    }
}

impl Comparator for ArweaveComparator {
    fn compare(
        &self,
        ours: &ComparisonInput,
        signer: &dyn compare::SignerStateView,
        peer_uploads: &[ReportedUpload],
    ) -> Result<CompareOutcome, PortError> {
        if !self.enabled {
            return Ok(CompareOutcome::Skipped("the comparison is off (compare.enabled = false)".into()));
        }
        let run = Run {
            fetcher: &self.fetcher,
            uploader: self.uploader.clone(),
            gateways: self.gateways.clone(),
            politeness: self.politeness.clone(),
            pause: Box::new(ThreadPause),
            rng: Box::new(ProcessRandom::new()),
            now_unix: self.clock.now(),
            api: self.api_opt_in.then(|| ApiOptIn {
                base: API_BASE.into(),
                politeness: Politeness::opt_in(),
                pause: Box::new(ThreadPause),
                rng: Box::new(ProcessRandom::new()),
                clock: Box::new(Live(self.clock.clone())),
            }),
        };
        run.compare(ours, signer, peer_uploads)
    }
}

/// One comparison's means: the fetcher, gateways, pace and time.
pub(crate) struct Run<'a> {
    pub fetcher: &'a dyn Fetcher,
    /// Whose signature makes an upload genuine: 6529.io's upload key.
    pub uploader: ArweaveAddress,
    pub gateways: Gateways,
    pub politeness: Politeness,
    pub pause: Box<dyn Pause + 'a>,
    pub rng: Box<dyn RandomSource + 'a>,
    pub now_unix: u64,
    /// The opt-in API reads; `None` for a node that has not opted in.
    pub api: Option<ApiOptIn<'a>>,
}

/// How an opted-in node reads 6529.io's API: its root, the project's
/// User-Agent and pace, and its own delays.
pub(crate) struct ApiOptIn<'a> {
    pub base: String,
    pub politeness: Politeness,
    pub pause: Box<dyn Pause + 'a>,
    pub rng: Box<dyn RandomSource + 'a>,
    /// The time at each page read, for the API's current-day check: the
    /// API serves today's values, so a read after midnight is the new
    /// day's and the gate asks about that day ([`BlindToken::check_current`]).
    pub clock: Box<dyn compare::fetch::Clock + 'a>,
}

/// The node's protocol time, read at each API page.
struct Live(Arc<dyn Clock>);

impl compare::fetch::Clock for Live {
    fn now_unix(&self) -> u64 {
        self.0.now()
    }
}

/// A fixed protocol time (tests).
#[cfg(test)]
struct At(u64);

#[cfg(test)]
impl compare::fetch::Clock for At {
    fn now_unix(&self) -> u64 {
        self.0
    }
}

impl ApiOptIn<'_> {
    /// Adds what the API serves for the token's cycle to `live`: totals,
    /// the Rules level, L4's capture. Each read that fails is left out;
    /// none can stop the comparison.
    fn add_to(self, fetcher: &dyn Fetcher, token: &BlindToken<'_>, mut live: LiveInput) -> LiveInput {
        let config = ApiConfig { enabled: true, base_url: self.base };
        let Ok(mut api) = ApiSource::new(&config, fetcher, self.politeness, self.pause, self.rng, self.clock) else {
            return live;
        };
        if let Ok(Some((totals, source))) = api.totals(token, API_TOTALS_PAGES) {
            if let Ok(l) = live.clone().with_api_totals(token, totals, Some(source)) {
                live = l;
            }
        }
        if let Ok((rules, source)) = api.rules(token) {
            if let Ok(l) = live.clone().with_api_rules(token, rules, Some(source)) {
                live = l;
            }
        }
        match api.capture_metrics(token, API_CAPTURE_PAGE, API_CAPTURE_PAGES) {
            Ok((capture, sources)) => {
                if let Ok(l) = live.clone().with_api_capture(token, capture, sources) {
                    live = l;
                }
            }
            Err(FetchError::Blind(why @ BlindError::CurrentDayOpen { .. })) => {
                if let Ok(l) = live.clone().with_l4_unavailable(token, &why) {
                    live = l;
                }
            }
            Err(_) => {}
        }
        live
    }
}

/// The two uploads, once found.
#[derive(Default)]
struct Found {
    consolidated: Option<OpenedFile>,
    wallet: Option<OpenedFile>,
}

impl Found {
    fn both(&self) -> bool {
        self.consolidated.is_some() && self.wallet.is_some()
    }

    fn take(&mut self, file: OpenedFile) {
        let slot = match file.upload().kind() {
            UploadKind::Consolidated => &mut self.consolidated,
            UploadKind::Wallet => &mut self.wallet,
        };
        if slot.is_none() {
            *slot = Some(file);
        }
    }

    fn has(&self, kind: UploadKind) -> bool {
        match kind {
            UploadKind::Consolidated => self.consolidated.is_some(),
            UploadKind::Wallet => self.wallet.is_some(),
        }
    }
}

impl Run<'_> {
    pub(crate) fn compare(
        self,
        ours: &ComparisonInput,
        signer: &dyn compare::SignerStateView,
        peer_uploads: &[ReportedUpload],
    ) -> Result<CompareOutcome, PortError> {
        let day = ours.day;
        let token = match BlindToken::issue(signer, day) {
            Ok(t) => t,
            // No key at all: nothing changes that by waiting.
            Err(e @ compare::BlindError::NoKeys) => {
                return Ok(CompareOutcome::Skipped(format!("the blind gate is shut for cycle {day}: {e}")))
            }
            Err(e) => return Ok(CompareOutcome::GateShut(format!("the blind gate is shut for cycle {day}: {e}"))),
        };
        let now_unix = self.now_unix;
        let fetcher = self.fetcher;
        let api = self.api;
        let mut src =
            ArweaveSource::new(self.fetcher, self.gateways, self.uploader, self.politeness, self.pause, self.rng);

        // Peers' ids first, with every hash reported for each.
        let mut peers: Vec<(ArweaveId, Vec<ReportedHash>)> = Vec::new();
        for u in peer_uploads {
            let Ok(id) = ArweaveId::parse(&u.arweave_id) else { continue };
            match peers.iter_mut().find(|(i, _)| *i == id) {
                Some((_, hashes)) => {
                    let h = ReportedHash::Keccak256(u.file_hash);
                    if !hashes.contains(&h) {
                        hashes.push(h);
                    }
                }
                None => peers.push((id, vec![ReportedHash::Keccak256(u.file_hash)])),
            }
        }

        let mut found = Found::default();
        for (id, reported) in &peers {
            if found.both() {
                break;
            }
            let file = match src.fetch(&token, id, reported) {
                Ok(f) => f,
                // Not served yet, or no body any gateway served matches:
                // the next id, then the index, then a later run.
                Err(_) => continue,
            };
            let signed = file.source().arweave_verified();
            match file.open(&token) {
                Ok(opened) => found.take(opened),
                Err(OpenError::Parse(e)) if signed => {
                    return Ok(CompareOutcome::Skipped(format!(
                        "schema pause: an upload of cycle {day} that 6529.io's key signed does not parse: {e}"
                    )))
                }
                // Unsigned and unreadable, or another cycle's file: a
                // peer's mistake, not ours to use.
                Err(_) => continue,
            }
        }

        if !found.both() {
            let listed = match src.find_uploads(&token, INDEX_FIRST) {
                Ok(txs) => compare::api::uploads_for_cycle(&txs, day),
                Err(e) if peers.is_empty() => {
                    return Err(PortError::Unavailable(format!("no gateway's index answered: {e}")));
                }
                Err(_) => Vec::new(),
            };
            for tx in listed {
                if found.both() {
                    break;
                }
                if peers.iter().any(|(id, _)| *id == tx.id) {
                    continue;
                }
                let Ok(file) = src.fetch(&token, &tx.id, &[]) else { continue };
                // Another CSV of the day, or a file of another cycle: not
                // one of the two uploads.
                let Ok(opened) = file.open(&token) else { continue };
                if !found.has(opened.upload().kind()) {
                    found.take(opened);
                }
            }
        }

        let (Some(consolidated), Some(wallet)) = (found.consolidated, found.wallet) else {
            return Ok(CompareOutcome::Pending);
        };
        // Two uploads that do not belong together (another block, say): the
        // live side's fault, not something a retry mends.
        let live = match LiveInput::admit(&token, consolidated, wallet) {
            Ok(l) => l,
            Err(e) => return Ok(CompareOutcome::Skipped(format!("the uploads of cycle {day} were not admitted: {e}"))),
        };
        // Opted-in nodes only: the API's values for the cycle, under the
        // same token and through the same fetcher.
        let live = match api {
            Some(a) => a.add_to(fetcher, &token, live),
            None => live,
        };
        let records = &ours.records;
        let snapshot = OurSnapshot {
            cycle_day: day,
            cutoff_block: ours.header.cutoff_number,
            cutoff_timestamp: ours.header.cutoff_timestamp,
            output: &records.output,
            transfers: Some(&records.transfers),
        };
        let result =
            compare(&snapshot, None, &live, &NoteSet::empty(day), &records.registry, &CompareOptions::default())
                .map_err(|e| PortError::Invalid(format!("the comparison failed: {e}")))?;
        Ok(CompareOutcome::Compared(Box::new(report(&result, now_unix))))
    }
}

fn status_name(s: CompareStatus) -> &'static str {
    match s {
        CompareStatus::Compared => "COMPARED",
        CompareStatus::PendingLive => "PENDING_LIVE",
        CompareStatus::LiveGap => "LIVE_GAP",
        CompareStatus::Skipped => "SKIPPED",
    }
}

fn u32_of(n: u64) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The CompareReport body (P53 §7.5) and the UI's summary of `r`.
pub(crate) fn report(r: &CompareResult, now_unix: u64) -> Compared {
    use compare::class::Class;
    let status = match r.status {
        Status::Compared => CompareStatus::Compared,
        Status::PendingLive => CompareStatus::PendingLive,
        Status::LiveGap => CompareStatus::LiveGap,
        Status::Skipped | Status::ParseFailed => CompareStatus::Skipped,
    };
    let mut live_sources: Vec<LiveSource> = r
        .sources
        .iter()
        .filter_map(|s| {
            let id = s.arweave_id()?;
            let bytes = compare::hash::b64url_decode(id.as_str()).ok()?;
            let arweave_id: [u8; 32] = bytes.try_into().ok()?;
            Some(LiveSource { arweave_id, file_hash: s.digest().keccak256 })
        })
        .collect();
    live_sources.sort();
    live_sources.dedup();
    let counts = |l: &compare::report::LevelSummary| RecordCounts {
        compared: u32_of(l.compared),
        matched: u32_of(l.matched),
        differing: u32_of(l.differing),
    };
    let by_class = [Class::A, Class::B, Class::C, Class::D].map(|c| u32_of(r.count(c)));
    let mut causes: Vec<u16> = r.causes.iter().map(|c| c.code()).collect();
    causes.sort_unstable();
    causes.dedup();
    let (ours, live) = match &r.totals {
        Some(t) => ((t.ours.final_tdh, t.ours.final_excluding_sinks), (t.live.final_tdh, t.live.final_excluding_sinks)),
        None => ((0, 0), (0, 0)),
    };
    let body = CompareReportBody {
        status,
        live_sources,
        identities: counts(&r.identity),
        wallets: counts(&r.wallet),
        by_class,
        causes,
        diff_root: r.diff_root,
        diff_count: r.diff_count,
        ours_with_sinks: ours.0,
        ours_without_sinks: ours.1,
        live_with_sinks: live.0,
        live_without_sinks: live.1,
    };
    let view = CompareView {
        status: status_name(status).into(),
        identities_compared: body.identities.compared,
        identities_differing: body.identities.differing,
        wallets_compared: body.wallets.compared,
        wallets_differing: body.wallets.differing,
        by_class,
        totals: r.totals.as_ref().map(|t| (t.ours.final_tdh, t.live.final_tdh)),
        compared_unix: Some(now_unix),
        skip_reason: None,
    };
    Compared { body, view }
}

#[cfg(test)]
mod tests;
