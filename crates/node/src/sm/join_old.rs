//! The status functions the join's note was parsed by before `sm::join`,
//! as they were (draft A), for the characterization test only.

#![allow(dead_code)]

use crate::api::{grouped, history_name};
use node_api::ports::HistoryState;
use node_api::status::{BlocksView, STAGE_BLOCKS, STAGE_DOWNLOADING, STAGE_FULL_CHECK, STAGE_REBUILDING};

const JOIN_REPRODUCING_PERMILLE: u32 = 900;
const JOIN_AGREED_PERMILLE: u32 = 100;
const JOIN_BUNDLE_PERMILLE: u32 = 700;
const JOIN_BLOCKS_PERMILLE: u32 = 850;
const BEING_SIGNED: &str = "waiting for the certificate of cycle ";
const FIRST_CERTIFICATE: &str = "waiting for the network's first certificate";
const JOIN_AGREED_NOTE: &str = "the network agreed on the history of cycle ";
const JOIN_CHECKING_NOTE: &str = "checking the history of cycle ";
const JOIN_SIGNERS_NOTE: &str = "is checked; taking the signers";

/// The status's history, its progress per mille and the default note, from
/// the data source's state and, for a node taking its history from the
/// network (D130), the stage the join reached (`join_permille`), the
/// bundle's leaves taken so far (`bundle`, while the download runs) and the
/// blocks after the agreed history read so far (`blocks`, while the data
/// source reads them). The progress moves through every stage of the join:
/// the agreement (100), the bundle (up to 800), its check (800), the blocks
/// after it (850 to 900, B82: their headers to 875, B101, then the blocks
/// read), the agreed root reproduced (900), held (1000). The cache builder
/// never lets it go back within one join ([`forward_only`]).
pub(crate) fn history_view(
    state: &HistoryState,
    network_mode: bool,
    join_permille: Option<u32>,
    bundle: Option<(u64, u64)>,
    blocks: Option<&BlocksView>,
) -> (String, Option<u32>, Option<String>) {
    let per_mille = |done: u64, total: u64| {
        u32::try_from(done.min(total).saturating_mul(1000).checked_div(total).unwrap_or(0)).unwrap_or(1000)
    };
    // B82: the data source reads the blocks after the agreed history before
    // the driver can rebuild the agreed day, also while the state says the
    // agreement is imported; the note counts them from where the pass began.
    if let (true, Some(b), HistoryState::Checking { .. } | HistoryState::Imported { .. }) =
        (network_mode, blocks, state)
    {
        let (from, to) = (JOIN_BLOCKS_PERMILLE, JOIN_REPRODUCING_PERMILLE);
        // B101: the headers are linked first, then the blocks read; each
        // fills half the step.
        let done = b.headers.map_or(b.total.saturating_add(b.read), |h| h.min(b.total));
        let note = match b.headers {
            Some(h) => format!("reading the block headers after the agreed history: {h} of {}", b.total),
            None => format!("checking the blocks after the agreed history: {} of {}", b.read, b.total),
        };
        return (
            "NETWORK_AGREED".to_string(),
            Some(from + per_mille(done, b.total.saturating_mul(2)) * (to - from) / 1000),
            Some(note),
        );
    }
    match state {
        HistoryState::Empty => ("NONE".to_string(), join_permille, Some("no history yet".to_string())),
        // In the network mode the store scans the blocks after the agreed
        // bundle: part of the join, not a full check.
        HistoryState::Checking { done, total } if network_mode => (
            "NETWORK_AGREED".to_string(),
            Some(join_permille.map_or(JOIN_BLOCKS_PERMILLE, |p| p.max(JOIN_BLOCKS_PERMILLE))),
            Some(format!("checking the blocks after the agreed history: {done} of {total}")),
        ),
        HistoryState::Checking { done, total } => (
            "FULL_CHECK".to_string(),
            Some(per_mille(*done, *total)),
            Some(format!("checking blocks: {done} of {total}")),
        ),
        HistoryState::AwaitingAgreement => match bundle {
            Some((done, total)) if total > 0 => (
                "NONE".to_string(),
                Some(JOIN_AGREED_PERMILLE + per_mille(done, total) * JOIN_BUNDLE_PERMILLE / 1000),
                Some(format!("taking the agreed history from peers: {done} of {total} leaves")),
            ),
            _ => (
                "NONE".to_string(),
                join_permille,
                Some("waiting for two peers to serve the history of a STRONG cycle".to_string()),
            ),
        },
        // B101: the data source reads the blocks after it next, and only
        // then is the agreed root reproduced: the blocks' start until then
        // (rc.6 went 80%, 90%, then back to 85% when their count came).
        HistoryState::Imported { day } => (
            "NETWORK_AGREED".to_string(),
            Some(JOIN_BLOCKS_PERMILLE),
            Some(format!("history from the network's agreement of cycle {day}; reproducing its root")),
        ),
        HistoryState::Held { kind, through } => {
            (history_name(*kind).to_string(), Some(1000), Some(format!("held through block {}", grouped(*through))))
        }
    }
}

/// The status's history note: the join's own (D130's stage, or what it
/// waits for), else the data source's; but while the data source checks the
/// blocks after the agreed history, its count (round 3: "checked; taking the
/// signers of the cycles before it" stayed up through that stage, which the
/// page shows as "Checking the blocks since: X of Y"). `scanning`: a network
/// node's data source reads those blocks after an imported agreement (B82:
/// "reproducing" stayed up through them).
pub(crate) fn history_note(
    state: &HistoryState,
    network_mode: bool,
    join: Option<String>,
    source: Option<String>,
    scanning: bool,
) -> Option<String> {
    match state {
        HistoryState::Checking { .. } if network_mode => source.or(join),
        HistoryState::Imported { .. } if scanning => source.or(join),
        _ => join.or(source),
    }
}

/// The status's history stage ([`node_api::status::HISTORY_STAGES`]):
/// `None` once the history is held; from the history's own state where it
/// says (checking blocks, rebuilding the agreed cycle, a bundle on its
/// way), else from what the join waits for. `scanning` as in
/// [`history_note`]: the agreed day is rebuilt once those blocks are read.
pub(crate) fn history_stage(
    state: &HistoryState,
    network_mode: bool,
    bundle: Option<(u64, u64)>,
    join: Option<&str>,
    scanning: bool,
) -> Option<&'static str> {
    match state {
        HistoryState::Held { .. } => None,
        HistoryState::Checking { .. } if network_mode => Some(STAGE_BLOCKS),
        HistoryState::Imported { .. } if scanning => Some(STAGE_BLOCKS),
        HistoryState::Checking { .. } => Some(STAGE_FULL_CHECK),
        HistoryState::Imported { .. } => Some(STAGE_REBUILDING),
        HistoryState::AwaitingAgreement if bundle.is_some_and(|(_, total)| total > 0) => Some(STAGE_DOWNLOADING),
        _ if !network_mode => Some(STAGE_FULL_CHECK),
        _ => Some(join_stage(join.unwrap_or_default())),
    }
}

/// The start of the note after a D130 attempt that found no agreement.
const JOIN_WAITING: &str = "waiting for the network's history: ";
/// The start of the note while too few peers are connected for D130, or
/// too few answered (node-net's words: "waiting for a peer" with a
/// checkpoint, "waiting for two peers" without one).
const JOIN_PEERS_WAITING: &str = "waiting for ";
/// What follows [`JOIN_PEERS_WAITING`] in a shortfall of peers.
const JOIN_PEERS_SERVE: &str = " to serve the history";
/// The start of the note while a D130 attempt asks its peers.
const JOIN_ASKING: &str = "asking ";
/// The start of the note once the agreed history is held and the agreed
/// cycle is reproduced from it.
const JOIN_HERE_NOTE: &str = "the network's history of cycle ";

/// The status's `history_stage` for a join `note` while no history is held
/// ([`node_api::status::HISTORY_STAGES`]): what it waits for, or the stage
/// the walk reached. A note this does not know (a retry's reason) is
/// still asking.
pub(crate) fn join_stage(note: &str) -> &'static str {
    use node_api::status as s;
    if is_peers_waiting(note) {
        s::STAGE_PEERS
    } else if note.starts_with(FIRST_CERTIFICATE) {
        s::STAGE_FIRST_CERTIFICATE
    } else if note.starts_with(BEING_SIGNED) {
        s::STAGE_BEING_SIGNED
    } else if note.starts_with(JOIN_AGREED_NOTE) {
        s::STAGE_DOWNLOADING
    } else if note.starts_with(JOIN_CHECKING_NOTE) || note.contains(JOIN_SIGNERS_NOTE) {
        s::STAGE_CHECKING
    } else if note.starts_with(JOIN_HERE_NOTE) {
        s::STAGE_REBUILDING
    } else {
        s::STAGE_ASKING
    }
}
/// Whether a D130 note is a shortfall of peers ([`peers_waiting_note`], or
/// node-net's "waiting for two peers to serve the history: ...").
fn is_peers_waiting(note: &str) -> bool {
    note.starts_with(JOIN_PEERS_WAITING) && note.contains(JOIN_PEERS_SERVE)
}
