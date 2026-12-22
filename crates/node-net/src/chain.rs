//! The 6529 chain's side of the node's host (ENGINE.md 6): when the node
//! runs the chain ([`crate::P2pNetwork::set_chain`]), each host it builds
//! carries the chain's topics and protocols under the chain's tag, and its
//! chain queues go to a [`ChainSink`], the engine's side, on the network's
//! own runtime. The engine never runs inside a tokio worker: a sink only
//! hands each item on.
//!
//! A host is rebuilt over another transport while the node runs, and a
//! home with Tor runs two: its session host and its onion host
//! (`hosts::two_hosts`), each carrying the chain. Each host the sink hears
//! of has an id of its own in the process ([`ChainHost::id`]); its
//! messages' verdicts and its requests' answers go back through its own
//! handle, and when it ends the sink hears it ([`ChainSink::host_gone`]),
//! so what that host held is void. The node's own items and sync's
//! requests go out through a host marked [`ChainHost::own`] only: a home's
//! session host, or a rack's or devnet node's one host, never a home's
//! onion host.
//!
//! [`bridge`] is the engine's side: the sink that hands each host's chain
//! items to the driver, its verdicts and answers back, and sync's
//! requests out.
//!
//! Every host forwards. A home's onion host does so on the onion host's
//! share of the budget, and its session host, beside an onion host the
//! configuration wants, on the session host's (network.rs `host_chain`); a
//! home's only host, a session host without one, on the onion host's; a
//! rack and a devnet node on a rack's.

pub mod bridge;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use p2p::chain::{ChainBudget, ChainConfig, ChainEvents, ChainMessage, ChainRequest, ChainRole, ChainTag};
use p2p::{Event, HostHandle, VotePiece};

use crate::hosts::HostPlan;

/// What the node's chain gives the network: its tag, the first 8 bytes of
/// `chainActivationId` (P61 3.5), and where the hosts' chain events go.
#[derive(Clone)]
pub struct ChainParams {
    /// The chain's tag, which every chain name carries.
    pub tag: [u8; 8],
    /// The engine's side of every host's chain queues.
    pub sink: Arc<dyn ChainSink>,
    /// Whether the hosts carry the champion signing topic,
    /// chain-champion-keys (`p2p::chain::ChainConfig::with_champion_keys`):
    /// transport only. A separate duty verifies messages.
    pub champion_keys: bool,
}

/// One host of the node, as the chain sees it.
#[derive(Clone, Debug)]
pub struct ChainHost {
    /// Unique in the process ([`next_host_id`]): a host started later has a
    /// higher one, whichever of a home's two hosts it is. Not the network's
    /// generation, which each of a home's hosts counts from 0 on its own.
    pub id: u64,
    /// Whether the node's own items (its blocks, vote pieces and lists)
    /// and sync's requests go out through this host: a home's session
    /// host, or a rack's or devnet node's one host. A home's onion host
    /// sends none of them: it relays and answers only.
    pub own: bool,
    /// Whether it hides which blocks are the node's own (W10: it sends them
    /// in the padded block message, `p2p::ChainConfig::pad_own_blocks`). It
    /// then answers for the chain as a host that sends no own items does
    /// (the bridge's `Shown`), so its own block doesn't show in its answers
    /// before the network has it.
    pub hides_turns: bool,
    /// A home's host (p2p's `Mode::Home`), session or onion. The bridge
    /// never offers a list again through it (`NetPort::resend_pool`): a
    /// home's lists leave by its session host, and one the onion host took
    /// going out there would tie the two together.
    pub home: bool,
    /// The host, for verdicts, answers, publishes and requests.
    pub handle: HostHandle,
}

/// The next [`ChainHost::id`]: one counter for every host the process
/// starts, a home's session host and onion host alike.
pub(crate) fn next_host_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The engine's side of the hosts' chain queues. Each call hands its item
/// on and returns: it runs on the network's runtime.
pub trait ChainSink: Send + Sync {
    /// `host` started. When it is [`ChainHost::own`], the node's own chain
    /// messages and its requests go out through it
    /// ([`HostHandle::publish_chain`], [`HostHandle::chain_request`]) until
    /// [`ChainSink::host_gone`].
    fn host_up(&self, host: &ChainHost);

    /// `host` holds `message` for the engine's verdict, which goes back
    /// through `host.handle` ([`HostHandle::chain_verdict`]) within the
    /// topic's verdict time.
    fn message(&self, host: &ChainHost, message: ChainMessage);

    /// A peer of `host` asks for chain data: the answer goes back through
    /// `host.handle` ([`HostHandle::chain_respond`]); dropping the request
    /// refuses it.
    fn request(&self, host: &ChainHost, request: ChainRequest);

    /// The host [`ChainHost::id`] `id` ended: its messages and requests are
    /// void.
    fn host_gone(&self, id: u64);

    /// `host` holds a vote piece for the engine's verdict, which goes back
    /// through `host.handle` ([`HostHandle::vote_verdict`]) within the
    /// piece's time. A sink that takes no votes drops it, which counts as
    /// Ignore.
    fn vote(&self, host: &ChainHost, piece: VotePiece) {
        let _ = (host, piece);
    }

    /// The transaction lists' hold copies handed to the pool since the
    /// start (P61 6.5: a later copy from a peer a host dialed, after copies
    /// only from peers that dialed in), for the hourly line. 0 for a sink
    /// that keeps no count.
    fn hold_copies(&self) -> u64 {
        0
    }
}

/// The chain configuration of a host of `plan`, under the chain's tag.
/// A home's hosts, the session host too (it takes its plan's
/// configuration), forward no chain-tx list back to a peer that dialed
/// them and sent it first (P61 3.5, `ChainConfig::forward_to_dialers`):
/// nearly every list's sender dialed them, so the home's Tor uplink would
/// carry one more copy of nearly every list it forwards (three in place of
/// two at the onion host's D of 3). A home Bootstrap's one host doesn't
/// either; every other host does.
pub fn config_for(plan: HostPlan, tag: [u8; 8]) -> ChainConfig {
    let (budget, home) = match plan {
        HostPlan::Rack | HostPlan::RackBehindSentries | HostPlan::Devnet => (ChainBudget::rack(), false),
        HostPlan::HomeTor | HostPlan::HomeViaRelays | HostPlan::HomeWithoutTor => (ChainBudget::home_onion(), true),
    };
    let mut c = ChainConfig::new(ChainTag(tag), budget);
    c.role = ChainRole::Forwarding;
    c.forward_to_dialers = !home;
    c
}

/// Tells `sink` that `host` is up, hands it the host's chain queues until
/// the host stops, then tells it the host is gone.
pub(crate) async fn pump(mut events: ChainEvents, host: ChainHost, sink: Arc<dyn ChainSink>) {
    sink.host_up(&host);
    while let Some(e) = events.recv().await {
        match e {
            Event::ChainMessage(m) => sink.message(&host, m),
            Event::ChainRequest(r) => sink.request(&host, r),
            Event::VotePiece(v) => sink.vote(&host, v),
            _ => {}
        }
    }
    sink.host_gone(host.id);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rack forwards on a rack's budget; a home's one host forwards on
    /// the onion host's share, never the whole of a rack's. A rack sends a
    /// chain-tx list back to a peer that dialed it and sent it; a home's
    /// hosts, a home Bootstrap's included, don't (P61 3.5).
    #[test]
    fn each_plan_gets_its_budget_and_forwards() {
        let tag = [7; 8];
        for plan in [HostPlan::Rack, HostPlan::RackBehindSentries, HostPlan::Devnet] {
            let c = config_for(plan, tag);
            assert_eq!(c.tag, ChainTag(tag));
            assert_eq!(c.role, ChainRole::Forwarding);
            assert_eq!(c.budget.bytes_per_sec(), ChainBudget::rack().bytes_per_sec(), "{plan:?}");
            assert!(c.forward_to_dialers, "{plan:?}");
        }
        for plan in [HostPlan::HomeTor, HostPlan::HomeViaRelays, HostPlan::HomeWithoutTor] {
            let c = config_for(plan, tag);
            assert_eq!(c.role, ChainRole::Forwarding);
            assert_eq!(c.budget.bytes_per_sec(), ChainBudget::home_onion().bytes_per_sec(), "{plan:?}");
            assert!(!c.forward_to_dialers, "{plan:?}: a home sends no chain-tx list back to a dialer that sent it");
        }
        assert!(ChainBudget::home_onion().bytes_per_sec() < ChainBudget::rack().bytes_per_sec());
    }
}
