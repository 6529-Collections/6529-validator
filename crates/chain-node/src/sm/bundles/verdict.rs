//! 6.5's two kinds of bundle failure, and the bar a failure of the first
//! kind puts on the bundle's senders.
//!
//! chain-exec's `bundle_verdict` (P61 move 2) gives each check's outcome
//! with its kind, and [`class`] takes it:
//! - **The first kind** (`Verdict::Bar`) reads only the bundle's bytes and
//!   the rule values at its votes' slots, so it fails the same on every
//!   node: a CE decoding failure, 0x2C23 STAGED_FORM, 0x2C24 STAGED_HELD,
//!   0x2C08 from the pair test with both votes foreign, 0x2C02
//!   NOT_CONFLICTING and 0x2C12 AUTH_POP. The node bars every peer that
//!   announced or sent the bundle: for
//!   24 hours it drops their `chain-evidence` messages at the gate,
//!   unchecked, and sends them no fetch request. Each peer's score is
//!   charged once a failure.
//! - **The second kind** (`Verdict::Drop`) reads the node's chain, so it
//!   can fail on one head and pass on another. The node drops the bundle
//!   with no bar and no charge, and repeated drops bar no one.
//! - **0x2C23 field 1**, a keyId other than the lowest key both votes
//!   carry, and **fields 5 and 6**, the announcement's key count and
//!   weight, drop with no bar and no charge, for votes of one day or two:
//!   the bundle can be sound and the announcement wrong (6.5 and 8.5 since
//!   the reference). The core's `bundle_verdict` still bars them for
//!   votes of one day whose list the node holds, so [`class`] drops them
//!   over its verdict until the core takes the rule.
//!
//! [`Bars`] is the bar as a pure machine: the peers barred and until when,
//! and the refused bundles, so one chunkRoot is checked once while its
//! bar lasts. A peer that announces or sends a refused bundle later in
//! that time is barred and charged too, since it announced or sent it.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::consensus::bundle::Verdict;
use chain_tx::codes;
use chain_tx::hash::B32;

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "bundle_bars";

/// How long a failure of the first kind bars its senders.
pub const BAR_MS: u64 = 24 * 3_600_000;

/// The classes of failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// The first kind: bar every announcer and sender for 24 hours, charge
    /// each once, and check the chunkRoot no more in that time.
    Bar,
    /// The second kind: drop the bundle, with no bar and no charge.
    Drop,
}

/// The class of a bundle check's outcome, None when it passed. 0x2C23
/// fields 1, 5 and 6 drop, as the spec has it, whatever the core says.
pub fn class(v: &Verdict) -> Option<Class> {
    match v {
        Verdict::Keep(_) => None,
        Verdict::Bar(r) if r.code == codes::STAGED_FORM && matches!(r.detail >> 16, 1 | 5 | 6) => Some(Class::Drop),
        Verdict::Bar(_) => Some(Class::Bar),
        Verdict::Drop(_) => Some(Class::Drop),
    }
}

/// What moves the bar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<P> {
    /// Bundle `root`'s check failed with `class`. `senders` are every peer
    /// that announced or sent it.
    Failed { root: B32, senders: Vec<P>, class: Class, now_ms: u64 },
    /// `peer` announced or sent bundle `root` at `now_ms`.
    Seen { root: B32, peer: P, now_ms: u64 },
    /// The clock reads `now_ms`: bars and refusals past their 24 hours end.
    Tick { now_ms: u64 },
}

/// An event the machine cannot take. It changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Illegal {
    /// The clock went back.
    ClockBack { now_ms: u64, was_ms: u64 },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect<P> {
    /// Drop `peer`'s `chain-evidence` messages unchecked, and send it no
    /// fetch request, until `until_ms`. Blocks, votes and every other
    /// topic go on.
    Bar {
        peer: P,
        until_ms: u64,
    },
    /// Charge `peer`'s score once, through the network's bad-message
    /// input, with no disconnect.
    Charge {
        peer: P,
    },
    /// Drop bundle `root`: let its bytes go.
    Drop {
        root: B32,
    },
    Illegal(Illegal),
}

/// A refused bundle: until when, and the peers charged for it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Refused<P: Ord> {
    until_ms: u64,
    charged: BTreeSet<P>,
}

/// The bar's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bars<P: Ord> {
    now_ms: u64,
    barred: BTreeMap<P, u64>,
    refused: BTreeMap<B32, Refused<P>>,
}

impl<P: Ord + Clone> Default for Bars<P> {
    fn default() -> Bars<P> {
        Bars { now_ms: 0, barred: BTreeMap::new(), refused: BTreeMap::new() }
    }
}

impl<P: Ord + Clone> Bars<P> {
    pub fn new() -> Bars<P> {
        Bars::default()
    }

    /// One event.
    pub fn step(mut self, e: Event<P>) -> (Bars<P>, Vec<Effect<P>>) {
        let fx = self.apply(e);
        (self, fx)
    }

    /// One event, in place.
    pub fn apply(&mut self, e: Event<P>) -> Vec<Effect<P>> {
        let now_ms = match &e {
            Event::Failed { now_ms, .. } | Event::Seen { now_ms, .. } | Event::Tick { now_ms } => *now_ms,
        };
        if now_ms < self.now_ms {
            return vec![Effect::Illegal(Illegal::ClockBack { now_ms, was_ms: self.now_ms })];
        }
        self.now_ms = now_ms;
        match e {
            Event::Failed { root, senders, class, now_ms } => {
                let mut fx = Vec::new();
                let until_ms = now_ms.saturating_add(BAR_MS);
                let mut senders = senders;
                senders.sort();
                senders.dedup();
                match class {
                    Class::Bar => {
                        let entry =
                            self.refused.entry(root).or_insert_with(|| Refused { until_ms, charged: BTreeSet::new() });
                        entry.until_ms = entry.until_ms.max(until_ms);
                        for p in senders {
                            fx.extend(self.bar(root, p, until_ms));
                        }
                    }
                    Class::Drop => {}
                }
                fx.push(Effect::Drop { root });
                fx
            }
            Event::Seen { root, peer, now_ms } => match self.refused.get(&root) {
                Some(r) if now_ms < r.until_ms => self.bar(root, peer, now_ms.saturating_add(BAR_MS)),
                _ => Vec::new(),
            },
            Event::Tick { now_ms } => {
                self.barred.retain(|_, until| now_ms < *until);
                self.refused.retain(|_, r| now_ms < r.until_ms);
                Vec::new()
            }
        }
    }

    /// Bars `peer` until `until_ms`, charging it once for refused bundle
    /// `root`.
    fn bar(&mut self, root: B32, peer: P, until_ms: u64) -> Vec<Effect<P>> {
        let mut fx = Vec::new();
        let until = self.barred.entry(peer.clone()).or_insert(0);
        if *until < until_ms {
            *until = until_ms;
            fx.push(Effect::Bar { peer: peer.clone(), until_ms });
        }
        let charge = self.refused.get_mut(&root).is_none_or(|r| r.charged.insert(peer.clone()));
        if charge {
            fx.push(Effect::Charge { peer });
        }
        fx
    }

    /// Whether `peer`'s `chain-evidence` messages are dropped at `now_ms`.
    pub fn barred(&self, peer: &P, now_ms: u64) -> bool {
        self.barred.get(peer).is_some_and(|until| now_ms < *until)
    }

    /// Whether bundle `root` failed a check of the first kind within its
    /// bar: it is not fetched or checked again.
    pub fn refused(&self, root: &B32, now_ms: u64) -> bool {
        self.refused.get(root).is_some_and(|r| now_ms < r.until_ms)
    }
}
