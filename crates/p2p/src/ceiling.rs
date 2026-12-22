//! The ceiling on a Tor host's lower-ranked bytes (the Tor ceiling,
//! `NOTE-delay-probe.md` section 2): what the delay probe can't do alone
//! over Tor, where its reply takes a Tor round trip.
//!
//! - **What it caps:** the sum of the host's lower-ranked rates, its
//!   `/peers` answers' and its chain's (`ChainBudget`), split between them
//!   ([`split`]). One per host: a home's two hosts never share one, and no
//!   state of one host's moves the other's. The queue is another matter:
//!   the two share one Tor client and the home's uplink, so one host's
//!   queue shows in the other's probe too (`NOTE-delay-probe.md` section
//!   2).
//! - **Where it comes from:** while the probe reads a standing queue on the
//!   uplink, the rate the uplink delivers: the bytes the host handed down
//!   between two probes, less the queue's growth ([`Delivered`], measured in
//!   [`crate::probe`]). The lower-ranked bytes get [`OF_DELIVERED`] of that
//!   rate, less what the host's other bytes took over the same span (votes,
//!   gossip control, requests): so everything the host sends stays at about
//!   0.8 times what the uplink delivers. A measured upload, when the node has
//!   one ([`Rates::measured_upload`]), caps it the same way; the lower of the
//!   two holds.
//! - **A spell:** the readings over the target in a row. If its first
//!   comes with no rate measured, the ceiling drops to the floors at once:
//!   only that surely stops a queue whose host's other bytes take most of
//!   the link. The first rate measured in the spell then sets it (never above
//!   where it was before the spell), and each later one may only lower it. A
//!   reading under the target ends the spell; one that ends with no rate
//!   measured (a blip, read and gone before any rate) gives back the
//!   ceiling it began with. A young reading (connections too new to trust
//!   their bases) does neither: a base taken during the queue masks it.
//! - **Relaxing** ([`Ceiling::tick`]): The step comes on the clock each
//!   minute. A minute with a standing-queue reading gets no step, which
//!   keeps M4. A reading over the target cuts. Readings never add.
//!   - Each step grows the ceiling by one [`CeilingConfig::relax_step`]
//!     part of itself, up to the configured budgets, where it caps nothing.
//!   - A minute with no readings at all, the host idle, gets its step: a
//!     ceiling cut in one spell climbs back while the chain is quiet, not
//!     only while it sends.
//!   - A standing-queue reading is one over the target, or one with a queue
//!     under it (at least a quarter of the target): a step past the link
//!     leaves a queue that grows under the target for a while, and the next
//!     step must not land on it (M4, review 3). A young reading
//!     (connections too new to trust their bases) holds the step too: its
//!     base may mask a queue.
//!   - If the link is still poor, a step past it costs one short spell: the
//!     step is a small part of the ceiling, so that spell's queue grows
//!     slowly and is read before it is deep. After a long idle the ceiling
//!     may be back at the budgets; a link still poor then costs a first
//!     spell, which cuts it back to the room.
//! - **Floors:** never below the budgets' floors together; below them, the
//!   floors hold, even when the host's other bytes take all of the room.
//!   The answers' at a home's onion host is 400 B/s of a configured 1,600
//!   (node-net's `HOME_ANSWERS`: a home answers with its own record only),
//!   a relay's 9,300 (`ANSWER_FLOOR`); a home's session host answers
//!   nothing and has no answers' share. The chain's is 2,500 B/s on an onion
//!   host and 1,250 B/s on a session host. All agreed 11 November.
//!
//! Pure: it is told the times.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The share of the uplink's delivered rate that everything the host sends
/// may take: the lower-ranked bytes get this much of it, less the host's
/// other bytes.
pub const OF_DELIVERED: f64 = 0.8;
/// How much of itself the ceiling grows by at each relaxing, by default:
/// one part in this many, a 32nd, a minute (the coordinator, 11 November).
/// A sixteenth's relax spell can pass the 0.8 s bar at slow round trips
/// (its queue is read by 0.4 + e x (4 + RTT + 0.4) s, 0.84 s at 2.56 s),
/// and a 32nd every 10 s left votes at 0.58 to 0.71 s in the settle cell.
/// From a home's floors (2,900 B/s) to its budgets (21,600) it climbs back
/// in 66 steps, about 66 minutes: a low ceiling only slows the chain's
/// other bytes, and racks carry propagation.
pub const RELAX_STEP: u32 = 32;

/// One lower-ranked budget, as the ceiling splits it: its configured bytes
/// a second and its floor.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Share {
    /// Its configured bytes a second: never above it.
    pub configured: f64,
    /// Its floor: never below it.
    pub floor: f64,
}

/// A host's lower-ranked budgets, which the ceiling caps together
/// (`HostConfig::lower_ranked`). A budget the host doesn't run is `None`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rates {
    /// The `/peers` answers' (node-net's `below_votes::AnswerSender`).
    pub answers: Option<Share>,
    /// The chain's (`ChainBudget`).
    pub chain: Option<Share>,
    /// A measured upload, bytes a second, if the node has one: the ceiling
    /// is never above [`OF_DELIVERED`] of it, less the host's other bytes.
    /// The node has none today: its Tor speed test times messages, it
    /// doesn't measure the upload.
    pub measured_upload: Option<f64>,
}

impl Rates {
    /// The budgets' configured rates together.
    pub fn configured(&self) -> f64 {
        self.shares().map(|s| s.configured).sum()
    }

    /// The budgets' floors together.
    pub fn floors(&self) -> f64 {
        self.shares().map(|s| s.floor.min(s.configured)).sum()
    }

    fn shares(&self) -> impl Iterator<Item = Share> {
        self.answers.into_iter().chain(self.chain)
    }
}

/// The ceiling's caps, bytes a second (`DelayView::caps`): what each budget
/// may send at most now.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Caps {
    /// The ceiling on the budgets together.
    pub ceiling: f64,
    /// The answers' share; `None` if the host runs no answers' budget.
    pub answers: Option<f64>,
    /// The chain's share, `ChainBudget`'s cap; `None` if the host runs no
    /// chain budget.
    pub chain: Option<f64>,
}

/// Splits `ceiling` between the budgets of `rates`: in proportion to their
/// configured rates, never below either floor and never above either
/// configured rate. Below the floors together, the floors hold. Pure.
pub fn split(ceiling: f64, rates: &Rates) -> Caps {
    let shares: Vec<Share> = rates.shares().collect();
    let mut out: Vec<Option<f64>> = vec![None; shares.len()];
    // Water-filling: a budget held at its floor or its configured rate takes
    // that; the rest of the ceiling goes to the others in proportion.
    loop {
        let open: Vec<usize> = (0..shares.len()).filter(|i| out[*i].is_none()).collect();
        if open.is_empty() {
            break;
        }
        let left = ceiling - out.iter().flatten().sum::<f64>();
        let weight: f64 = open.iter().map(|i| shares[*i].configured).sum();
        let mut fixed = false;
        for i in &open {
            let s = shares[*i];
            let x = if weight > 0.0 { left * s.configured / weight } else { 0.0 };
            if x < s.floor.min(s.configured) {
                out[*i] = Some(s.floor.min(s.configured));
                fixed = true;
            } else if x > s.configured {
                out[*i] = Some(s.configured);
                fixed = true;
            }
        }
        if !fixed {
            for i in open {
                out[i] = Some(if weight > 0.0 { left * shares[i].configured / weight } else { 0.0 });
            }
        }
    }
    let mut it = out.into_iter();
    // In order: the answers' first, then the chain's.
    let answers = rates.answers.and_then(|_| it.next().flatten());
    let chain = rates.chain.and_then(|_| it.next().flatten());
    Caps { ceiling, answers, chain }
}

/// The ceiling's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CeilingConfig {
    /// The clock the ceiling grows on: a step each minute with no
    /// standing-queue reading.
    pub relax_every: Duration,
    /// Each relaxing grows the ceiling by one part in this many of itself:
    /// [`RELAX_STEP`].
    pub relax_step: u32,
    /// The least the probe keeps of its byte counts: 30 s. The other bytes
    /// are read over the span the rate was, and a lower-ranked byte's wire
    /// cost, with none sent then, over the counts kept.
    pub others_over: Duration,
    /// Test only, for the must-fails: `false` steps only at a quiet
    /// reading, the rule before 11 November, so an idle host never relaxes.
    #[doc(hidden)]
    pub idle_steps: bool,
}

impl Default for CeilingConfig {
    fn default() -> Self {
        CeilingConfig {
            relax_every: Duration::from_secs(60),
            relax_step: RELAX_STEP,
            others_over: Duration::from_secs(30),
            idle_steps: true,
        }
    }
}

/// What the probe measured while a queue stood: the rate the uplink
/// delivered and the host's other bytes a second over the same span, in
/// the budgets' bytes (over Tor, the wire's at what a lower-ranked byte
/// cost on it), and the delivered rate in wire bytes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Delivered {
    /// The uplink's delivered rate, in the budgets' bytes a second.
    pub rate: f64,
    /// What the host's bytes outside the budgets took, in the budgets'
    /// bytes a second.
    pub others: f64,
    /// The uplink's delivered rate in wire bytes a second, as Tor sent it.
    pub wire: f64,
}

/// The upload the ceiling measured, from real traffic: what the uplink
/// delivered while a queue stood (`CeilingView::uplink`; the status page's
/// "Upload through Tor, measured"). Kept after its spell ends.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Upload {
    /// The latest spell's rate, wire bytes a second.
    pub wire: f64,
    /// When that was measured.
    pub at: Instant,
    /// How many spells measured a rate, of the last [`UPLOADS_KEPT`], the
    /// latest among them: one spell is a guess, several close together a
    /// measure.
    pub spells: usize,
    /// The lowest of those spells' rates, wire bytes a second.
    pub low: f64,
    /// The highest of them.
    pub high: f64,
}

/// The measured spells' rates kept for [`Upload`].
pub const UPLOADS_KEPT: usize = 8;

/// What the ceiling shows (`DelayView::tor`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CeilingView {
    /// The ceiling now, bytes a second; `None` while it caps nothing.
    pub ceiling: Option<f64>,
    /// The latest rate measured while a queue stood.
    pub delivered: Option<Delivered>,
    /// A standing queue now (a spell).
    pub standing: bool,
    /// Spells so far: each cut the ceiling.
    pub spells: u64,
    /// Relaxings so far.
    pub relaxings: u64,
    /// The readings so far that held the clock: standing ones, ones with a
    /// queue under them, young ones. Each starts the minute of the next
    /// step again.
    pub holds: u64,
    /// The lowest ceiling so far.
    pub lowest: Option<f64>,
    /// The upload measured, if a spell has measured one.
    pub uplink: Option<Upload>,
}

/// One spell: the ceiling before it, and whether a rate was measured in it.
#[derive(Clone, Copy, Debug)]
struct Spell {
    before: f64,
    measured: bool,
    /// Its first standing reading.
    since: Instant,
    /// Its latest measured rate in wire bytes a second, and when.
    wire: Option<(Instant, f64)>,
}

/// A reading under the target, as [`Ceiling::prompt`] takes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Under {
    /// Its connections are too new to trust their bases (fewer than 2
    /// probed ones older than the base window): it never relaxes the
    /// ceiling, and ends a spell only if `clean`.
    pub young: bool,
    /// At least 2 probed connections opened before the spell's first
    /// standing reading read under the target: their bases predate the
    /// spell's queue, so the reading may end it, young or not.
    pub clean: bool,
    /// No queue under it (under a quarter of the target): only such a
    /// reading relaxes the ceiling.
    pub quiet: bool,
}

/// The ceiling on one host's lower-ranked bytes (the module's rules).
#[derive(Clone, Debug)]
pub struct Ceiling {
    cfg: CeilingConfig,
    rates: Rates,
    cap: Option<f64>,
    spell: Option<Spell>,
    /// Where the minute of the next step began: the last standing-queue
    /// reading, or the last step.
    held_at: Instant,
    delivered: Option<Delivered>,
    spells: u64,
    relaxings: u64,
    holds: u64,
    lowest: Option<f64>,
    /// The measured spells' wire rates and when, the last [`UPLOADS_KEPT`].
    uploads: VecDeque<(Instant, f64)>,
}

impl Ceiling {
    /// A ceiling over `rates`, capping nothing yet.
    pub fn new(cfg: CeilingConfig, rates: Rates, now: Instant) -> Self {
        Ceiling {
            cfg,
            rates,
            cap: None,
            spell: None,
            held_at: now,
            uploads: VecDeque::new(),
            delivered: None,
            spells: 0,
            relaxings: 0,
            holds: 0,
            lowest: None,
        }
    }

    /// The budgets it caps.
    pub fn rates(&self) -> &Rates {
        &self.rates
    }

    fn set(&mut self, to: f64) {
        let to = to.max(self.rates.floors());
        self.cap = (to < self.rates.configured()).then_some(to);
        if let Some(c) = self.cap {
            self.lowest = Some(self.lowest.map_or(c, |l| l.min(c)));
        }
    }

    /// The clock at `now` (the probe's every round, idle or not): a step
    /// once [`CeilingConfig::relax_every`] has passed since the last
    /// standing-queue reading or step, while no spell stands, up to the
    /// configured budgets; one step a call, so a gap with no tick never
    /// comes back as many steps at once (review 5, L1). The step comes on
    /// the clock each minute. A minute with a standing-queue reading gets
    /// no step, which keeps M4. A reading over the target cuts. Readings
    /// never add.
    pub fn tick(&mut self, now: Instant) {
        if self.cfg.idle_steps {
            self.steps(now);
        }
    }

    fn steps(&mut self, now: Instant) {
        if self.spell.is_some() {
            return;
        }
        let every = self.cfg.relax_every.max(Duration::from_millis(1));
        if let Some(cap) = self.cap.filter(|_| now.saturating_duration_since(self.held_at) >= every) {
            self.held_at = now;
            self.grow(cap);
        }
    }

    /// One step: `cap` grows by one [`CeilingConfig::relax_step`] part.
    fn grow(&mut self, cap: f64) {
        self.relaxings += 1;
        self.set(cap * (1.0 + 1.0 / f64::from(self.cfg.relax_step.max(1))));
    }

    /// The probe reads a standing queue at `now`; `delivered` is what it
    /// measured of the uplink, if it could.
    pub fn standing(&mut self, delivered: Option<Delivered>, now: Instant) {
        self.tick(now);
        let current = self.ceiling().unwrap_or_else(|| self.rates.configured());
        if self.spell.is_none() {
            self.spells += 1;
            self.spell = Some(Spell { before: current, measured: false, since: now, wire: None });
            if delivered.is_none() {
                // No rate yet: the floors, which stop the queue whatever
                // the host's other bytes take.
                self.set(self.rates.floors());
            }
        }
        if let Some(d) = delivered {
            self.delivered = Some(d);
            let room = OF_DELIVERED * d.rate - d.others;
            let spell = self.spell.as_mut().expect("a spell");
            spell.wire = Some((now, d.wire));
            let to = if spell.measured {
                room.min(current)
            } else {
                spell.measured = true;
                room.min(spell.before)
            };
            self.set(to);
        }
        self.hold(now);
    }

    /// A reading holds the clock: the next step a minute from `now`.
    fn hold(&mut self, now: Instant) {
        self.held_at = now;
        self.holds += 1;
    }

    /// The probe reads under the target at `now` ([`Under`]): the spell,
    /// if any, ends, giving back the ceiling it began with if it measured
    /// no rate. A young reading ends a spell only on connections older than
    /// the spell. The reading never adds a step ([`Ceiling::tick`]): one
    /// with a queue under it (not `quiet`), or young, holds the next step a
    /// minute.
    pub fn prompt(&mut self, under: Under, now: Instant) {
        self.tick(now);
        if self.spell.is_some() {
            // A base taken during the queue masks it: a young reading ends
            // the spell only on connections opened before it.
            if under.young && !under.clean {
                self.hold(now);
                return;
            }
            self.end_spell();
        }
        if under.young || !under.quiet {
            self.hold(now);
        } else if !self.cfg.idle_steps {
            // The rule before 11 November, for the must-fails: at most a
            // step a quiet reading, a minute after the last.
            let due = now.saturating_duration_since(self.held_at) >= self.cfg.relax_every;
            if let Some(cap) = self.cap.filter(|_| due && self.spell.is_none()) {
                self.held_at = now;
                self.grow(cap);
            }
        }
    }

    /// The probe stops at `now`, no lower-ranked byte having gone for a
    /// while (`TorProbe::active_for`): a standing spell ends as on a reading
    /// under the target, its queue drained with its bytes. The clock's
    /// steps then come while the host is idle, the first a minute after the
    /// spell's last reading.
    pub fn idle(&mut self, now: Instant) {
        self.tick(now);
        if self.spell.is_some() {
            self.end_spell();
        }
    }

    /// The spell ends: it gives back the ceiling it began with if it
    /// measured no rate, and keeps its measured upload.
    fn end_spell(&mut self) {
        let Some(spell) = self.spell.take() else { return };
        if !spell.measured {
            self.set(spell.before);
        }
        if let Some(w) = spell.wire {
            self.uploads.push_back(w);
            while self.uploads.len() > UPLOADS_KEPT {
                self.uploads.pop_front();
            }
        }
    }

    /// The upload measured: the spells' rates kept, and a standing spell's
    /// latest.
    pub fn uplink(&self) -> Option<Upload> {
        let rates: Vec<(Instant, f64)> = self.uploads.iter().copied().chain(self.spell.and_then(|s| s.wire)).collect();
        let (at, wire) = *rates.last()?;
        let kept = &rates[rates.len().saturating_sub(UPLOADS_KEPT)..];
        let low = kept.iter().map(|r| r.1).fold(f64::INFINITY, f64::min);
        let high = kept.iter().map(|r| r.1).fold(0.0, f64::max);
        Some(Upload { wire, at, spells: kept.len(), low, high })
    }

    /// When the standing spell's first reading came, if one stands.
    pub fn spell_since(&self) -> Option<Instant> {
        self.spell.map(|s| s.since)
    }

    /// The ceiling now, a measured upload's limit applied; `None` while it
    /// caps nothing.
    pub fn ceiling(&self) -> Option<f64> {
        let upload = self.rates.measured_upload.map(|u| {
            let others = self.delivered.map_or(0.0, |d| d.others);
            (OF_DELIVERED * u - others).max(self.rates.floors())
        });
        let c = match (self.cap, upload) {
            (Some(c), Some(u)) => c.min(u),
            (c, u) => c.or(u)?,
        };
        (c < self.rates.configured()).then_some(c)
    }

    /// Each budget's cap now ([`split`]); `None` while the ceiling caps
    /// nothing.
    pub fn caps(&self) -> Option<Caps> {
        self.ceiling().map(|c| split(c, &self.rates))
    }

    /// What it shows.
    pub fn view(&self) -> CeilingView {
        CeilingView {
            ceiling: self.ceiling(),
            delivered: self.delivered,
            standing: self.spell.is_some(),
            spells: self.spells,
            relaxings: self.relaxings,
            holds: self.holds,
            lowest: self.lowest,
            uplink: self.uplink(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An onion host's two budgets: the answers' 31,250 B/s (floor 9,300)
    /// and the chain's 20,000 B/s (floor 2,500).
    fn onion() -> Rates {
        Rates {
            answers: Some(Share { configured: 31_250.0, floor: 9_300.0 }),
            chain: Some(Share { configured: 20_000.0, floor: 2_500.0 }),
            measured_upload: None,
        }
    }

    fn near(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-6
    }

    /// The split: in proportion to the configured rates; a share under its
    /// floor is held at the floor and the rest goes to the other; below the
    /// floors together, the floors hold; at or above the configured rates
    /// together, each its configured rate. The shares never add up to more
    /// than the ceiling while it is above the floors.
    #[test]
    fn the_ceiling_is_split_in_proportion_within_floors_and_rates() {
        let r = onion();
        let c = split(30_000.0, &r);
        assert!(near(c.answers.unwrap(), 30_000.0 * 31_250.0 / 51_250.0), "{c:?}");
        assert!(near(c.chain.unwrap(), 30_000.0 * 20_000.0 / 51_250.0), "{c:?}");
        // 15,000: the answers' proportion is 9,146, under their floor.
        let c = split(15_000.0, &r);
        assert_eq!((c.answers, c.chain), (Some(9_300.0), Some(5_700.0)));
        // 10,000, under the floors' 11,800: the floors.
        let c = split(10_000.0, &r);
        assert_eq!((c.answers, c.chain), (Some(9_300.0), Some(2_500.0)));
        // Above the configured rates: each its own.
        let c = split(80_000.0, &r);
        assert_eq!((c.answers, c.chain), (Some(31_250.0), Some(20_000.0)));
        // The chain alone (a session host).
        let r = Rates { chain: Some(Share { configured: 6_250.0, floor: 1_250.0 }), ..Rates::default() };
        assert_eq!(split(3_000.0, &r).chain, Some(3_000.0));
        assert_eq!(split(3_000.0, &r).answers, None);
        // The sum cap: every ceiling from the floors to the configured rates.
        let r = onion();
        let mut c = r.floors();
        while c <= r.configured() {
            let s = split(c, &r);
            let sum = s.answers.unwrap() + s.chain.unwrap();
            assert!(sum <= c + 1e-6, "{c}: {s:?}");
            assert!(s.answers.unwrap() >= 9_300.0 && s.chain.unwrap() >= 2_500.0, "{c}: {s:?}");
            c += 250.0;
        }
    }

    const S: Duration = Duration::from_secs(1);

    /// A spell's first reading with no rate measured drops the ceiling to
    /// the floors; the first rate measured sets it to 0.8 of the rate less
    /// the others' bytes, above the floors, never above where it was; later
    /// ones only lower it. Never below the floors.
    #[test]
    fn a_spell_cuts_to_the_measured_room() {
        let t = Instant::now();
        let mut c = Ceiling::new(CeilingConfig::default(), onion(), t);
        assert_eq!(c.caps(), None);
        c.standing(None, t);
        assert_eq!(c.ceiling(), Some(11_800.0), "the floors");
        // The link delivers 40,000 B/s, 5,000 of it the host's other bytes:
        // 27,000 for the budgets.
        c.standing(Some(Delivered { rate: 40_000.0, others: 5_000.0, wire: 40_000.0 }), t + S);
        assert_eq!(c.ceiling(), Some(27_000.0));
        // A later, higher rate doesn't lift it; a lower one lowers it.
        c.standing(Some(Delivered { rate: 60_000.0, others: 0.0, wire: 60_000.0 }), t + 2 * S);
        assert_eq!(c.ceiling(), Some(27_000.0));
        c.standing(Some(Delivered { rate: 20_000.0, others: 4_000.0, wire: 20_000.0 }), t + 3 * S);
        assert_eq!(c.ceiling(), Some(12_000.0));
        // Below the floors' 11,800: the floors.
        c.standing(Some(Delivered { rate: 10_000.0, others: 6_000.0, wire: 10_000.0 }), t + 4 * S);
        assert_eq!(c.ceiling(), Some(11_800.0));
        assert_eq!(c.view().spells, 1);
        let caps = c.caps().unwrap();
        assert_eq!((caps.answers, caps.chain), (Some(9_300.0), Some(2_500.0)));
        // A new spell's first rate is held under where that spell began.
        c.prompt(under(false, true), t + 5 * S);
        c.standing(Some(Delivered { rate: 100_000.0, others: 0.0, wire: 100_000.0 }), t + 6 * S);
        assert_eq!(c.ceiling(), Some(11_800.0), "never above where the spell began");
        assert_eq!(c.view().spells, 2);
    }

    /// When the host's other bytes take more than 0.8 of what the uplink
    /// delivers (H6's cells: about 20,000 B/s of votes and gossip control
    /// on a 25,000 B/s link), the room for the budgets is below nothing,
    /// and the floors hold: each budget its floor, the ceiling their sum.
    /// So do they on a home onion host's figures (the answers' 400, the
    /// chain's 2,500).
    #[test]
    fn when_the_other_bytes_take_more_than_the_room_the_floors_hold() {
        let t = Instant::now();
        for (rates, floors) in [
            (onion(), (9_300.0, 2_500.0)),
            (Rates { answers: Some(Share { configured: 1_600.0, floor: 400.0 }), ..onion() }, (400.0, 2_500.0)),
        ] {
            let mut c = Ceiling::new(CeilingConfig::default(), rates, t);
            c.standing(Some(Delivered { rate: 25_000.0, others: 22_000.0, wire: 25_000.0 }), t);
            assert_eq!(c.ceiling(), Some(floors.0 + floors.1), "{rates:?}");
            let caps = c.caps().unwrap();
            assert_eq!((caps.answers, caps.chain), (Some(floors.0), Some(floors.1)), "{rates:?}");
            // Others alone over the whole rate: the same.
            c.standing(Some(Delivered { rate: 25_000.0, others: 30_000.0, wire: 25_000.0 }), t + S);
            assert_eq!(c.ceiling(), Some(floors.0 + floors.1));
        }
    }

    /// A reading under the target: young or not, clean, quiet.
    fn under(young: bool, quiet: bool) -> Under {
        Under { young, clean: false, quiet }
    }

    /// A spell that ends with no rate measured (a blip: read, and gone
    /// before a second reading) gives back the ceiling it began with; one
    /// that measured keeps its cut. A young reading neither ends a spell
    /// nor gives its cut back, unless it is clean: on connections opened
    /// before the spell.
    #[test]
    fn a_spell_with_no_rate_gives_its_ceiling_back() {
        let t = Instant::now();
        let mut c = Ceiling::new(CeilingConfig::default(), onion(), t);
        c.standing(None, t);
        assert_eq!(c.ceiling(), Some(11_800.0));
        c.prompt(under(false, true), t + S);
        assert_eq!(c.ceiling(), None, "back to the budgets");
        c.standing(Some(Delivered { rate: 30_000.0, others: 0.0, wire: 30_000.0 }), t + 2 * S);
        c.prompt(under(false, true), t + 3 * S);
        assert_eq!(c.ceiling(), Some(24_000.0), "kept");
        c.standing(None, t + 4 * S);
        assert_eq!(c.ceiling(), Some(11_800.0));
        c.prompt(under(true, true), t + 5 * S);
        assert_eq!(c.ceiling(), Some(11_800.0), "a young reading gives nothing back");
        assert!(c.view().standing, "nor ends the spell");
        c.prompt(under(false, true), t + 6 * S);
        assert_eq!(c.ceiling(), Some(24_000.0), "given back");
        assert_eq!(c.view().spells, 3);
        // A young reading on connections older than the spell ends it.
        c.standing(None, t + 7 * S);
        assert_eq!(c.spell_since(), Some(t + 7 * S));
        c.prompt(Under { young: true, clean: true, quiet: true }, t + 8 * S);
        assert_eq!(c.ceiling(), Some(24_000.0), "given back on clean readings");
        assert!(!c.view().standing);
    }

    /// A minute with no standing-queue reading and the ceiling grows by a
    /// 32nd of itself; a standing reading starts the minute again; a young
    /// reading holds it. It climbs back to the configured rates, where it
    /// caps nothing.
    #[test]
    fn the_ceiling_relaxes_by_a_32nd_a_minute() {
        let t = Instant::now();
        let mut c = Ceiling::new(CeilingConfig::default(), onion(), t);
        c.standing(Some(Delivered { rate: 25_000.0, others: 0.0, wire: 25_000.0 }), t);
        assert_eq!(c.ceiling(), Some(20_000.0));
        let mut at = t;
        for _ in 0..29 {
            at += 2 * S;
            c.prompt(under(false, true), at);
        }
        assert_eq!(c.ceiling(), Some(20_000.0), "58 s");
        at += 2 * S;
        c.prompt(under(false, true), at);
        assert_eq!(c.ceiling(), Some(20_625.0), "a minute: a 32nd more");
        // 30 s on, a spell measures 10,000 B/s delivered: the floors'
        // 11,800, and the minute starts again.
        at += 30 * S;
        c.standing(Some(Delivered { rate: 10_000.0, others: 0.0, wire: 10_000.0 }), at);
        assert_eq!(c.ceiling(), Some(11_800.0));
        for _ in 0..40 {
            at += 2 * S;
            c.prompt(under(true, true), at);
        }
        assert_eq!(c.ceiling(), Some(11_800.0), "young readings never grow it");
        // From the floors back to the configured 51,250: 11,800 x (33/32)^n,
        // n = 48 steps, one a minute.
        let start = at;
        while c.caps().is_some() {
            at += 2 * S;
            c.prompt(under(false, true), at);
            assert!(at - start < Duration::from_secs(60 * 60), "{:?}", c.view());
        }
        assert_eq!(c.view().relaxings, 1 + 48);
        let took = (at - start).as_secs();
        assert!((47 * 60..=49 * 60).contains(&took), "{took} s");
    }

    /// A home's onion host climbs back from its floors (the chain's 2,500
    /// B/s and the answers' 400) to its budgets (21,600) in 66 steps, a
    /// minute each: about 66 minutes, with quiet readings or none.
    #[test]
    fn a_homes_ceiling_climbs_back_from_its_floors_in_66_minutes() {
        for readings in [true, false] {
            let t = Instant::now();
            let home = Rates {
                answers: Some(Share { configured: 1_600.0, floor: 400.0 }),
                chain: Some(Share { configured: 20_000.0, floor: 2_500.0 }),
                measured_upload: None,
            };
            let mut c = Ceiling::new(CeilingConfig::default(), home, t);
            c.standing(Some(Delivered { rate: 5_000.0, others: 4_000.0, wire: 5_000.0 }), t);
            assert_eq!(c.ceiling(), Some(2_900.0), "the floors");
            if !readings {
                c.idle(t + S);
                assert!(!c.view().standing, "the spell ends as the probe stops");
            }
            let mut at = t;
            while c.caps().is_some() {
                at += 2 * S;
                if readings {
                    c.prompt(under(false, true), at);
                } else {
                    c.tick(at);
                }
                assert!(at - t < Duration::from_secs(90 * 60), "{:?}", c.view());
            }
            assert_eq!(c.view().relaxings, 66, "readings {readings}");
            let took = (at - t).as_secs();
            assert!((65 * 60..=67 * 60).contains(&took), "{took} s");
        }
    }

    /// The step comes on the clock each minute, readings or none: 30
    /// minutes with no reading at all after a cut to 20,000 B/s, the
    /// probe's clock ticking every 250 ms, and the ceiling is 20,000 x
    /// (33/32)^30, the configured 51,250 being above it. Quiet readings
    /// every second add nothing to the clock's steps. With the rule before
    /// 11 November (`idle_steps` false, a step only at a quiet reading) an
    /// idle host stays at its cut.
    #[test]
    fn the_ceiling_steps_on_the_clock_while_idle() {
        let step: f64 = 33.0 / 32.0;
        for idle_steps in [true, false] {
            let t = Instant::now();
            let cfg = CeilingConfig { idle_steps, ..CeilingConfig::default() };
            let mut c = Ceiling::new(cfg, onion(), t);
            c.standing(Some(Delivered { rate: 25_000.0, others: 0.0, wire: 25_000.0 }), t);
            assert_eq!(c.ceiling(), Some(20_000.0));
            c.idle(t + S);
            let mut at = t;
            while at < t + Duration::from_secs(30 * 60) {
                at += Duration::from_millis(250);
                c.tick(at);
            }
            if !idle_steps {
                assert_eq!(c.ceiling(), Some(20_000.0), "the old rule: no step while idle");
                assert_eq!(c.view().relaxings, 0);
                continue;
            }
            let want = 20_000.0 * step.powi(30);
            assert!(c.ceiling().is_some_and(|x| (x - want).abs() < 0.01), "{:?} against {want}", c.ceiling());
            assert_eq!(c.view().relaxings, 30);
            // Readings never add: quiet ones every second for 59 s, and
            // the next step comes on the clock at the minute.
            for _ in 0..59 {
                at += S;
                c.prompt(under(false, true), at);
            }
            assert_eq!(c.view().relaxings, 30, "no step from the readings");
            at += S;
            c.prompt(under(false, true), at);
            assert_eq!(c.view().relaxings, 31, "the clock's step at the minute");
        }
    }

    /// A long idle after a cut, and the link still poor: the clock's steps
    /// bring the ceiling back to the budgets, and the first spell of the
    /// next burst cuts it back to the room at its first rate.
    #[test]
    fn after_a_long_idle_a_still_poor_link_is_cut_back_in_its_first_spell() {
        let t = Instant::now();
        let mut c = Ceiling::new(CeilingConfig::default(), onion(), t);
        c.standing(Some(Delivered { rate: 25_000.0, others: 0.0, wire: 25_000.0 }), t);
        c.prompt(under(false, true), t + S);
        assert_eq!(c.ceiling(), Some(20_000.0));
        let mut at = t + S;
        while at < t + Duration::from_secs(60 * 60) {
            at += S;
            c.tick(at);
        }
        assert_eq!(c.ceiling(), None, "back at the budgets after an hour idle");
        let burst = t + Duration::from_secs(60 * 60 + 5);
        c.standing(None, burst);
        assert_eq!(c.ceiling(), Some(11_800.0), "the floors, no rate yet");
        c.standing(Some(Delivered { rate: 25_000.0, others: 0.0, wire: 25_000.0 }), burst + 2 * S);
        assert_eq!(c.ceiling(), Some(20_000.0), "the room again, in the first spell");
    }

    /// A minute with a standing-queue reading gets no step: past the link,
    /// the queue grows under the target for a while (readings of 0.15 to
    /// 0.35 s, a minute and more of them), and a step on it would add to a
    /// queue already there. Two minutes of such readings, and the clock's
    /// step comes a minute after the last of them, never at a reading.
    #[test]
    fn the_ceiling_never_relaxes_onto_a_queue() {
        let t = Instant::now();
        let mut c = Ceiling::new(CeilingConfig::default(), onion(), t);
        c.standing(Some(Delivered { rate: 25_000.0, others: 0.0, wire: 25_000.0 }), t);
        assert_eq!(c.ceiling(), Some(20_000.0));
        let mut at = t;
        for _ in 0..60 {
            at += 2 * S;
            c.prompt(under(false, false), at);
        }
        assert_eq!(c.ceiling(), Some(20_000.0), "two minutes on a queue under the target");
        assert_eq!(c.view().holds, 1 + 60, "the standing reading and each with a queue under it");
        let last = at;
        at += 2 * S;
        c.prompt(under(false, true), at);
        assert_eq!(c.ceiling(), Some(20_000.0), "a quiet reading adds nothing");
        c.tick(last + Duration::from_secs(59));
        assert_eq!(c.ceiling(), Some(20_000.0), "59 s after the queue's last reading");
        c.tick(last + Duration::from_secs(60));
        assert_eq!(c.ceiling(), Some(20_625.0), "the clock's step, a minute after it");
    }

    /// A spell's standing readings hold the clock: a spell of 90 s, and
    /// the quiet reading that ends it adds no step; the next comes a minute
    /// after its last standing reading.
    #[test]
    fn a_spells_readings_hold_the_clock() {
        let t = Instant::now();
        let mut c = Ceiling::new(CeilingConfig::default(), onion(), t);
        let mut at = t;
        while at <= t + 90 * S {
            c.standing(Some(Delivered { rate: 25_000.0, others: 0.0, wire: 25_000.0 }), at);
            at += 2 * S;
        }
        let last = at - 2 * S;
        assert_eq!(c.ceiling(), Some(20_000.0));
        c.prompt(under(false, true), at);
        assert_eq!((c.ceiling(), c.view().standing), (Some(20_000.0), false), "the spell ends, no step");
        c.tick(last + Duration::from_secs(59));
        assert_eq!(c.ceiling(), Some(20_000.0), "59 s after its last standing reading");
        c.tick(last + Duration::from_secs(60));
        assert_eq!(c.ceiling(), Some(20_625.0), "a minute after it");
    }

    /// A gap with no tick comes back as one step, not many: after a cut,
    /// ten minutes with no tick and no reading, and the next tick grows the
    /// ceiling by one 32nd; the next step a minute after it (review 5, L1:
    /// at draft A it was ten at once, 36% more).
    #[test]
    fn a_tick_after_a_gap_grants_one_step() {
        let t = Instant::now();
        let mut c = Ceiling::new(CeilingConfig::default(), onion(), t);
        c.standing(Some(Delivered { rate: 25_000.0, others: 0.0, wire: 25_000.0 }), t);
        c.prompt(under(false, true), t + S);
        let gap = t + Duration::from_secs(600);
        c.tick(gap);
        assert_eq!((c.ceiling(), c.view().relaxings), (Some(20_625.0), 1), "one step for the gap");
        c.prompt(under(false, true), gap + 59 * S);
        assert_eq!(c.view().relaxings, 1, "no catching up");
        c.tick(gap + 60 * S);
        assert_eq!(c.view().relaxings, 2, "the next a minute after");
    }

    /// No step while a spell stands, readings or none: a spell's cut holds
    /// two minutes on the clock with no reading in them.
    #[test]
    fn no_step_while_a_spell_stands() {
        let t = Instant::now();
        let mut c = Ceiling::new(CeilingConfig::default(), onion(), t);
        c.standing(Some(Delivered { rate: 25_000.0, others: 0.0, wire: 25_000.0 }), t);
        c.tick(t + 120 * S);
        assert_eq!((c.ceiling(), c.view().standing, c.view().relaxings), (Some(20_000.0), true, 0));
    }

    /// The upload the ceiling measured is kept after its spell ends, with
    /// how many spells it rests on and their spread: a spell measuring
    /// 20,000 then 18,000 wire bytes a second leaves 18,000; a second spell's
    /// 22,000 makes it 22,000 over 2 spells, 18,000 to 22,000.
    #[test]
    fn the_measured_upload_is_kept_after_its_spell() {
        let t = Instant::now();
        let mut c = Ceiling::new(CeilingConfig::default(), onion(), t);
        assert_eq!(c.view().uplink, None);
        c.standing(Some(Delivered { rate: 20_000.0, others: 0.0, wire: 20_000.0 }), t);
        c.standing(Some(Delivered { rate: 18_000.0, others: 0.0, wire: 18_000.0 }), t + S);
        c.prompt(under(false, true), t + 2 * S);
        let u = c.view().uplink.expect("kept");
        assert_eq!((u.wire, u.at, u.spells), (18_000.0, t + S, 1));
        c.standing(Some(Delivered { rate: 22_000.0, others: 0.0, wire: 22_000.0 }), t + 10 * S);
        c.prompt(under(false, true), t + 11 * S);
        let u = c.view().uplink.expect("kept");
        assert_eq!((u.wire, u.at, u.spells, u.low, u.high), (22_000.0, t + 10 * S, 2, 18_000.0, 22_000.0));
        // A spell with no rate measured adds nothing.
        c.standing(None, t + 20 * S);
        c.prompt(under(false, true), t + 21 * S);
        assert_eq!(c.view().uplink.map(|u| u.spells), Some(2));
    }

    /// A measured upload caps the ceiling too: 0.8 of it less the others'
    /// bytes; the lower of the two holds.
    #[test]
    fn a_measured_upload_caps_it_too() {
        let t = Instant::now();
        let r = Rates { measured_upload: Some(40_000.0), ..onion() };
        let mut c = Ceiling::new(CeilingConfig::default(), r, t);
        assert_eq!(c.ceiling(), Some(32_000.0), "from the upload alone");
        c.standing(Some(Delivered { rate: 50_000.0, others: 2_000.0, wire: 50_000.0 }), t);
        assert_eq!(c.ceiling(), Some(32_000.0 - 2_000.0), "the upload's, the lower");
        c.standing(Some(Delivered { rate: 20_000.0, others: 2_000.0, wire: 20_000.0 }), t + S);
        assert_eq!(c.ceiling(), Some(14_000.0), "the probe's, the lower");
    }
}
