//! The daily rating scan (CHAIN-SPEC §5.6): ratings shrink with TDH.
//!
//! - **The scan.** No scan is under way while `scanMatter` is 0. Once
//!   `Meta.tdhCycleCurrent` is above `finishedDay`, the binding step has
//!   finished that day (`BindingScan.finishedDay` at least it, CHAIN-SPEC
//!   5.6) and none is under way, a scan starts: `scanDay` that day,
//!   `scanMatter` 1 and `scanNext` `raters1`. Under a rule set that
//!   registers importFileHash (rule version 6, `Rules::import_gate`), a
//!   scan starts only while RatingScan exists (P61 1.14, 5.6): the identity
//!   import's last unit writes it, with `finishedDay` the day applied, so
//!   no scan meets a partial rating list and the first scan of the
//!   imported ratings waits for the next TDH day. The scan reads RatingScan
//!   anyway, so the guard adds no read. Under a rule set with waves no
//!   scan starts while the waves import runs (P61 1.15). Each step takes
//!   the rater at `scanNext - 1`, lowers `scanNext`, and compares its
//!   `spent` with `cap(rater)` on the day execution reads then; over the
//!   cap, a reduction starts. At `scanNext` 0 the scan moves to NIC, under
//!   a rule set with waves then to state matter 3, a wave's REP, from
//!   `RaterCount[3]` (P61 1.15), then finishes: `finishedDay = scanDay`,
//!   and `scanDay`, `scanMatter` and `scanNext` return to 0. A new scan
//!   never starts in the block where one finishes.
//! - **A reduction** writes RatingReduce with `num = cap`, `den = spent`
//!   and `next = count`; each step reduces the rating at `next - 1` to
//!   `trunc(value x num / den)` and lowers `next`. Walking down keeps the
//!   walk exact while entries leave by swap: an entry that moves comes
//!   from above, where the walk has been. At `next` 0 RatingReduce goes.
//! - **A merge** (5.7): the scan passes over a MERGING rater and one that
//!   MergeWork names, checking no cap, so only MERGE_WORK changes their
//!   ratings. Under a rule set that runs rule version 10's merges (P61,
//!   "Merges the chain finishes") the hook reads `MergeWork[x]`, or for a
//!   MERGING x `MergeWork[mergedInto]`, passes over x when it finds one,
//!   and gives that merge a place in the chain's queue when it has none
//!   (`merges::queue`): 2,400 RU more a rater checked, 3,700 when a merge
//!   names it, and the MergeDueQueue read for a place.
//! - **pTDH** (P65 section 6), from the pTDH row: a reduced rating whose
//!   `viaGrant` names a live pTDH grant of its rater lowers that grant's
//!   and the rater's summary's `used` of the matter by the cut, matter 3
//!   included, and its unit's price adds those reads and the writes'
//!   compute, never a commit price (`ProxyPrices`).
//! - **Work**, from the system budget: 3,000 RU per rater checked, plus
//!   1,000 per wallet its cap reads (`Principal.wallets`, none for a rater
//!   passed over), and 22,000 per rating reduced. The first unit of a block's scan always
//!   runs; after it, a unit runs only if the budget still has room for its
//!   cost. The steps that cost nothing (starting, moving to NIC,
//!   finishing) run before the block's first unit, or when at least 3,000
//!   RU remain.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{B32, ZERO32};

use super::cap;
use super::lists::{self, NIC, REP, WAVE_REP};
use crate::error::ExecError;
use crate::prices::ScanPrices;
use crate::ptdh;
use crate::tdh::TdhInputs;
use crate::typed::{
    self, BindingScan, MergeWork, Meta, Principal, RaterAt, RaterBudget, Rating, RatingAt, RatingReduce, RatingScan,
};

/// A rater index below the matter's count with no RaterAt, and a rater on
/// the list with no RaterBudget: broken invariants.
const NO_RATER: &str = "a rater index below the count with no RaterAt";
const NO_BUDGET: &str = "a listed rater with no RaterBudget";

/// The work of one rater checked and of one rating reduced.
pub const RATER_CHECK_WORK: u64 = 3_000;
pub const RATING_REDUCED_WORK: u64 = 22_000;

/// A rater's cap, given the state the scan has reached.
pub type CapOf<'a> = dyn FnMut(&dyn StateView, &B32) -> Result<u128, ExecError> + 'a;

/// One block's share of the scan, within `budget` RU, for day `day`;
/// `cap_of` gives each rater's cap. Returns the RU it used. At the 9
/// November prices, under a rule set without the import's gate or waves:
/// rule version 1's and rule set L's (`step_priced`).
pub fn step(s: &mut dyn StateWrite, day: u32, budget: u64, cap_of: &mut CapOf<'_>) -> Result<u64, ExecError> {
    step_priced(s, day, budget, &ScanPrices::NOVEMBER_9, false, false, cap_of)
}

/// `step`, under a rule set with waves when `waves` (P61 1.15): after NIC
/// the scan runs state matter 3, a wave's REP.
pub fn step_with(
    s: &mut dyn StateWrite,
    day: u32,
    budget: u64,
    waves: bool,
    cap_of: &mut CapOf<'_>,
) -> Result<u64, ExecError> {
    step_priced(s, day, budget, &ScanPrices::NOVEMBER_9, false, waves, cap_of)
}

/// `step` at a rule set's scan prices (`prices::Prices::scan`): a rater
/// checked, each wallet its cap reads and a rating reduced; rule version
/// 6's are its own (P61 1.14, 5.4). `import_gate`: the rule set registers
/// importFileHash (`Rules::import_gate`), and a scan starts only while
/// RatingScan exists. `waves`: the rule set has waves (`Rules::waves`),
/// so no scan starts while the waves import runs and matter 3 follows NIC.
pub fn step_priced(
    s: &mut dyn StateWrite,
    day: u32,
    budget: u64,
    prices: &ScanPrices,
    import_gate: bool,
    waves: bool,
    cap_of: &mut CapOf<'_>,
) -> Result<u64, ExecError> {
    step_rows(s, day, budget, prices, import_gate, waves, None, cap_of)
}

pub use crate::merges::queue::Hook as MergeHook;

/// What the pTDH row adds to a rating reduced (P65 sections 6 and 12): a
/// PtdhGrant read for a rating with a `viaGrant`, and for one a live pTDH
/// grant set, the grantor's PtdhHolder read and the compute of decoding and
/// writing the grant and the summary. A system step pays for its reads and
/// compute, never a record's commit, which stays outside the work budget
/// in 3.2's commit rule (P61 5.4; P65 12, "Writes in system work"): so a
/// reduced rating under a live grant costs 40,500 + 2 x 3,700 + 2,100 =
/// 50,000 at the pTDH row's prices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyPrices {
    pub via_read: u64,
    pub proxied: u64,
}

impl ProxyPrices {
    /// From the prices lane's reduced rating by case
    /// (`chain_tx::work::ptdh::rating_reduced`): what it adds to rule
    /// version 6's is the PtdhGrant read and decoded that every `viaGrant`
    /// pays, and the holder's read with both records decoded and written,
    /// which only a live grant pays.
    pub fn of(rules: &chain_tx::rules::Rules) -> ProxyPrices {
        use chain_tx::work::ptdh::rating_reduced;
        let p = rules.prices();
        let via = rating_reduced(p, true, false).price(p) - p.v6_rating_reduced();
        let live = rating_reduced(p, true, true).price(p) - p.v6_rating_reduced();
        ProxyPrices { via_read: via, proxied: live - via }
    }
}

/// The pTDH row's part of the price of reducing the rating at `next - 1`
/// of `red`'s list, read before the unit runs.
fn proxy_cost<V: StateView + ?Sized>(view: &V, red: &RatingReduce, proxy: &ProxyPrices) -> Result<u64, ExecError> {
    let i = red.next.checked_sub(1).ok_or(ExecError::Invariant("a reduction with nothing left"))?;
    let at = typed::get::<RatingAt, _>(view, &keys::rating_at(&red.rater, red.matter, i))?;
    let k = keys::rating(&red.rater, red.matter, at.target_kind, &at.target, &at.category);
    let via = typed::get::<Rating, _>(view, &k)?.via_grant;
    if via == ZERO32 {
        return Ok(0);
    }
    Ok(match ptdh::own::live_grant(view, &red.rater, &via)?.is_some() {
        true => proxy.via_read + proxy.proxied,
        false => proxy.via_read,
    })
}

/// `step_priced`, and under the pTDH row (`proxy`, its prices) the `used`
/// rule: a reduced rating whose `viaGrant` names a live pTDH grant of its
/// rater lowers that grant's and the rater's summary's `used` of the
/// matter by the cut, matter 3 included (P65 section 6).
#[allow(clippy::too_many_arguments)]
pub fn step_rows(
    s: &mut dyn StateWrite,
    day: u32,
    budget: u64,
    prices: &ScanPrices,
    import_gate: bool,
    waves: bool,
    proxy: Option<ProxyPrices>,
    cap_of: &mut CapOf<'_>,
) -> Result<u64, ExecError> {
    step_merges(s, day, budget, prices, import_gate, waves, proxy, None, cap_of)
}

/// `step_rows`, and under a rule set that runs rule version 10's merges
/// (`merges`, the hook's read prices) the hook in place of the singleton's
/// test: a rater a keyed merge names is passed over, and its merge gets a
/// place in the chain's queue when it has none (P61, "Merges the chain
/// finishes").
#[allow(clippy::too_many_arguments)]
pub fn step_merges(
    s: &mut dyn StateWrite,
    day: u32,
    budget: u64,
    prices: &ScanPrices,
    import_gate: bool,
    waves: bool,
    proxy: Option<ProxyPrices>,
    merges: Option<MergeHook>,
    cap_of: &mut CapOf<'_>,
) -> Result<u64, ExecError> {
    let sk = keys::rating_scan();
    let rk = keys::rating_reduce();
    let mut sc = typed::get::<RatingScan, _>(&*s, &sk)?;
    if sc.scan_matter == 0 {
        let bound = typed::get::<BindingScan, _>(&*s, &keys::binding_scan())?.finished_day;
        if day <= sc.finished_day || bound < day {
            return Ok(0);
        }
        // P61 1.14, 5.6: under the import's gate a scan starts only
        // while RatingScan exists. Until the import completes its last unit
        // is RatingScan's only writer, and it sets `finishedDay`, so the
        // first scan of the imported ratings waits for the next TDH day.
        if import_gate && !records::exists(&*s, &sk)? {
            return Ok(0);
        }
        // P61 1.15: nor while the waves import runs (its WavesImport read
        // only under a rule set with waves, when a scan would start).
        if waves && crate::waves::import_running(&*s)? {
            return Ok(0);
        }
        sc = RatingScan { scan_day: day, scan_matter: REP, scan_next: sc.raters1, ..sc };
        typed::put(s, &sk, &sc)?;
    }
    let mut used: u64 = 0;
    loop {
        let reducing = records::exists(&*s, &rk)?;
        let cost = if reducing {
            let extra = match &proxy {
                Some(pp) => proxy_cost(&*s, &typed::get::<RatingReduce, _>(&*s, &rk)?, pp)?,
                None => 0,
            };
            prices.rating_reduced() + extra
        } else {
            // The next rater's check, with the wallets its cap reads.
            let sc = typed::get::<RatingScan, _>(&*s, &sk)?;
            match sc.scan_next.checked_sub(1) {
                Some(i) => {
                    let rater =
                        typed::get_present::<RaterAt, _>(&*s, &keys::rater_at(sc.scan_matter, i), NO_RATER)?.rater;
                    let (hook, passed) = match &merges {
                        Some(h) => crate::merges::queue::hook_price(&*s, &rater, h.read, h.absent)?,
                        None => (0, merging(&*s, &rater)?),
                    };
                    let wallets = if passed { 0 } else { cap::wallets_read(&*s, &rater)? };
                    prices.rater_checked() + prices.cap_wallet() * wallets + hook
                }
                None => prices.rater_checked(),
            }
        };
        if used > 0 && used.saturating_add(cost) > budget {
            return Ok(used);
        }
        if reducing {
            let red = typed::get::<RatingReduce, _>(&*s, &rk)?;
            let i = red.next.checked_sub(1).ok_or(ExecError::Invariant("a reduction with nothing left"))?;
            let done = lists::reduce_one(s, &red.rater, red.matter, i, red.num, red.den)?;
            if proxy.is_some() {
                ptdh::own::scan_cut(s, &red.rater, red.matter, &done.via_grant, done.cut)?;
            }
            used += cost;
            if i == 0 {
                records::remove(s, &rk)?;
            } else {
                typed::put(s, &rk, &RatingReduce { next: i, ..red })?;
            }
            continue;
        }
        let mut sc = typed::get::<RatingScan, _>(&*s, &sk)?;
        if sc.scan_next == 0 {
            if sc.scan_matter == REP {
                sc.scan_matter = NIC;
                sc.scan_next = sc.raters2;
                typed::put(s, &sk, &sc)?;
                continue;
            }
            if sc.scan_matter == NIC && waves {
                sc.scan_matter = WAVE_REP;
                sc.scan_next = lists::raters(&*s, WAVE_REP)?;
                typed::put(s, &sk, &sc)?;
                continue;
            }
            sc = RatingScan { scan_day: 0, scan_matter: 0, scan_next: 0, finished_day: sc.scan_day, ..sc };
            typed::put(s, &sk, &sc)?;
            return Ok(used);
        }
        let i = sc.scan_next - 1;
        let matter = sc.scan_matter;
        let rater = typed::get_present::<RaterAt, _>(&*s, &keys::rater_at(matter, i), NO_RATER)?.rater;
        let rb = typed::get_present::<RaterBudget, _>(&*s, &keys::rater_budget(&rater, matter), NO_BUDGET)?;
        sc.scan_next = i;
        typed::put(s, &sk, &sc)?;
        used += cost;
        let passed = match &merges {
            Some(_) => crate::merges::queue::meet(s, &rater)?,
            None => merging(&*s, &rater)?,
        };
        if passed {
            continue;
        }
        let cap = cap_of(&*s, &rater)?;
        if u128::from(rb.spent) > cap {
            // cap < spent <= 2^64 - 1, so it fits num's 64 bits.
            let red = RatingReduce { rater, matter, next: rb.count, num: cap as u64, den: rb.spent };
            typed::put(s, &rk, &red)?;
        }
    }
}

/// The block's scan: on the day `Meta.tdhCycleCurrent` names, each rater
/// capped by its cap on that day (`cap::cap`, its TDH), at the 9 November
/// prices, under `rules`' import gate and waves (`step_priced`).
pub fn run(
    s: &mut dyn StateWrite,
    inputs: &dyn TdhInputs,
    rules: &chain_tx::rules::Rules,
    budget: u64,
) -> Result<u64, ExecError> {
    run_priced(s, inputs, rules, budget, &ScanPrices::NOVEMBER_9)
}

/// `run` at a rule set's scan prices (`prices::Prices::scan`), as system
/// work runs it.
pub fn run_priced(
    s: &mut dyn StateWrite,
    inputs: &dyn TdhInputs,
    rules: &chain_tx::rules::Rules,
    budget: u64,
    prices: &ScanPrices,
) -> Result<u64, ExecError> {
    let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    let (gate, waves) = (rules.import_gate(), rules.waves());
    let proxy = rules.ptdh().then(|| ProxyPrices::of(rules));
    let merges = MergeHook::of(rules);
    step_merges(s, day, budget, prices, gate, waves, proxy, merges, &mut |v, rater| cap::cap(v, inputs, rater))
}

/// Whether p is MERGING or a merge under way names it (CHAIN-SPEC 5.7):
/// the scan passes over it, and RATING_SET by it fails 0x2705.
pub fn merging<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<bool, ExecError> {
    if typed::get::<Principal, _>(view, &keys::principal(p))?.status == Principal::MERGING {
        return Ok(true);
    }
    merge_names(view, p)
}

/// Whether the merge under way names p, as the one merged or the one it
/// merges into. Alone it answers `merging` too: a merge's first step
/// writes its `from` MERGING together with the MergeWork naming it, and
/// its last writes MERGED and deletes the MergeWork together, so a MERGING
/// p is always the MergeWork's `from`. PTDH_RATE's check 3 reads only this
/// (P65 section 12: RatingReduce, then MergeWork).
pub fn merge_names<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<bool, ExecError> {
    let mk = keys::merge_work();
    if !records::exists(view, &mk)? {
        return Ok(false);
    }
    let mw = typed::get::<MergeWork, _>(view, &mk)?;
    Ok(mw.from == *p || mw.into == *p)
}

/// Whether a reduction of this rater and matter is under way: RATING_SET
/// for it fails 0x2705 meanwhile.
pub fn reducing<V: StateView + ?Sized>(view: &V, rater: &B32, matter: u8) -> Result<bool, ExecError> {
    let rk = keys::rating_reduce();
    if !records::exists(view, &rk)? {
        return Ok(false);
    }
    let r = typed::get::<RatingReduce, _>(view, &rk)?;
    Ok(r.rater == *rater && r.matter == matter)
}

#[cfg(test)]
mod tests {
    use super::super::lists::{set, RatingKey};
    use super::*;
    use chain_state::State;
    use std::collections::BTreeMap;

    fn rate(s: &mut State, rater: u8, target: u8, matter: u8, value: i64) {
        let category = if matter == REP { [0xca; 32] } else { [0; 32] };
        let k = RatingKey { rater: [rater; 32], matter, target_kind: 1, target: [target; 32], category };
        set(s, &k, value, 1, &[0; 32]).unwrap();
    }

    fn scan_of(s: &State) -> RatingScan {
        typed::get::<RatingScan, _>(s, &keys::rating_scan()).unwrap()
    }

    /// The binding step has finished `day`.
    fn bound(s: &mut State, day: u32) {
        typed::put(s, &keys::binding_scan(), &BindingScan { finished_day: day, ..BindingScan::default() }).unwrap();
    }

    fn caps(c: &[(u8, u128)]) -> impl FnMut(&dyn StateView, &B32) -> Result<u128, ExecError> {
        let m: BTreeMap<B32, u128> = c.iter().map(|(r, v)| ([*r; 32], *v)).collect();
        move |_, r| Ok(m.get(r).copied().unwrap_or(0))
    }

    #[test]
    fn no_scan_before_a_new_day() {
        let mut s = State::new();
        rate(&mut s, 1, 9, REP, 10);
        assert_eq!(step(&mut s, 0, 30_000, &mut caps(&[])), Ok(0), "no day applied");
        // CHAIN-SPEC 5.6: not before the binding step has finished the day.
        bound(&mut s, 4);
        let before = s.copy_full();
        assert_eq!(step(&mut s, 5, 30_000, &mut caps(&[])), Ok(0));
        assert_eq!(s, before, "the binding step is on day 5 still");
        bound(&mut s, 5);
        let sc = RatingScan { finished_day: 5, ..scan_of(&s) };
        typed::put(&mut s, &keys::rating_scan(), &sc).unwrap();
        let before = s.copy_full();
        assert_eq!(step(&mut s, 5, 30_000, &mut caps(&[])), Ok(0));
        assert_eq!(s, before, "the finished day writes nothing");
    }

    /// A wave's REP by `rater` (state matter 3, P61 1.15).
    fn rate_wave(s: &mut State, rater: u8, wave: u8, value: i64) {
        let k =
            RatingKey { rater: [rater; 32], matter: WAVE_REP, target_kind: 2, target: [wave; 32], category: [0; 32] };
        set(s, &k, value, 1, &[0; 32]).unwrap();
    }

    #[test]
    fn with_waves_the_scan_runs_wave_rep_after_nic() {
        // P61 1.15: under a rule set with waves the scan moves from NIC to
        // state matter 3, from RaterCount[3], and reduces it as REP; without
        // waves it finishes after NIC and leaves wave REP alone.
        let mut base = State::new();
        rate(&mut base, 1, 9, REP, 40);
        rate_wave(&mut base, 1, 7, 100);
        rate_wave(&mut base, 2, 7, -30);
        bound(&mut base, 7);
        let k1 = RatingKey { rater: [1; 32], matter: WAVE_REP, target_kind: 2, target: [7; 32], category: [0; 32] };
        let wave_value = |s: &State| typed::get::<crate::typed::Rating, _>(s, &k1.rating()).unwrap().value;
        let mut s = base.copy_full();
        let used = step_with(&mut s, 7, 10_000_000, false, &mut caps(&[(1, 50), (2, 50)])).unwrap();
        assert_eq!(used, RATER_CHECK_WORK, "REP's one rater; NIC's none; no matter 3");
        assert_eq!((scan_of(&s).scan_matter, scan_of(&s).finished_day, wave_value(&s)), (0, 7, 100));
        let mut s = base.copy_full();
        let used = step_with(&mut s, 7, 10_000_000, true, &mut caps(&[(1, 50), (2, 50)])).unwrap();
        // REP's rater 1 (40 within 50), then matter 3: rater 2 (30 within
        // 50), rater 1 (100 over 50: halved, one rating reduced).
        assert_eq!(used, 3 * RATER_CHECK_WORK + RATING_REDUCED_WORK);
        assert_eq!(wave_value(&s), 50);
        let rb = typed::get::<RaterBudget, _>(&s, &keys::rater_budget(&[1; 32], WAVE_REP)).unwrap();
        assert_eq!(rb.spent, 50);
        let t = typed::get::<crate::typed::RatingTotal, _>(&s, &keys::rating_total(2, &[7; 32], WAVE_REP, &lists::ALL))
            .unwrap();
        assert_eq!(t.sum, 50 - 30, "ALL's total follows the cut");
        assert_eq!((scan_of(&s).scan_matter, scan_of(&s).finished_day), (0, 7));
        assert!(!records::exists(&s, &keys::rating_reduce()).unwrap());
    }

    #[test]
    fn no_scan_starts_while_the_waves_import_runs() {
        let mut s = State::new();
        rate(&mut s, 1, 9, REP, 40);
        bound(&mut s, 7);
        let wi = crate::typed::WavesImport { file_hash: [1; 32], count: 2, next: 1, start_ms: 0, done_height: 0 };
        typed::put(&mut s, &keys::waves_import(), &wi).unwrap();
        let before = s.copy_full();
        assert_eq!(step_with(&mut s, 7, 30_000, true, &mut caps(&[])), Ok(0));
        assert_eq!(s, before, "nothing written");
        // Without waves the cursor is not read.
        assert!(step_with(&mut s, 7, 30_000, false, &mut caps(&[(1, 50)])).unwrap() > 0);
        let mut s = before.copy_full();
        typed::put(&mut s, &keys::waves_import(), &crate::typed::WavesImport { next: 2, ..wi }).unwrap();
        assert!(step_with(&mut s, 7, 30_000, true, &mut caps(&[(1, 50)])).unwrap() > 0, "completed");
    }

    #[test]
    fn under_the_import_gate_a_scan_starts_only_while_rating_scan_exists() {
        // P61 1.14, 5.6: under a rule set that registers importFileHash
        // a scan starts only while RatingScan exists; without the gate, as
        // in rule set L, the same state starts one.
        use chain_tx::rules::Rules;
        let mut s = State::new();
        bound(&mut s, 5);
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 5 }).unwrap();
        let prices = ScanPrices::NOVEMBER_9;
        let before = s.copy_full();
        assert_eq!(step_priced(&mut s, 5, 30_000, &prices, true, false, &mut caps(&[])), Ok(0));
        assert_eq!(s, before, "no RatingScan: no scan starts");
        let held = crate::tdh::HeldLists::new();
        let (row6, l) = (Rules::row6_preview([0; 32]), Rules::with_later_ops([0; 32]));
        assert!(row6.import_gate() && !l.import_gate());
        assert_eq!(run(&mut s, &held, &row6, 30_000), Ok(0));
        assert_eq!(s, before, "run holds the gate under rule version 6");
        let mut x = s.copy_full();
        run(&mut x, &held, &l, 30_000).unwrap();
        assert_eq!(scan_of(&x).finished_day, 5, "rule set L's scan of no raters starts and ends");
        let mut x = s.copy_full();
        step_priced(&mut x, 5, 30_000, &prices, false, false, &mut caps(&[])).unwrap();
        assert_eq!(scan_of(&x).finished_day, 5);
        // Once RatingScan exists (here a rating writes it) the gated scan
        // starts: it checks the rater, reduces nothing and ends.
        rate(&mut s, 1, 9, REP, 10);
        let used = step_priced(&mut s, 5, 30_000, &prices, true, false, &mut caps(&[(1, 100)])).unwrap();
        assert_eq!(used, prices.rater_checked());
        assert_eq!((scan_of(&s).scan_matter, scan_of(&s).finished_day), (0, 5));
    }

    #[test]
    fn a_listed_rater_with_no_record_stops_the_scan() {
        // A rater index below the matter's count has its RaterAt, and that
        // rater its RaterBudget: an absence is a broken invariant, never
        // a rater of zero.
        let mut s = State::new();
        rate(&mut s, 1, 9, REP, 10);
        bound(&mut s, 7);
        let mut gone = s.copy_full();
        records::remove(&mut gone, &keys::rater_at(REP, 0)).unwrap();
        assert!(matches!(step(&mut gone, 7, 30_000, &mut caps(&[])), Err(ExecError::Invariant(_))), "no RaterAt");
        let mut gone = s.copy_full();
        records::remove(&mut gone, &keys::rater_budget(&[1; 32], REP)).unwrap();
        assert!(matches!(step(&mut gone, 7, 30_000, &mut caps(&[])), Err(ExecError::Invariant(_))), "no RaterBudget");
    }

    #[test]
    fn a_rater_leaving_mid_nic_scan_keeps_the_cursor_on_the_list() {
        // 5.6: while a matter is scanned, its cursor never points past the
        // list's end. The NIC scan is under way at scan_next 3, its whole
        // list unchecked; the first rater's only NIC rating goes, the last
        // rater moves to index 0, and the cursor comes down to 2: each
        // rater left is checked once, and the scan finishes.
        let mut s = State::new();
        for r in 1..=3 {
            rate(&mut s, r, 9, NIC, 5);
        }
        bound(&mut s, 7);
        let sc = RatingScan { scan_day: 7, scan_matter: NIC, scan_next: 3, ..scan_of(&s) };
        typed::put(&mut s, &keys::rating_scan(), &sc).unwrap();
        let k = RatingKey { rater: [1; 32], matter: NIC, target_kind: 1, target: [9; 32], category: [0; 32] };
        set(&mut s, &k, 0, 2, &[0; 32]).unwrap();
        let sc = scan_of(&s);
        assert_eq!((sc.raters2, sc.scan_next), (2, 2), "clamped to the list");
        let used = step(&mut s, 7, 30_000, &mut caps(&[(2, 100), (3, 100)])).unwrap();
        assert_eq!(used, 2 * RATER_CHECK_WORK, "the two left, once each");
        assert_eq!((scan_of(&s).scan_matter, scan_of(&s).finished_day), (0, 7));
    }

    #[test]
    fn the_scan_reads_the_cap_on_metas_day_mid_scan() {
        // 5.6: a rater's cap is read on the day execution reads then,
        // Meta's: a day applied while the scan of day 7 is under way caps
        // the raters it has not reached yet by the new day's TDH.
        use crate::tdh::{HeldLists, Lists, TdhLeaf};
        let (p, w) = ([0xa1; 32], [0xa1; 20]);
        let mut s = State::new();
        typed::put(&mut s, &keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        crate::bindings::bind(&mut s, &p, &w, 1, [0xc1; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        let k = RatingKey { rater: p, matter: REP, target_kind: 1, target: [9; 32], category: [0xca; 32] };
        set(&mut s, &k, 500, 1, &[0; 32]).unwrap();
        let mut held = HeldLists::new();
        for (day, tdh) in [(7, 1_000), (8, 100)] {
            let leaf = TdhLeaf { wallet: w, cid: [0xc1; 32], identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 };
            let lists = Lists { leaves: vec![leaf], changes: vec![], pairs: vec![], actors: vec![] };
            let d = held.insert_lists(day, lists).unwrap();
            typed::put(&mut s, &keys::tdh_day(day), &d.tdh_day()).unwrap();
        }
        bound(&mut s, 7);
        let sc = RatingScan { scan_day: 7, scan_matter: REP, scan_next: 1, ..scan_of(&s) };
        typed::put(&mut s, &keys::rating_scan(), &sc).unwrap();
        // Day 8 is applied before the scan reaches p.
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 8 }).unwrap();
        run(&mut s, &held, &chain_tx::rules::Rules::with_later_ops([0; 32]), 1_000_000).unwrap();
        assert_eq!(typed::get::<crate::typed::Rating, _>(&s, &k.rating()).unwrap().value, 100, "day 8's cap");
        assert_eq!(typed::get::<RaterBudget, _>(&s, &keys::rater_budget(&p, REP)).unwrap().spent, 100);
    }

    #[test]
    fn under_rule_version_6_the_scan_caps_at_tdh_alone() {
        // 5.6: a rater's cap is cap(p) under rule version 6 too.
        use crate::tdh::{HeldLists, Lists, TdhLeaf};
        use chain_tx::rules::Rules;
        let (p, w) = ([0xa1; 32], [0xa1; 20]);
        let mut s = State::new();
        typed::put(&mut s, &keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        crate::bindings::bind(&mut s, &p, &w, 1, [0xc1; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        let k = RatingKey { rater: p, matter: REP, target_kind: 1, target: [9; 32], category: [0xca; 32] };
        set(&mut s, &k, 500, 1, &[0; 32]).unwrap();
        let mut held = HeldLists::new();
        let leaf = TdhLeaf { wallet: w, cid: [0xc1; 32], identity_tdh: 100, wallet_tdh: 100, wallet_count: 1 };
        let d = held.insert_lists(8, Lists { leaves: vec![leaf], ..Lists::default() }).unwrap();
        typed::put(&mut s, &keys::tdh_day(8), &d.tdh_day()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 8 }).unwrap();
        bound(&mut s, 8);
        let value = |s: &State| typed::get::<crate::typed::Rating, _>(s, &k.rating()).unwrap().value;
        for rules in [Rules::row6_preview([0; 32]), Rules::with_later_ops([0; 32])] {
            let mut x = s.fork();
            // The scan starts, checks p, reduces, and finishes over blocks.
            for _ in 0..8 {
                run(&mut x, &held, &rules, 1_000_000).unwrap();
            }
            assert_eq!(value(&x), 100, "rule version {}: 500 x 100 / 500", rules.version);
            assert_eq!(scan_of(&x).finished_day, 8);
        }
    }

    #[test]
    fn after_a_scan_no_rater_spends_past_its_cap() {
        // 5.6: a reduction scales each of the rater's ratings by cap /
        // spent, rounding toward zero, so once the scan has passed, every
        // rater's spent is at most its cap. Over many lists of ratings and
        // caps, not only the vectors' few.
        let mut seed: u64 = 0x6529;
        let mut next = |m: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % m
        };
        for _ in 0..60 {
            let mut s = State::new();
            let raters = 1 + next(5) as u8;
            let mut cap_of = Vec::new();
            for r in 1..=raters {
                for t in 0..1 + next(4) as u8 {
                    let matter = if next(2) == 0 { REP } else { NIC };
                    let value = next(2_000) as i64 - 1_000;
                    if value != 0 {
                        rate(&mut s, r, 10 + t, matter, value);
                    }
                }
                cap_of.push((r, u128::from(next(1_500))));
            }
            bound(&mut s, 7);
            for _ in 0..1_000 {
                if scan_of(&s).finished_day == 7 {
                    break;
                }
                step(&mut s, 7, 50_000, &mut caps(&cap_of)).unwrap();
            }
            assert_eq!(scan_of(&s).finished_day, 7, "the scan finishes");
            for (r, cap) in &cap_of {
                for matter in [REP, NIC] {
                    let spent = typed::get::<RaterBudget, _>(&s, &keys::rater_budget(&[*r; 32], matter)).unwrap().spent;
                    assert!(u128::from(spent) <= *cap, "rater {r}, matter {matter}: spent {spent} over cap {cap}");
                }
            }
        }
    }

    #[test]
    fn an_empty_scan_starts_moves_and_finishes_in_one_block() {
        let mut s = State::new();
        bound(&mut s, 7);
        assert_eq!(step(&mut s, 7, 0, &mut caps(&[])), Ok(0));
        let sc = scan_of(&s);
        assert_eq!((sc.scan_matter, sc.scan_day, sc.finished_day), (0, 0, 7));
    }

    #[test]
    fn the_first_unit_always_runs_and_the_next_needs_room() {
        let mut s = State::new();
        bound(&mut s, 7);
        for r in 1..=3 {
            rate(&mut s, r, 9, REP, 10);
        }
        let all = [(1, 100), (2, 100), (3, 100)];
        // A budget of 1: the first check runs alone.
        assert_eq!(step(&mut s, 7, 1, &mut caps(&all)), Ok(3_000));
        assert_eq!(scan_of(&s).scan_next, 2);
        // Room for exactly two more.
        assert_eq!(step(&mut s, 7, 6_000, &mut caps(&all)), Ok(6_000));
        assert_eq!(scan_of(&s).scan_next, 0);
        // The zero-cost steps run before the block's first unit: NIC's list
        // is empty, so the scan finishes.
        assert_eq!(step(&mut s, 7, 0, &mut caps(&all)), Ok(0));
        assert_eq!(scan_of(&s).finished_day, 7);
    }

    #[test]
    fn zero_cost_steps_need_3000_left_after_a_unit() {
        let mut s = State::new();
        rate(&mut s, 1, 9, REP, 10);
        let c = [(1, 100)];
        bound(&mut s, 7);
        // One check (3,000) leaves 2,999 of 5,999: the move to NIC waits.
        assert_eq!(step(&mut s, 7, 5_999, &mut caps(&c)), Ok(3_000));
        assert_eq!((scan_of(&s).scan_matter, scan_of(&s).scan_next), (REP, 0));
        // With 3,000 left it moves on and finishes in the same block.
        let mut t = State::new();
        bound(&mut t, 7);
        rate(&mut t, 1, 9, REP, 10);
        assert_eq!(step(&mut t, 7, 6_000, &mut caps(&c)), Ok(3_000));
        assert_eq!(scan_of(&t).finished_day, 7);
    }

    #[test]
    fn an_over_cap_rater_is_reduced_and_one_at_cap_zero_loses_every_rating() {
        let mut s = State::new();
        rate(&mut s, 1, 8, REP, 500);
        rate(&mut s, 1, 9, REP, -300);
        rate(&mut s, 2, 9, REP, 50);
        bound(&mut s, 7);
        let c = [(1, 400), (2, 0)];
        let mut used = 0;
        while scan_of(&s).finished_day != 7 {
            used += step(&mut s, 7, 30_000, &mut caps(&c)).unwrap();
        }
        // Rater 2 checked first (index 1): reduced to nothing, then rater 1.
        assert_eq!(used, 3_000 + 22_000 + 3_000 + 2 * 22_000);
        assert!(!records::exists(&s, &keys::rater_budget(&[2; 32], REP)).unwrap());
        let rb = typed::get::<RaterBudget, _>(&s, &keys::rater_budget(&[1; 32], REP)).unwrap();
        // 500 x 400/800 = 250 and -300 x 400/800 = -150.
        assert_eq!(rb, RaterBudget { spent: 400, count: 2, rater_index: 0 });
        assert!(!records::exists(&s, &keys::rating_reduce()).unwrap());
    }

    #[test]
    fn a_reduction_blocks_its_raters_rating_of_that_matter_only() {
        let mut s = State::new();
        assert_eq!(reducing(&s, &[1; 32], REP), Ok(false));
        let red = RatingReduce { rater: [1; 32], matter: REP, next: 1, num: 1, den: 2 };
        typed::put(&mut s, &keys::rating_reduce(), &red).unwrap();
        assert_eq!(reducing(&s, &[1; 32], REP), Ok(true));
        assert_eq!(reducing(&s, &[1; 32], NIC), Ok(false));
        assert_eq!(reducing(&s, &[2; 32], REP), Ok(false));
    }

    /// Rater r as a principal with `wallets` bound wallets and `status`.
    fn as_principal(s: &mut State, r: u8, wallets: u8, status: u8) {
        let pr = Principal { kind: 1, status, wallets, ..Principal::default() };
        typed::put(s, &keys::principal(&[r; 32]), &pr).unwrap();
    }

    #[test]
    fn a_check_costs_1000_more_per_wallet_its_cap_reads() {
        let mut s = State::new();
        bound(&mut s, 7);
        rate(&mut s, 1, 9, REP, 10);
        rate(&mut s, 2, 9, REP, 10);
        as_principal(&mut s, 1, 3, Principal::ACTIVE);
        as_principal(&mut s, 2, 1, Principal::ACTIVE);
        let c = [(1, 100), (2, 100)];
        // Rater 2 first (index 1): 3,000 + 1,000. Then rater 1's 3,000 +
        // 3,000 would bring the block to 10,000, past 9,999: it waits.
        assert_eq!(step(&mut s, 7, 9_999, &mut caps(&c)), Ok(4_000), "rater 1's 6,000 waits");
        assert_eq!(scan_of(&s).scan_next, 1);
        assert_eq!(step(&mut s, 7, 6_000, &mut caps(&c)), Ok(6_000));
        assert_eq!(scan_of(&s).scan_next, 0);
    }

    #[test]
    fn a_merging_rater_is_passed_over_with_no_cap_read() {
        for named in [false, true] {
            let mut s = State::new();
            bound(&mut s, 7);
            rate(&mut s, 1, 9, REP, 500);
            as_principal(&mut s, 1, 4, if named { Principal::ACTIVE } else { Principal::MERGING });
            if named {
                let mw = MergeWork { from: [5; 32], into: [1; 32], day: 7, stage: 4, matter: 1, next: 0 };
                typed::put(&mut s, &keys::merge_work(), &mw).unwrap();
            }
            assert_eq!(merging(&s, &[1; 32]), Ok(true));
            assert_eq!(merging(&s, &[2; 32]), Ok(false));
            // Over its cap of 0, yet no reduction: 3,000 for the check, none
            // for wallets, and the scan finishes.
            let mut never = |_: &dyn StateView, _: &B32| -> Result<u128, ExecError> { panic!("no cap read") };
            assert_eq!(step(&mut s, 7, 30_000, &mut never), Ok(3_000), "named {named}");
            assert!(!records::exists(&s, &keys::rating_reduce()).unwrap());
            assert_eq!(scan_of(&s).finished_day, 7);
        }
    }

    /// Rule version 10's hook: q (MERGING) and p (MergeWork[p]) are passed
    /// over with no cap read, their merge gets one place, at the first of
    /// them the scan meets; a rater no merge names pays the absent read.
    #[test]
    fn under_the_merges_the_hook_passes_over_both_sides_and_queues_the_merge_once() {
        let mut s = State::new();
        bound(&mut s, 7);
        for r in [1, 2, 3] {
            rate(&mut s, r, 9, REP, 500);
        }
        as_principal(&mut s, 1, 2, Principal::ACTIVE);
        let qq = Principal { kind: 1, status: Principal::MERGING, merged_into: [1; 32], ..Principal::default() };
        typed::put(&mut s, &keys::principal(&[2; 32]), &qq).unwrap();
        as_principal(&mut s, 3, 1, Principal::ACTIVE);
        let mw = typed::MergeWorkKeyed { from: [2; 32], into: [1; 32], stage: 4, matter: 1, ..Default::default() };
        typed::put(&mut s, &keys::merge_work_of(&[1; 32]), &mw).unwrap();
        let hook = Some(MergeHook { read: 3_700, absent: 2_400 });
        let mut cap = |_: &dyn StateView, r: &B32| -> Result<u128, ExecError> {
            assert_eq!(*r, [3; 32], "only the rater no merge names has its cap read");
            Ok(1_000)
        };
        let used =
            step_merges(&mut s, 7, 1_000_000, &ScanPrices::NOVEMBER_9, false, false, None, hook, &mut cap).unwrap();
        // Rater 3: 3,000 + a wallet's 1,000 + MergeWork[3] absent, 2,400.
        // Rater 2, q: 3,000 + MergeWork[p] found, 3,700, and the place's
        // MergeDueQueue read, absent, 2,400. Rater 1, p: 3,000 + 3,700.
        assert_eq!(used, 6_400 + 9_100 + 6_700);
        let q = typed::get::<typed::MergeDueQueue, _>(&s, &keys::merge_due_queue()).unwrap();
        assert_eq!((q.head, q.tail), (0, 1));
        assert_eq!(typed::get::<typed::MergeDueAt, _>(&s, &keys::merge_due_at(0)).unwrap().into, [1; 32]);
        let mw = typed::get::<typed::MergeWorkKeyed, _>(&s, &keys::merge_work_of(&[1; 32])).unwrap();
        assert_eq!(mw.due_place, 1);
        assert!(!records::exists(&s, &keys::rating_reduce()).unwrap(), "p and q over their caps, yet passed over");
        assert_eq!(scan_of(&s).finished_day, 7);
        // Without the hook (rule set L's test) the keyed record names no one:
        // q passes as MERGING, p is checked.
        assert_eq!(merging(&s, &[1; 32]), Ok(false));
        assert_eq!(merging(&s, &[2; 32]), Ok(true));
    }
}
