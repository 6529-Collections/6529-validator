//! CHAIN-SPEC section 7's logs (`vectors.json` "7"):
//! blocks from each log's `initialRecords`, each block's app state root
//! and record count compared with the log's after it.
//!
//! A block, as the reference's `vectors_settle.Chain` runs one: slot
//! processing's committee weights for each slot after the parent's up to
//! the block's (`awards::slot_weight`), the settle (`settle::step`, the
//! first of `system::run`'s steps), the block's stand-in transactions,
//! then its end (`awards::block_end`). The
//! stand-in fee is the log's: its payer's balance pays `base + tip`, the
//! base joins FEE_POOL and `unassigned` (`fees::pool_add`) and the tip goes
//! to the proposer key's bucket (`awards::credit_fees`). The payer is the
//! log's own, `keccak256("P61 settle " + label)`; the log names it nowhere
//! else. A block the log marks invalid runs on a copy, and the state stays
//! the parent's.
//!
//! A log without `entries` has a schedule of one entry: rule version 1
//! with `slotMs` and `slotsPerEpoch` the log's `rules`, from slot 0 at the
//! time slot 1's `timeMs` less a slot. walkLog and ruleChangeLog give
//! their own entries.
//!
//! 3.6's currencySwitchLog (`vectors.json` "3") runs on
//! the same chain, as the reference's `settle.run_block` runs a block,
//! through the production steps each part of it is: at each slot the
//! block passes, slot processing's switch step (`slot::switch_at`) before
//! the slot's stated weight; then system work's first steps
//! (`system::deletion_then_settle`), the deletion while it runs and else
//! the settle; and every money path of a block in the currency of the rule
//! set in force at its slot. Section 8's slot processing is the logs'
//! stand-in, slot weights as stated.
//!
//! **The one exception: 4.4's queue.** It is the one place where a replay
//! here does not run all of production, and production is right. 5.1 runs
//! the queue in every block's system work (`system::run_with_budget`), and
//! 4.4 moves its head past each bucket that has ended while `pending` > 0.
//! The supplied log runs `items::run_queue` only at slot 12. The replay
//! runs the queue only where the log does. Run through all of
//! (`items::run_queue`) only where the log does. Run through all of
//! `system::run_with_budget`, every block agrees with the log but in
//! these, and only in the Queue records:
//! - slots 4 and 8: Queue's `headBucket` moves past the ended, empty
//!   buckets N0 (20,769) and N0 + 1, to N0 + 2 (20,771), where U1's
//!   PENDING_EXPIRE, due at N0 + 2 06:00, sits; the log keeps 20,769, and
//!   with that one field put back the slot-11 root is the log's;
//! - slot 12: the switch step's CurrencySwitch takes `queueFrom` from that
//!   head, 20,771, not the log's 20,769, so phase 5 has no units for the
//!   empty buckets 20,769 and 20,770: slot 16's deletion is 374 units and
//!   199,000 RU, not 376 and 200,000. U1's item runs at slot 12 on both
//!   sides, its bucket ending at slot 12's start, and returns nothing;
//! - slot 16: the head moves past the empty bucket N0 + 3 to N0 + 4
//!   (20,773), so Queue is the one record after the deletion that is not
//!   the log's `recordsAfterDeletion` (headBucket 20,772 there);
//! - slot 20: bucket N0 + 4 ends and the queue runs U2's PENDING_EXPIRE,
//!   whose Pending phase 5 deleted: it returns nothing and deletes
//!   QueueItem[20773, 0], QueueBucket[20773] and Queue, three records
//!   the log keeps to its end.
//!
//! The log's states from slot 4 on hold a queue no real chain holds.
//! The builder runs the queue in every block, as
//! 5.1 says; this replay then runs all of `system::run_with_budget`.
//! Everything else the log gives, the switch step's work, shares and
//! burns, the deletion's other blocks, the settles, the credits and the
//! balances, a full run agrees with.

mod common;
#[path = "common/switch.rs"]
mod switch_check;

use std::cell::RefCell;
use std::collections::BTreeMap;

use chain_econ::awards::VoteWindow;
use chain_exec::awards::{self, Clock, End, Vote};
use chain_exec::consensus::{Cx8, NoBls, NoRosters};
use chain_exec::settle::{self, At, EveryHolder, Names};
use chain_exec::{fees, money, switch, Block, ExecError, Params};
use chain_state::keys::HolderKind;
use chain_state::state::Diff;
use chain_state::state::StateWrite;
use chain_state::store::FileStore;
use chain_state::{Overlay, State};
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32};
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use serde_json::Value as Json;

/// The spec's vectors, every integer past 15 digits read as a string
/// (`common::exact`), so none passes through an f64.
fn section_7() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

/// An integer of the vectors: a number up to u64, or a decimal string. A
/// number above u64 reads as an f64 (serde_json without
/// arbitrary_precision), which may have rounded it, so it is refused here:
/// `exact` reads one.
fn int(v: &Json) -> u128 {
    match v {
        Json::Number(n) => u128::from(n.as_u64().unwrap_or_else(|| panic!("not an integer up to u64: {n}"))),
        Json::String(s) => s.parse().unwrap(),
        other => panic!("not an integer: {other}"),
    }
}

/// `x`, the reference's own value for the vectors' integer `v`, which may
/// be a number above u64: checked exactly where `v`'s text is an integer,
/// as serde_json's arbitrary_precision reads it in a workspace build
/// (crates/tdh-b), else as far as an f64 carries it.
fn exact(v: &Json, x: u128) -> u128 {
    if let Some(t) = v.as_str() {
        assert_eq!(t.parse::<u128>(), Ok(x), "{v} for {x}");
        return x;
    }
    match v.as_u64() {
        Some(n) => assert_eq!(u128::from(n), x),
        None if v.to_string().bytes().all(|c| c.is_ascii_digit()) => assert_eq!(v.to_string(), x.to_string()),
        None => assert_eq!(v.as_f64(), Some(x as f64), "{v} for {x}"),
    }
    x
}

/// Whether the vectors' integer `v` is `x`: exactly where its text is an
/// integer, else as far as an f64 carries it.
fn num_is(v: &Json, x: u128) -> bool {
    if let Some(t) = v.as_str() {
        return t.parse() == Ok(x);
    }
    match v.as_u64() {
        Some(n) => u128::from(n) == x,
        None => {
            let text = v.to_string();
            if text.bytes().all(|c| c.is_ascii_digit()) {
                text == x.to_string()
            } else {
                v.as_f64() == Some(x as f64)
            }
        }
    }
}

/// A settle's start against the log's `start`: its day, D, FORFEIT_POOL,
/// Q, T_p (the day's slots), T_v, its keys and its work.
fn start_is(got: Option<&settle::Started>, want: Option<&Json>) -> Result<(), String> {
    let (g, w) = match (got, want) {
        (None, None) => return Ok(()),
        (Some(g), Some(w)) => (g, w),
        _ => return Err(format!("{got:?}, the log's {want:?}")),
    };
    if let Some(m) = w.get("lastDay") {
        if !num_is(m, u128::from(g.last_day)) {
            return Err(format!("lastDay {}, the log's {m}", g.last_day));
        }
    } else if g.last_day != g.day {
        return Err(format!("a walk to {}, the log's of one day", g.last_day));
    }
    let fields = [
        ("day", u128::from(g.day)),
        ("issuance", g.issuance),
        ("forfeitPool", g.forfeit_pool),
        ("returned", g.returned),
        ("slots", g.slots),
        ("voteTotal", g.vote_total),
        ("keys", u128::from(g.keys)),
        ("work", u128::from(g.work)),
    ];
    for (name, x) in fields {
        if !num_is(&w[name], x) {
            return Err(format!("{name} {x}, the log's {}", w[name]));
        }
    }
    Ok(())
}

/// A payout's credits (`settle::Credit`) against the unit's `credits`:
/// where each went, its amount and its fee, 0 when the log gives none.
fn credits_are(got: &[settle::Credit], want: &Json) -> Result<(), String> {
    use settle::CreditTo;
    let empty = vec![];
    let want = want.as_array().unwrap_or(&empty);
    if got.len() != want.len() {
        return Err(format!("{} credits, the log's {}", got.len(), want.len()));
    }
    for (c, w) in got.iter().zip(want) {
        let (to, id) = match c.to {
            CreditTo::Account(x) => ("account", hex(&x)),
            CreditTo::Address(a) => ("address", hex(&a)),
            CreditTo::Principal(x) => ("principal", hex(&x)),
            CreditTo::Pending(x) => ("pending", hex(&x)),
            CreditTo::Claimable(x) => ("claimable", hex(&x)),
        };
        let fee = w.get("fee").map_or(0, int);
        if (to, id.as_str()) != (json_str(&w["to"]), json_str(&w["id"]))
            || !num_is(&w["amount"], c.amount)
            || fee != c.fee
        {
            return Err(format!("credit {c:?}, the log's {w}"));
        }
    }
    Ok(())
}

/// A walk unit (`settle::Ran`) against the log's (draft A's `chunks`): its
/// bucket; its days settled (`record`, `credits`); its fold (`fold`), the
/// receiving bucket's days settled first (`destinationSettled`) and the
/// passed path (`foldSettled`); and an own bucket left unsettled
/// (`leftUnsettled`). An exact own fold carries the same three parts.
fn ran_is(r: &settle::Ran, w: &Json) -> Result<(), String> {
    use settle::Unit;
    if (r.account, r.key_id) != (b32(&w["account"]), b32(&w["keyId"])) {
        return Err(format!("the bucket {:?}, the log's {w}", (r.account, r.key_id)));
    }
    // The unit's parts in the order they ran, an exact fold's opened up.
    let mut parts: Vec<&Unit> = Vec::new();
    for u in &r.units {
        match u {
            Unit::Exact { dest, fold, passed } => {
                parts.extend(dest.as_deref());
                parts.push(fold);
                parts.extend(passed.as_deref());
            }
            u => parts.push(u),
        }
    }
    let own =
        |u: &Unit| matches!(u, Unit::Settled { account, key_id, .. } if (*account, *key_id) == (r.account, r.key_id));
    let settled = parts.iter().find(|u| own(u));
    match (settled, w.get("record")) {
        (Some(u), Some(_)) => unit_is(u, w)?,
        (None, None) => {}
        _ => return Err(format!("its own days settled {}, the log's {w}", settled.is_some())),
    }
    let dest = parts.iter().find(|u| matches!(u, Unit::Settled { .. }) && !own(u));
    match (dest, w.get("destinationSettled")) {
        (Some(u), Some(d)) => record_is(u, d)?,
        (None, None) => {}
        _ => return Err(format!("a receiving bucket settled {}, the log's {w}", dest.is_some())),
    }
    let fold = parts.iter().find(|u| matches!(u, Unit::Folded { .. }));
    match (fold, w.get("fold")) {
        (Some(Unit::Folded { to, to_key, forfeited, unvested, fees, .. }), Some(f)) => {
            let got = (*to, *to_key, *forfeited, *unvested, *fees);
            let want = (b32(&f["to"]), b32(&f["keyId"]), int(&f["forfeited"]), int(&f["unvested"]), int(&f["fees"]));
            if got != want {
                return Err(format!("fold {got:?}, the log's {want:?}"));
            }
        }
        (None, None) => {}
        _ => return Err(format!("a fold {}, the log's {w}", fold.is_some())),
    }
    let passed = parts.iter().find(|u| matches!(u, Unit::Passed { .. }));
    match (passed, w.get("foldSettled")) {
        (Some(Unit::Passed { first, last, released, forfeited, fees, credits, .. }), Some(p)) => {
            let got = (u128::from(*first), u128::from(*last), *released, *forfeited, *fees);
            let want =
                (int(&p["days"][0]), int(&p["days"][1]), int(&p["released"]), int(&p["forfeited"]), int(&p["fees"]));
            if got != want {
                return Err(format!("the passed path {got:?}, the log's {want:?}"));
            }
            credits_are(credits, &p["credits"])?;
        }
        (None, None) => {}
        _ => return Err(format!("a passed path {}, the log's {w}", passed.is_some())),
    }
    let left = parts.iter().any(|u| matches!(u, Unit::LeftUnsettled { .. }));
    if left != w.get("leftUnsettled").and_then(Json::as_bool).unwrap_or(false) {
        return Err(format!("left unsettled {left}, the log's {w}"));
    }
    if r.off_roster != w.get("offRoster").and_then(Json::as_bool).unwrap_or(false) {
        return Err(format!("to the off-roster list {}, the log's {w}", r.off_roster));
    }
    Ok(())
}

/// The best-effort walk's units (`off_roster::Walk::units`) against the
/// log's `offRosterWalk` (draft A's `off_roster_walk`), unit by unit: its
/// account and own bucket; its work; passed over (`passed`) or off the
/// list unsettled (`left`); or its pending days settled (`record`,
/// `credits`), or [L] its exact fold (`fold`, `destinationSettled`,
/// `foldSettled`), then the vestDust close (`closed`) and the account off
/// the list (`accountRemoved`). The walk's work is the units'. A block
/// whose walk ran no unit has no `offRosterWalk`.
fn off_walk_is(walk: &chain_exec::off_roster::Walk, work: u64, want: Option<&Json>) -> Result<(), String> {
    use chain_econ::daily::OffUnit;
    let Some(want) = want else {
        return match walk.units.is_empty() {
            true => Ok(()),
            false => Err(format!("{} units, the log's none", walk.units.len())),
        };
    };
    if !num_is(&want["work"], u128::from(work)) {
        return Err(format!("work {work}, the log's {}", want["work"]));
    }
    let logged = want["units"].as_array().unwrap();
    if walk.units.len() != logged.len() {
        return Err(format!("{} units, the log's {}", walk.units.len(), logged.len()));
    }
    for (i, (u, w)) in walk.units.iter().zip(logged).enumerate() {
        let flag = |k: &str| w.get(k).and_then(Json::as_bool).unwrap_or(false);
        let at = |x: String| format!("unit {i}: {x}");
        if (u.account, int(&w["index"])) != (b32(&w["account"]), 0) || b32(&w["keyId"]) != [0; 32] || !flag("offRoster")
        {
            return Err(at(format!("the bucket {}, the log's {w}", hex(&u.account))));
        }
        if !num_is(&w["work"], u128::from(u.work)) {
            return Err(at(format!("work {}, the log's {}", u.work, w["work"])));
        }
        let got = (u.kind == OffUnit::Pass, u.kind == OffUnit::Leave, u.closed);
        if got != (flag("passed"), flag("left"), flag("closed")) {
            return Err(at(format!("passed, left and closed {got:?}, the log's {w}")));
        }
        let settles = matches!(u.kind, OffUnit::Settle { .. } | OffUnit::FoldOwn { .. });
        if settles && u.removed != flag("accountRemoved") {
            return Err(at(format!("off the list {}, the log's {w}", u.removed)));
        }
        match &u.detail {
            Some((unit, _)) => {
                // The unit as the settle's walk logs one, its own bucket off
                // the roster.
                let r = settle::Ran {
                    account: u.account,
                    key_id: [0; 32],
                    index: 0,
                    work: u.work,
                    account_done: false,
                    account_removed: u.removed,
                    off_roster: true,
                    units: vec![unit.clone()],
                };
                ran_is(&r, w).map_err(at)?;
            }
            None => {
                if ["record", "fold", "foldSettled", "destinationSettled"].iter().any(|k| w.get(*k).is_some()) {
                    return Err(at(format!("nothing settled, the log's {w}")));
                }
            }
        }
    }
    Ok(())
}

/// A receiving bucket's days settled (`destinationSettled`, the network
/// draft B's `{record, credits}`): its record and every credit its payout
/// made, as a unit lists them.
fn record_is(u: &settle::Unit, w: &Json) -> Result<(), String> {
    if w.get("record").is_none() || w.get("credits").is_none() {
        return Err(format!("a receiving bucket's settle without its record and credits: {w}"));
    }
    unit_is(u, w)
}

/// A settled bucket (`settle::Unit::Settled`) against the log's: its
/// record, its award by its issued and returned parts, and its credits.
fn unit_is(u: &settle::Unit, w: &Json) -> Result<(), String> {
    use settle::Unit;
    let fields: Vec<(&str, u128)> = match u {
        Unit::Settled {
            cycle,
            award,
            parts,
            released,
            fees,
            forfeited,
            charged,
            unvested,
            removed,
            claimable_paid,
            credits,
            ..
        } => {
            if w["record"]["removed"].as_bool() != Some(*removed) {
                return Err(format!("removed {removed}, the log's {w}"));
            }
            let paid = w["record"].get("claimablePaid").map_or(0, int);
            if paid != *claimable_paid {
                return Err(format!("claimablePaid {claimable_paid}, the log's {paid}"));
            }
            credits_are(credits, &w["credits"])?;
            vec![
                ("cycle", u128::from(*cycle)),
                ("award", *award),
                ("issued", parts.proposer_issued + parts.voter_issued),
                ("returned", parts.proposer_returned + parts.voter_returned),
                ("released", *released),
                ("fees", *fees),
                ("forfeited", *forfeited),
                ("charged", *charged),
                ("unvested", *unvested),
            ]
        }
        Unit::Folded { to, to_key, forfeited, unvested, fees, .. } => {
            let f = &w["fold"];
            if f.is_null() || (b32(&f["to"]), b32(&f["keyId"])) != (*to, *to_key) {
                return Err(format!("{u:?}, the log's {w}"));
            }
            vec![("forfeited", *forfeited), ("unvested", *unvested), ("fees", *fees)]
        }
        u => return Err(format!("{u:?} is no settled bucket or fold")),
    };
    let rec = if matches!(u, Unit::Settled { .. }) { &w["record"] } else { &w["fold"] };
    for (name, x) in fields {
        if !num_is(&rec[name], x) {
            return Err(format!("{name} {x}, the log's {}", rec[name]));
        }
    }
    Ok(())
}

/// A vote's or a proposer's account: null for a key no authorization names
/// (7.2), which execution writes as zero.
fn account_of(v: &Json) -> B32 {
    if v.is_null() {
        [0; 32]
    } else {
        b32(v)
    }
}

fn json_str(v: &Json) -> &str {
    v.as_str().unwrap()
}

/// The reference's `_id(label)`.
fn id(label: &str) -> B32 {
    keccak256(format!("P61 settle {label}").as_bytes())
}

/// An Incident record as the logs give it (7.2).
fn incident(v: &Json) -> chain_exec::typed::Incident {
    chain_exec::typed::Incident {
        from_day: int(&v["fromDay"]) as u32,
        to_day: int(&v["toDay"]) as u32,
        step: int(&v["step"]) as u8,
        excluded_until_day: int(&v["excludedUntilDay"]) as u32,
        last_incident_day: int(&v["lastIncidentDay"]) as u32,
        prev_incident_day: int(&v["prevIncidentDay"]) as u32,
    }
}

/// A Bucket record as the logs give it.
fn bucket_of(v: &Json) -> chain_exec::typed::Bucket {
    chain_exec::typed::Bucket {
        index: int(&v["index"]) as u32,
        last_day: int(&v["lastDay"]) as u32,
        cycle: int(&v["cycle"]) as u32,
        award: int(&v["award"]),
        released: int(&v["released"]),
        fees: int(&v["fees"]),
        forfeited: int(&v["forfeited"]),
        charged: int(&v["charged"]),
    }
}

/// 6.2: a block's base fee of each resource of `rules`, from the
/// FeeMarket records `view` holds (`fees::base_fees_of`).
fn base_fees(view: &dyn StateWrite, rules: &Rules) -> Result<Vec<(u8, u128)>, ExecError> {
    use chain_econ::fees::{FeeResource, FeeRules};
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            let res = FeeResource {
                kind: r.kind,
                section_id: r.section_id,
                target_per_slot: r.target_per_slot,
                max_per_block: r.max_per_block,
                min_base_fee: r.min_base_fee,
                change_denominator: r.change_denominator,
            };
            (*id, res)
        })
        .collect();
    fees::base_fees_of(view, &FeeRules::new(resources).unwrap())
}

struct Chain {
    s: State,
    sched: Schedule,
    parent: u64,
    weight: u128,
    weights: BTreeMap<u64, u128>,
    /// 7.7's system budgets for the settle's chunks, by slot, where a log
    /// names one; else the rule set's.
    budgets: BTreeMap<u64, u64>,
    /// The stand-in fee's payer: a principal, or for rule version 1's log
    /// an address account's address (1.3).
    payer: (HolderKind, B32),
    /// The payer of a block's fee where it is not `payer`, by slot.
    payers: BTreeMap<u64, (HolderKind, B32)>,
    /// The log's accounts and keys by name.
    accounts: Json,
    keys: Json,
    /// The network a log's signed transactions name (1.13's logs).
    network: B32,
    /// The log's wallets by name (1.13's logs).
    wallets: Json,
    /// Section 8's authorization, the logs' stand-in (draft C 7.7): each
    /// named key's account, from `initialAuthorization`, then each valid
    /// block's `authorizationChanges` after its end, which the next
    /// block's settle reads. `None` for a log that gives none: every
    /// holder names its keys.
    names: Option<BTreeMap<B32, B32>>,
    /// foldWalk's linked binding (draft A 5.7): the principal and the
    /// address its `bound` RU binds, which its log does not name.
    binding: Option<(B32, [u8; 20])>,
    /// A run with no log to hold it to (v1ChurnDay's, settleListRuns'):
    /// the blocks' inputs only, so no switch step, deletion, start, settle
    /// or best-effort walk is compared.
    free: bool,
    /// The last block's settle: its work and each unit's account.
    seen: RefCell<Option<(u64, Vec<B32>)>>,
    /// Each walk's start against its units (`Cut`).
    cut: RefCell<Cut>,
    /// The last valid block's end: what each weight earned (`Earned`),
    /// which `block` holds to the KeyDay records the block wrote.
    earned: RefCell<Option<EarnedStep>>,
}

/// Award parts by (account, key).
type KeyParts = BTreeMap<(B32, B32), settle::AwardParts>;

/// Each (day, account, key)'s shares at the start, and the incident step
/// the start read for it.
type DayShares = BTreeMap<(u32, B32, B32), (settle::AwardParts, u8)>;

/// A start's shares by (account, key) and by day, and its days'
/// `paid_issue` and `paid_return` in all.
type StartCut = (KeyParts, DayShares, u128, u128);

/// A walk's START days, each with its day, and its unpaid pairs.
type ArchivedWalk = (Vec<(u32, chain_exec::archive::DayRecord)>, std::collections::BTreeSet<(u32, B32)>);

/// A block as the awards archive holds it (`archived`): its START days,
/// the unpaid pairs of its own-day SLOTS, its units' paid parts
/// (`archive::paid_units`), and after its system work `currencyAsset` and
/// its Asset.issued.
struct Archived {
    days: Vec<(u32, chain_exec::archive::DayRecord)>,
    unpaid: Vec<(u32, B32)>,
    units: Vec<(B32, B32, settle::AwardParts)>,
    issued: (B32, u128),
}

/// The block's records as `archive::of_block` writes them, each through its
/// bytes and back. The made-up chain runs no slot processing and no
/// section 8, so the block's facts are its settle run alone: its SLOTS
/// then carry its `done` and `unpaid`, and its START records the walk it
/// started.
fn archived(slot: u64, run: &settle::SettleRun, sched: &Schedule, issued: (B32, u128)) -> Archived {
    use chain_exec::archive::{self, Decoded, Record};
    let proposer = chain_exec::consensus::RosterEntry {
        key_id: [0; 32],
        pubkey: [0; 48],
        account: [0; 32],
        weight: 0,
        first: false,
        active: true,
    };
    let (slots, earned) = (chain_exec::consensus::slot::SlotRan::default(), awards::Earned::default());
    let f = archive::BlockFacts {
        root: [0; 32],
        height: 0,
        slot,
        parent_slot: slot - 1,
        proposer: &proposer,
        slots: &slots,
        fixes: &[],
        first: &[],
        earned: &earned,
        start: run.start.as_ref(),
        done: run.chunks.done,
        units: &run.chunks.ran,
    };
    let mut out =
        Archived { days: Vec::new(), unpaid: Vec::new(), units: archive::paid_units(&run.chunks.ran), issued };
    for r in archive::of_block(&f, sched).unwrap_or_else(|e| panic!("slot {slot}: of_block: {e}")) {
        match archive::decode(&archive::encode(&r)) {
            Ok(Decoded::Record(Record::Start(h, d))) => out.days.push((h.day, d)),
            Ok(Decoded::Record(Record::Slots(_, x))) => out.unpaid.extend(x.unpaid),
            Ok(Decoded::Record(_)) => {}
            x => panic!("slot {slot}: a record that doesn't read back: {x:?}"),
        }
    }
    out
}

/// A block's Settled units, an exact fold's flattened, each one's days
/// (`Unit::Settled::days`), and how many exact folds (`Unit::Exact`) it
/// ran.
type BlockUnits = (Vec<(B32, B32, settle::AwardParts)>, Vec<(B32, B32, settle::DayParts)>, u32);

/// What a walk's start says its keys take, against what its units pay
/// (the awards archive's `Started.read` and `settle::shares`):
/// - each (account, key)'s shares over the walk's days, from the start's
///   cut and what it read, equal the award parts its Settled units pay, an
///   exact own fold's receiving bucket among them;
/// - each day's `paid_issue` and `paid_return` are its keys' shares, and
///   the walk's together are what its units issue and return.
///
/// Per day (`Unit::Settled::days`), each unit paid the start's share, or
/// nothing at a step above 0. A period joined after a walk's start can
/// cover a day the start counted, and that day's share then goes unpaid
/// (7.2, the draft rules;
/// `settle::shares`). Such a share leaves the key's shares and the walk's
/// sums before they are compared, as the archive's `check_walk` and
/// `unpaid_shares` take it out, so the check is exact in any walk. Of the
/// counted logs, draft D's midWalkIncidentLog and firstDayJoinLog hold one
/// each, on a later day and on the walk's first day (`Counted::unpaid`,
/// `the_walks_with_a_write_while_they_run`); settle.rs's unit tests build
/// both kinds too.
///
/// Each valid block's part is kept by slot, so a block run twice, on a
/// witness or a copy, counts once, and a block a log marks invalid adds
/// nothing. A walk that a new start replaces before its `done`, as the
/// switch to $6529 stops one (3.6), is counted as stopped, never dropped
/// unseen (`CUT_COUNTS`).
#[derive(Default)]
struct Cut {
    /// The walk under way: its start's slot, each (account, key)'s shares,
    /// and the days' `paid_issue` and `paid_return` in all. None for a walk
    /// whose start the run didn't see (the log's initial records hold it
    /// under way).
    walk: Option<(u64, StartCut)>,
    /// Each valid block's units since the start, by slot.
    paid: BTreeMap<u64, BlockUnits>,
    /// The same blocks as the awards archive holds them, by slot.
    archive: BTreeMap<u64, Archived>,
    /// The walk before, checked, as the archive holds it: its START days and
    /// unpaid pairs. Kept across a walk the switch stopped: the next walk
    /// settles $6529, so `check_issued` links it to 0.
    before: Option<ArchivedWalk>,
}

/// One block's part of `Cut`, kept only once the block is valid.
struct CutStep {
    slot: u64,
    start: Option<StartCut>,
    units: BlockUnits,
    done: bool,
    archive: Archived,
}

fn add_parts(a: &mut settle::AwardParts, b: &settle::AwardParts) {
    a.proposer_issued += b.proposer_issued;
    a.voter_issued += b.voter_issued;
    a.proposer_returned += b.proposer_returned;
    a.voter_returned += b.voter_returned;
}

/// The Settled units of `u`, an exact own fold's parts flattened as the
/// node's index flattens them.
fn settled_parts(u: &settle::Unit, out: &mut Vec<(B32, B32, settle::AwardParts)>) {
    match u {
        settle::Unit::Settled { account, key_id, parts, .. } => out.push((*account, *key_id, *parts)),
        settle::Unit::Exact { dest, fold, passed } => {
            for x in dest.iter().chain(Some(fold)).chain(passed.iter()) {
                settled_parts(x, out);
            }
        }
        settle::Unit::Folded { .. } | settle::Unit::Passed { .. } | settle::Unit::LeftUnsettled { .. } => {}
    }
}

/// Each day of `u`'s Settled units (`Unit::Settled::days`), flattened as
/// `settled_parts` flattens them.
fn settled_days(u: &settle::Unit, out: &mut Vec<(B32, B32, settle::DayParts)>) {
    match u {
        settle::Unit::Settled { account, key_id, days, .. } => {
            out.extend(days.iter().map(|d| (*account, *key_id, *d)));
        }
        settle::Unit::Exact { dest, fold, passed } => {
            for x in dest.iter().chain(Some(fold)).chain(passed.iter()) {
                settled_days(x, out);
            }
        }
        settle::Unit::Folded { .. } | settle::Unit::Passed { .. } | settle::Unit::LeftUnsettled { .. } => {}
    }
}

/// A key's (issue, return) parts.
fn issue_back(p: &settle::AwardParts) -> (u128, u128) {
    (p.proposer_issued + p.voter_issued, p.proposer_returned + p.voter_returned)
}

impl CutStep {
    /// The block's start and units, as its settle run gives them, and as
    /// the awards archive holds them with Asset.issued after it, `issued`.
    fn of(slot: u64, run: &settle::SettleRun, sched: &Schedule, issued: (B32, u128)) -> CutStep {
        let start = run.start.as_ref().map(|st| {
            assert_eq!(st.read.len(), st.days.len(), "slot {slot}: one read a day");
            let (mut keys, mut by_day) = (KeyParts::new(), DayShares::new());
            let (mut issue, mut back) = (0, 0);
            for (ds, dr) in st.days.iter().zip(&st.read) {
                assert_eq!((ds.day, ds.keys as usize), (dr.day, dr.keys.len()), "slot {slot}: day {}'s read", ds.day);
                let (mut day_issue, mut day_back) = (0, 0);
                for k in &dr.keys {
                    let p = settle::shares(ds, k).unwrap();
                    let (i, r) = issue_back(&p);
                    day_issue += i;
                    day_back += r;
                    add_parts(keys.entry((k.account, k.key_id)).or_default(), &p);
                    by_day.insert((ds.day, k.account, k.key_id), (p, k.incident));
                }
                // Each day's running values are its keys' shares.
                assert_eq!((day_issue, day_back), (ds.paid_issue, ds.paid_return), "slot {slot}: day {}", ds.day);
                issue += ds.paid_issue;
                back += ds.paid_return;
            }
            let first = &st.read[0];
            assert_eq!((first.slots, first.vote_total), (st.slots, st.vote_total), "slot {slot}: T_p and T_v");
            (keys, by_day, issue, back)
        });
        let (mut units, mut exact) = (Vec::new(), 0);
        for r in &run.chunks.ran {
            for u in &r.units {
                exact += u32::from(matches!(u, settle::Unit::Exact { .. }));
                settled_parts(u, &mut units);
            }
        }
        let mut days = Vec::new();
        for r in &run.chunks.ran {
            for u in &r.units {
                settled_days(u, &mut days);
            }
        }
        let archive = archived(slot, run, sched, issued);
        CutStep { slot, start, units: (units, days, exact), done: run.chunks.done.is_some(), archive }
    }
}

impl Cut {
    /// A valid block's step: a start begins a walk, its units join it, and
    /// the block that finishes it holds the start to the units.
    fn keep(&mut self, step: CutStep) {
        if let Some(cut) = step.start {
            if self.walk.is_some() {
                CUT_COUNTS.with(|c| c.set(Counted { stopped: c.get().stopped + 1, ..c.get() }));
            }
            self.walk = Some((step.slot, cut));
            self.paid.clear();
            self.archive.clear();
        }
        if self.walk.is_none() {
            return;
        }
        self.paid.insert(step.slot, step.units);
        self.archive.insert(step.slot, step.archive);
        if !step.done {
            return;
        }
        self.archive_checks();
        let (from, (mut want, by_day, mut issue, mut back)) = self.walk.take().unwrap();
        let (mut got, mut exact, mut unpaid) = (KeyParts::new(), 0, 0);
        let zero = settle::AwardParts::default();
        for (_, (units, days, n)) in std::mem::take(&mut self.paid) {
            exact += n;
            for (a, k, p) in units {
                add_parts(got.entry((a, k)).or_default(), &p);
            }
            // Per day: the unit paid the start's share, or nothing at a step
            // above 0. A day the start counted (incident 0) that the unit
            // read at a step is an unpaid share (7.2, the draft rules lines
            // 46512-46542): it
            // leaves the key's shares and the walk's issue and return.
            for (a, k, d) in days {
                let (sh, incident) = by_day[&(d.day, a, k)];
                if d.step == 0 {
                    assert_eq!(d.parts, sh, "the walk from slot {from}: day {}'s parts against its share", d.day);
                    continue;
                }
                assert_eq!(d.parts, zero, "the walk from slot {from}: day {} at step {} pays nothing", d.day, d.step);
                if incident == 0 {
                    unpaid += 1;
                    let w = want.get_mut(&(a, k)).unwrap();
                    *w = settle::AwardParts {
                        proposer_issued: w.proposer_issued - sh.proposer_issued,
                        voter_issued: w.voter_issued - sh.voter_issued,
                        proposer_returned: w.proposer_returned - sh.proposer_returned,
                        voter_returned: w.voter_returned - sh.voter_returned,
                    };
                    let (i, r) = issue_back(&sh);
                    (issue, back) = (issue - i, back - r);
                }
            }
        }
        got.retain(|_, p| *p != zero);
        want.retain(|_, p| *p != zero);
        let sum = got.values().map(issue_back).fold((0, 0), |(i, r), (a, b)| (i + a, r + b));
        assert_eq!(
            sum,
            (issue, back),
            "the walk from slot {from}: its units against its days' paid_issue and paid_return, less any unpaid"
        );
        assert_eq!(got, want, "the walk from slot {from}: each key's units against its shares, less any unpaid");
        CUT_COUNTS.with(|c| {
            let n = c.get();
            c.set(Counted { walks: n.walks + 1, exact: n.exact + exact, unpaid: n.unpaid + unpaid, ..n })
        });
    }

    /// The walk that just finished through the awards archive's production
    /// checks, from the records `of_block` wrote for its blocks: its START
    /// days against its units (`check_walk`), what it issued against
    /// Asset.issued after its last block and against the walk before
    /// (`check_issued`), and each day's `not_issued` adding up.
    fn archive_checks(&mut self) {
        use chain_exec::archive::{self, Walk};
        let blocks = std::mem::take(&mut self.archive);
        let (from, first) = blocks.iter().next().map(|(s, a)| (*s, a)).unwrap();
        let days = first.days.clone();
        assert!(!days.is_empty(), "the walk from slot {from}: START records");
        let unpaid: std::collections::BTreeSet<(u32, B32)> =
            blocks.values().flat_map(|a| a.unpaid.iter().copied()).collect();
        let units: Vec<(B32, B32, settle::AwardParts)> =
            blocks.values().flat_map(|a| a.units.iter().copied()).collect();
        let refs: Vec<(u32, &archive::DayRecord)> = days.iter().map(|(d, r)| (*d, r)).collect();
        archive::check_walk(&refs, &unpaid, &units).unwrap_or_else(|m| panic!("the walk from slot {from}: {m}"));
        for (d, r) in &refs {
            let n = archive::not_issued(*d, r, &unpaid).unwrap();
            let (lost, _) = archive::unpaid_shares(&[(*d, *r)], &unpaid).unwrap();
            assert_eq!(r.issuance - (r.paid_issue - lost), n.blocks + n.votes + n.unpaid, "day {d}: not_issued");
        }
        let issued = blocks.values().next_back().unwrap().issued;
        let walk = Walk { days: &refs, unpaid: &unpaid };
        archive::check_issued(&[walk], None, Some(issued)).unwrap_or_else(|m| panic!("the walk from slot {from}: {m}"));
        let mut switched = 0;
        if let Some((d0, u0)) = &self.before {
            let r0: Vec<(u32, &archive::DayRecord)> = d0.iter().map(|(d, r)| (*d, r)).collect();
            let walks = [Walk { days: &r0, unpaid: u0 }, walk];
            archive::check_issued(&walks, None, None).unwrap_or_else(|m| panic!("the walk from slot {from}: {m}"));
            switched = u32::from(r0[0].1.currency != refs[0].1.currency);
        }
        let several = u32::from(days.len() > 1);
        self.before = Some((days, unpaid));
        CUT_COUNTS.with(|c| {
            let n = c.get();
            c.set(Counted {
                archived: n.archived + 1,
                several: n.several + several,
                switched: n.switched + switched,
                ..n
            })
        });
    }
}

/// What `Cut` saw: the walks it checked, the exact folds inside them, and
/// the walks a new start replaced before their `done`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counted {
    walks: u32,
    exact: u32,
    stopped: u32,
    /// Unpaid shares: (day, key)s the start counted and the unit read at a
    /// step above 0.
    unpaid: u32,
    /// The walks the awards archive's checks held (`Cut::archive_checks`),
    /// those of several days among them, and the links from a $fake6529
    /// walk to a $6529 one, at 0.
    archived: u32,
    several: u32,
    switched: u32,
}

thread_local! {
    /// `Cut`'s counts on this thread: each test runs on its own, so a test
    /// reads its own logs' counts.
    static CUT_COUNTS: std::cell::Cell<Counted> = const {
        std::cell::Cell::new(Counted { walks: 0, exact: 0, stopped: 0, unpaid: 0, archived: 0, several: 0, switched: 0 })
    };
}

/// What `Cut` saw while `f` ran.
fn cut_counts(f: impl FnOnce()) -> Counted {
    let before = CUT_COUNTS.with(|c| c.get());
    f();
    let after = CUT_COUNTS.with(|c| c.get());
    Counted {
        walks: after.walks - before.walks,
        exact: after.exact - before.exact,
        stopped: after.stopped - before.stopped,
        unpaid: after.unpaid - before.unpaid,
        archived: after.archived - before.archived,
        several: after.several - before.several,
        switched: after.switched - before.switched,
    }
}

/// A valid block's end as `Chain::block` checks it: the day of its slot,
/// its proposer key, each vote's day, key and `w` in its order, and what
/// `awards::block_end` says each earned.
struct EarnedStep {
    day: u32,
    proposer: B32,
    votes: Vec<(u32, B32, u128)>,
    earned: awards::Earned,
}

impl EarnedStep {
    /// Each KeyDay the block must have written, by (day, keyId): the
    /// account the weight went to and the blocks and votes it added. Two
    /// weights of one key and day must name the same account.
    fn writes(&self) -> BTreeMap<(u32, B32), (B32, u32, u128)> {
        let mut out: BTreeMap<(u32, B32), (B32, u32, u128)> = BTreeMap::new();
        let mut add = |day: u32, key: B32, account: B32, blocks: u32, votes: u128| {
            let e = out.entry((day, key)).or_insert((account, 0, 0));
            assert_eq!(e.0, account, "day {day}: two accounts for one key's weight");
            e.1 += blocks;
            e.2 += votes;
        };
        if let Some(a) = self.earned.proposer {
            add(self.day, self.proposer, a, 1, 0);
        }
        assert_eq!(self.earned.votes.len(), self.votes.len(), "one Earned entry a vote");
        for ((day, key, w), got) in self.votes.iter().zip(&self.earned.votes) {
            if let Some(a) = got {
                add(*day, *key, *a, 0, *w);
            }
        }
        out
    }
}

/// What a block's end says each weight earned (`awards::Earned`) is what
/// it wrote: each KeyDay it wrote, and no other, gained those blocks and
/// votes, under the account the entry names, which an existing KeyDay
/// already named. The settle's units delete KeyDays of settled days in the
/// same block; a KeyDay the block deleted wrote nothing.
fn earned_is_written(step: &EarnedStep, before: &State, after: &State, d: &Diff, at: &str) {
    use chain_exec::typed::{self, KeyDay};
    use chain_state::keys::{self, family};
    let want = step.writes();
    let mut written: Vec<Vec<u8>> = d
        .keys()
        .filter(|k| keys::family_of(k) == Some(family::KEY_DAY))
        .filter(|k| chain_state::records::exists(after, k).unwrap())
        .cloned()
        .collect();
    written.sort();
    let mut want_keys: Vec<Vec<u8>> = want.keys().map(|(day, key)| keys::key_day(*day, key)).collect();
    want_keys.sort();
    assert_eq!(written, want_keys, "{at}: the KeyDays written are the ones Earned names");
    for ((day, key), (account, blocks, votes)) in &want {
        let k = keys::key_day(*day, key);
        let now = typed::get::<KeyDay, _>(after, &k).unwrap();
        let was = if chain_state::records::exists(before, &k).unwrap() {
            let was = typed::get::<KeyDay, _>(before, &k).unwrap();
            assert_eq!(was.account, *account, "{at}: day {day}: the weight goes to the account KeyDay named");
            was
        } else {
            KeyDay::default()
        };
        assert_eq!(now.account, *account, "{at}: day {day}: KeyDay's account");
        assert_eq!((now.blocks - was.blocks, now.votes - was.votes), (*blocks, *votes), "{at}: day {day}: the weight");
    }
}

/// A log's authorization changes: each key's new account, or none.
fn auth_changes(list: &Json) -> Vec<(B32, Option<B32>)> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|c| (b32(&c["keyId"]), (!c["account"].is_null()).then(|| b32(&c["account"]))))
        .collect()
}

/// The edge log's day N0 - 1, as its reference stand-in gives it: one
/// cluster, Z's wallet alone, its walletTDH 1,000 plus its first byte.
struct OneLeaf([u8; 20]);

impl OneLeaf {
    fn the_leaf(&self) -> chain_exec::tdh::TdhLeaf {
        let w = self.0;
        let cid = {
            let (head, count) = (chain_tx::hash::uint_word(64), chain_tx::hash::uint_word(1));
            let word = chain_tx::hash::address_word(&w);
            let t = chain_tx::hash::tag("6529.TdhIdentity.v1");
            chain_tx::hash::keccak256_parts(&[&t, &head, &count, &word])
        };
        let tdh = 1_000 + u64::from(w[0]);
        chain_exec::tdh::TdhLeaf { wallet: w, cid, identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 }
    }
}

impl chain_exec::tdh::TdhInputs for OneLeaf {
    fn leaf(&self, _: &chain_exec::tdh::DayLists, a: &[u8; 20]) -> Result<Option<chain_exec::tdh::TdhLeaf>, ExecError> {
        Ok((*a == self.0).then(|| self.the_leaf()))
    }

    fn cluster(&self, _: &chain_exec::tdh::DayLists, cid: &B32) -> Result<Vec<chain_exec::tdh::TdhLeaf>, ExecError> {
        let l = self.the_leaf();
        Ok(if l.cid == *cid { vec![l] } else { vec![] })
    }

    fn change(&self, _: &chain_exec::tdh::DayLists, _: u32) -> Result<[u8; 20], ExecError> {
        Err(ExecError::Input("no change list"))
    }

    fn paired(&self, _: &chain_exec::tdh::DayLists, _: &[u8; 20], _: &[u8; 20]) -> Result<bool, ExecError> {
        Err(ExecError::Input("no pair list"))
    }

    fn actor(&self, _: &chain_exec::tdh::DayLists, _: &[u8; 20]) -> Result<Option<chain_exec::tdh::Actor>, ExecError> {
        Err(ExecError::Input("no actor list"))
    }

    fn leaf_under(&self, _: u32, _: &B32, a: &[u8; 20]) -> Result<Option<chain_exec::tdh::TdhLeaf>, ExecError> {
        Ok((*a == self.0).then(|| self.the_leaf()))
    }
}

impl Chain {
    fn new(log: &Json, payer: &str) -> Chain {
        let first = &log["log"][0];
        let mut s = State::new();
        for r in first["initialRecords"].as_array().unwrap() {
            s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
        }
        assert_eq!(s.roots().0, b32(&first["initialAppStateRoot"]), "the starting records");
        let r = &log["rules"];
        let known = [
            "slotMs",
            "slotsPerEpoch",
            "voteInclusionEpochs",
            "maxPayoutCredits",
            "maxPayoutRecipients",
            "maxSettleCredits",
            "systemChunkItems",
            "payoutCreditFee",
            "maxRosterKeys",
            "rosterFixMs",
            // 7.5's best-effort walk, which dustCloseLog and offRosterOrder
            // run under values of their own.
            "offRosterSettleDays",
            "offRosterWorkBps",
            // settleLog's budget for some of its blocks, not all: the
            // tests give those blocks' budgets by slot (`budgets`).
            "systemBudget",
            // currencySwitchLog's, which its entries set.
            "pendingExpiryMs",
        ];
        if let Some(k) = r.as_object().and_then(|o| o.keys().find(|k| !known.contains(&k.as_str()))) {
            panic!("a log's rule value the replay doesn't set: {k}");
        }
        let net = [0; 32];
        let mut rules = Rules::with_later_ops(net);
        // The logs' rule set: LOG_RULES (rule version 1 with 6-hour slots,
        // two to an epoch) and the values a log's `rules` change.
        rules.slot_ms = 21_600_000;
        rules.slots_per_epoch = 2;
        let get = |k: &str| r.get(k).filter(|x| !x.is_null()).map(int);
        if let Some(x) = get("slotMs") {
            rules.slot_ms = x as u32;
        }
        if let Some(x) = get("slotsPerEpoch") {
            rules.slots_per_epoch = x as u16;
        }
        if let Some(x) = get("voteInclusionEpochs") {
            rules.vote_inclusion_epochs = x as u16;
        }
        if let Some(x) = get("maxPayoutCredits") {
            rules.max_payout_credits = x as u16;
        }
        if let Some(x) = get("maxPayoutRecipients") {
            rules.max_payout_recipients = x as usize;
        }
        if let Some(x) = get("maxRosterKeys") {
            rules.max_roster_keys = x as u16;
        }
        if let Some(x) = get("rosterFixMs") {
            rules.roster_fix_ms = x as u32;
        }
        if let Some(x) = get("maxSettleCredits") {
            rules.max_settle_credits = x as u32;
        }
        if let Some(x) = get("systemChunkItems") {
            rules.system_chunk_items = x as u32;
        }
        if let Some(x) = get("payoutCreditFee") {
            rules.payout_credit_fee = x;
        }
        if let Some(x) = get("offRosterSettleDays") {
            rules.off_roster_settle_days = x as u16;
        }
        if let Some(x) = get("offRosterWorkBps") {
            rules.off_roster_work_bps = x as u16;
        }
        let e1 = &log["log"][1];
        let t0 = int(&e1["timeMs"]) as u64 - int(&e1["slot"]) as u64 * u64::from(rules.slot_ms);
        // A log with a schedule of its own (3.3): its entries, each
        // block under the entry in force at its slot (`rules_at`).
        // Rule version 1's log has its one entry 0 (7.7's `v1SettleLog`);
        // every other log runs rule set L.
        let v1 = log.get("entry").map(|e| vec![e.clone()]);
        let entries = match log.get("entries").and_then(Json::as_array).or(v1.as_ref()) {
            Some(es) => es
                .iter()
                .map(|e| {
                    let params = e["params"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| (int(&p["key"]) as u16, bytes(&p["value"])))
                        .collect();
                    let entry = Entry::new(
                        int(&e["ruleVersion"]) as u32,
                        params,
                        int(&e["activationSlot"]) as u64,
                        int(&e["activationTimeMs"]) as u64,
                    );
                    assert_eq!(entry.params_hash, b32(&e["paramsHash"]), "an entry's params");
                    entry
                })
                .collect(),
            None => vec![Entry::new(1, rules.params(), 0, t0)],
        };
        let sched = match v1 {
            Some(_) => Schedule::new(entries, net),
            None => Schedule::new_l(entries, net),
        };
        if v1.is_some() {
            // 7.7's clock of four slots a day is the vectors' own, so 3.2's
            // system-budget and commit rules, which read a day's slots, do
            // not apply to it (the reference's `test_only`): those are the
            // schedule's only faults.
            let r0 = sched.rules_at(0).unwrap();
            assert_eq!(r0.faults_test_only(), Vec::<String>::new());
            let only_32: Vec<String> = r0.faults().iter().map(|f| format!("entry 0: {f}")).collect();
            assert_eq!(sched.check(), only_32);
            assert!(only_32.iter().all(|f| f.ends_with("(3.2)")), "{only_32:?}");
            assert!(!r0.rule_set.is_l(), "rule version 1's own entry 0");
        }
        if let Some(es) = log.get("entries").filter(|_| v1.is_none()) {
            for (i, e) in log["log"].as_array().unwrap()[1..].iter().enumerate() {
                let slot = int(&e["slot"]) as u64;
                assert_eq!(
                    Some(sched.index_at(slot).unwrap() as u128),
                    e.get("ruleEntry").map(int),
                    "block {}: its entry",
                    i + 1
                );
            }
            assert!(!es.as_array().unwrap().is_empty());
        }
        let weight = log.get("slotWeight").filter(|w| !w.is_null()).map_or(100, int);
        Chain {
            s,
            sched,
            parent: 0,
            weight,
            weights: BTreeMap::new(),
            budgets: BTreeMap::new(),
            payer: match log["accounts"].get(payer) {
                Some(w) if b32(w)[..12] == [0; 12] => (HolderKind::Address, b32(w)),
                _ => (HolderKind::Principal, id(payer)),
            },
            payers: BTreeMap::new(),
            accounts: log["accounts"].clone(),
            keys: log.get("keys").cloned().unwrap_or(Json::Null),
            network: [0; 32],
            wallets: Json::Null,
            binding: None,
            free: false,
            seen: RefCell::new(None),
            cut: RefCell::new(Cut::default()),
            earned: RefCell::new(None),
            names: first.get("initialAuthorization").map(|l| {
                auth_changes(l).into_iter().map(|(k, a)| (k, a.expect("an initial name with no account"))).collect()
            }),
        }
    }

    fn day(&self, slot: u64) -> u32 {
        self.sched.cycle_day(slot).unwrap() as u32
    }

    fn w(&self, slot: u64) -> u128 {
        self.weights.get(&slot).copied().unwrap_or(self.weight)
    }

    /// The block on `s`: the log's code when it is invalid.
    fn run(&self, s: &mut dyn StateWrite, e: &Json) -> Result<Vec<(B32, u128)>, String> {
        self.try_run(s, e).unwrap_or_else(|x| panic!("the block stops: {x}"))
    }

    /// `run`, with an error that stops the block returned, as a witness
    /// missing a record makes one.
    fn try_run(&self, s: &mut dyn StateWrite, e: &Json) -> Result<Result<Vec<(B32, u128)>, String>, ExecError> {
        let slot = int(&e["slot"]) as u64;
        // The base fees the parent leaves, before the block changes them.
        let parent_fees = base_fees(&*s, self.sched.rules_at(self.parent).unwrap())?;
        let names: &dyn Names = match &self.names {
            Some(m) => m,
            None => &EveryHolder,
        };
        // Section 8's context: the logs' stated naming, and no section 8
        // work of their own.
        let at = Cx8 {
            slot,
            parent_slot: self.parent,
            parent_root: [0; 32],
            sched: &self.sched,
            names,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let mut switched = None;
        // 7.5's day boundary as slot processing runs it (`slot::day_start`):
        // at each day's first slot, before the slot's switch step.
        let mut last_day = (self.parent != 0).then(|| self.day(self.parent));
        for x in self.parent + 1..=slot {
            chain_exec::consensus::slot::day_start(s, &at, x, &mut last_day)?;
            // 3.6: slot processing's switch step, before the slot's weight.
            if let Some(done) = chain_exec::consensus::slot::switch_at(s, &at, x, int(&e["height"]) as u64)? {
                switched = Some(done);
            }
            awards::slot_weight(s, self.day(x), self.w(x))?;
        }
        match (&switched, e.get("switch")) {
            (None, None) => {}
            (Some(got), Some(want)) => switch_check::step_eq(got, want, &format!("slot {slot}'s switch step")),
            (Some(_), None) if self.free => {}
            (got, want) => return Ok(Err(format!("switch: {got:?}, the log's {want:?}"))),
        }
        // System work's first steps, as `system::run` runs them: the
        // deletion while it runs, else the settle, its start once a day is
        // ready and its chunks, under the log's budget where it names one.
        let rules = self.sched.rules_at(slot).unwrap();
        let params = Params::new(rules.clone());
        let block = Block { height: int(&e["height"]) as u64, time_ms: self.sched.slot_start_ms(slot).unwrap() };
        let budget = self.budgets.get(&slot).copied().unwrap_or(rules.system_work_ru());
        let held = chain_exec::tdh::HeldLists::new();
        let env =
            chain_exec::Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let (deleted, run) = chain_exec::system::deletion_then_settle(s, &env, &at, budget)?;
        match (&deleted, e.get("deletion")) {
            (None, None) => {}
            (Some(got), Some(want)) => switch_check::block_eq(got, want, &format!("slot {slot}'s deletion")),
            (Some(_), None) if self.free => {}
            (got, want) => return Ok(Err(format!("deletion: {got:?}, the log's {want:?}"))),
        }
        if let Err(x) = start_is(run.start.as_ref(), e.get("start").filter(|x| !x.is_null())) {
            if !self.free {
                return Ok(Err(format!("start: {x}")));
            }
        }
        let issued = (rules.currency_asset, settle::issued(&*s, &rules.currency_asset)?);
        let cut = CutStep::of(slot, &run, &self.sched, issued);
        let done = run.chunks;
        *self.seen.borrow_mut() = Some((done.work, done.ran.iter().map(|r| r.account).collect()));
        if let Some(want) = e.get("settle").filter(|x| !x.is_null()) {
            // The settle's own `settleDone` for a start that finished at
            // once, else its last unit's.
            let empty = vec![];
            let units_logged = want["units"].as_array().unwrap_or(&empty);
            let at_done = want.get("settleDone").or_else(|| units_logged.last().and_then(|u| u.get("settleDone")));
            let finished = at_done.map(int).map(|d| d as u32);
            if done.done != finished {
                return Ok(Err(format!("settle: done {:?}, the log's {finished:?}", done.done)));
            }
            let units = want["units"].as_array().map_or(0, Vec::len) as u32;
            let got = (done.work, done.units);
            if got != (int(&want["work"]) as u64, units) {
                return Ok(Err(format!("settle: work and units {got:?}, the log's {} and {units}", want["work"])));
            }
            // Each unit as it ran, against the log's (Chunks::ran).
            let empty = vec![];
            let logged = want["units"].as_array().unwrap_or(&empty);
            for (i, (r, w)) in done.ran.iter().zip(logged).enumerate() {
                let flag = |k: &str| w.get(k).and_then(Json::as_bool).unwrap_or(false);
                let got = (u128::from(r.index), u128::from(r.work), r.account_done, r.account_removed);
                let want = (int(&w["index"]), int(&w["work"]), flag("accountDone"), flag("accountRemoved"));
                if got != want {
                    return Ok(Err(format!("settle: unit {i}: index, work and close {got:?}, the log's {want:?}")));
                }
                if let Err(x) = ran_is(r, w) {
                    return Ok(Err(format!("settle: unit {i}: {x}")));
                }
            }
            if done.ran.len() != logged.len() {
                return Ok(Err(format!("settle: {} units ran, the log's {}", done.ran.len(), logged.len())));
            }
        }
        // 7.5's best-effort walk of the off-roster list, after the settle
        // and before the roster scan, in the room the block's budget left
        // (draft A's run_block): what the deletion and the settle's chunks
        // did not take. While CurrencySwitch exists it takes no account
        // (3.6). The off-roster helper's replays compare its units with the
        // log's `offRosterWalk`.
        {
            use chain_exec::system::OffRosterWalk;
            let mut walk = chain_exec::off_roster::Walk::new();
            let used = deleted.as_ref().map_or(0, |d| d.work).saturating_add(done.work);
            let work = walk.walk(s, &env, &at, budget, budget.saturating_sub(used))?;
            if let Err(x) = off_walk_is(&walk, work, e.get("offRosterWalk").filter(|x| !x.is_null())) {
                if !self.free {
                    return Ok(Err(format!("offRosterWalk: {x}")));
                }
            }
        }
        let cur = rules.currency_asset;
        if let Some(f) = e["txs"].get("fee") {
            let (base, tip) = (int(&f["base"]), int(&f["tip"]));
            let (kind, payer) = self.payers.get(&slot).copied().unwrap_or(self.payer);
            money::debit(s, kind, &payer, &cur, base + tip)?;
            fees::pool_add(s, &cur, base)?;
            let p = &e["proposer"];
            awards::credit_tip(s, &account_of(&p["account"]), &b32(&p["keyId"]), &cur, tip, self.day(slot))?;
        }
        if let Err(x) = self.stand_ins(s, e, slot) {
            return Ok(Err(x));
        }
        if let Err(x) = self.switch_stand_ins(s, e, slot, &parent_fees) {
            return Ok(Err(x));
        }
        let votes: Vec<Vote> = e["votes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| Vote {
                slot: int(&v["slot"]) as u64,
                key_id: b32(&v["keyId"]),
                account: account_of(&v["account"]),
                weight: int(&v["w"]),
            })
            .collect();
        let rules = self.sched.rules_at(slot).unwrap();
        let epoch = |s: u64| self.sched.epoch(s).unwrap();
        let window = VoteWindow { inclusion_epochs: u64::from(rules.vote_inclusion_epochs), epoch: &epoch };
        let day_of = |s: u64| self.day(s);
        let clock = Clock { window, day_of: &day_of, issuance_start_day: rules.issuance_start_day };
        let p = &e["proposer"];
        let end =
            End { slot, proposer: (account_of(&p["account"]), b32(&p["keyId"])), weight: self.w(slot), votes: &votes };
        Ok(match awards::block_end(s, &clock, &end, &cur)? {
            Ok(a) => {
                self.cut.borrow_mut().keep(cut);
                let votes = votes.iter().map(|v| (self.day(v.slot), v.key_id, v.weight)).collect();
                let step = EarnedStep { day: self.day(slot), proposer: end.proposer.1, votes, earned: a.earned };
                *self.earned.borrow_mut() = Some(step);
                Ok(a.credits)
            }
            Err(awards::Invalid::VoteSlotZero) => Err("0x0414".into()),
            Err(awards::Invalid::VoteDayClosed) => Err("0x0413".into()),
            Err(awards::Invalid::Votes(e)) => Err(format!("{e:?}")),
        })
    }

    /// The log's stand-ins for transactions and for section 8 (7.7), as
    /// the reference's logs make them:
    /// - `payoutSet`: P's PAYOUT_SET of its default route, judged by the
    ///   late-settle rule against SettleCursor's finishedDay (1.11); on
    ///   success the route is the log's (PAYOUT_SET's handler is replayed
    ///   elsewhere);
    /// - `bound`: the binding 5.7 leaves, the address bound to the
    ///   principal from the block's day;
    /// - `incidents`: section 8's incidents, each a period of one day,
    ///   through `awards::write_incident`;
    /// - `incident`, `listedX`, `incidentX` and the `bucket` stand-ins:
    ///   foldReceiverLog's period for X, X's record and listing after it,
    ///   and the buckets after N0's settle, X's Incident kept.
    fn stand_ins(&self, s: &mut dyn StateWrite, e: &Json, slot: u64) -> Result<(), String> {
        use chain_exec::typed::{self, AddressBinding, Bucket, PayoutRoute};
        use chain_state::keys;
        let txs = &e["txs"];
        // 1.13's logs: a stand-in for a step of another section, then the
        // block's signed transactions.
        if let Some(si) = txs.get("standIn") {
            self.stand_in(s, si, e, slot)?;
        }
        if let Some(list) = txs.get("transactions").and_then(Json::as_array) {
            self.transactions(s, list, e, slot)?;
        }
        if let Some(code) = txs.get("payoutSet") {
            let p = b32(&self.accounts["P"]);
            let o = chain_tx::ops::PayoutSet { validator_key_id: [0; 32], recipients: vec![] };
            let got = chain_exec::handlers::payout::late_settle(&*s, &p, &o, self.sched.slot_start_ms(slot).unwrap());
            let got = match got {
                Ok(()) => "0x0000".to_string(),
                Err(chain_exec::Fail::Rule(r)) => format!("0x{:04X}", r.code),
                Err(chain_exec::Fail::Stop(e)) => panic!("{e}"),
            };
            if json_str(code) != got {
                return Err(format!("payoutSet: {got}, the log's {code}"));
            }
            let cur = awards::cursor(&*s).unwrap();
            if u128::from(cur.finished_day) != int(&txs["finishedDay"]) {
                return Err("payoutSet: finishedDay".into());
            }
            let rs = |v: &Json| -> Vec<chain_tx::ops::PayoutRecipient> {
                v.as_array()
                    .unwrap()
                    .iter()
                    .map(|r| chain_tx::ops::PayoutRecipient {
                        kind: int(&r["kind"]) as u8,
                        id: b32(&r["id"]),
                        bps: int(&r["bps"]) as u16,
                    })
                    .collect()
            };
            let r = &txs["route"];
            let route = PayoutRoute {
                current: rs(&r["current"]),
                next: rs(&r["next"]),
                next_from_day: int(&r["nextFromDay"]) as u32,
            };
            if got == "0x0000" {
                typed::put(s, &keys::payout_route(&p, &[0; 32]), &route).unwrap();
            } else if typed::get::<PayoutRoute, _>(&*s, &keys::payout_route(&p, &[0; 32])).unwrap() != route {
                return Err("payoutSet: a refused PAYOUT_SET changed the route".into());
            }
        }
        if let Some(ru) = txs.get("bound").filter(|b| b.is_number()) {
            let (p, a) = self.binding.expect("a binding the test names");
            let height = int(&e["height"]) as u64;
            let got = chain_exec::bindings::bind(
                s,
                &p,
                &a,
                2,
                [0; 32],
                self.day(slot),
                height,
                &chain_tx::ids::asset_fake6529(),
            )
            .unwrap();
            if u128::from(got) != int(ru) {
                return Err(format!("bound: {got} RU, the log's {ru}"));
            }
        } else if let Some(b) = txs.get("bound") {
            let a: [u8; 20] = bytes(&b["address"]).try_into().unwrap();
            let p = b32(&b["principalId"]);
            if let Some(ru) = txs.get("ru") {
                // draft C's bindingLog: 5.7's binding by its own code, its
                // read and moves the log's RU.
                let block =
                    Block { height: int(&e["height"]) as u64, time_ms: self.sched.slot_start_ms(slot).unwrap() };
                let got = chain_exec::bindings::bind(
                    s,
                    &p,
                    &a,
                    2,
                    [0; 32],
                    self.day(slot),
                    block.height,
                    &chain_tx::ids::asset_fake6529(),
                )
                .unwrap();
                if u128::from(got) != int(ru) {
                    return Err(format!("bound: {got} RU, the log's {ru}"));
                }
            } else {
                let rec = AddressBinding { principal_id: p, via: 1, bound_cycle: self.day(slot), ..Default::default() };
                typed::put(s, &keys::address_binding(&a), &rec).unwrap();
            }
        }
        // draft E's statusLog: O's merge into M at its end, as the
        // reference's stand-in makes it: step 3 deletes O's default route,
        // and step 8 sets O MERGED into M.
        if let Some(m) = txs.get("merged").and_then(Json::as_str) {
            let (from, into) = m.split_once(" into ").unwrap();
            let name = |n: &str| if n == "O" { "MERGED" } else { "MERGING" };
            let _ = from;
            let (o, mi) = (self.account(name("O")), self.account(name(into)));
            chain_state::records::remove(s, &keys::payout_route(&o, &[0; 32])).unwrap();
            let pk = keys::principal(&o);
            let pr = typed::get::<chain_exec::typed::Principal, _>(&*s, &pk).unwrap();
            let merged =
                chain_exec::typed::Principal { status: chain_exec::typed::Principal::MERGED, merged_into: mi, ..pr };
            typed::put(s, &pk, &merged).unwrap();
        }
        // draft C's mergeLog: a merge's start and its run to its end, as
        // 1.13's logs' stand-ins run them; `status` the merging account's
        // after.
        if txs.get("mergeStep1").is_some() || txs.get("merge").is_some() {
            let mut si = serde_json::Map::new();
            for k in ["mergeStep1", "ru", "merge"] {
                if let Some(x) = txs.get(k) {
                    si.insert(k.to_string(), x.clone());
                }
            }
            self.stand_in(s, &Json::Object(si), e, slot)?;
            if let Some(st) = txs.get("status") {
                let from = json_str(&txs["merge"]).split_once(" into ").unwrap().0;
                let pr =
                    typed::get::<chain_exec::typed::Principal, _>(&*s, &keys::principal(&self.account(from))).unwrap();
                if u128::from(pr.status) != int(st) {
                    return Err(format!("merge: status {}, the log's {st}", pr.status));
                }
            }
        }
        // Section 8's incidents, one day each: 7.2's write of the period
        // from the day to the day.
        for i in txs.get("incidents").and_then(Json::as_array).into_iter().flatten() {
            let day = int(&i["day"]) as u32;
            awards::write_incident(s, &b32(&i["account"]), day, day, int(&i["step"]) as u8).unwrap();
        }
        let incident_of =
            |s: &dyn StateWrite, a: &B32| typed::get::<typed::Incident, _>(s, &keys::incident(a)).unwrap();
        let listed = |s: &dyn StateWrite, a: &B32| -> Option<(u128, u128)> {
            let k = keys::settle_account(a);
            chain_state::records::exists(s, &k)
                .unwrap()
                .then(|| typed::get::<typed::SettleAccount, _>(s, &k).unwrap())
                .map(|x| (u128::from(x.index), u128::from(x.buckets)))
        };
        let listed_of = |v: &Json| v.as_object().map(|_| (int(&v["index"]), int(&v["buckets"])));
        // foldReceiverLog's: X's record after the write of its period, and
        // X's listing, which the write leaves as it was.
        // Rule version 1's fault (7.7's `v1SettleLog`): 8.5's incident as a
        // FAULTS item opens it under the block's rule values, then the
        // account's record. The fault's messages are of day N0, the day
        // before the block's.
        if let Some(f) = txs.get("fault") {
            let (rules, day) = (self.sched.rules_at(slot).unwrap(), self.day(slot));
            let a = b32(&f["account"]);
            let step = int(&f["step"]) as u8;
            let done =
                chain_exec::consensus::faults::open_incident(s, rules, day, &a, day - 1, step == 3).unwrap().unwrap();
            let got = (done.account, done.step, done.excludes, done.from_day, done.to_day);
            let want = (a, step, f["excludes"].as_bool().unwrap(), int(&f["fromDay"]) as u32, int(&f["toDay"]) as u32);
            if got != want {
                return Err(format!("fault: {got:?}, the log's {want:?}"));
            }
            if incident_of(&*s, &a) != incident(&txs["incident"]) {
                return Err(format!("Incident[{}]: {:?}", hex(&a), incident_of(&*s, &a)));
            }
        }
        // settleWriteLog's (draft A 7.2, 7.5): a period write on an account
        // while a walk runs, or a wallet's incident move, then the
        // account's record.
        if let Some(w) = txs.get("write") {
            let a = b32(&w["account"]);
            let (from, to, step) = (int(&w["fromDay"]) as u32, int(&w["toDay"]) as u32, int(&w["step"]) as u8);
            awards::write_incident(s, &a, from, to, step).unwrap();
            if incident_of(&*s, &a) != incident(&txs["incident"]) {
                return Err(format!("write: Incident[{}]: {:?}", hex(&a), incident_of(&*s, &a)));
            }
        }
        if let Some(m) = txs.get("move") {
            let (from, to) = (b32(&m["from"]), b32(&m["to"]));
            awards::move_incident(s, &from, &to).unwrap();
            if incident_of(&*s, &to) != incident(&txs["incident"]) {
                return Err(format!("move: Incident[{}]: {:?}", hex(&to), incident_of(&*s, &to)));
            }
        }
        // A currencySwitchLog incident with a `period` is the switch's
        // stand-in (`switch_stand_ins`).
        let other = txs.get("fault").is_some() || txs.get("write").is_some() || txs.get("move").is_some();
        if let Some(rec) = txs.get("incident").filter(|r| !other && r.get("period").is_none()) {
            let x = self.account("X");
            let want = incident(rec);
            awards::write_incident(s, &x, want.from_day, want.to_day, want.step).unwrap();
            if incident_of(&*s, &x) != want {
                return Err(format!("Incident[X]: {:?}", incident_of(&*s, &x)));
            }
            if listed(&*s, &x) != listed_of(&txs["listedX"]) {
                return Err(format!("X's listing: {:?}", listed(&*s, &x)));
            }
        }
        // And after N0's settle: the buckets' records, X's listing gone and
        // its Incident kept.
        if let Some(rec) = txs.get("incidentX") {
            let (b, x) = (self.account("B"), self.account("X"));
            let (k, j) = (b32(&self.keys["K"]), b32(&self.keys["J"]));
            for (holder, want) in
                [((b, k), &txs["bucketBK"]), ((b, j), &txs["bucketBJ"]), ((x, [0; 32]), &txs["bucketXOwn"])]
            {
                let key = keys::bucket(&holder.0, &holder.1);
                let got = chain_state::records::exists(&*s, &key)
                    .unwrap()
                    .then(|| typed::get::<Bucket, _>(&*s, &key).unwrap());
                if got != want.as_object().map(|_| bucket_of(want)) {
                    return Err(format!("a bucket of {holder:?}: {got:?}"));
                }
            }
            if listed(&*s, &x).is_some() || !txs["listedX"].is_null() {
                return Err("X stays listed".into());
            }
            if incident_of(&*s, &x) != incident(rec) {
                return Err(format!("Incident[X] after the settle: {:?}", incident_of(&*s, &x)));
            }
        }
        Ok(())
    }

    /// 3.6's currencySwitchLog stand-ins, as vectors_switch makes them:
    /// - `pending`: T's BALANCE_TRANSFER to an address that never signed,
    ///   `money::credit_address` under the block's rule values, then T's
    ///   debit; its Pending's id the log's;
    /// - `incident` with a `period`: section 8's write of the account's
    ///   period, `[fromDay, toDay, step]`;
    /// - `queue`: 4.4's run of the queue (`items::run_queue`) after the
    ///   block's other system work, within 250,000 RU, at slot 12 alone,
    ///   where the log runs it: the module doc's one exception, since
    ///   production runs it in every block. The items it ran, each one's
    ///   kind and what it returned to whom, its RU; and the block's base
    ///   fees (6.2) and its parent's (`parent_fees`).
    fn switch_stand_ins(
        &self,
        s: &mut dyn StateWrite,
        e: &Json,
        slot: u64,
        parent_fees: &[(u8, u128)],
    ) -> Result<(), String> {
        use chain_exec::typed::{self, Pending};
        use chain_state::{keys, queue};
        let txs = &e["txs"];
        let rules = self.sched.rules_at(slot).unwrap();
        let cur = rules.currency_asset;
        let params = Params::new(rules.clone());
        let block = Block { height: int(&e["height"]) as u64, time_ms: self.sched.slot_start_ms(slot).unwrap() };
        if let Some(p) = txs.get("pending") {
            let t = self.account("T");
            let to: [u8; 20] = bytes(&p["to"]).try_into().unwrap();
            let amount = int(&p["amount"]);
            let got = money::credit_address(s, &to, amount, &t, &block, &params).map_err(|f| format!("{f:?}"))?;
            if got != money::Credited::Pending(b32(&p["id"])) {
                return Err(format!("pending: {got:?}, the log's {}", p["id"]));
            }
            money::debit(s, HolderKind::Principal, &t, &cur, amount).unwrap();
        }
        if let Some(p) = txs.get("incident").and_then(|i| i.get("period")) {
            let p: Vec<u128> = p.as_array().unwrap().iter().map(int).collect();
            let a = b32(&txs["incident"]["account"]);
            awards::write_incident(s, &a, p[0] as u32, p[1] as u32, p[2] as u8).unwrap();
        }
        if let Some(want) = txs.get("queue") {
            // Each item the log ran, before it runs: its kind, and the
            // sender a pending credit returns to.
            let mut to = BTreeMap::new();
            for w in want.as_array().unwrap() {
                let it = queue::item(&*s, queue::EXPIRY, int(&w["bucket"]) as u64, int(&w["seq"]) as u64).unwrap();
                if format!("0x{:04X}", it.kind) != json_str(&w["kind"]) {
                    return Err(format!("queue: an item of kind 0x{:04X}, the log's {}", it.kind, w["kind"]));
                }
                let sender = typed::get::<Pending, _>(&*s, &keys::pending(&it.object_ref)).unwrap().sender;
                if sender != b32(&w["result"]["to"]) {
                    return Err(format!(
                        "queue: the credit returns to {}, the log's {}",
                        hex(&sender),
                        w["result"]["to"]
                    ));
                }
                *to.entry(sender).or_insert(0) += int(&w["result"]["returned"]);
            }
            let before: Vec<u128> =
                to.keys().map(|a| money::balance(&*s, HolderKind::Principal, a, &cur).unwrap()).collect();
            let held = chain_exec::tdh::HeldLists::new();
            let env =
                chain_exec::Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
            let ran = chain_exec::items::run_queue(s, &env, u64::from(rules.system_chunk_items), 250_000).unwrap();
            let logged: Vec<(u64, u64)> =
                want.as_array().unwrap().iter().map(|w| (int(&w["bucket"]) as u64, int(&w["seq"]) as u64)).collect();
            if (&ran.ran, u128::from(ran.work)) != (&logged, int(&txs["queueRu"])) {
                return Err(format!("queue: {ran:?}, the log's {logged:?} at {} RU", txs["queueRu"]));
            }
            for ((a, returned), b) in to.iter().zip(before) {
                let after = money::balance(&*s, HolderKind::Principal, a, &cur).unwrap();
                if after - b != *returned {
                    return Err(format!("queue: {} returned to {}, the log's {returned}", after - b, hex(a)));
                }
            }
        }
        let fees_are = |got: &[(u8, u128)], want: &Json| -> bool {
            let w = want.as_object().unwrap();
            got.len() == w.len() && got.iter().all(|(id, x)| w.get(&id.to_string()).map(int) == Some(*x))
        };
        if let Some(w) = txs.get("parentBaseFees") {
            if !fees_are(parent_fees, w) {
                return Err(format!("the parent's base fees {parent_fees:?}, the log's {w}"));
            }
        }
        if let Some(w) = txs.get("baseFees") {
            let got = base_fees(&*s, rules).unwrap();
            if !fees_are(&got, w) {
                return Err(format!("the block's base fees {got:?}, the log's {w}"));
            }
        }
        Ok(())
    }

    /// The block, checked against the log; its diff when it is valid.
    fn account(&self, name: &str) -> B32 {
        b32(&self.accounts[name])
    }

    /// 1.13's logs' stand-ins for other sections' steps (5.7): `held`, the
    /// account becomes HELD; `merged`, "M into Q", a merge run to its end
    /// through MERGE_WORK; `bound`, "X's address to Q", the address bound
    /// to the principal as the binding step binds one.
    fn stand_in(&self, s: &mut dyn StateWrite, si: &Json, e: &Json, slot: u64) -> Result<(), String> {
        use chain_exec::bindings;
        use chain_exec::typed::{self, Principal};
        use chain_state::keys;
        let block = Block { height: int(&e["height"]) as u64, time_ms: self.sched.slot_start_ms(slot).unwrap() };
        // In the reference's order, a merge before a binding: the JSON
        // object's own order is lost (serde_json sorts its keys).
        let order = [
            "held",
            "merged",
            "bound",
            "mergeStep1",
            "ru",
            "merge",
            "mergeNotes",
            "boundYToQ2",
            "identityCreateByZ",
            "unbound",
            "active",
            "policySet",
        ];
        if let Some(k) = si.as_object().unwrap().keys().find(|k| !order.contains(&k.as_str())) {
            return Err(format!("a stand-in the replay doesn't run: {k}"));
        }
        for k in order.iter().filter(|k| si.get(**k).is_some()) {
            let text = si[*k].as_str().unwrap_or("");
            match *k {
                "held" => {
                    let p = self.account(text);
                    let pr = typed::get::<Principal, _>(&*s, &keys::principal(&p)).unwrap();
                    typed::put(s, &keys::principal(&p), &Principal { status: Principal::HELD, ..pr }).unwrap();
                }
                "merged" => {
                    let (from, into) = text.split_once(" into ").unwrap();
                    let (q, p) = (self.account(from), self.account(into));
                    bindings::rule::start_merge(s, &p, &q, self.day(slot), block, &chain_tx::ids::asset_fake6529())
                        .unwrap();
                    while chain_state::records::exists(&*s, &keys::merge_work()).unwrap() {
                        let cooldown = Params::with_later_ops().handle_cooldown_ms;
                        let big = 1_000_000_000;
                        bindings::merge::step(
                            s,
                            big,
                            big,
                            chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding().min_room(),
                            block.time_ms,
                            block.height,
                            cooldown,
                            &mut vec![],
                            &chain_tx::ids::asset_fake6529(),
                            false,
                        )
                        .unwrap();
                    }
                }
                "bound" => {
                    let (from, into) = text.split_once("'s address to ").unwrap();
                    let a: [u8; 20] = self.account(from)[12..].try_into().unwrap();
                    let p = self.account(into);
                    bindings::bind(
                        s,
                        &p,
                        &a,
                        2,
                        [0; 32],
                        self.day(slot),
                        block.height,
                        &chain_tx::ids::asset_fake6529(),
                    )
                    .unwrap();
                }
                // The edge log's: a merge's step 1 alone, with its RU.
                "mergeStep1" => {
                    let (from, into) = text.split_once(" into ").unwrap();
                    let (q, p) = (self.account(from), self.account(into));
                    let (ru, _) =
                        bindings::rule::start_merge(s, &p, &q, self.day(slot), block, &chain_tx::ids::asset_fake6529())
                            .unwrap();
                    assert_eq!(u128::from(ru), int(&si["ru"]), "the merge's start");
                }
                "ru" | "mergeNotes" => {}
                "merge" => {
                    while chain_state::records::exists(&*s, &keys::merge_work()).unwrap() {
                        let cooldown = Params::with_later_ops().handle_cooldown_ms;
                        let big = 1_000_000_000;
                        bindings::merge::step(
                            s,
                            big,
                            big,
                            chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding().min_room(),
                            block.time_ms,
                            block.height,
                            cooldown,
                            &mut vec![],
                            &chain_tx::ids::asset_fake6529(),
                            false,
                        )
                        .unwrap();
                    }
                }
                "boundYToQ2" => {
                    let a: [u8; 20] = self.account("Y")[12..].try_into().unwrap();
                    // boundCycle N0, the log's first day, as the reference's
                    // stand-in binds it.
                    let moved = bindings::bind(
                        s,
                        &self.account("Q2"),
                        &a,
                        2,
                        [0; 32],
                        self.day(0),
                        block.height,
                        &chain_tx::ids::asset_fake6529(),
                    )
                    .unwrap();
                    assert_eq!(u128::from(moved), int(&si[*k]["ru"]), "the binding's read and move");
                }
                "identityCreateByZ" => self.create_by_z(s, &si[*k], block),
                "unbound" => {
                    let (w, from) = text.split_once(" from ").unwrap();
                    let a: [u8; 20] = bytes(&self.wallets[w]).try_into().unwrap();
                    bindings::unbind(s, &self.account(from), &a, block.time_ms, &chain_exec::tdh::HeldLists::new())
                        .unwrap();
                }
                "active" => {
                    let p = self.account(text);
                    let pr = typed::get::<Principal, _>(&*s, &keys::principal(&p)).unwrap();
                    typed::put(s, &keys::principal(&p), &Principal { status: Principal::ACTIVE, ..pr }).unwrap();
                }
                // draft C: 1.9's POLICY_SET as the reference's stand-in
                // makes it: P's MONEY rule to become 1 of its 3 members, a
                // weakening, pending for policyDelayMs.
                "policySet" => self.weaken(s, text, block)?,
                _ => unreachable!(),
            }
        }
        Ok(())
    }

    /// The delivery log's pending weakening of P's policy (1.9): its MONEY
    /// rule, 2 of A, B and C, to become 1 of them; its other rules as they
    /// are. It waits for `policyDelayMs`, so the policy in force governs.
    fn weaken(&self, s: &mut dyn StateWrite, text: &str, block: Block) -> Result<(), String> {
        use chain_exec::policy;
        use chain_exec::typed::{AccountPolicy, PendingPolicy};
        use chain_tx::shared::PolicyNode;
        let p = self.account("P");
        let rec = policy::settled(policy::record(&*s, &p).unwrap().expect("P's policy"), block.time_ms).unwrap();
        let mut new = rec.policy.clone();
        let member = |i: u8| PolicyNode::new(1, vec![], vec![i]);
        new.set_rule(1, vec![member(0), member(1), member(2), PolicyNode::new(4, vec![0, 1, 2], vec![1])]);
        assert!(!policy::strengthening(&rec.policy, &new).strengthens, "a weakening");
        let params = Params::new(self.sched.rules_at(0).unwrap().clone());
        let waiting = policy::pending(PendingPolicy::WEAKENING, new, block.time_ms, params.policy_delay_ms).unwrap();
        let want = format!("weakens: pending until {}", waiting.applies_at_ms);
        if text != want {
            return Err(format!("policySet: {want}, the log's {text}"));
        }
        policy::put(s, &p, &AccountPolicy { pending: Some(waiting), ..rec }).unwrap();
        Ok(())
    }

    /// The edge log's IDENTITY_CREATE by Z's wallet, by its handler as the
    /// reference calls it: day N0 - 1, which Meta names, is Z's cluster
    /// alone (`OneLeaf`), its TdhDay record held only while the handler
    /// runs, as the reference keeps none. Its opWork, new state bytes and
    /// principal are the log's.
    fn create_by_z(&self, s: &mut dyn StateWrite, want: &Json, block: Block) {
        use chain_exec::handlers::{self, Cx};
        use chain_exec::meter::{Meter, Metered};
        use chain_exec::typed::{self, Meta, TdhDay};
        use chain_state::keys;
        let za: [u8; 20] = self.account("Z")[12..].try_into().unwrap();
        let n = typed::get::<Meta, _>(&*s, &keys::meta()).unwrap().tdh_cycle_current;
        let dk = keys::tdh_day(n);
        typed::put(s, &dk, &TdhDay { wallet_count: 1, ..TdhDay::default() }).unwrap();
        let tx_id = keccak256(b"P61 award edge IDENTITY_CREATE by Z");
        let h = chain_tx::header::TxHeader {
            key_type: 1,
            key_id: chain_tx::hash::address_word(&za),
            ..chain_tx::header::TxHeader::default()
        };
        let signer = chain_exec::Signer::PreIdentity { address: za };
        let params = Params::new(self.sched.rules_at(0).unwrap().clone());
        let meter = Meter::new(u64::MAX, 90_000, 50);
        meter
            .add(chain_exec::work::base_op_work_in(chain_tx::ops::code::IDENTITY_CREATE, &params.rules).unwrap())
            .unwrap();
        let tdh = OneLeaf(za);
        let cx = Cx {
            header: &h,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let op = chain_tx::ops::Op::IdentityCreate(chain_tx::ops::IdentityCreate {
            legacy_id: [0; 16],
            handle: String::new(),
            profile_doc_cid: vec![],
        });
        let d = {
            let mut o = Overlay::new(&*s);
            handlers::run(&mut Metered::new(&mut o, &*s, &meter), &cx, &op).unwrap();
            o.into_diff()
        };
        for (k, v) in &d {
            match v {
                Some(v) => s.set(k, v.clone()).unwrap(),
                None => s.delete(k).unwrap(),
            }
        }
        s.delete(&dk).unwrap();
        let p = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PRINCIPAL);
        assert_eq!(b32(&want["principal"]), p, "PZ");
        let got = (u128::from(meter.op_work()), u128::from(meter.state_bytes()));
        assert_eq!(got, (int(&want["opWork"]), int(&want["stateBytes"])), "IDENTITY_CREATE by Z");
    }

    /// A block's signed transactions (1.13's logs), each from admission on
    /// against the state so far: step 9 at the floors' base fees with no RU
    /// before it, the envelope, the reservation, the handler and the
    /// charge, the tip to the block's proposer key. Each one's codes,
    /// `ruUsed`, fee paid and refund are the log's.
    fn transactions(&self, s: &mut dyn StateWrite, list: &[Json], e: &Json, slot: u64) -> Result<(), String> {
        use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
        use chain_exec::tdh::HeldLists;
        use chain_exec::{tx, Env, Fail, TxOutcome};
        let mut rules = self.sched.rules_at(slot).unwrap().clone();
        rules.network_id = self.network;
        let params = Params::new(rules.clone());
        let block = Block { height: int(&e["height"]) as u64, time_ms: self.sched.slot_start_ms(slot).unwrap() };
        let p = &e["proposer"];
        let proposer = (b32(&p["account"]), b32(&p["keyId"]));
        let fee_rules = FeeRules::v1();
        let code = |v: &Json| u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        for t in list {
            let at = t["step"].as_str().unwrap_or("");
            let raw = bytes(&t["signedTx"]);
            let fees =
                BlockFees { fee_rules: &fee_rules, base_fees: fee_rules.first_base_fees(), ru_so_far: 0, proposer };
            let (a, signers) = match tx::admit_signed_at(&*s, &raw, &rules, &block, &chain_tx::sig::Native) {
                Ok(x) => x,
                Err(Fail::Rule(r)) => {
                    if (r.code, u128::from(r.detail)) != (code(&t["code"]), int(&t["detail"])) {
                        return Err(format!(
                            "{at}: refused {:#06x} detail {:#x}, the log's {}",
                            r.code, r.detail, t["code"]
                        ));
                    }
                    continue;
                }
                Err(Fail::Stop(x)) => return Err(format!("{at}: the block stops: {x}")),
            };
            let env =
                Env { block, params: &params, tdh: &HeldLists::new(), entry_ordinal: &chain_exec::EntryOrdinal::new() };
            let fee = FeeStep::new(&fees, signers.fee_allowance, &rules);
            match tx::execute_charged(&*s, &env, &a, &signers.cosigners, &fee).map_err(|x| format!("{at}: {x}"))? {
                TxOutcome::Inadmissible(r) => {
                    // chain-tx's reading of the code agrees: step 9's
                    // refusal, nothing written and nothing paid (1.13).
                    if !chain_tx::codes::is_inadmissible_for(a.op.code(), r.code) {
                        return Err(format!("{at}: step 9 {:#06x}, which chain-tx reads as a handler's", r.code));
                    }
                    if (r.code, u128::from(r.detail)) != (code(&t["code"]), int(&t["detail"])) {
                        return Err(format!(
                            "{at}: step 9 {:#06x} detail {:#x}, the log's {}",
                            r.code, r.detail, t["code"]
                        ));
                    }
                }
                TxOutcome::Executed(x) => {
                    if code(&t["code"]) != 0 {
                        return Err(format!("{at}: executed, the log's {}", t["code"]));
                    }
                    if x.code != code(&t["handlerCode"]) {
                        return Err(format!("{at}: the handler {:#06x}, the log's {}", x.code, t["handlerCode"]));
                    }
                    if chain_tx::codes::is_inadmissible_for(a.op.code(), x.code) {
                        return Err(format!("{at}: the handler {:#06x}, which chain-tx reads as step 9's", x.code));
                    }
                    let c = x.fee.unwrap();
                    let got = (u128::from(x.ru_used), c.charge, c.refund);
                    let want = (int(&t["ruUsed"]), int(&t["feePaid"]), int(&t["refund"]));
                    if got != want {
                        return Err(format!("{at}: ruUsed, fee paid and refund {got:?}, the log's {want:?}"));
                    }
                    // Wherever the log gives them: the opWork, the reserve
                    // (the charge and its refund), the new state bytes
                    // `ruUsed` counts, the handler's and the envelope's, and
                    // a claim's claimed amount, read before the diff.
                    if let Some(w) = t.get("opWork") {
                        if u128::from(x.op_work) != int(w) {
                            return Err(format!("{at}: opWork {}, the log's {w}", x.op_work));
                        }
                    }
                    if let Some(r) = t.get("reserve") {
                        if c.charge + c.refund != int(r) {
                            return Err(format!("{at}: reserve {}, the log's {r}", c.charge + c.refund));
                        }
                    }
                    for (name, got) in [("stateBytes", x.handler_bytes), ("envelopeStateBytes", x.envelope_bytes)] {
                        if let Some(w) = t.get(name) {
                            if u128::from(got) != int(w) {
                                return Err(format!("{at}: {name} {got}, the log's {w}"));
                            }
                        }
                    }
                    if let (Some(cl), chain_tx::ops::Op::AwardClaim(o)) = (t.get("claimed"), &a.op) {
                        let account = chain_exec::delivery::account_of(&a.tx.header);
                        let claimable = chain_exec::delivery::get(&*s, &account, &chain_tx::ids::asset_fake6529())
                            .unwrap()
                            .claimable;
                        let got = o.claimed(claimable).unwrap();
                        if got != int(cl) {
                            return Err(format!("{at}: claimed {got}, the log's {cl}"));
                        }
                    }
                    for (k, v) in &x.diff {
                        match v {
                            Some(v) => s.set(k, v.clone()).unwrap(),
                            None => s.delete(k).unwrap(),
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// 1.13's logs: each named account's AwardDelivery record,
    /// its mode, and its claimable, `Balance[27, account, currencyAsset]`,
    /// are the log's.
    fn check_delivery(&self, e: &Json, at: &str) {
        use chain_exec::typed::{self, AwardDelivery};
        use chain_state::keys;
        let cur = self.sched.rules_at(int(&e["slot"]) as u64).unwrap().currency_asset;
        let Some(want) = e.get("awardDelivery") else { return };
        for (name, r) in want.as_object().unwrap() {
            let a = self.account(name);
            let k = keys::award_delivery(&a);
            let mode = chain_state::records::exists(&self.s, &k)
                .unwrap()
                .then(|| typed::get::<AwardDelivery, _>(&self.s, &k).unwrap().mode);
            let claimable = money::balance(&self.s, HolderKind::Claimable, &a, &cur).unwrap();
            let got = (mode.is_some() || claimable > 0).then(|| (mode.unwrap_or(1), claimable));
            let want = (!r.is_null()).then(|| (int(&r["mode"]) as u8, r.get("claimable").map_or(0, int)));
            assert_eq!(got, want, "{at}: {name}'s AwardDelivery and claimable");
        }
        // The accounts' balances the log shows: a principal's, or an
        // address account's at its address; and the pools.
        for (name, x) in e["balances"].as_object().unwrap() {
            let h = match name.as_str() {
                "FEE_POOL" => (HolderKind::System, fees::fee_pool()),
                "FORFEIT_POOL" => (HolderKind::System, settle::forfeit_pool()),
                n if self.accounts.get(n).is_some() => {
                    let a = self.account(n);
                    let kind = if a[..12] == [0; 12] { HolderKind::Address } else { HolderKind::Principal };
                    (kind, a)
                }
                _ => continue,
            };
            assert_eq!(money::balance(&self.s, h.0, &h.1, &cur).unwrap(), int(x), "{at}: {name}'s balance");
        }
    }

    /// currencySwitchLog's records after a block: both Asset records, the
    /// deletion's cursor, and the $fake6529 balances left while the
    /// deletion runs.
    fn check_switch(&self, e: &Json, at: &str) {
        use chain_exec::typed::{self, Asset};
        use chain_state::keys::{self, family};
        if let Some(want) = e.get("assets") {
            for (name, asset) in [("fake6529", chain_tx::ids::asset_fake6529()), ("6529", chain_tx::ids::asset_6529())]
            {
                let k = keys::asset(&asset);
                let got = chain_state::records::exists(&self.s, &k)
                    .unwrap()
                    .then(|| typed::get::<Asset, _>(&self.s, &k).unwrap())
                    .map(|a| (a.issued, a.burned));
                let w = &want[name];
                let w = (!w.is_null()).then(|| (int(&w["issued"]), int(&w["burned"])));
                assert_eq!(got, w, "{at}: Asset[{name}]'s issued and burned");
            }
        }
        if let Some(want) = e.get("currencySwitch") {
            match switch::cursor(&self.s).unwrap() {
                Some(c) => switch_check::cursor_eq(&c, want, at),
                None => assert!(want.is_null(), "{at}: no CurrencySwitch"),
            }
        }
        if let Some(want) = e.get("fake6529Balances") {
            let fake = chain_tx::ids::asset_fake6529();
            let mut got: Vec<(u8, B32)> = self
                .s
                .entries()
                .unwrap()
                .into_iter()
                .filter(|(k, _)| keys::family_of(k) == Some(family::BALANCE) && k[35..67] == fake)
                .map(|(k, _)| (k[2], k[3..35].try_into().unwrap()))
                .collect();
            got.sort();
            let mut w: Vec<(u8, B32)> = want
                .as_array()
                .unwrap()
                .iter()
                .inspect(|b| assert_eq!(b32(&b["assetId"]), fake))
                .map(|b| (int(&b["holderKind"]) as u8, b32(&b["holder"])))
                .collect();
            w.sort();
            assert_eq!(got, w, "{at}: the $fake6529 balances left");
        }
    }

    fn block(&mut self, e: &Json, at: &str) -> Option<Diff> {
        if let Some(w) = e.get("slotWeight") {
            self.weights.insert(int(&e["slot"]) as u64, int(w));
        }
        let mut o = Overlay::new(&self.s);
        let out = self.run(&mut o, e);
        if let Some(code) = e.get("invalid") {
            assert_eq!(out.err().as_deref(), code.as_str(), "{at}: invalid");
            assert_eq!(self.s.roots().0, b32(&e["appStateRoot"]), "{at}: the parent's state stays");
            return None;
        }
        let credits = out.unwrap_or_else(|c| panic!("{at}: refused {c}"));
        let d = o.into_diff();
        let earned = self.earned.borrow_mut().take().expect("a valid block's end");
        let before = self.s.copy_full();
        self.s.apply(&d).unwrap();
        self.parent = int(&e["slot"]) as u64;
        earned_is_written(&earned, &before, &self.s, &d, at);
        // The block's AUTH section, after its end (the logs' stand-in).
        if let Some(list) = e.get("authorizationChanges") {
            let m = self.names.get_or_insert_with(BTreeMap::new);
            for (k, a) in auth_changes(list) {
                match a {
                    Some(a) => m.insert(k, a),
                    None => m.remove(&k),
                };
            }
        }
        // The credits, each for its vote's slot and key.
        let want: Vec<(B32, u128)> =
            e["feeCredits"].as_array().unwrap().iter().map(|c| (b32(&c["keyId"]), int(&c["amount"]))).collect();
        assert_eq!(credits, want, "{at}: feeCredits");
        let n = self.s.entries().unwrap().len() as u128;
        self.check_delivery(e, at);
        self.check_switch(e, at);
        assert_eq!(n, int(&e["n"]), "{at}: records");
        assert_eq!(self.s.roots().0, b32(&e["appStateRoot"]), "{at}: appStateRoot");
        Some(d)
    }
}

/// Every block of `name`, whose stand-in fee `payer` pays; the blocks
/// with no settle and no other stand-in transaction.
fn replay_block_ends(name: &str, payer: &str) -> usize {
    replay(name, payer, &[])
}

/// `replay_block_ends` with 7.7's system budgets for the settle's chunks
/// at the slots `budgets` names.
fn replay(name: &str, payer: &str, budgets: &[(u64, u64)]) -> usize {
    let v = section_7();
    replay_log(&v["7"][name], name, payer, budgets)
}

/// `replay_log` with every block at a budget no walk reaches, as draft A's
/// fold, range and theft runs give each block (`big`).
fn replay_big(log: &Json, name: &str) -> usize {
    let budgets: Vec<(u64, u64)> =
        log["log"].as_array().unwrap()[1..].iter().map(|e| (int(&e["slot"]) as u64, 1_000_000_000)).collect();
    replay_log(log, name, "payer", &budgets)
}

/// `replay` of a log value `log`, named `name` in the failures.
fn replay_log(log: &Json, name: &str, payer: &str, budgets: &[(u64, u64)]) -> usize {
    replay_log_with(log, name, payer, budgets, None)
}

/// `replay_log` with foldWalk's binding (`Chain::binding`).
fn replay_log_with(
    log: &Json,
    name: &str,
    payer: &str,
    budgets: &[(u64, u64)],
    binding: Option<(B32, [u8; 20])>,
) -> usize {
    let mut ch = Chain::new(log, payer);
    ch.binding = binding;
    ch.budgets.extend(budgets.iter().copied());
    let entries = &log["log"].as_array().unwrap()[1..];
    for (i, e) in entries.iter().enumerate() {
        let at = format!("{name} block {}: {}", i + 1, e["step"].as_str().unwrap_or(""));
        ch.block(e, &at);
    }
    entries.len()
}

/// A log of 7.7's off-roster vectors at `path` in section 7, under its
/// own rule values beside LOG_RULES, with the reference's own budget for every block (`budget=big`, 10^9 RU): the
/// settle's chunks run whole, and the best-effort walk's room is all but
/// the settle's work, so its share alone caps it. Each block's app state
/// root, records, settle units and best-effort walk units against the
/// log's.
fn replay_off(path: &[&str]) -> usize {
    let v = section_7();
    let log = path.iter().fold(&v["7"], |x, k| &x[*k]);
    let name = path.join(".");
    let mut ch = Chain::new(log, "off payer");
    let entries = &log["log"].as_array().unwrap()[1..];
    for e in entries {
        ch.budgets.insert(int(&e["slot"]) as u64, 1_000_000_000);
    }
    for (i, e) in entries.iter().enumerate() {
        let at = format!("{name} block {}: {}", i + 1, e["step"].as_str().unwrap_or(""));
        ch.block(e, &at);
    }
    entries.len()
}

/// The units of the best-effort walk in a log of section 7, block by block.
fn off_units(path: &[&str]) -> Vec<Json> {
    let v = section_7();
    let log = path.iter().fold(&v["7"], |x, k| &x[*k]);
    log["log"].as_array().unwrap()[1..]
        .iter()
        .filter_map(|e| e.get("offRosterWalk"))
        .flat_map(|w| w["units"].as_array().unwrap().clone())
        .collect()
}

/// "1".awardDelivery's log named `name` (1.13), its signed transactions
/// on the vectors' network.
fn replay_awards(name: &str) -> usize {
    let (mut ch, entries) = awards_chain(name);
    if name == "switchLog" {
        // Day N0's settle one unit a block: a budget of 100 RU in its
        // blocks, slots 6 to 9, as vectors_awards runs them.
        ch.budgets.extend((6..=9).map(|s| (s, 100)));
    }
    for (i, e) in entries.iter().enumerate() {
        let at = format!("{name} block {}: {}", i + 1, e["step"].as_str().unwrap_or(""));
        ch.block(e, &at);
    }
    entries.len()
}

/// The chain of "1".awardDelivery's log named `name`, before its first
/// block, and its blocks.
fn awards_chain(name: &str) -> (Chain, Vec<Json>) {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    // Its claimables pass 2^64: every long integer read as a string.
    let v: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    let ad = &v["1"]["awardDelivery"];
    let mut accounts = ad["accounts"].clone();
    if name == "edgeLog" {
        // The edge log's accounts, as vectors_awards names them.
        let w = |n: &str| hex(&chain_tx::hash::address_word(&bytes(&ad["wallets"][n]).try_into().unwrap()));
        let mut a = serde_json::Map::new();
        for n in ["E1", "F1", "H2", "U2", "Q2", "M2"] {
            // `_id("edge E")` for E1, and so on.
            let label = format!("P61 award edge {}", &n[..1]);
            a.insert(n.into(), Json::String(hex(&keccak256(label.as_bytes()))));
        }
        // draft C's E2, whose route is at 3.2's ceiling, and draft E's E3,
        // whose route of 32 addresses never signed: `_id("edge E2")`.
        for n in ["E2", "E3"] {
            a.insert(n.into(), Json::String(hex(&keccak256(format!("P61 award edge {n}").as_bytes()))));
        }
        a.insert("Y".into(), Json::String(w("y")));
        a.insert("Z".into(), Json::String(w("z")));
        let pz = chain_tx::ids::object_id(
            &keccak256(b"P61 award edge IDENTITY_CREATE by Z"),
            0,
            chain_tx::ids::kind::PRINCIPAL,
        );
        a.insert("PZ".into(), Json::String(hex(&pz)));
        accounts = Json::Object(a);
    }
    // draft E's switchLog and capLog: their accounts, `_id("switch W1")`
    // and so on, and capLog's own rule values.
    let label = |l: &str| Json::String(hex(&keccak256(format!("P61 award {l}").as_bytes())));
    match name {
        "switchLog" => accounts = serde_json::json!({"W1": label("switch W1"), "W2": label("switch W2")}),
        "capLog" => accounts = serde_json::json!({"C1": label("cap C1"), "QA": label("cap QA")}),
        _ => {}
    }
    let (list, rules) = match &ad[name] {
        Json::Object(o) => (o["log"].clone(), o["rules"].clone()),
        list => (list.clone(), Json::Null),
    };
    let log = serde_json::json!({"log": list, "accounts": accounts, "rules": rules});
    let mut ch = Chain::new(&log, "award payer");
    ch.network = b32(&v["1"]["network"]["validator2"]["networkId"]);
    ch.wallets = ad["wallets"].clone();
    (ch, log["log"].as_array().unwrap()[1..].to_vec())
}

#[test]
fn a_shared_accounts_claim_reads_no_binding_of_its_signer() {
    // 1.10, 1.13: the 0x2101 check reads the signing address's binding
    // only at principal zero, as step9.py does. At draft E a shared account
    // has no award operation: S's AWARD_DELIVERY_SET and AWARD_CLAIM in the
    // delivery log's slot 1, signed by J and K, fail 0x0205 at signer
    // resolution, which reads no member's binding. A witness of what the
    // block reads, without J's AddressBinding, runs it and gives the same
    // writes.
    use chain_state::state::StateView;
    use chain_state::Recorder;
    let (mut ch, entries) = awards_chain("log");
    let at = entries.iter().position(|e| int(&e["slot"]) == 1).unwrap();
    for (i, e) in entries[..at].iter().enumerate() {
        ch.block(e, &format!("log block {}", i + 1));
    }
    let e = &entries[at];
    let refused = |t: &&Json| json_str(&t["step"]).starts_with("S ") && t["code"] == "0x0205";
    let n = e["txs"]["transactions"].as_array().unwrap().iter().filter(refused).count();
    assert_eq!(n, 2, "S's two award operations are in slot 1, refused 0x0205");
    let step = |view: &dyn StateView| -> Result<Diff, ExecError> {
        let mut o = Overlay::new(view);
        ch.try_run(&mut o, e)?.unwrap_or_else(|c| panic!("refused: {c}"));
        Ok(o.into_diff())
    };
    let full = ch.s.copy_full();
    let rec = Recorder::new(&full);
    let diff = step(&rec).unwrap();
    let mut keep = rec.keys();
    keep.extend(diff.keys().cloned());
    let j: [u8; 20] = bytes(&ch.wallets["J"]).try_into().unwrap();
    keep.remove(&chain_state::keys::address_binding(&j));
    assert_eq!(step(&full.witness(&keep)), Ok(diff));
}

#[test]
fn the_award_delivery_log() {
    // 1.13: AWARD_DELIVERY_SET to CLAIM for six accounts, the
    // settles adding to claimable, AUTO again with claimable outstanding,
    // AWARD_CLAIM's refusals (0x2907, 0x0212, 0x1007, 0x2109, 0x210C,
    // 0x2101) and its payouts by route, a merge and a binding moving
    // claimables, and each account's mode and claimable after every block:
    // since draft F the claimable is Balance[CLAIMABLE, account, currency],
    // holder kind 27, with no CLAIM_POOL (`check_delivery`).
    let v = section_7();
    assert_eq!(int(&v["1"]["awardDelivery"]["claimableHolderKind"]), u128::from(HolderKind::Claimable as u8));
    assert_eq!(replay_awards("log"), 15);
}

#[test]
fn the_switch_log() {
    // draft E 1.13: each settle unit reads the mode in its own block. W1,
    // in AUTO, has its key bucket paid by its route and then sets CLAIM:
    // its own bucket's release joins its claimable. W2, in CLAIM, has its
    // key bucket's payout join its claimable, then sets AUTO, and its own
    // bucket pays its release and the whole claimable in the same settle.
    assert_eq!(replay_awards("switchLog"), 9);
}

#[test]
fn the_cap_log() {
    // draft E 1.13, under maxPayoutRecipients 4 and maxPayoutCredits 4:
    // step 9 counts QA's part as one credit, since its five parts pass the
    // credits left; the handler, paying the smaller rest, expands it to B1
    // and B2, which spends maxCredits, and the parts past it go to C1.
    assert_eq!(replay_awards("capLog"), 1);
}

#[test]
fn the_award_edge_log() {
    // 1.13's other rules: a claim below its reserve (0x0305), one whose
    // credits pass its least maxWork (0x1009), a level-one expansion
    // within maxCredits, a rest of 0, a claim with a tip at principal
    // zero; HELD, MERGING (0x020A) and ACTIVE again; a merge, a binding
    // and IDENTITY_CREATE moving claimables; and the settle paying an
    // AUTO account's claimable, HELD or not.
    assert_eq!(replay_awards("edgeLog"), 7);
}

#[test]
fn the_fee_share_log() {
    // Shares open each block, a vote is paid late within its window, an
    // empty slot has no share, and a closed share's unpaid part joins the
    // next block's.
    assert_eq!(replay_block_ends("feeShareLog", "fee payer"), 5);
}

#[test]
fn the_zero_weight_log() {
    // A share of amount 0 and totalWeight 0 has no record and reads as
    // zero, and the next block's link stores it.
    let v = section_7();
    let payer = v["7"]["zeroWeightLog"]["log"].as_array().unwrap().len();
    assert!(payer > 1);
    assert_eq!(replay_block_ends("zeroWeightLog", "zero payer"), payer - 1);
}

#[test]
fn the_account_change_log() {
    // A key whose account changes during a day: the day's weight stays
    // with its KeyDay's account, later fees go to the new account's
    // bucket, and the settle pays both.
    assert_eq!(replay_block_ends("accountChangeLog", "change payer"), 4);
}

#[test]
fn the_credit_day_log() {
    // A bucket a credit enrolls before weight for an earlier day keeps the
    // credit's day as its lastDay.
    assert_eq!(replay_block_ends("creditDayLog", "credit payer"), 7);
}

#[test]
fn the_empty_start_log() {
    // A settle that starts with no account listed finishes in its block.
    assert_eq!(replay_block_ends("emptyStartLog", "empty payer"), 4);
}

#[test]
fn the_vote_day_log() {
    // A block that includes a vote for a day whose settle has started is
    // invalid, 0x0413 VOTE_DAY_CLOSED, and so is one with a vote for slot
    // 0, the anchor's, 0x0414 VOTE_SLOT_ZERO; each changes nothing. At
    // draft H two more at slot 8: a vote for slot 0 there, and a second
    // vote for the closed day.
    let v = section_7();
    let invalid =
        |code: &str| v["7"]["voteDayLog"]["log"].as_array().unwrap().iter().filter(|e| e["invalid"] == code).count();
    assert_eq!((invalid("0x0413"), invalid("0x0414")), (2, 2));
    assert_eq!(replay_block_ends("voteDayLog", "vote payer"), 11);
}

#[test]
fn the_fold_log() {
    // draft C: a key bucket whose key its account's authorization stops
    // naming folds into the own bucket, which pays it by the default route
    // the same day; a key named throughout keeps its bucket, idle or not.
    // Slot 6's chunk runs at 7.7's 12,500 RU: the block's shared
    // reads, 2,500, the account's turn, 2,000, and two folds of 4,000.
    assert_eq!(replay("foldLog", "fold payer", &[(6, 12_500)]), 12);
}

#[test]
fn an_exact_folds_settled_receiver_is_flattened_with_its_parts() {
    // `Unit::Exact`'s flattening (`settled_parts`, as the node's index
    // flattens it). No log's exact fold moves award parts: its receiving
    // bucket is always an own bucket (`fold_own_exact` settles the
    // receiver's own bucket), and an own bucket takes no award days
    // (`settle_bucket`'s award_to is first - 1 for key zero). So the counted
    // walks' Exact units carry all-zero parts, which `Cut` leaves out. This
    // holds the flattening to a constructed Exact whose receiving unit
    // carries parts: they reach the receiver's (account, key), and the fold
    // and passed path add none.
    use settle::{AwardParts, Unit};
    let (a, to, k) = ([0xa1; 32], [0xb2; 32], [0x4b; 32]);
    let parts = AwardParts { proposer_issued: 3, voter_issued: 5, proposer_returned: 7, voter_returned: 11 };
    let dest = Unit::Settled {
        account: to,
        key_id: k,
        first: N0,
        cycle: N0,
        award: 26,
        parts,
        released: 0,
        fees: 0,
        forfeited: 0,
        charged: 0,
        unvested: 26,
        removed: false,
        claimable_paid: 0,
        credits: vec![],
        days: vec![],
    };
    let fold = Unit::Folded { account: a, key_id: [0; 32], to, to_key: [0; 32], forfeited: 0, unvested: 9, fees: 0 };
    let passed = Unit::Passed {
        account: to,
        key_id: [0; 32],
        first: N0 + 1,
        last: N0 + 1,
        released: 1,
        forfeited: 0,
        fees: 0,
        credits: vec![],
    };
    let exact = Unit::Exact { dest: Some(Box::new(dest)), fold: Box::new(fold), passed: Some(Box::new(passed)) };
    let mut out = Vec::new();
    settled_parts(&exact, &mut out);
    assert_eq!(out, vec![(to, k, parts)]);
}

#[test]
fn every_walk_pays_each_key_what_its_start_cut() {
    // The awards archive's key table (`Started.read`, `settle::shares`):
    // what the start says each key takes, summed over its walk's days, is
    // what its units pay it, and each day's paid_issue and paid_return are
    // its keys' shares, in every walk of these logs that starts and
    // finishes in the log (`Cut`). They hold a walk of several days
    // (emptyStartLog, settleWriteLog), incidents that exclude a key's
    // weight while the walk runs (incidentLog, settleWriteLog, keyFollowLog),
    // a key whose account changes during a day (accountChangeLog), folds
    // (foldLog, foldReceiverLog) and a late weight's day (creditDayLog).
    let one_unit: Vec<(u64, u64)> = (6..=14).map(|s| (s, 1)).chain([(15, 1_000_000_000)]).collect();
    let hundred: Vec<(u64, u64)> = (6..=12).map(|s| (s, 100)).collect();
    let big = [(6, 1_000_000_000), (10, 1_000_000_000)];
    type Run<'a> = (&'a str, &'a str, &'a [(u64, u64)], u32);
    let runs: [Run<'_>; 11] = [
        ("settleLog", "payer", &hundred, 2),
        ("settleWriteLog", "payer", &one_unit, 2),
        ("emptyStartLog", "empty payer", &[], 2),
        ("incidentLog", "incident payer", &[], 2),
        ("accountChangeLog", "change payer", &[], 1),
        ("foldLog", "fold payer", &[(6, 12_500)], 3),
        ("foldReceiverLog", "receiver payer", &big, 2),
        ("creditDayLog", "credit payer", &[], 3),
        ("keyFollowLog", "follow payer", &[], 4),
        // Its third walk starts in its last block.
        ("walkLog", "walk payer", &[], 2),
        ("statusLog", "status payer", &[], 2),
    ];
    for (name, payer, budgets, walks) in runs {
        let n = cut_counts(|| {
            replay(name, payer, budgets);
        });
        assert_eq!((n.walks, n.stopped, n.unpaid), (walks, 0, 0), "{name}: the walks checked, none stopped or unpaid");
        assert_eq!(n.archived, walks, "{name}: the archive's checks held each");
    }
    // Rule set L's exact own folds (draft A 7.5), each inside a walk the
    // check counts, so `Unit::Exact`'s flattening runs where it is held to
    // the start. Their receiving buckets are own buckets, which take no
    // award parts.
    let v = section_7();
    for (case, walks, exact) in [("ownPassed", 1, 1), ("ownRejoin", 1, 1)] {
        let n = cut_counts(|| {
            replay_big(&v["7"]["ownFold"][case], &format!("ownFold.{case}"));
        });
        assert_eq!((n.walks, n.exact, n.stopped, n.unpaid, n.archived), (walks, exact, 0, 0, walks), "ownFold.{case}");
    }
}

#[test]
fn the_walks_with_a_write_while_they_run() {
    // the reference (7.2 and 7.5, the draft rules lines 46512-46542 and
    // 47401-47404): midWalkIncidentLog, firstDayJoinLog and ownHeldStepLog
    // through chain-exec block by block, each block's app state root,
    // records, settle units and FORFEIT_POOL the log's, one unit a block
    // where vectors_settle.py gives `budget=1`. The awards archive's cut
    // check counts each walk and its unpaid shares: X's share of N0 + 2 in
    // midWalkIncidentLog, which a write after the walk's first unit covers,
    // and of N0 in firstDayJoinLog, which a join covers before X's first
    // unit; none in ownHeldStepLog, whose own bucket takes N0 at the step
    // held (`settle_bucket`'s held_step through chain-econ's forfeit_day)
    // and so forfeits nothing.
    let mid: Vec<(u64, u64)> = [(6, 1_000_000_000)].into_iter().chain((18..=21).map(|s| (s, 1))).collect();
    let one: Vec<(u64, u64)> = (6..=9).map(|s| (s, 1)).collect();
    for (name, budgets, blocks, walks, unpaid) in
        [("midWalkIncidentLog", &mid, 9, 2, 1), ("firstDayJoinLog", &one, 8, 1, 1), ("ownHeldStepLog", &one, 8, 1, 0)]
    {
        let n = cut_counts(|| {
            assert_eq!(replay(name, "payer", budgets), blocks, "{name}: its blocks");
        });
        assert_eq!((n.walks, n.stopped, n.unpaid), (walks, 0, unpaid), "{name}: the walks checked, and unpaid");
    }
}

#[test]
fn the_settle_write_log() {
    // draft A 7.2, 7.5: incident writes while day N0's settle runs at one
    // unit a block (a budget of 1, slots 6 to 14). A write that joins a
    // period still covering N0, a class-S raise after an account's first
    // unit and a wallet's move into a listed account: each walk unit keeps
    // the step its account's first unit read. Then one walk takes N0 + 1
    // and N0 + 2 in one block and reads the new steps.
    let budgets: Vec<(u64, u64)> = (6..=14).map(|s| (s, 1)).chain([(15, 1_000_000_000)]).collect();
    assert_eq!(replay("settleWriteLog", "payer", &budgets), 14);
}

#[test]
fn the_relist_log() {
    // draft A 7.5: an account walked twice in one settle. R, with its own
    // bucket alone, goes to the off-roster list unsettled; X, bound to R,
    // folds its key bucket into (R, K), which lists R again in the walk's
    // range, and its own bucket into R's; X leaves, R takes its place and
    // the walk settles R. N0 + 1's walk takes R once.
    assert_eq!(replay("relistLog", "payer", &[(6, 1_000_000_000), (10, 1_000_000_000)]), 3);
}

#[test]
fn the_range_walk_log() {
    // draft A 7.5: walks of more than a day. Day N0's walk, then after a
    // gap one walk takes N0 + 1 to N0 + 20 in one block, each bucket over
    // its days at once; then X and Y name new keys each day, the old key
    // buckets folding at the next walk. Every block at a budget no walk
    // reaches. The vector's mutation, a finish a day short, is one of the
    // planted mutants of the driver.
    let v = section_7();
    let budgets: Vec<(u64, u64)> = [1, 2, 6, 89, 93, 97, 101].iter().map(|s| (*s, 1_000_000_000)).collect();
    assert_eq!(replay_log(&v["7"]["rangeWalk"]["log"], "rangeWalk", "payer", &budgets), 7);
}

#[test]
fn the_fold_walk_cases() {
    // draft A 7.5: folds inside walks of several days. A key bucket that
    // stops being named folds into its own bucket on its fold day (own),
    // its key moving to another account (move), a fold after the walk's
    // first day (later), a linked fold into the account a binding links
    // it to (linked), and a key across two walks (twoWalks). Each run's
    // records and app state root, block by block; the cases' summaries
    // and per-day models follow from them.
    let v = section_7();
    for case in ["own", "move", "later", "linked", "twoWalks"] {
        let log = &v["7"]["foldWalk"][case];
        // linked and twoWalks bind X's address to principal Z.
        let binding = matches!(case, "linked" | "twoWalks").then(|| (id("foldWalk Z principal"), addr("foldWalk X")));
        let budgets: Vec<(u64, u64)> =
            log["log"].as_array().unwrap()[1..].iter().map(|e| (int(&e["slot"]) as u64, 1_000_000_000)).collect();
        assert!(replay_log_with(log, &format!("foldWalk.{case}"), "payer", &budgets, binding) > 0, "{case}");
    }
}

#[test]
fn the_own_fold_cases() {
    // draft A 7.5: an own bucket's exact fold. ownPassed: into a
    // destination the walk has passed, the moved part settled at once
    // over the days after the fold. ownRejoin: into a destination back on
    // the list with pending days, which settle first. (offRoster is the
    // off-roster replays'.)
    let v = section_7();
    for case in ["ownPassed", "ownRejoin"] {
        let log = &v["7"]["ownFold"][case];
        assert!(replay_big(log, &format!("ownFold.{case}")) > 0, "{case}");
    }
}

#[test]
fn the_walk_range_joiners() {
    // draft A 7.5: accounts listed while a walk runs wait for the next
    // walk; the walk's range is those listed by the end of its last day.
    // Slots 1 to 4 at a budget no walk reaches, then one unit a block.
    let v = section_7();
    let log = &v["7"]["walkRange"]["joiners"];
    let budgets: Vec<(u64, u64)> = log["log"].as_array().unwrap()[1..]
        .iter()
        .map(|e| int(&e["slot"]) as u64)
        .map(|slot| (slot, if slot <= 4 { 1_000_000_000 } else { 1 }))
        .collect();
    assert_eq!(replay_log(log, "walkRange.joiners", "payer", &budgets), 20);
}

#[test]
fn the_start_exclusion() {
    // draft A 7.2, 7.5 (startExclusion): the start leaves an excluded
    // key's weight absent. Day N0 has 4 proposer slots and FORFEIT_POOL
    // holds 14, so Q is 14 and its proposer half 7; k1 made 1 block and
    // k2, whose account B is excluded on N0, made 2. With k2 absent the
    // return's leftover unit goes to k1; counted, to the absent recipient.
    // The cut is in SettleCursor, so the two roots differ.
    use chain_exec::typed::{self, Asset, Balance};
    use chain_state::keys;
    let v = section_7();
    let cases = v["7"]["startExclusion"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    let mut k = [id("startExclusion key 1"), id("startExclusion key 2")];
    k.sort();
    let (a, b) = (id("startExclusion account A"), id("startExclusion account B"));
    // LOG_RULES, from N0's start: four 6-hour slots a day, two an epoch.
    let mut rules = Rules::with_later_ops([0; 32]);
    rules.slot_ms = 21_600_000;
    rules.slots_per_epoch = 2;
    let sr = Params::new(rules).settle_rules().unwrap();
    let t0 = u64::from(N0) * 86_400_000;
    let epoch = |x: u64| x / 2;
    let slot_at = move |t: u64| t.saturating_sub(t0) / 21_600_000;
    let clock = settle::SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms: t0 };
    let fake = chain_tx::ids::asset_fake6529();
    let mut roots = vec![];
    for c in cases {
        let name = c["name"].as_str().unwrap();
        assert_eq!((b32(&c["k1"]), b32(&c["k2"])), (k[0], k[1]), "{name}: the keys");
        // `_tree(14)`: $fake6529's 14 issued, all in FORFEIT_POOL.
        let mut s = Payouts::new().s;
        let ak = keys::asset(&fake);
        let asset = typed::get::<Asset, _>(&s, &ak).unwrap();
        let pool = int(&c["forfeitPool"]);
        typed::put(&mut s, &ak, &Asset { issued: pool, ..asset }).unwrap();
        let fk = keys::balance(HolderKind::System, &settle::forfeit_pool(), &fake);
        typed::put(&mut s, &fk, &Balance { amount: pool }).unwrap();
        awards::earn(&mut s, N0, N0, &a, &k[0], 1, 0).unwrap();
        awards::earn(&mut s, N0, N0, &b, &k[1], 2, 0).unwrap();
        if c["excluded"].as_bool().unwrap() {
            let rec = chain_econ::daily::Incident {
                from_day: N0 - 10,
                to_day: N0 + 10,
                step: 2,
                excluded_until_day: N0 + 10,
                last_incident_day: N0 - 10,
                prev_incident_day: 0,
            };
            typed::put(&mut s, &keys::incident(&b), &typed::Incident::from(rec)).unwrap();
        }
        // The reference starts outside a block, its range the list's
        // length. Here prevDayEnd holds it, as a day boundary after a
        // parent not of the day before leaves it, and a block of N0 + 2
        // takes it (`SettleCursor::begin`); dayEnd stays 0.
        let mut cur = awards::cursor(&s).unwrap();
        cur.prev_day_end = cur.accounts;
        typed::put(&mut s, &keys::settle_cursor(), &cur).unwrap();
        let st = settle::start(&mut s, &sr, &clock, N0, N0, N0 + 2, &chain_tx::ids::asset_fake6529()).unwrap();
        start_is(Some(&st), Some(&c["start"])).unwrap_or_else(|x| panic!("{name}: start: {x}"));
        let got = awards::cursor(&s).unwrap().proposer_return;
        let w = &c["proposerReturn"];
        assert_eq!(
            (got.amount, got.total, got.cut_remainder, got.cut_key),
            (int(&w["amount"]), int(&w["total"]), int(&w["cutRemainder"]), b32(&w["cutKey"])),
            "{name}: the proposers' return"
        );
        assert_eq!(s.roots().0, b32(&c["appStateRoot"]), "{name}: appStateRoot");
        roots.push(s.roots().0);
    }
    assert_ne!(roots[0], roots[1]);
}

#[test]
fn the_range_period_write() {
    // draft A M1, 7.2 (rangePeriodWrite): a write while a walk of four
    // days, N to N + 3, runs. A's period ends on N at step 2, so the
    // walk's start read N as covered and N + 1 to N + 3 as not. A step 3
    // write from N + 4 joins it, since it covers N, a day not yet
    // settled: the joined period covers N - 2 to N + 30 at step 3, and the
    // walk's units read N + 1 to N + 3 as covered. No day the start read
    // as covered is uncovered.
    use chain_exec::typed::{self, SettleCursorRecord, SettleRange};
    use chain_state::keys;
    let v = section_7();
    let x = &v["7"]["rangePeriodWrite"];
    let a = chain_tx::hash::address_word(&addr("rangePeriod A"));
    let n = N0 + 10;
    assert_eq!((int(&x["walk"]["day"]), int(&x["walk"]["lastDay"])), (u128::from(n), u128::from(n + 3)));
    let mut s = State::new();
    let cur = SettleCursorRecord { finished_day: n - 1, day: n, ..SettleCursorRecord::default() };
    typed::put(&mut s, &keys::settle_cursor(), &cur).unwrap();
    typed::put(&mut s, &keys::settle_range(), &SettleRange { last_day: n + 3 }).unwrap();
    let rec = chain_econ::daily::Incident { from_day: n - 2, to_day: n, step: 2, ..Default::default() };
    typed::put(&mut s, &keys::incident(&a), &typed::Incident::from(rec)).unwrap();
    let steps =
        |s: &State| (n..n + 4).map(|d| u128::from(settle::incident_step(s, &a, d).unwrap())).collect::<Vec<_>>();
    let want = |k: &str| x[k].as_array().unwrap().iter().map(int).collect::<Vec<_>>();
    assert_eq!(steps(&s), want("before"), "the days the start read");
    let c = awards::settle_cursor(&s).unwrap();
    assert_eq!(u128::from(c.open_day()), int(&x["o"]), "o");
    assert_eq!(u128::from(c.unfinished_day(awards::own_cycle(&s, &a).unwrap())), int(&x["u"]), "u");
    awards::write_incident(&mut s, &a, n + 4, n + 30, 3).unwrap();
    assert_eq!(steps(&s), want("after"), "the days the walk's units read");
    let got: chain_econ::daily::Incident = typed::get::<typed::Incident, _>(&s, &keys::incident(&a)).unwrap().into();
    let r = &x["record"];
    assert_eq!(
        [
            got.from_day,
            got.to_day,
            u32::from(got.step),
            got.excluded_until_day,
            got.last_incident_day,
            got.prev_incident_day
        ]
        .map(u128::from),
        ["fromDay", "toDay", "step", "excludedUntilDay", "lastIncidentDay", "prevIncidentDay"].map(|k| int(&r[k])),
        "the record"
    );
}

/// A walk's work, its blocks and the accounts it took, in the order it
/// first took them (v1ChurnDay's `walks`).
type Walked = (u64, u32, Vec<B32>);

/// v1ChurnDay's walks (draft A `vectors_v1._churn_run`): rule version 1's
/// entry 0 on 7.7's clock, v1SettleLog's, three seats and two blocks a
/// day for seven days, each block with a fee of 1 and a tip of 0.1 from
/// one payer, whose share pays every key that votes. `mode`: `keys`, the
/// same three accounts naming new keys each day; `fresh`, three new
/// accounts each day, yesterday's keys named by none; `rejoin`, three
/// sets of accounts in turn, so each day's join from the off-roster list
/// with a vesting own bucket. `runs_on`: from day 1 the day's first block
/// runs one unit of the walk, which runs on into its second, after the
/// day's keys have earned and listed their accounts. `early`: from day 1
/// a block in the day's first epoch, before the walk can start, in which
/// the day's keys propose and vote. Each day's walk by its day: the
/// cursor's `day`, or `finishedDay` once it finished.
fn churn_run(v: &Json, mode: &str, runs_on: bool, early: bool) -> BTreeMap<u32, Walked> {
    use chain_exec::typed::{self, Asset, Balance};
    use chain_state::keys;
    use chain_tx::hash::address_word;
    use chain_tx::testing::Wallet;
    const DAYS: usize = 7;
    const SEATS: usize = 3;
    let x18 = 10u128.pow(18);
    let fake = chain_tx::ids::asset_fake6529();
    let v1 = &v["7"]["v1SettleLog"];
    let e1 = &v1["log"][1];
    let log = serde_json::json!({
        "rules": v1["rules"].clone(),
        "entry": v1["entry"].clone(),
        "accounts": {},
        "log": [
            {"initialRecords": [], "initialAppStateRoot": hex(&State::new().roots().0)},
            {"slot": e1["slot"].clone(), "timeMs": e1["timeMs"].clone()},
        ],
    });
    let mut ch = Chain::new(&log, "churn payer");
    ch.free = true;
    // `_tree(0)`; the payer, a principal holding 1,000, all issued.
    let mut w = Payouts::new();
    let payer = keccak256(b"P61 v1 churn payer");
    w.principal(&payer);
    let ak = keys::asset(&fake);
    let asset = typed::get::<Asset, _>(&w.s, &ak).unwrap();
    typed::put(&mut w.s, &ak, &Asset { issued: 1_000 * x18, ..asset }).unwrap();
    let pk = keys::balance(HolderKind::Principal, &payer, &fake);
    typed::put(&mut w.s, &pk, &Balance { amount: 1_000 * x18 }).unwrap();
    ch.payer = (HolderKind::Principal, payer);
    let mut acct = |label: String| {
        let a = Wallet::from_seed(format!("P61 v1 wallet churn {mode} {label}").as_bytes()).address();
        w.proven(&a);
        address_word(&a)
    };
    let owners: Vec<Vec<B32>> = match mode {
        "keys" => {
            let one: Vec<B32> = (0..SEATS).map(|i| acct(format!("0 {i}"))).collect();
            vec![one; DAYS]
        }
        "fresh" => (0..DAYS).map(|d| (0..SEATS).map(|i| acct(format!("{d} {i}"))).collect()).collect(),
        _ => {
            let sets: Vec<Vec<B32>> =
                (0..3).map(|j| (0..SEATS).map(|i| acct(format!("set {j} {i}"))).collect()).collect();
            (0..DAYS).map(|d| sets[d % 3].clone()).collect()
        }
    };
    ch.s = w.s;
    let keys: Vec<Vec<B32>> = (0..DAYS)
        .map(|d| (0..SEATS).map(|i| keccak256(format!("P61 v1 churn key {mode} {d} {i}").as_bytes())).collect())
        .collect();
    ch.names = Some((0..SEATS).map(|i| (keys[0][i], owners[0][i])).collect());
    let big = 1_000_000_000;
    let mut height = 0u64;
    let mut walks: BTreeMap<u32, Walked> = BTreeMap::new();
    let mut block = |ch: &mut Chain, slot: u64, d: usize, votes_for: Option<u64>, budget: u64, last: bool| {
        height += 1;
        let prop = (owners[d][0], keys[d][0]);
        let votes: Vec<(u64, B32, B32)> =
            votes_for.map_or(vec![], |vs| (0..SEATS).map(|i| (vs, keys[d][i], owners[d][i])).collect());
        let e = serde_json::json!({
            "slot": slot,
            "height": height,
            "proposer": {"account": hex(&prop.0), "keyId": hex(&prop.1)},
            "votes": votes
                .iter()
                .map(|(s, k, a)| serde_json::json!({"slot": s, "keyId": hex(k), "account": hex(a), "w": 10}))
                .collect::<Vec<_>>(),
            "txs": {"fee": {"base": x18.to_string(), "tip": (x18 / 10).to_string()}},
        });
        ch.budgets.insert(slot, budget);
        let mut o = Overlay::new(&ch.s);
        ch.run(&mut o, &e).unwrap_or_else(|c| panic!("{mode}: slot {slot} refused: {c}"));
        let diff = o.into_diff();
        ch.s.apply(&diff).unwrap();
        ch.parent = slot;
        // The AUTH section's stand-in (`Chain._name_keys`): each key the
        // block earns for named by its account, then tomorrow's keys
        // named in place of today's after the day's last block.
        let m = ch.names.as_mut().unwrap();
        m.insert(prop.1, prop.0);
        for (_, k, a) in &votes {
            m.insert(*k, *a);
        }
        if last && d + 1 < DAYS {
            for i in 0..SEATS {
                m.remove(&keys[d][i]);
                m.insert(keys[d + 1][i], owners[d + 1][i]);
            }
        }
        let (work, accounts) = ch.seen.take().unwrap();
        if accounts.is_empty() {
            return;
        }
        let c = awards::cursor(&ch.s).unwrap();
        let day = if c.day != 0 { c.day } else { c.finished_day };
        let walk = walks.entry(day).or_default();
        walk.0 += work;
        walk.1 += 1;
        for a in accounts {
            if !walk.2.contains(&a) {
                walk.2.push(a);
            }
        }
    };
    for d in 0..DAYS {
        let day0 = 4 * d as u64;
        let s0 = if d > 0 { day0 + 2 } else { 1 };
        if early && d > 0 {
            block(&mut ch, day0 + 1, d, Some(day0), big, false);
        }
        let first = if runs_on && d > 0 { 1 } else { big };
        block(&mut ch, s0, d, (d > 0).then(|| s0 - 1), first, false);
        block(&mut ch, s0 + 1, d, Some(s0), big, true);
    }
    walks
}

/// One block of a settleListRuns run (`_SlBlocks.block`): its slot, its
/// proposer, its votes (slot, voter), its budget, the keys it drops and
/// its label in the vector's trace.
struct SlBlock {
    slot: u64,
    proposer: u64,
    votes: Vec<(u64, u64)>,
    budget: u64,
    drop: Vec<u64>,
    label: Option<&'static str>,
}

fn sl_block(slot: u64, proposer: u64) -> SlBlock {
    SlBlock { slot, proposer, votes: vec![], budget: 1_000_000_000, drop: vec![], label: None }
}

impl SlBlock {
    fn label(&self) -> String {
        self.label.map_or_else(|| format!("slot {}: {} proposes", self.slot, self.proposer), str::to_string)
    }
}

/// `_sl_to_off`: 1, 2 and 3 propose on N0 and drop their keys in slot 3,
/// where 4 votes; 4 proposes in slots 4 to 13, at 10,000 to slot 12 and
/// `last` in slot 13.
fn sl_to_off(last: u64) -> Vec<SlBlock> {
    let mut out = vec![sl_block(1, 1), sl_block(2, 2)];
    out.push(SlBlock { votes: vec![(2, 4)], drop: vec![1, 2, 3], ..sl_block(3, 3) });
    out.extend((4..13).map(|s| SlBlock { budget: 10_000, ..sl_block(s, 4) }));
    out.push(SlBlock { budget: last, ..sl_block(13, 4) });
    out
}

/// A run's later schedule entry, from N0 + 4's first slot (`_sl_sched`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlLater {
    /// `offRosterPass`: offRosterSettleDays 2.
    OffDays2,
    /// `offRosterDrop`: the switch to $6529 (`switch_entry_for`).
    Switch,
}

/// Each run's accounts, offRosterSettleDays, later entry and blocks
/// (`SL_RUNS`' builders, vectors_settle.py).
fn sl_run(name: &str) -> (u64, u16, Option<SlLater>, Vec<SlBlock>) {
    let big = 1_000_000_000;
    match name {
        "lateSwap" => (
            5,
            1,
            None,
            vec![
                sl_block(1, 1),
                sl_block(2, 2),
                sl_block(4, 3),
                SlBlock { votes: vec![(3, 5), (3, 4)], ..sl_block(5, 4) },
                SlBlock { budget: 1, label: Some("slot 6: 1 proposes; the walk of N0 starts"), ..sl_block(6, 1) },
            ],
        ),
        "gapBoundary" => (
            3,
            1,
            None,
            vec![
                sl_block(1, 1),
                sl_block(2, 2),
                sl_block(4, 3),
                SlBlock {
                    budget: 1,
                    label: Some("slot 12: 1 proposes; the walk of N0 and N0 + 1 starts"),
                    ..sl_block(12, 1)
                },
            ],
        ),
        "twoWalks" => {
            let mut b = vec![sl_block(1, 1), sl_block(2, 2), sl_block(3, 3)];
            b.extend([8, 9, 10, 11].map(|s| SlBlock { budget: 10_000, ..sl_block(s, 1) }));
            (3, 1, None, b)
        }
        "offRosterPass" => {
            let mut b = sl_to_off(big);
            b.push(SlBlock { budget: 1, ..sl_block(16, 4) });
            b.push(SlBlock { budget: 1, label: Some("slot 17: 2 proposes, listed again"), ..sl_block(17, 2) });
            (4, 1, Some(SlLater::OffDays2), b)
        }
        "offRosterDrop" => {
            let mut b = sl_to_off(1);
            b.push(SlBlock { budget: 1, label: Some("slot 16: the switch; 4 proposes"), ..sl_block(16, 4) });
            b.push(SlBlock { budget: 1, label: Some("slot 17: 1 proposes during the deletion"), ..sl_block(17, 1) });
            b.extend((18..28).map(|s| SlBlock { budget: 10_000, ..sl_block(s, 4) }));
            (4, 2, Some(SlLater::Switch), b)
        }
        other => panic!("a run {other}"),
    }
}

/// `SL_FIELDS`' state after a block, each account as its run number (0
/// for none).
fn sl_state(s: &State, num: &dyn Fn(&B32) -> u64) -> Json {
    use chain_exec::typed::{self, OffRosterAt, SettleAccountAt};
    let c = awards::cursor(s).unwrap();
    let list: Vec<u64> = (0..c.accounts)
        .map(|i| num(&typed::get::<SettleAccountAt, _>(s, &chain_state::keys::settle_account_at(i)).unwrap().account))
        .collect();
    let w = chain_exec::off_roster::walk_state(s).unwrap();
    let off: Vec<u64> = (0..w.count)
        .map(|i| num(&typed::get::<OffRosterAt, _>(s, &chain_state::keys::off_roster_at(i)).unwrap().account))
        .collect();
    serde_json::json!([
        list,
        c.walk_end,
        c.prev_day_end,
        c.day_end,
        c.next,
        c.day != 0,
        c.finished_day,
        off,
        w.next,
        w.left
    ])
}

#[test]
fn the_settle_list_runs_block_by_block() {
    // 7.7's settleListRuns, each run through real
    // blocks at four slots a day (`_SlBlocks`), as the reference drives
    // them: slot processing, the deletion or the settle, the best-effort
    // walk and the block's end, through this harness's `Chain::run`, then
    // the AUTH stand-in naming the keys the block earns for and dropping
    // the run's. Each block's end state is the vector's: the last state its
    // trace records in the block, else the state before it. The states
    // inside a block are not pinned (7.7). The ops' replay, refRuns op by
    // op, is chain-exec's src/awards/list_vectors.rs.
    use chain_tx::hash::address_word;
    use chain_tx::testing::Wallet;
    let v = section_7();
    let x = &v["7"]["settleListRuns"];
    assert_eq!(int(&x["slotsADay"]), 4);
    let mut checked = 0;
    for (name, run) in x["runs"].as_object().unwrap() {
        let (accounts, off_days, later, blocks) = sl_run(name);
        let mut rules = v["7"]["logRules"].clone();
        rules["offRosterSettleDays"] = serde_json::json!(off_days);
        let slot_ms = int(&rules["slotMs"]) as u64;
        let t0 = u64::from(N0) * chain_tx::rules::DAY_MS;
        let log = serde_json::json!({
            "rules": rules,
            "accounts": {},
            "log": [
                {"initialRecords": [], "initialAppStateRoot": hex(&State::new().roots().0)},
                {"slot": 1, "timeMs": t0 + slot_ms},
            ],
        });
        let mut ch = Chain::new(&log, "settleListRuns payer");
        ch.free = true;
        if let Some(later) = later {
            let base = ch.sched.rules_at(0).unwrap().clone();
            let r = match later {
                SlLater::OffDays2 => Rules { off_roster_settle_days: 2, ..base.clone() },
                SlLater::Switch => Rules {
                    version: 2,
                    min_tx_rule_version: 2,
                    issuance_start_day: N0 + 4,
                    currency_asset: chain_tx::ids::asset_6529(),
                    ..base.clone()
                },
            };
            let day = chain_tx::rules::DAY_MS;
            ch.sched = Schedule::new_l(
                vec![Entry::new(1, base.params(), 0, t0), Entry::new(r.version, r.params(), 16, t0 + 4 * day)],
                [0; 32],
            );
        }
        let mut w = Payouts::new();
        let mut acc = BTreeMap::new();
        let mut key = BTreeMap::new();
        for i in 1..=accounts {
            let a = Wallet::from_seed(format!("P61 settleListRuns {i}").as_bytes()).address();
            w.proven(&a);
            acc.insert(i, address_word(&a));
            key.insert(i, keccak256(format!("P61 settleListRuns key {i}").as_bytes()));
        }
        ch.s = w.s;
        ch.names = Some((1..=accounts).map(|i| (key[&i], acc[&i])).collect());
        let num = |a: &B32| acc.iter().find(|(_, x)| *x == a).map_or(0, |(i, _)| *i);
        let trace: Vec<(String, Json)> = run["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| (b["after"].as_str().unwrap().to_string(), b["state"].clone()))
            .collect();
        assert_eq!(trace[0].0, "before the first block");
        assert_eq!(sl_state(&ch.s, &num), trace[0].1, "{name}: before the first block");
        let mut end = trace[0].1.clone();
        let mut pos = 1;
        let mut height = 0u64;
        for b in &blocks {
            height += 1;
            let label = b.label();
            let e = serde_json::json!({
                "slot": b.slot,
                "height": height,
                "proposer": {"account": hex(&acc[&b.proposer]), "keyId": hex(&key[&b.proposer])},
                "votes": b
                    .votes
                    .iter()
                    .map(|(s, m)| serde_json::json!({"slot": s, "keyId": hex(&key[m]), "account": hex(&acc[m]), "w": 10}))
                    .collect::<Vec<_>>(),
                "txs": {},
            });
            ch.budgets.insert(b.slot, b.budget);
            let mut o = Overlay::new(&ch.s);
            ch.run(&mut o, &e).unwrap_or_else(|c| panic!("{name}: {label} refused: {c}"));
            let diff = o.into_diff();
            ch.s.apply(&diff).unwrap();
            ch.parent = b.slot;
            // The AUTH stand-in (`Chain._name_keys`): each key the block
            // earns for named by its account, then the run's drops.
            let m = ch.names.as_mut().unwrap();
            m.insert(key[&b.proposer], acc[&b.proposer]);
            for (_, k) in &b.votes {
                m.insert(key[k], acc[k]);
            }
            for d in &b.drop {
                m.remove(&key[d]);
            }
            // The block's states in the trace, consecutive from `pos`.
            while pos < trace.len() && trace[pos].0 == label {
                end = trace[pos].1.clone();
                pos += 1;
            }
            // The reference records a deletion when a removal empties
            // OffRosterWalk's list. Each block ends in the last state
            // the trace records for it.
            let ours = sl_state(&ch.s, &num);
            assert_eq!(ours, end, "{name}: after {label}");
            checked += 1;
        }
        // Every state of the trace is one of the run's blocks', in order.
        assert_eq!(pos, trace.len(), "{name}: the trace's states past the blocks");
    }
    assert_eq!(checked, 5 + 4 + 7 + 15 + 25);
}

#[test]
fn a_late_votes_first_weight_through_the_walks() {
    // The Lean lane's repro of settle._enroll, in
    // chain-exec: rule version 1's entry 0 on 7.7's clock, v1SettleLog's.
    // A proposes in slot 1, of day N0; B in slot 4, of N0 + 1, listed
    // today, while C's key votes for slot 3, of N0, its first weight, which
    // lists C and brings it into dayEnd's range past B; C's authorization
    // then drops the key, from slot 5; A proposes through slot 15. The
    // reference wrote back C's SettleAccount from before the move, so two
    // accounts claimed one place and the unlisting failed. Here each place
    // of the settle's list names an account whose SettleAccount index is
    // that place after every block, and the walks finish.
    use chain_tx::hash::address_word;
    use chain_tx::testing::Wallet;
    let v = section_7();
    let v1 = &v["7"]["v1SettleLog"];
    let e1 = &v1["log"][1];
    let log = serde_json::json!({
        "rules": v1["rules"].clone(),
        "entry": v1["entry"].clone(),
        "accounts": {},
        "log": [
            {"initialRecords": [], "initialAppStateRoot": hex(&State::new().roots().0)},
            {"slot": e1["slot"].clone(), "timeMs": e1["timeMs"].clone()},
        ],
    });
    let mut ch = Chain::new(&log, "repro payer");
    ch.free = true;
    let mut w = Payouts::new();
    let mut acct = |l: &str| {
        let a = Wallet::from_seed(format!("P61 late vote repro {l}").as_bytes()).address();
        w.proven(&a);
        address_word(&a)
    };
    let (a, b, c) = (acct("A"), acct("B"), acct("C"));
    ch.s = w.s;
    let key = |l: &str| keccak256(format!("P61 late vote repro key {l}").as_bytes());
    let (ka, kb, kc) = (key("A"), key("B"), key("C"));
    ch.names = Some([(ka, a), (kb, b), (kc, c)].into());
    let places = |s: &State| -> Vec<B32> {
        let n = awards::cursor(s).unwrap().accounts;
        (0..n)
            .map(|i| {
                let x = chain_exec::typed::get::<chain_exec::typed::SettleAccountAt, _>(
                    s,
                    &chain_state::keys::settle_account_at(i),
                )
                .unwrap()
                .account;
                let sa = chain_exec::typed::get::<chain_exec::typed::SettleAccount, _>(
                    s,
                    &chain_state::keys::settle_account(&x),
                )
                .unwrap();
                assert_eq!(sa.index, i, "place {i}: its account's SettleAccount index");
                x
            })
            .collect()
    };
    let mut height = 0u64;
    let mut block = |ch: &mut Chain, slot: u64, prop: (B32, B32), votes: &[(u64, B32, B32)]| {
        height += 1;
        let e = serde_json::json!({
            "slot": slot,
            "height": height,
            "proposer": {"account": hex(&prop.0), "keyId": hex(&prop.1)},
            "votes": votes
                .iter()
                .map(|(s, k, a)| serde_json::json!({"slot": s, "keyId": hex(k), "account": hex(a), "w": 10}))
                .collect::<Vec<_>>(),
            "txs": {},
        });
        ch.budgets.insert(slot, 1_000_000_000);
        let mut o = Overlay::new(&ch.s);
        ch.run(&mut o, &e).unwrap_or_else(|x| panic!("slot {slot} refused: {x}"));
        let diff = o.into_diff();
        ch.s.apply(&diff).unwrap();
        ch.parent = slot;
        places(&ch.s)
    };
    block(&mut ch, 1, (a, ka), &[]);
    let after4 = block(&mut ch, 4, (b, kb), &[(3, kc, c)]);
    assert_eq!(after4, vec![a, c, b], "C, listed today at 2, traded places with B at dayEnd");
    let cur = awards::cursor(&ch.s).unwrap();
    assert_eq!((cur.accounts, cur.day_end), (3, 2));
    ch.names.as_mut().unwrap().remove(&kc);
    block(&mut ch, 5, (a, ka), &[]);
    let mut last = vec![];
    for slot in 6..=15 {
        last = block(&mut ch, slot, (a, ka), &[]);
    }
    // Every walk before slot 15's day has finished, none under way; C's
    // key bucket folded and its own bucket left for the off-roster list,
    // which unlisted C from its place.
    let cur = awards::cursor(&ch.s).unwrap();
    assert_eq!(last, vec![a, b]);
    assert_eq!((cur.day, cur.finished_day, cur.accounts), (0, ch.day(15) - 1, 2));
    let listed = |k: Vec<u8>| chain_state::records::exists(&ch.s, &k).unwrap();
    assert!(!listed(chain_state::keys::settle_account(&c)), "C left the settle's list");
    assert!(listed(chain_state::keys::off_roster_account(&c)), "C is on the off-roster list");
}

#[test]
fn the_v1_churn_day() {
    // draft A 3.2, 7.5 (v1ChurnDay): a day's walk at each seat's churn,
    // against the model's work a seat, the larger of key churn's and
    // account churn's. Seven cases: key churn; account churn by new
    // accounts and by rejoining ones, each with the walk ending in the
    // day's first block, running on into its second after the next day's
    // keys have listed their accounts, and with the next day's keys
    // earning in its first epoch, before the walk starts. The walk takes
    // the accounts listed by the end of its day, so neither adds an
    // account. Each steady day's walk (days 2 to 4), its work, blocks and
    // accounts, is the vector's; less each block's shared work (a chunk
    // and a resumed account turn), it is at most three seats of the
    // model's.
    use chain_econ::daily::work::Prices;
    let v = section_7();
    let cd = &v["7"]["v1ChurnDay"];
    let seats = int(&cd["seats"]) as u64;
    assert_eq!(seats, 3);
    let per_block = Prices::V1.chunk() + Prices::V1.account();
    assert_eq!(u128::from(per_block), int(&cd["blockSharedWork"]));
    let model = int(&cd["model"]["seat"]) as u64;
    let cases = cd["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    // Every case runs before any is checked. CHURN_PRINT prints each
    // case's work a seat and accounts a walk: under a planted mutant of
    // the walk's range, the rejoin cases give the vector's `mutations`.
    let runs: Vec<(String, Vec<Walked>, u64, usize)> = cases
        .iter()
        .map(|c| {
            let mode = c["churn"].as_str().unwrap();
            let (runs_on, early) = (c["walkRunsOn"].as_bool().unwrap(), c["nextDayEarnsFirst"].as_bool().unwrap());
            let at = format!("{mode}, runs on {runs_on}, next day earns first {early}");
            let steady: Vec<Walked> = churn_run(&v, mode, runs_on, early).into_values().skip(2).take(3).collect();
            let seat =
                steady.iter().map(|(work, blocks, _)| (work - u64::from(*blocks) * per_block) / seats).max().unwrap();
            let accounts = steady.iter().map(|w| w.2.len()).max().unwrap();
            if std::env::var("CHURN_PRINT").is_ok() {
                eprintln!("churn {at}: seat {seat}, accounts {accounts}");
            }
            (at, steady, seat, accounts)
        })
        .collect();
    for (c, (at, steady, seat, accounts)) in cases.iter().zip(runs) {
        let want = c["walks"].as_array().unwrap();
        assert_eq!(steady.len(), want.len(), "{at}: the steady walks");
        for (i, ((work, blocks, accts), w)) in steady.iter().zip(want).enumerate() {
            let listed: Vec<B32> = w["accounts"].as_array().unwrap().iter().map(b32).collect();
            assert_eq!(
                (u128::from(*work), u128::from(*blocks), accts),
                (int(&w["work"]), int(&w["blocks"]), &listed),
                "{at}: steady walk {i}"
            );
        }
        assert_eq!(u128::from(seat), int(&c["seatWork"]), "{at}: the work a seat");
        assert_eq!(accounts as u128, int(&c["accountsAWalk"]), "{at}: the accounts a walk");
        assert!(seat <= model, "{at}: {seat} a seat, above the model's {model}");
    }
}

#[test]
fn the_fold_theft_log() {
    // draft A 7.5: a dropped key named by an account no binding or merge
    // links its account to does not take its bucket: the balance stays in
    // the first account's own bucket.
    let v = section_7();
    assert_eq!(replay_big(&v["7"]["foldTheft"], "foldTheft"), 8);
}

#[test]
fn the_late_first_weight_log() {
    // the reference 7.3, 7.5 (the draft rules lines 46652-46654 and
    // 47346-47349, vector `lateFirstWeight`): C's key, with no
    // bucket yet, votes on N0 + 1 for a slot of N0, after B is listed that
    // day. C joins the list after B, and its earlier day brings it into
    // dayEnd's range at B's place; each block's app root holds every
    // SettleAccount and SettleAccountAt, so C's index is its place after
    // the move (the mutation, ENROLL_STALE_INDEX, writes C back at B's
    // index). Then C's key is dropped: the walks fold its key bucket and
    // send C to the off-roster list, which unlists it. Every block at a
    // budget no walk reaches.
    let v = section_7();
    assert_eq!(replay_big(&v["7"]["lateFirstWeight"], "lateFirstWeight"), 13);
}

#[test]
fn the_slot_length_log() {
    // draft E 7.2: T_p is the number of the day's slots at the slotMs in
    // force that day. From N0 + 1 an entry sets 3-hour slots: day N0 has 4
    // slots and N0 + 1 has 8, and K's 3 and 6 blocks take 3/4 and 6/8 of
    // the proposers' half.
    assert_eq!(replay_block_ends("slotLengthLog", "slot payer"), 11);
}

#[test]
fn the_key_follow_log() {
    // draft C 7.2, 7.5: a key moved to dodge its forfeits. The bucket it
    // left folds into its new account's bucket of the key, so its unvested
    // awards follow it, and the incident written for the new account
    // forfeits them all.
    assert_eq!(replay_block_ends("keyFollowLog", "follow payer"), 18);
}

#[test]
fn the_binding_log() {
    // draft C 5.7, 7.5: an address account's buckets follow its binding.
    // Its own bucket folds into the principal's own at the next settle,
    // which releases it the same day, and its key bucket, once it has no
    // weight for the day settled, into the principal's bucket of the key.
    assert_eq!(replay_block_ends("bindingLog", "binding payer"), 7);
}

#[test]
fn the_merge_log() {
    // draft C 5.7, 7.5: a MERGING account's own bucket folds into its
    // receiver's own from the merge's start; its key bucket, still named,
    // pays the receiver, and folds once step 3 ends the authorization:
    // into the account's own bucket, which folds on into the receiver's.
    assert_eq!(replay_block_ends("mergeLog", "merge payer"), 6);
}

#[test]
fn the_incident_log() {
    // Section 8's incidents: step 1 excludes the account's buckets from
    // the day's award, steps 2 and 3 forfeit their unvested awards too.
    assert_eq!(replay_block_ends("incidentLog", "incident payer"), 7);
}

#[test]
fn the_settle_log() {
    // Days N0 to N0 + 3 with routes, an address account and an
    // unfinished settle's PAYOUT_SET refused 0x020A; slots 6 to 12 run
    // their chunks at 7.7's 100 RU, one unit a block.
    let budgets: Vec<(u64, u64)> = (6..=12).map(|s| (s, 100)).collect();
    assert_eq!(replay("settleLog", "payer", &budgets), 13);
}

#[test]
fn a_settle_block_runs_on_a_witness() {
    // settleLog's slot 6 block: day N0's settle starts, and its one unit,
    // P2's bucket, pays by P's route; a fee stand-in and the block's end.
    // On full state through a recorder, then on the witness of what it
    // touched, sent through the witness's wire form: the same writes and
    // roots. Without a record it read, the witness stops the block
    // (`common::leave_one_out`).
    use chain_state::records::AccessError;
    use chain_state::state::StateView;
    use chain_state::Recorder;
    let v = section_7();
    let log = &v["7"]["settleLog"];
    let mut ch = Chain::new(log, "payer");
    ch.budgets.extend((6..=12).map(|s| (s, 100)));
    let entries = &log["log"].as_array().unwrap()[1..];
    let at = entries.iter().position(|e| int(&e["slot"]) == 6).unwrap();
    for (i, e) in entries[..at].iter().enumerate() {
        ch.block(e, &format!("settleLog block {}", i + 1));
    }
    let e = &entries[at];
    assert_eq!(e["settle"]["units"].as_array().map(Vec::len), Some(1));
    assert_eq!(e["settle"]["units"][0]["credits"].as_array().map(Vec::len), Some(1), "one payout");
    let step = |view: &dyn StateView| -> Result<Diff, ExecError> {
        let mut o = Overlay::new(view);
        ch.try_run(&mut o, e)?.unwrap_or_else(|c| panic!("refused: {c}"));
        Ok(o.into_diff())
    };
    let full = ch.s.copy_full();
    let rec = Recorder::new(&full);
    let diff = step(&rec).unwrap();
    let mut touched = rec.keys();
    touched.extend(diff.keys().cloned());
    let (app, reg) = full.roots();
    let mut w = State::decode_witness(&full.witness(&touched).encode_witness(), &app, &reg).unwrap();
    assert!(w.is_witness());
    assert_eq!(step(&w), Ok(diff.clone()), "the witness gives the same writes");
    let mut after = full.copy_full();
    after.apply(&diff).unwrap();
    w.apply(&diff).unwrap();
    assert_eq!(w.roots(), after.roots(), "and the same roots");
    assert_eq!(after.roots().0, b32(&e["appStateRoot"]));
    let gaps = common::leave_one_out(&full, &rec.keys(), &touched, &diff, "settleLog slot 6", |wit| match step(wit) {
        Err(ExecError::State(AccessError::State(x))) => {
            assert!(x.stops_block(), "{x}");
            None
        }
        Ok(d) => Some(d),
        Err(x) => panic!("{x}"),
    });
    assert!(rec.keys().len() > 30, "the block reads {} keys", rec.keys().len());
    eprintln!("settleLog slot 6 on a witness: {} keys read, {gaps} a witness can't leave out", rec.keys().len());
}

#[test]
fn the_settle_log_through_restarts() {
    // The settle's progress is state: settleLog with each block committed
    // to a FileStore, and the store closed and reopened after each, the
    // next block running on the state it reads back. The slot 7 block
    // stops inside P's walk, with P's credits spent in part; the slot 8
    // block, after the restart, closes P with them.
    let v = section_7();
    let log = &v["7"]["settleLog"];
    let dir =
        std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("settle-restarts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ch = Chain::new(log, "payer");
    ch.budgets.extend((6..=12).map(|s| (s, 100)));
    let mut store = FileStore::open(&dir).unwrap();
    let initial: Diff = ch.s.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
    store.commit(0, &initial).unwrap();
    let mut inside = 0;
    for (i, e) in log["log"].as_array().unwrap()[1..].iter().enumerate() {
        let at = format!("settleLog block {}", i + 1);
        let d = ch.block(e, &at).unwrap();
        let height = int(&e["height"]) as u64;
        store.commit(height, &d).unwrap();
        drop(store);
        store = FileStore::open(&dir).unwrap();
        assert_eq!(store.height(), Some(height), "{at}");
        assert_eq!(store.state().roots(), ch.s.roots(), "{at}: the state read back");
        ch.s = store.state().copy_full();
        let c: chain_econ::daily::SettleCursor = awards::cursor(&ch.s).unwrap().into();
        let max = ch.sched.rules_at(int(&e["slot"]) as u64).unwrap().max_payout_credits;
        if c.walking() && c.buckets_left > 0 && c.credits_left < max {
            inside += 1;
        }
    }
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(inside >= 1, "a restart inside an account's walk, with its credits spent in part");
}

#[test]
fn the_unnamed_key_log() {
    // 7.2: a key no authorization names after a block's AUTH
    // section. As proposer its block earns no weight and its tip joins
    // FEE_POOL and unassigned. As a voter its fee share stays unpaid and
    // returns through unassigned when the share's window closes, and its
    // weight is absent from the day's split.
    assert_eq!(replay("unnamedKeyLog", "unnamed payer", &[(6, 1_000_000_000)]), 4);
}

#[test]
fn an_incidents_second_write_keeps_the_higher_step() {
    // 7.2: incidentLog's second write, a period of N0 at step 1 over D's
    // N0 at step 3, keeps one period at 3.
    let v = section_7();
    let il = &v["7"]["incidentLog"];
    let sw = &il["secondWrite"];
    let d = b32(&sw["account"]);
    let mut s = State::new();
    let day = 20_769;
    awards::write_incident(&mut s, &d, day, day, int(&il["incidents"]["D"]) as u8).unwrap();
    awards::write_incident(&mut s, &d, day, day, int(&sw["step"]) as u8).unwrap();
    let kept = chain_exec::typed::get::<chain_exec::typed::Incident, _>(&s, &chain_state::keys::incident(&d)).unwrap();
    assert_eq!(kept, incident(&sw["kept"]));
}

#[test]
fn the_merged_recipient() {
    // 1.11, 7.5: P's route names Q, since merged into P, and R1. Q's part
    // is above the fee: it counts a credit and pays the fee, and its rest
    // joins P's own credit.
    use chain_exec::typed::{self, Principal};
    use chain_tx::hash::address_word;
    use chain_tx::ops::PayoutRecipient;
    let v = section_7();
    let mr = &v["7"]["mergedRecipient"];
    let mut w = Payouts::new();
    let (p, q) = (id("merged P"), id("merged Q"));
    assert_eq!((b32(&mr["accounts"]["P"]), b32(&mr["accounts"]["Q"])), (p, q));
    w.principal(&p);
    w.principal(&q);
    let r1 = addr("merged R1");
    w.proven(&r1);
    let mut route = vec![
        PayoutRecipient { kind: 1, id: q, bps: 5_000 },
        PayoutRecipient { kind: 2, id: address_word(&r1), bps: 5_000 },
    ];
    route.sort_by_key(|r| (r.kind, r.id));
    w.route(&p, route);
    let k = chain_state::keys::principal(&q);
    let pr = typed::get::<Principal, _>(&w.s, &k).unwrap();
    typed::put(&mut w.s, &k, &Principal { status: Principal::MERGED, merged_into: p, ..pr }).unwrap();
    let params = Params::with_later_ops();
    let sr = params.settle_rules().unwrap();
    let mut credits = chain_econ::daily::Credits { account: sr.max_payout_credits, day: sr.max_settle_credits };
    let mut c = mr.clone();
    c["name"] = Json::String("mergedRecipient".into());
    w.pay(&params, &p, &[0; 32], int(&mr["amount"]), &c, &mut credits);
}

#[test]
fn the_status_log() {
    // HELD, MERGING and MERGED accounts are paid to themselves, by 5.7's
    // rule, their routes not applied.
    assert_eq!(replay_block_ends("statusLog", "status payer"), 7);
}

#[test]
fn the_key_move_log() {
    // A key whose account changes: the day's weight with its KeyDay's
    // account, the tip with the new one; section 8's incidents for both.
    assert_eq!(replay_block_ends("keyMoveLog", "move payer"), 4);
}

#[test]
fn the_fold_receiver_log() {
    // draft H 7.2, 7.5: where a fold lands, and an own bucket that folds
    // while its account's incident period covers a later day. X's period
    // for N0 + 1, written before N0's settle, lists nothing and changes no
    // bucket. N0's settle folds (X, K) into (B, K) and X's own bucket into
    // B's, forfeiting nothing, since no period covers N0; X's own Bucket
    // record goes and X leaves the list, its Incident staying. Slots 6 and
    // 10 run with a budget of 10^9 RU.
    let budgets = [(6, 1_000_000_000), (10, 1_000_000_000)];
    assert_eq!(replay("foldReceiverLog", "receiver payer", &budgets), 4);
}

#[test]
fn the_walk_log() {
    // The walk while the list changes, in chunks of three units, and an
    // entry from slot 8 that doubles payoutCreditFee and raises
    // maxSettleCredits to 4: the running settle keeps its 3 credits, the
    // day's last credit pays the new fee.
    assert_eq!(replay("walkLog", "walk payer", &[]), 14);
}

#[test]
fn the_rule_change_log() {
    // Three schedule entries, from slots 0, 8 and 12: a settle keeps the
    // splits and credits it started with, units vest by the entry in force,
    // and entry 2's budget runs one unit a block. The log has no fees, so
    // its payer is never read.
    assert_eq!(replay("ruleChangeLog", "change payer", &[]), 13);
}

/// The reference's `_addr(label)`.
fn addr(label: &str) -> [u8; 20] {
    keccak256(format!("P61 settle address {label}").as_bytes())[..20].try_into().unwrap()
}

/// Day N0, the reference's `N0`: the payout vectors settle it at `T0`, its
/// start, in block 1.
const N0: u32 = 20_769;

/// The state the reference's payout vectors build (7.5): `_tree(0)`, with
/// $fake6529's Asset record, and principals and routes as `_principal` and
/// PAYOUT_SET at N0 - 2 make them.
struct Payouts {
    s: State,
}

impl Payouts {
    fn new() -> Payouts {
        use chain_exec::typed::{self, Asset};
        let mut s = State::new();
        let asset =
            Asset { kind: 1, decimals: 18, cap: 21 * 10u128.pow(27), symbol: "$fake6529".into(), ..Asset::default() };
        typed::put(&mut s, &chain_state::keys::asset(&chain_tx::ids::asset_fake6529()), &asset).unwrap();
        Payouts { s }
    }

    /// `_principal(v, p)`: ACTIVE, created at height 1, with an anchor of
    /// its own.
    fn principal(&mut self, p: &B32) {
        use chain_exec::typed::{self, Principal};
        let anchor = addr(&format!("anchor of {}", &hex(p)[2..10]));
        let pr = Principal { kind: 1, status: 1, created_height: 1, anchor, ..Principal::default() };
        typed::put(&mut self.s, &chain_state::keys::principal(p), &pr).unwrap();
    }

    /// A proven address: its Receivable.
    fn proven(&mut self, a: &[u8; 20]) {
        chain_state::records::write(&mut self.s, &chain_state::keys::receivable(a), vec![]).unwrap();
    }

    /// A default route set at N0 - 2: in force from N0 - 1.
    fn route(&mut self, p: &B32, rs: Vec<chain_tx::ops::PayoutRecipient>) {
        use chain_exec::typed::{self, PayoutRoute};
        let r = PayoutRoute { current: vec![], next: rs, next_from_day: N0 - 1 };
        typed::put(&mut self.s, &chain_state::keys::payout_route(p, &[0; 32]), &r).unwrap();
    }

    /// The payout of case `c` from bucket `key` of `who` at day N0's
    /// settle, with `credits`; checked against the case's charge, credits
    /// left, work and root.
    fn pay(
        &mut self,
        params: &Params,
        who: &B32,
        key: &B32,
        amount: u128,
        c: &Json,
        credits: &mut chain_econ::daily::Credits,
    ) {
        let name = c["name"].as_str().unwrap();
        let sr = params.settle_rules().unwrap();
        let at = At { block: Block { height: 1, time_ms: u64::from(N0) * 86_400_000 }, params, rules: &sr };
        let pool =
            money::balance(&self.s, HolderKind::System, &fees::fee_pool(), &chain_tx::ids::asset_fake6529()).unwrap();
        let mut o = Overlay::new(&self.s);
        let work = settle::pay_principal(&mut o, &at, who, key, amount, N0, credits).unwrap();
        let d = o.into_diff();
        self.s.apply(&d).unwrap();
        let charged = money::balance(&self.s, HolderKind::System, &fees::fee_pool(), &chain_tx::ids::asset_fake6529())
            .unwrap()
            - pool;
        assert_eq!(charged, int(&c["charged"]), "{name}: charged");
        let left = c["creditsLeft"].as_array().unwrap();
        let got = (u128::from(credits.account), u128::from(credits.day));
        assert_eq!(got, (int(&left[0]), int(&left[1])), "{name}: credits left");
        assert_eq!(u128::from(work), int(&c["work"]), "{name}: work");
        assert_eq!(self.s.roots().0, b32(&c["appStateRoot"]), "{name}: appStateRoot");
    }
}

/// The review's two levels (7.5), as `credit_drain_vectors` and
/// `credit_bound_vectors` build them under `label`: P's route of 32
/// accounts, each with a route of 32 proven addresses, and P2's route of
/// the first account's addresses. Returns P, P2 and the two keys, sorted.
fn two_levels(w: &mut Payouts, label: &str) -> (B32, B32, [B32; 2]) {
    use chain_tx::hash::address_word;
    use chain_tx::ops::PayoutRecipient;
    let (p, p2) = (id(&format!("{label} P")), id(&format!("{label} P2")));
    w.principal(&p);
    w.principal(&p2);
    let mut qs: Vec<B32> = (0..32).map(|i| id(&format!("{label} q {i}"))).collect();
    qs.sort();
    let mut first = vec![];
    for (i, q) in qs.iter().enumerate() {
        w.principal(q);
        let mut rs: Vec<PayoutRecipient> = (0..32)
            .map(|j| {
                let a = addr(&format!("{label} {i} {j}"));
                w.proven(&a);
                PayoutRecipient { kind: 2, id: address_word(&a), bps: 312 + u16::from(j < 16) }
            })
            .collect();
        rs.sort_by_key(|r| r.id);
        if first.is_empty() {
            first = rs.clone();
        }
        w.route(q, rs);
    }
    let to_qs =
        qs.iter().enumerate().map(|(i, q)| PayoutRecipient { kind: 1, id: *q, bps: 312 + u16::from(i < 16) }).collect();
    w.route(&p, to_qs);
    w.route(&p2, first);
    let mut k = [id(&format!("{label} key 1")), id(&format!("{label} key 2"))];
    k.sort();
    (p, p2, k)
}

/// `two_levels`'s three payouts of `amounts`, the reference's: P's two
/// buckets, which share P's credits, then P2's, with the day's credits
/// what P left.
fn two_level_cases(x: &Json, label: &str, amounts: [u128; 3]) {
    let mut w = Payouts::new();
    let (p, p2, k) = two_levels(&mut w, label);
    assert_eq!((b32(&x["accounts"]["P"]), b32(&x["accounts"]["P2"])), (p, p2));
    let mut rules = Rules::with_later_ops([0; 32]);
    rules.max_settle_credits = int(&x["maxSettleCredits"]) as u32;
    let params = Params::new(rules);
    let sr = params.settle_rules().unwrap();
    assert_eq!(u128::from(sr.max_payout_credits), int(&x["maxPayoutCredits"]));
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    let mut credits = chain_econ::daily::Credits { account: sr.max_payout_credits, day: sr.max_settle_credits };
    for ((c, (who, key)), a) in cases.iter().zip([(p, k[0]), (p, k[1]), (p2, k[0])]).zip(amounts) {
        if who == p2 {
            credits = chain_econ::daily::Credits { account: sr.max_payout_credits, day: credits.day };
        }
        let amount = exact(c.get("amount").unwrap_or(&x["amount"]), a);
        w.pay(&params, &who, &key, amount, c, &mut credits);
    }
}

#[test]
fn the_credit_drain() {
    // The review's drain (7.5): parts at or below payoutCreditFee go to P
    // whole and count nothing; level-one parts above it, with level-two
    // parts below, pay each account directly; then P2's 32 addresses find
    // the day's credits. Each payout by `settle::pay_principal`.
    let v = section_7();
    let cd = &v["7"]["creditDrain"];
    let fee = Params::with_later_ops().payout_credit_fee;
    assert_eq!(int(&cd["payoutCreditFee"]), fee);
    two_level_cases(cd, "drain", [2_048, 500 * fee, 10u128.pow(21)]);
}

#[test]
fn the_credit_bound() {
    // 1,024 credits for P's first bucket, the account's maxPayoutCredits;
    // none left for its second, which goes to P whole; P2 finds the day's
    // last 6 of 1,030.
    let v = section_7();
    let cb = &v["7"]["creditBound"];
    let x = 10u128.pow(24);
    two_level_cases(cb, "bound", [x; 3]);
}

#[test]
fn the_credit_fee() {
    // Each credit to anyone but the account carries payoutCreditFee to
    // FEE_POOL; a part not above it goes to P. P's route: Q, an unproven
    // address U and a proven R1. Each payout from P's own bucket with a
    // fresh account's credits.
    use chain_tx::hash::address_word;
    use chain_tx::ops::PayoutRecipient;
    let v = section_7();
    let cf = &v["7"]["creditFee"];
    let params = Params::with_later_ops();
    assert_eq!(int(&cf["payoutCreditFee"]), params.payout_credit_fee);
    assert_eq!(int(&cf["minPendingAmount"]), params.min_pending_amount);
    let mut w = Payouts::new();
    let (p, q) = (id("fee P"), id("fee Q"));
    w.principal(&p);
    w.principal(&q);
    let (r1, u1) = (addr("fee R1"), addr("fee unproven U"));
    w.proven(&r1);
    let mut route = vec![
        PayoutRecipient { kind: 2, id: address_word(&r1), bps: 5_000 },
        PayoutRecipient { kind: 2, id: address_word(&u1), bps: 3_000 },
        PayoutRecipient { kind: 1, id: q, bps: 2_000 },
    ];
    route.sort_by_key(|r| (r.kind, r.id));
    let want: Vec<(u128, B32, u128)> =
        cf["route"].as_array().unwrap().iter().map(|r| (int(&r["kind"]), b32(&r["id"]), int(&r["bps"]))).collect();
    let got: Vec<(u128, B32, u128)> = route.iter().map(|r| (u128::from(r.kind), r.id, u128::from(r.bps))).collect();
    assert_eq!(got, want, "the route");
    w.route(&p, route);
    let sr = params.settle_rules().unwrap();
    for c in cf["cases"].as_array().unwrap() {
        let mut credits = chain_econ::daily::Credits { account: sr.max_payout_credits, day: sr.max_settle_credits };
        w.pay(&params, &p, &[0; 32], int(&c["amount"]), c, &mut credits);
    }
}

#[test]
fn the_v1_settle_log() {
    // 7.7's v1SettleLog, rule version 1's own entry 0 on the logs' clock:
    // the four settle rules of rule version 1 no other log shows. A fee and
    // tips from address account P; a class-S fault under faultExclusionFrom
    // and safetyExclusion 0, which records Z's incident with no period; an
    // idle key bucket's record taking the day's values; the walk stopping
    // inside an account and resuming; X's three key buckets at N0 + 1's
    // settle, one folding into its own bucket, which releases to its
    // address. Every block's settle, cursor, records and balances are the
    // log's.
    // The reference's budgets: 10^9 RU but in slot 6, whose budget of 1
    // runs one unit, and the rule set's in slot 10.
    let big = 1_000_000_000;
    let budgets: Vec<(u64, u64)> = (1..=9).map(|s| (s, if s == 6 { 1 } else { big })).collect();
    assert_eq!(replay("v1SettleLog", "P", &budgets), 10);
}

// ---------------------------------------------- 7.5's off-roster list

#[test]
fn the_logs_off_roster_rules() {
    // the reference 7.7: LOG_RULES carries offRosterSettleDays and
    // offRosterWorkBps. A log that states neither runs under them, rule
    // set L's, which the harness takes; the slot length and epoch the
    // harness sets are LOG_RULES' too.
    let v = section_7();
    let lr = &v["7"]["logRules"];
    let r = Rules::with_later_ops([0; 32]);
    assert_eq!(
        (int(&lr["offRosterSettleDays"]), int(&lr["offRosterWorkBps"])),
        (u128::from(r.off_roster_settle_days), u128::from(r.off_roster_work_bps))
    );
    assert_eq!((int(&lr["slotMs"]), int(&lr["slotsPerEpoch"])), (21_600_000, 2));
}

#[test]
fn the_off_roster_order() {
    // draft A M4 (vectors_settle.off_roster_order): at offRosterSettleDays
    // 1, its log's own rule value, the pass over [A, B, C, D]
    // after day N0's walk finishes. A, at or below vestDust, closes and
    // leaves; D, the list's last, takes its place and, settled through N0
    // already, is passed over uncounted; then B and C, and the pass ends
    // at the list's end.
    let v = section_7();
    let r = &v["7"]["offRosterOrder"]["rules"];
    assert_eq!((int(&r["offRosterSettleDays"]), int(&r["offRosterWorkBps"])), (1, 1_350));
    assert_eq!(replay_off(&["offRosterOrder"]), 2);
    let units = off_units(&["offRosterOrder"]);
    let flags: Vec<(bool, bool)> = units
        .iter()
        .map(|u| (u.get("passed").is_some(), u.get("closed").and_then(Json::as_bool) == Some(true)))
        .collect();
    assert_eq!(flags, [(false, true), (true, false), (false, false), (false, false)]);
}

#[test]
fn the_off_roster_log() {
    // draft A 7.5: X stays on the roster while the seven Z accounts leave
    // it one by one, each a leaver's unit at its own price, to the
    // off-roster list, which the best-effort walk then pays at
    // offRosterSettleDays 7 and offRosterWorkBps 1,350, its pending days
    // by the closed form. Its nextPayout is 7.4's, chain-econ's E8.
    assert_eq!(replay_off(&["offRosterLog"]), 22);
    assert_eq!(off_units(&["offRosterLog"]).len(), 18);
}

#[test]
fn the_dust_close_log() {
    // draft A 7.4's vestDust close, under its log's own rule values
    // (draft B: offRosterSettleDays 1, offRosterWorkBps 10,000): twenty
    // off-roster own buckets, those at or below vestDust released whole,
    // closed and off the list in their unit; the rest a 91st, kept.
    let v = section_7();
    let r = &v["7"]["dustCloseLog"]["rules"];
    assert_eq!((int(&r["offRosterSettleDays"]), int(&r["offRosterWorkBps"])), (1, 10_000));
    assert_eq!(replay_off(&["dustCloseLog"]), 2);
    let units = off_units(&["dustCloseLog"]);
    assert_eq!(units.len(), 20);
    assert_eq!(units.iter().filter(|u| u.get("closed").is_some()).count(), 10);
}

#[test]
fn the_rejoin() {
    // draft A 7.5: an off-roster account last settled 301 days ago gains a
    // bucket, leaves the off-roster list as the settle lists it again, and
    // its next walk pays its pending days at once by the closed form.
    assert_eq!(replay_off(&["rejoin"]), 2);
    assert!(off_units(&["rejoin"]).is_empty());
}

#[test]
fn the_leave() {
    // draft A 7.5: X's list holds only its own bucket at its own unit, so
    // it leaves for the off-roster list unsettled, at a leaver's price,
    // and the best-effort walk pays it from there.
    assert_eq!(replay_off(&["leave"]), 24);
    assert_eq!(off_units(&["leave"]).len(), 5);
}

#[test]
fn the_own_fold_off_the_roster() {
    // draft A 7.5 [L]: the best-effort walk folds X's own bucket, its
    // address bound to Z, into Z's own on X's first pending day, exactly:
    // the moved part's days to finishedDay settled at once, Z paid once.
    assert_eq!(replay_off(&["ownFold", "offRoster"]), 6);
    let units = off_units(&["ownFold", "offRoster"]);
    assert_eq!(units.len(), 1);
    assert!(units[0].get("foldSettled").is_some());
}

/// 7.4's next payouts over state (`awards::next_payout`, move 4's X6):
/// `log` replayed, and after the block of each case's `after` slot, the
/// next payout of the case's account (`who`, by the case's label) at the
/// rule set in force there, held to the case's day, first day, last day
/// and `expected`. `listed` names the accounts the log's generator lists
/// after a slot's block, outside any block (`settle._list_account`), by
/// slot; the next block's app root holds them. Returns the cases checked
/// and the chain after the last block.
fn next_payouts(
    log: &Json,
    name: &str,
    budgets: &[(u64, u64)],
    cases: &[Json],
    who: &dyn Fn(&str) -> B32,
    listed: &[(u64, &str)],
) -> (usize, Chain) {
    let mut ch = Chain::new(log, "payer");
    ch.budgets.extend(budgets.iter().copied());
    let mut checked = 0;
    for (i, e) in log["log"].as_array().unwrap()[1..].iter().enumerate() {
        let at = format!("{name} block {}: {}", i + 1, e["step"].as_str().unwrap_or(""));
        ch.block(e, &at);
        let slot = int(&e["slot"]) as u64;
        for (_, label) in listed.iter().filter(|(x, _)| *x == slot) {
            let mut o = Overlay::new(&ch.s);
            awards::list_account(&mut o, &who(label)).unwrap();
            let d = o.into_diff();
            ch.s.apply(&d).unwrap();
        }
        for c in cases.iter().filter(|c| int(&c["after"]) as u64 == slot) {
            let label = c["account"].as_str().unwrap();
            let rules = ch.sched.rules_at(slot).unwrap().clone();
            let got = chain_exec::awards::next_payout(&ch.s, &rules, &who(label))
                .unwrap()
                .unwrap_or_else(|| panic!("{at}: {label} is on neither list"));
            assert_eq!(
                (u64::from(got.day), u64::from(got.first_day), u64::from(got.last_day), got.expected),
                (
                    int(&c["day"]) as u64,
                    int(&c["firstDay"]) as u64,
                    int(&c["lastDay"]) as u64,
                    c["expected"].as_bool().unwrap()
                ),
                "{at}: {label}'s next payout"
            );
            if let Some(cur) = c.get("cursor") {
                let rec = chain_exec::awards::cursor(&ch.s).unwrap();
                assert_eq!(
                    (u64::from(rec.day), u64::from(rec.next), u64::from(rec.buckets_left)),
                    (int(&cur["day"]) as u64, int(&cur["next"]) as u64, int(&cur["bucketsLeft"]) as u64),
                    "{at}: the cursor"
                );
                if let Some(end) = cur.get("walkEnd") {
                    assert_eq!(u128::from(rec.walk_end), int(end), "{at}: the cursor's walkEnd");
                }
            }
            checked += 1;
        }
    }
    (checked, ch)
}

#[test]
fn the_next_payout_cases() {
    // draft J 7.4's nextPayout: next_payout over state at three
    // points of day N0's walk, one unit a block (a budget of 1 from slot
    // 6). X and Y proposed and voted on N0; Z sits on the off-roster list.
    // Y, at the walk's index with no unit run, is paid in this walk; X,
    // once passed, by the next; Z's day is the best-effort walk's
    // estimate, `expected`. W joins the settle's list after slot 6's
    // block, while the walk runs, at index 2, past walkEnd 2: the walk
    // under way never takes it, so the next walk pays it. Twelve cases,
    // four accounts after each of slots 6, 7 and 8.
    let v = section_7();
    let x = &v["7"]["nextPayout"];
    let acct = |l: &str| b32(&x["accounts"][l]);
    let budgets = [(1, 1_000_000_000), (2, 1_000_000_000), (6, 1), (7, 1), (8, 1)];
    let cases = x["cases"].as_array().unwrap();
    let (n, ch) = next_payouts(x, "nextPayout", &budgets, cases, &acct, &[(6, "W")]);
    assert_eq!(n, 12);
    // The vector's mutation, NEXT_PAYOUT_NO_RANGE: with no walkEnd, W at
    // index 2 reads as in the walk under way, paid with day N0. It is what
    // 7.4's rule gives on the same state with the range lifted (walkEnd
    // past every index), and the cases above refuse it.
    let w = acct("W");
    let index =
        chain_exec::typed::get::<chain_exec::typed::SettleAccount, _>(&ch.s, &chain_state::keys::settle_account(&w))
            .unwrap()
            .index;
    let own = awards::own_cycle(&ch.s, &w).unwrap();
    let place = chain_econ::daily::ListPlace::Settle { index };
    let c = awards::settle_cursor(&ch.s).unwrap();
    assert!(c.under_way() && index >= c.next && index >= c.walk_end, "W listed past walkEnd while the walk runs");
    let lifted = chain_econ::daily::SettleCursor { walk_end: u32::MAX, ..c };
    let pick = |p: &chain_econ::daily::NextPayout| {
        (u128::from(p.day), u128::from(p.first_day), u128::from(p.last_day), p.expected)
    };
    let want = |j: &Json| (int(&j["day"]), int(&j["firstDay"]), int(&j["lastDay"]), j["expected"].as_bool().unwrap());
    let bad = &x["mutation"]["W"];
    let mutant = chain_econ::daily::next_payout(&lifted, place, own, (0, 0, 0), 1);
    assert_eq!(pick(&mutant), want(bad), "the mutation: next_payout without the walk's range");
    let real = chain_econ::daily::next_payout(&c, place, own, (0, 0, 0), 1);
    let w8 = cases.iter().find(|k| int(&k["after"]) == 8 && k["account"] == "W").unwrap();
    assert_eq!(pick(&real), want(w8), "W after slot 8");
    assert_ne!(pick(&mutant), pick(&real), "the mutation reports W in the walk under way");
}

#[test]
fn the_off_roster_log_next_payouts() {
    // draft A 7.5's offRosterLog and its next payouts over state: seven
    // address accounts Z1 to Z7 earn on N0 and drop their keys on N0 + 1,
    // so each goes to the off-roster list, and the best-effort walk takes
    // one of them a day; X stays on the roster. After slot 38 (N0 + 9), X's
    // next payout is the next day's walk and Z5's the best-effort walk's
    // estimate; after slot 54, Z3, named again and back on the settle's
    // list, is paid by the next walk from the day after its own bucket's
    // last settled one. Every block at a budget no walk reaches.
    let v = section_7();
    let x = &v["7"]["offRosterLog"];
    let acct = |l: &str| -> B32 {
        match l.strip_prefix('Z') {
            Some(i) => b32(&x["accounts"]["Z"][i.parse::<usize>().unwrap() - 1]),
            None => b32(&x["accounts"][l]),
        }
    };
    let slots: Vec<u64> = x["log"].as_array().unwrap()[1..].iter().map(|e| int(&e["slot"]) as u64).collect();
    let budgets: Vec<(u64, u64)> = slots.iter().map(|s| (*s, 1_000_000_000)).collect();
    let cases = x["nextPayout"].as_array().unwrap();
    assert_eq!(next_payouts(x, "offRosterLog", &budgets, cases, &acct, &[]).0, 3);
}

#[test]
fn the_currency_switch_log() {
    // 3.6's currencySwitchLog: three days of $fake6529 from genesis, then
    // the switch at the start of day S = N0 + 3, slot 12. The switch step
    // stops N0 + 1's settle, deletes the open FeeShares, burns the two
    // pools and puts the base fees at their floors; the deletion runs at
    // 4,000 RU in slots 12 to 15 and finishes at the full budget in slot
    // 16, no settle starting meanwhile. U1's credit expires at slot 12 and
    // returns nothing; phase 5 deletes U2's. Day S's settle is $6529's day
    // 0, and P pays the first fee in $6529 at slot 23. The records after
    // the deletion are the log's, and those it carries are unchanged.
    // The queue runs only at slot 12, as the log's builder runs it: the
    // module doc's one exception, where production's queue, run in every
    // block (5.1, 4.4), moves Queue's head at slots 4, 8 and 16 and runs
    // U2's item at slot 20.
    let v = section_7();
    let x = &v["3"]["currencySwitchLog"];
    let mut ch = Chain::new(x, "T");
    let principal = |n: &str| (HolderKind::Principal, b32(&x["accounts"][n]));
    ch.payer = principal("T");
    ch.payers.insert(23, principal("P"));
    // The reference's budgets: one settle unit a block in slots 10 and 11,
    // and 4,000 RU in slots 12 to 15.
    ch.budgets.extend([(10, 100), (11, 100)]);
    ch.budgets.extend((12..=15).map(|s| (s, 4_000)));
    let records = |s: &State| -> Vec<(String, String)> {
        s.entries().unwrap().into_iter().map(|(k, v)| (hex(&k), hex(&v))).collect()
    };
    let carried: Vec<(Vec<u8>, Vec<u8>)> = x["carriedRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (bytes(&r["stateKey"]), bytes(&r["valueBytes"])))
        .collect();
    let carried_are = |s: &State, at: &str| {
        for (k, want) in &carried {
            let got = chain_state::state::StateView::get(s, k).unwrap();
            assert_eq!(got.as_ref(), Some(want), "{at}: the carried record {}", hex(k));
        }
    };
    let entries = &x["log"].as_array().unwrap()[1..];
    let counted = cut_counts(|| replay_switch(&mut ch, entries, x, &carried_are, &records));
    // `Cut`: the walks of slots 6, 18 and 22 are checked; N0 + 1's, begun
    // at slot 10, is stopped by the switch and replaced at slot 18.
    assert_eq!((counted.walks, counted.exact, counted.stopped, counted.unpaid), (3, 0, 1, 0));
    assert_eq!(counted.archived, 3, "the archive's checks held each walk Cut checked");
    // The walk after the switch settles $6529, linked to the walk before
    // at an issued of 0.
    assert_eq!(counted.switched, 1, "{counted:?}");
    assert_eq!(entries.len(), 23);
}

/// `the_currency_switch_log`'s blocks on `ch`, with its checks after slots
/// 11 and 16.
fn replay_switch(
    ch: &mut Chain,
    entries: &[Json],
    x: &Json,
    carried_are: &dyn Fn(&State, &str),
    records: &dyn Fn(&State) -> Vec<(String, String)>,
) {
    for (i, e) in entries.iter().enumerate() {
        let at = format!("currencySwitchLog block {}: {}", i + 1, e["step"].as_str().unwrap_or(""));
        ch.block(e, &at);
        match int(&e["slot"]) {
            11 => {
                assert_eq!(ch.s.roots().0, b32(&x["appStateRootBefore"]), "the root before the switch");
                carried_are(&ch.s, "before the switch");
            }
            16 => {
                let mut want: Vec<(String, String)> = x["recordsAfterDeletion"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| (json_str(&r["stateKey"]).to_lowercase(), json_str(&r["valueBytes"]).to_lowercase()))
                    .collect();
                want.sort();
                let mut got = records(&ch.s);
                got.sort();
                assert_eq!(got, want, "the records after the deletion");
                assert_eq!(ch.s.roots().0, b32(&x["appStateRootAfterDeletion"]));
                carried_are(&ch.s, "after the deletion");
            }
            _ => {}
        }
    }
}

#[test]
fn the_switch_rejoin() {
    // draft A 3.6, 7.5 (switchRejoin, H3): three off-roster accounts A, B
    // and C, each an own bucket of 50 $fake6529 pending since N0 - 1, and a
    // walk under way at the switch on N0 + 3. One deletion unit runs; then
    // A earns with a new key, so the settle lists it again. While the
    // deletion runs A keeps its off-roster place (count 3, next 0, left 0),
    // so phase 2's walk by position deletes every $fake6529 own bucket's
    // balance. After the deletion A is on both lists, and the best-effort
    // walk removes its place when it reaches it. The vector's mutation, a
    // rejoin that removes its place at once, leaves a place the deletion
    // cannot read.
    use chain_exec::typed::{self, Asset, Bucket, OffRosterWalk};
    use chain_state::keys;
    let v = section_7();
    let x = &v["7"]["switchRejoin"]["keepsPlace"];
    let fake = chain_tx::ids::asset_fake6529();
    let e18 = 10u128.pow(18);
    let mut s = Payouts::new().s;
    let z: Vec<B32> =
        ["A", "B", "C"].iter().map(|n| chain_tx::hash::address_word(&addr(&format!("rejoin {n}")))).collect();
    for a in &z {
        money::credit(&mut s, HolderKind::Unvested, a, &fake, 50 * e18).unwrap();
        typed::put(&mut s, &keys::bucket(a, &[0; 32]), &Bucket { cycle: N0 - 1, ..Bucket::default() }).unwrap();
        chain_exec::off_roster::push(&mut s, a).unwrap();
    }
    let ak = keys::asset(&fake);
    let asset = typed::get::<Asset, _>(&s, &ak).unwrap();
    typed::put(&mut s, &ak, &Asset { issued: 150 * e18, ..asset }).unwrap();
    // A walk under way when the switch comes.
    let mut c = awards::cursor(&s).unwrap();
    (c.finished_day, c.day) = (N0 + 1, N0 + 2);
    typed::put(&mut s, &keys::settle_cursor(), &c).unwrap();
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.slot_ms = 21_600_000;
    prev.slots_per_epoch = 2;
    let next = Rules { currency_asset: chain_tx::ids::asset_6529(), issuance_start_day: N0 + 3, ..prev.clone() };
    chain_exec::switch::step(&mut s, &prev, &next, N0 + 3, 10).unwrap();
    let prices = Params::new(next.clone()).settle_rules().unwrap().switch_work();
    let items = u64::from(next.system_chunk_items);
    chain_exec::switch::deletion(&mut s, 1, items, &prices, false).unwrap().expect("a deletion runs");
    awards::earn(&mut s, N0 + 3, N0 + 3, &z[0], &id("rejoin A new key"), 0, 5).unwrap();
    let w = typed::get::<OffRosterWalk, _>(&s, &keys::off_roster_walk()).unwrap();
    let want = &x["offWalkAfterRejoin"];
    assert_eq!(
        (u128::from(w.count), u128::from(w.next), u128::from(w.left)),
        (int(&want["count"]), int(&want["next"]), int(&want["left"])),
        "the off-roster walk after A rejoins"
    );
    while chain_exec::switch::under_way(&s).unwrap() {
        chain_exec::switch::deletion(&mut s, 1_000_000_000, items, &prices, false).unwrap();
    }
    assert!(x["raised"].is_null());
    let left: Vec<u128> = z.iter().map(|a| money::balance(&s, HolderKind::Unvested, a, &fake).unwrap()).collect();
    let want: Vec<u128> = x["fake6529Left"].as_array().unwrap().iter().map(int).collect();
    assert_eq!(left, want, "every $fake6529 own bucket's balance gone");
    assert!(chain_state::records::exists(&s, &keys::settle_account(&z[0])).unwrap(), "A on the settle's list");
    assert!(chain_state::records::exists(&s, &keys::off_roster_account(&z[0])).unwrap(), "A's off-roster place kept");
}

#[test]
fn the_switch_day_log() {
    // Review (b) H1 (7.5, 3.6): switchDayLog, logged
    // by the reference's settle.run_block (tests/vectors/switch_day_log.py,
    // run on the reference the release names). The settle's list grows while
    // CurrencySwitch exists: A3 listed on S - 1, the switch at S's first
    // block with N0 + 1's walk under way, A4 and A5 listed on S while the
    // deletion runs, a deletion block that starts S + 1, A6 listed on
    // S + 1. 7.5's day boundary runs first in every block, before the
    // switch step, so day S's walk takes A1 to A5 and pays their day-S
    // awards, and S + 1's takes A6. Every block's SettleCursor, records
    // and app state root are the reference's.
    use chain_exec::typed::{self, KeyDay};
    use chain_state::keys;
    let path = format!("{}/tests/vectors/switch-day-log.json", env!("CARGO_MANIFEST_DIR"));
    let x: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    let mut ch = Chain::new(&x, "T");
    ch.payer = (HolderKind::Principal, b32(&x["accounts"]["T"]));
    let entries = &x["log"].as_array().unwrap()[1..];
    for e in entries {
        if let Some(b) = e.get("budget") {
            ch.budgets.insert(int(&e["slot"]) as u64, int(b) as u64);
        }
    }
    let s_day = int(&x["switchDay"]) as u32;
    let mut deleting_days = std::collections::BTreeSet::new();
    let mut by_slot = BTreeMap::new();
    for (i, e) in entries.iter().enumerate() {
        let at = format!("switchDayLog block {}: {}", i + 1, e["step"].as_str().unwrap_or(""));
        ch.block(e, &at);
        let c = awards::cursor(&ch.s).unwrap();
        let w = &e["settleCursor"];
        let got = [c.finished_day, c.day, c.accounts, c.walk_end, c.prev_day_end, c.day_end, c.next].map(u128::from);
        let want = ["finishedDay", "day", "accounts", "walkEnd", "prevDayEnd", "dayEnd", "next"].map(|k| int(&w[k]));
        assert_eq!(got, want, "{at}: SettleCursor");
        if e.get("deletion").is_some() {
            deleting_days.insert(ch.day(int(&e["slot"]) as u64));
        }
        let ends = [c.accounts, c.prev_day_end, c.day_end].map(u128::from);
        by_slot.insert(int(&e["slot"]) as u64, (ends, e.get("deletion").is_some()));
    }
    assert_eq!(entries.len(), 31);
    // the reference's switchDayBoundary (3.6, 7.5, the draft rules lines
    // 40461-40466 and 47342-47344) is currencySwitchLog's chain to
    // S + 1, its list growing on S - 1 and during the deletion, as this
    // log's does a slot apart (A4 at slot 13 here, its Z1 and Z2 at 14).
    // From S's first block to S + 1's, at each slot the deletion and the
    // two day ends are the vector's, and so is the list's length at both
    // first blocks. S + 1's first block, the deletion under way, moves
    // (prevDayEnd, dayEnd) from (2, 3) to (3, 5), where its mutation, the
    // boundary skipped while the deletion runs, keeps (2, 3). The vector's
    // own chain is not rebuilt here.
    let b = &section_7()["3"]["switchDayBoundary"];
    let (first_s, first_s1) = (int(&b["firstBlockOfS"]) as u64, int(&b["firstBlockOfS1"]) as u64);
    assert_eq!((b["switchDay"].clone(), first_s, first_s1), (x["switchDay"].clone(), 12, 16));
    for slot in first_s..=first_s1 {
        let w = &b["cursorBySlot"][slot.to_string()];
        let (ends, deleting) = by_slot[&slot];
        let want = ([int(&w["prevDayEnd"]), int(&w["dayEnd"])], w["deletionUnderWay"] == true);
        assert_eq!(([ends[1], ends[2]], deleting), want, "switchDayBoundary: slot {slot}");
        if slot == first_s || slot == first_s1 {
            assert_eq!(ends[0], int(&w["accounts"]), "switchDayBoundary: the list at slot {slot}");
        }
    }
    let pair = |p: &Json| [int(&p[0]), int(&p[1])];
    assert_eq!(by_slot[&(first_s1 - 1)].0[1..], pair(&b["before"]), "switchDayBoundary: before S + 1");
    assert_eq!(by_slot[&first_s1].0[1..], pair(&b["after"]), "switchDayBoundary: S + 1's first block");
    assert_eq!(pair(&b["mutation"]["after"]), pair(&b["before"]), "the mutation keeps the pair");
    assert!(deleting_days.contains(&s_day) && deleting_days.contains(&(s_day + 1)), "the deletion spans S and S + 1");
    // Day S's awards paid: no KeyDay of S is left, A4's and A5's among them.
    for n in ["A1", "A2", "A3", "A4", "A5"] {
        let k = keys::key_day(s_day, &b32(&x["keys"][n]));
        assert!(!chain_state::records::exists(&ch.s, &k).unwrap(), "{n}'s KeyDay of S");
    }
    let _ = typed::get::<KeyDay, _>(&ch.s, &keys::key_day(s_day, &b32(&x["keys"]["A6"]))).unwrap();
}

// ------------------------------------------- 7.4 under vestRule 2 (D181)

/// vectors_linear's `_id`.
fn lin_id(label: &str) -> B32 {
    keccak256(format!("P61 linear {label}").as_bytes())
}

/// The logs' rule set, LOG_RULES under rule set L (vectors_settle's
/// LOG_RULES: 6-hour slots, two to an epoch).
fn log_rules_l() -> Rules {
    let mut r = Rules::with_later_ops([0; 32]);
    r.slot_ms = 21_600_000;
    r.slots_per_epoch = 2;
    r.max_roster_keys = 2_900;
    r.roster_fix_ms = 43_200_000;
    r
}

/// vectors_linear's `_log_sched(a_off, switch_off)` on the logs' clock:
/// entry 0 at rule version 1 from T0 = N0, rule version 2 from N0 + 1,
/// rule version 3 from N0 + `a_off` setting vestRule 2 and vestDivisor 90,
/// and with `switch_off` the switch to $6529 at rule version 4. Rule set
/// L's registry with vestRule from rule version 3, as the reference's
/// `_registry` for these logs.
fn linear_sched(a_off: u64, switch_off: Option<u32>) -> Schedule {
    let r0 = log_rules_l();
    let spd = chain_exec::params::DAY_MS / u64::from(r0.slot_ms);
    let t0 = u64::from(N0) * chain_exec::params::DAY_MS;
    let day = chain_exec::params::DAY_MS;
    let mut es = vec![
        Entry::new(1, r0.params(), 0, t0),
        Entry::new(2, vec![], spd, t0 + day),
        Entry::new(
            3,
            vec![(0x0904, 90u16.to_be_bytes().to_vec()), (0x090C, 2u16.to_be_bytes().to_vec())],
            a_off * spd,
            t0 + a_off * day,
        ),
    ];
    if let Some(sw) = switch_off {
        let s_day = N0 + sw;
        let x = Rules {
            min_tx_rule_version: 4,
            issuance_start_day: s_day,
            currency_asset: chain_tx::ids::asset_6529(),
            ..r0.clone()
        };
        let params =
            [0x0601, 0x0902, chain_tx::params::CURRENCY_ASSET].iter().map(|k| (*k, x.param(*k).unwrap())).collect();
        es.push(Entry::new(4, params, u64::from(sw) * spd, t0 + u64::from(sw) * day));
    }
    let s = linear_schedule(es, [0; 32], switch_off.is_some());
    assert_eq!(s.check(), Vec::<String>::new(), "the log's schedule");
    s
}

/// A made-up chain of the section 7 harness for 7.4 under vestRule 2's
/// logs: `_tree(0)` with the principals, no name, slot weight `w`, every
/// block at the rule set's own system budget.
fn linear_chain(sched: Schedule, principals: &[B32], w: u128) -> Chain {
    let mut p = Payouts::new();
    for x in principals {
        p.principal(x);
    }
    Chain {
        s: p.s,
        sched,
        parent: 0,
        weight: w,
        weights: BTreeMap::new(),
        budgets: BTreeMap::new(),
        payer: (HolderKind::Principal, principals[0]),
        payers: BTreeMap::new(),
        accounts: Json::Null,
        keys: Json::Null,
        network: [0; 32],
        wallets: Json::Null,
        names: Some(BTreeMap::new()),
        binding: None,
        free: true,
        seen: RefCell::new(None),
        cut: RefCell::new(Cut::default()),
        earned: RefCell::new(None),
    }
}

/// One made-up block on `ch` at `slot` (vectors_settle's Chain.block): the
/// block through chain-exec, its diff applied, then its AUTH section, each
/// key its proposer and votes earn for named by that account, then
/// `names`. Then the node's after-block check, 8.1's invariant and 7.4's
/// under vestRule 2 (`invariant::check_with`).
fn linear_block(
    ch: &mut Chain,
    slot: u64,
    height: u64,
    proposer: (B32, B32),
    votes: &[(u64, B32, B32, u128)],
    names: &[(B32, Option<B32>)],
) {
    let e = serde_json::json!({
        "slot": slot,
        "height": height,
        "proposer": { "account": hex(&proposer.0), "keyId": hex(&proposer.1) },
        "votes": votes.iter().map(|(s, k, a, w)| serde_json::json!({ "slot": s, "keyId": hex(k), "account": hex(a), "w": w.to_string() })).collect::<Vec<_>>(),
        "txs": {},
    });
    let mut o = Overlay::new(&ch.s);
    ch.run(&mut o, &e).unwrap_or_else(|x| panic!("slot {slot}: refused {x}"));
    let d = o.into_diff();
    ch.s.apply(&d).unwrap();
    ch.parent = slot;
    let m = ch.names.get_or_insert_with(BTreeMap::new);
    m.insert(proposer.1, proposer.0);
    for (_, k, a, _) in votes {
        m.insert(*k, *a);
    }
    for (k, a) in names {
        match a {
            Some(a) => m.insert(*k, *a),
            None => m.remove(k),
        };
    }
    chain_exec::consensus::invariant::check_with(&ch.s, &ch.sched, slot).unwrap_or_else(|x| panic!("slot {slot}: {x}"));
}

/// The VestEntries of `(a, k)` as the vectors give a list.
fn entries_json(s: &State, key: &[u8]) -> Json {
    use chain_exec::typed::{self, VestEntries};
    let list = if chain_state::records::exists(s, key).unwrap() {
        typed::get::<VestEntries, _>(s, key).unwrap().entries
    } else {
        Vec::new()
    };
    Json::Array(
        list.iter()
            .map(|e| serde_json::json!({ "day": e.day, "part": e.part.to_string(), "left": e.left.to_string() }))
            .collect(),
    )
}

/// The vectors' values with every number as its decimal string.
fn norm_json(v: &Json) -> Json {
    match v {
        Json::Number(n) => Json::String(n.to_string()),
        Json::Array(a) => Json::Array(a.iter().map(norm_json).collect()),
        Json::Object(o) => Json::Object(o.iter().map(|(k, x)| (k.clone(), norm_json(x))).collect()),
        other => other.clone(),
    }
}

/// 7.4 under vestRule 2's log (D181, `"7".linearVesting.log` in
/// draft L) through chain-exec: the reference's linear_log made up block by
/// block, 538 blocks with rule version 3 at day N0 + 10 and a gap that
/// makes one walk of days 8 to 10, and its app state root against the
/// vector's at each of the 13 picked starts and at the end, with 7.4's
/// invariant after every block. chain-econ's spec_settle_logs holds the
/// same blocks' every settle and fold to the vector and to the independent
/// model.
#[test]
fn the_linear_log() {
    let v = section_7();
    let x = &v["7"]["linearVesting"]["log"];
    let sched = linear_sched(10, None);
    let spd = chain_exec::params::DAY_MS / u64::from(sched.rules_at(0).unwrap().slot_ms);
    let (a_, b_, c_) = (lin_id("account A"), lin_id("account B"), lin_id("account C"));
    let ds: Vec<B32> = (1..=7).map(|i| lin_id(&format!("account D{i}"))).collect();
    let (ka, ka2, ka3, kb, kc) =
        (lin_id("key A"), lin_id("key A2"), lin_id("key A3"), lin_id("key B"), lin_id("key C"));
    let kds: Vec<B32> = (1..=7).map(|i| lin_id(&format!("key D{i}"))).collect();
    assert_eq!(b32(&x["accounts"]["A"]), a_);
    assert_eq!(b32(&x["keys"]["A3"]), ka3);
    let principals: Vec<B32> = [a_, b_, c_].into_iter().chain(ds.iter().copied()).collect();
    let mut ch = linear_chain(sched, &principals, 200);
    let voters = |day: u32| -> Vec<(B32, B32, u128)> {
        let mut out = vec![(if day < N0 + 50 { ka } else { ka2 }, a_, 40), (kc, c_, 20)];
        if day < N0 + 60 {
            out.push((ka3, a_, 5));
        }
        if day <= N0 + 15 {
            out.push((kb, b_, 30));
        }
        if day <= N0 + 2 {
            out.extend(ds.iter().zip(&kds).map(|(d, k)| (*k, *d, 5)));
        }
        out.sort_by_key(|v| v.0);
        out
    };
    // The picked starts' slots and their roots.
    let picked: BTreeMap<u64, (String, B32)> = x["settleStarts"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(day, p)| (int(&p["slot"]) as u64, (day.clone(), b32(&p["appStateRoot"]))))
        .collect();
    let gap = [9u32, 10];
    let gap_end = 11 * spd;
    let (mut prev, mut height, mut checked) = (None::<u64>, 0u64, 0usize);
    let counted = cut_counts(|| {
        for s in 1..=137 * spd {
            let day = ch.day(s);
            if gap.contains(&(day - N0)) || (gap_end..gap_end + 2).contains(&s) {
                continue;
            }
            let names: Vec<(B32, Option<B32>)> = if s == 3 * spd {
                kds.iter().map(|k| (*k, None)).collect()
            } else if s == 50 * spd {
                vec![(ka, None), (ka2, Some(a_))]
            } else if s == 60 * spd {
                vec![(ka3, None)]
            } else {
                Vec::new()
            };
            if s == 40 * spd {
                awards::write_incident(&mut ch.s, &c_, N0 + 40, N0 + 40, 2).unwrap();
            }
            let votes: Vec<(u64, B32, B32, u128)> = match prev {
                Some(q) if q == s - 1 && !gap.contains(&(ch.day(q) - N0)) => {
                    voters(ch.day(q)).into_iter().map(|(k, a, w)| (q, k, a, w)).collect()
                }
                _ => Vec::new(),
            };
            height += 1;
            linear_block(&mut ch, s, height, (a_, if day < N0 + 50 { ka } else { ka2 }), &votes, &names);
            if let Some((label, root)) = picked.get(&s) {
                assert_eq!(ch.s.roots().0, *root, "{label}'s start at slot {s}: appStateRoot");
                checked += 1;
            }
            prev = Some(s);
        }
    });
    // `Cut` and the awards archive's checks held every walk, vestRule 2's
    // from A on and the walk of days 8 to 10 across A - 1 among them: START
    // takes Q from the pool's linear entries and no field changes.
    assert_eq!((counted.stopped, counted.unpaid), (0, 0));
    assert_eq!((counted.archived, counted.several), (counted.walks, 1), "{counted:?}");
    assert!(counted.walks > 100, "{counted:?}");
    assert_eq!((u128::from(height), checked), (int(&x["blocks"]), picked.len()));
    assert_eq!(ch.s.roots().0, b32(&x["finalAppStateRoot"]), "the final appStateRoot");
    let want = &x["finalEntries"];
    let k = chain_state::keys::vest_entries(&a_, &[0; 32]);
    assert_eq!(norm_json(&entries_json(&ch.s, &k)), norm_json(&want["A own"]), "A's own entries at the end");
    assert_eq!(norm_json(&pool_json(&ch.s)), norm_json(&want["pool"]), "ForfeitEntries at the end");
    // The after-block check breaks on the end state where 8.1's invariant
    // does, a CandidateAt record past the candidate list; and where 7.4's
    // does: on a schedule whose rule set at the last slot is still vestRule
    // 1 (A past the log), its entries; and A's own bucket's balance below
    // them.
    use chain_exec::consensus::invariant::check_with;
    let last = 137 * spd;
    assert_eq!(check_with(&ch.s, &ch.sched, last), Ok(()));
    let late = linear_sched(1_000, None);
    let why = |m: &'static str| Err(chain_exec::ExecError::Invariant(m));
    let mut t = ch.s.copy_full();
    let stray = chain_exec::typed::CandidateAt { account: a_, ..Default::default() };
    chain_exec::typed::put(&mut t, &chain_state::keys::candidate_at(1_000_000), &stray).unwrap();
    assert_eq!(
        check_with(&t, &ch.sched, last),
        why("8.1's invariant: CandidateAt holds the candidate list and nothing else")
    );
    assert_eq!(check_with(&ch.s, &late, last), why("7.4's invariant: VestEntries or ForfeitEntries under vestRule 1"));
    let (h, fake) = (awards::holder(&a_, &[0; 32]), chain_tx::ids::asset_fake6529());
    let mut t = ch.s.copy_full();
    let held = money::balance(&t, HolderKind::Unvested, &h, &fake).unwrap();
    money::debit(&mut t, HolderKind::Unvested, &h, &fake, held).unwrap();
    assert_eq!(check_with(&t, &ch.sched, last), why("7.4's invariant: a bucket's entries hold more than its balance"));
}

/// 7.4 under vestRule 2 across the switch to $6529 (D181, 3.6,
/// `"7".linearVesting.switchLog`) through chain-exec:
/// the reference's switch_log made up block by block, rule version 3 from
/// day N0 + 2 and the switch at rule version 4 on S, day N0 + 8, with Q's
/// step 2 incident on day 4 so the pool holds entries at the switch. The
/// entries before the switch's block, none in the pool after its step, the
/// entries after, 48 blocks and the final app state root against the
/// vector, and 7.4's invariant after every block. chain-econ's
/// spec_settle_logs holds the step's work, shares, burn, cursor and
/// deletion to the vector.
#[test]
fn the_linear_switch_log() {
    let v = section_7();
    let x = &v["7"]["linearVesting"]["switchLog"];
    let sw = 8u32;
    let sched = linear_sched(2, Some(sw));
    let spd = chain_exec::params::DAY_MS / u64::from(sched.rules_at(0).unwrap().slot_ms);
    let (p_, q_) = (lin_id("switch account P"), lin_id("switch account Q"));
    let (kp, kq) = (lin_id("switch key P"), lin_id("switch key Q"));
    assert_eq!((b32(&x["accounts"]["P"]), b32(&x["keys"]["Q"])), (p_, kq));
    let mut ch = linear_chain(sched, &[p_, q_], 100);
    for p in [p_, q_] {
        // a PRINCIPAL number, as every identity has, so the deletion's
        // phase 3 finds its balance (3.6)
        chain_exec::numbers::assign(&mut ch.s, chain_exec::numbers::kind::PRINCIPAL, &[0; 32], &p, 1).unwrap();
    }
    let lists = |s: &State| {
        serde_json::json!({
            "pool": pool_json(s),
            "P": entries_json(s, &chain_state::keys::vest_entries(&p_, &kp)),
            "Q": entries_json(s, &chain_state::keys::vest_entries(&q_, &kq)),
        })
    };
    let mut height = 0u64;
    for s in 1..=u64::from(sw + 4) * spd {
        if s == 4 * spd {
            awards::write_incident(&mut ch.s, &q_, N0 + 4, N0 + 4, 2).unwrap();
        }
        if s == u64::from(sw) * spd {
            assert_eq!(norm_json(&lists(&ch.s)), norm_json(&x["beforeSwitch"]), "the entries before the switch");
        }
        let mut votes = if s > 1 { vec![(s - 1, kp, p_, 50), (s - 1, kq, q_, 30)] } else { Vec::new() };
        votes.sort_by_key(|v| v.1);
        height += 1;
        linear_block(&mut ch, s, height, (p_, kp), &votes, &[]);
        if s == int(&x["switchStep"]["slot"]) as u64 {
            assert_eq!(norm_json(&pool_json(&ch.s)), norm_json(&x["switchStep"]["poolEntriesAfterStep"]));
        }
    }
    assert_eq!(u128::from(height), int(&x["blocks"]));
    let after = lists(&ch.s);
    assert_eq!(norm_json(&after), norm_json(&x["after"]), "the entries after the switch");
    assert_eq!(ch.s.roots().0, b32(&x["finalAppStateRoot"]), "the final appStateRoot");
}

/// ForfeitEntries as the vectors give a list.
fn pool_json(s: &State) -> Json {
    use chain_exec::typed::{self, ForfeitEntries};
    let key = chain_state::keys::forfeit_entries();
    let list = if chain_state::records::exists(s, &key).unwrap() {
        typed::get::<ForfeitEntries, _>(s, &key).unwrap().entries
    } else {
        Vec::new()
    };
    Json::Array(
        list.iter()
            .map(|e| serde_json::json!({ "day": e.day, "part": e.part.to_string(), "left": e.left.to_string() }))
            .collect(),
    )
}

/// Rule set L's schedule for these logs, vestRule registered at its rule
/// version 3, and at 4 with `switch`, as the reference's
/// `vectors_linear._registry(switch)` gives it (`Schedule::new_l_logs`,
/// test-clock only). Each block's Params is the schedule's own rule set at
/// its slot (`rules_at`), which carries the registry, so the rules in force
/// are the block's.
fn linear_schedule(es: Vec<Entry>, network_id: B32, switch: bool) -> Schedule {
    Schedule::new_l_logs(es, network_id, &[0x090C], switch)
}

/// Rule version 6's walk cap (P61 7.5, awardWalkDaysMax 0x090D):
/// the spec-reference lane's `rv6.awardWalk` in
/// the reference draft N, copied to `tests/vectors/rv6_award_walk.json`,
/// run in the range walk's world (`the_range_walk_log`) with the key held.
/// The logs' rule set L doesn't register 0x090D, so the replay takes each
/// entry's params without it and puts the value in force on the rule sets
/// from the entry that sets it (`Schedule::map_rule_sets`), as the
/// reference's harness holds it there: what the cap reads
/// (`Rules::award_walk_days_max`, `settle::walk_days_max`), with the award
/// rule off, as these logs run (the identity lead's ruling, 22 Nov: the cap
/// acts wherever the rule set holds the key).
fn award_walk(case: &str, budgets: &[(u64, u64)]) -> usize {
    let path = format!("{}/tests/vectors/rv6_award_walk.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    let c = &v[case];
    // The cap's value and the rule version whose entry first sets it.
    let mut held: Option<(u32, u16)> = None;
    let entries: Vec<Json> = c["schedule"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let mut e = e.clone();
            let params = e["params"].as_array().unwrap().clone();
            let (walk, rest): (Vec<Json>, Vec<Json>) = params.into_iter().partition(|p| p["key"] == "0x090D");
            if let Some(p) = walk.first() {
                let x = u16::from_str_radix(p["value"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                held.get_or_insert((int(&e["ruleVersion"]) as u32, x));
            }
            // The keys as numbers, as the section 7 logs' entries give them.
            let key = |p: &Json| u16::from_str_radix(p["key"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            let ps: Vec<(u16, Vec<u8>)> = rest.iter().map(|p| (key(p), bytes(&p["value"]))).collect();
            e["params"] =
                Json::Array(rest.iter().map(|p| serde_json::json!({ "key": key(p), "value": p["value"] })).collect());
            e["paramsHash"] = Json::String(hex(&chain_tx::params::params_hash(&ps)));
            e
        })
        .collect();
    let (from, cap) = held.expect("an entry that sets awardWalkDaysMax");
    assert_eq!(cap, 7, "rule version 6's value");
    let log = serde_json::json!({ "log": c["log"], "entries": entries, "accounts": c["accounts"] });
    let mut ch = Chain::new(&log, "payer");
    let sched = std::mem::replace(&mut ch.sched, Schedule::new(vec![], [0; 32]));
    // The reference runs these logs on rule version 1's definition, its
    // prices included (rule set L's values and registry, the key held), so
    // the settle's work is at rule version 1's prices, as rule version 6's.
    let v1_prices = |r: &Rules| Rules { price_table: chain_tx::rules::PriceTable::V1, ..r.clone() };
    ch.sched = sched.map_rule_sets(|r| match r.version >= from {
        true => Rules { award_walk_days_max: cap, ..v1_prices(r) },
        false => v1_prices(r),
    });
    ch.budgets.extend(budgets.iter().copied());
    let blocks = &c["log"].as_array().unwrap()[1..];
    for (i, e) in blocks.iter().enumerate() {
        let at = format!("awardWalk.{case} block {}: {}", i + 1, e["step"].as_str().unwrap_or(""));
        ch.block(e, &at);
    }
    // The walks the log names, by the settle cursor's finished days.
    let walks: Vec<(u32, u32)> = c["walks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| (int(&w["firstDay"]) as u32, int(&w["lastDay"]) as u32))
        .collect();
    assert!(walks.windows(2).all(|w| w[1].0 == w[0].1 + 1), "walks follow one another");
    blocks.len()
}

#[test]
fn rule_version_6s_walk_cap_after_a_gap() {
    // A 20-day gap walks 7, 7 and 6 days, then a day: each bucket's days
    // once and each day's award once.
    let budgets: Vec<(u64, u64)> = [1, 2, 6, 87, 88, 89, 90, 91, 92].iter().map(|s| (*s, 1_000_000_000)).collect();
    assert_eq!(award_walk("gap", &budgets), 9);
}

#[test]
fn a_walk_under_way_when_the_cap_activates_keeps_its_range() {
    // The 20-day walk starts at slot 87 under rule version 1, a unit at a
    // budget of 1 RU; the key activates at slot 88 and the walk ends with
    // its 20 days.
    let budgets: Vec<(u64, u64)> = [(1, 1_000_000_000), (2, 1_000_000_000), (6, 1_000_000_000), (87, 1)]
        .into_iter()
        .chain([88, 89, 90, 91, 92].iter().map(|s| (*s, 1_000_000_000)))
        .collect();
    assert_eq!(award_walk("underWay", &budgets), 9);
}
