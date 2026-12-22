//! `validator awards` (rc.18), and the 6529 chain's lines in `validator
//! status`: how far the chain is on this computer, what its account earned
//! today and each day, what is vesting, and when it is paid. A computer
//! with no screen gets in a terminal what the Awards page shows.
//!
//! Every figure is the running validator's, from its own chain routes
//! (`GET /api/v1/chain`, `/awards`, `/awards/days`, `/chain/me`, node-api's
//! `chain` module); nothing is looked up anywhere else. The command line
//! computes no vesting: the next payout is the node's `next_payout`, and
//! under vestRule 2 (rule version 3 on) the day all of what is vesting now
//! is released comes from its `projection`. Under vestRule 1 the node gives
//! no projection, so only the rule is said.
//!
//! The words are the Awards page's (node-ui assets/awards.js): amounts
//! rounded down to the cent with thousands separators, the ledger's lines
//! chosen so its sums add up as shown (chain.js `ledgerLines`), days as the
//! page writes them, times in UTC unless the holder chose this computer's
//! time too. Nothing here asks the holder to spend or send.

use crate::api_client::{Api, ApiError, Maybe};
use crate::cli::Parsed;
use crate::common::{self, ago, date_of, thousands, weekday_date_of, Fail, Res};
use node_api::chain::{
    Amount, AwardDay, AwardDays, AwardsView, ChainMe, ChainReason, ChainState, ChainView, IncidentKind, NextPayout,
    ProposesWhy, Role, SafePoint, Today,
};
use node_api::DataDir;
use std::fmt::Write as _;
use std::time::Duration;

const DAY_MS: u64 = 86_400_000;

/// How many settled days `validator awards` lists, the days before today.
pub const LAST_DAYS: u32 = 7;

/// What the running validator said of the 6529 chain. The words are made
/// from this alone.
#[derive(Clone, Debug)]
pub struct Chain {
    pub view: ChainView,
    pub awards: Awards,
    /// The settled days asked for, newest first, as the node gave them;
    /// `None` when they weren't asked for or the node gave none (503: not
    /// read yet).
    pub days: Option<Vec<AwardDay>>,
    /// This computer's chain keys, when they were asked for.
    pub me: Option<ChainMe>,
}

/// This computer's account on the chain, as `GET /api/v1/awards` answered.
#[derive(Clone, Debug)]
pub enum Awards {
    Here(Box<AwardsView>),
    /// 404: no account on the chain for this computer's keys.
    NoAccount,
    /// 503: the chain engine hasn't read it yet.
    NotRead,
    /// `validator status` only: the route's answer couldn't be read, and
    /// the chain's own view is shown alone.
    Unknown,
}

/// The chain routes' bodies as the node sent them, for `--json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bodies {
    pub chain: Option<Vec<u8>>,
    pub awards: Option<Vec<u8>>,
    pub days: Option<Vec<u8>>,
    pub me: Option<Vec<u8>>,
}

/// Which settled days to ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaysAsked {
    None,
    /// Today and the [`LAST_DAYS`] days before it.
    LastWeek,
    One(u32),
}

impl Chain {
    /// Today as the figures have it: the awards' day, else the newest
    /// block's, else this computer's clock (as the page's `chainToday`).
    pub fn today(&self, now: u64) -> u32 {
        let awards = match &self.awards {
            Awards::Here(a) => a.today.as_ref().map(|t| t.day),
            _ => None,
        };
        awards
            .or_else(|| self.view.head.as_ref().map(|h| day_of_ms(h.time)))
            .unwrap_or_else(|| day_of_ms(now.saturating_mul(1000)))
    }

    /// An amount in the chain's currency, rounded down to the cent.
    fn cents(&self, a: Amount) -> String {
        amount_text(a, self.view.currency.decimals, 2)
    }

    /// The base units in a cent of the chain's currency.
    fn cent(&self) -> u128 {
        10u128.checked_pow(u32::from(self.view.currency.decimals.saturating_sub(2))).unwrap_or(u128::MAX)
    }
}

fn day_of_ms(ms: u64) -> u32 {
    u32::try_from(ms / DAY_MS).unwrap_or(u32::MAX)
}

/// Asks the running validator for the chain, its awards, the days asked
/// for, and with `me` this computer's chain keys. `Ok(None)`: it runs no
/// 6529 chain (`GET /chain` answered 404). A route with nothing to give
/// (404, 503) is left out; the others' errors stop it.
///
/// # Errors
///
/// As [`Api::get_maybe`].
pub fn read(api: &Api, days: DaysAsked, me: bool, now: u64) -> Result<Option<(Chain, Bodies)>, ApiError> {
    let (view, body) = match api.get_maybe::<ChainView>("/api/v1/chain")? {
        Maybe::Here { value, body } => (value, body),
        Maybe::None => return Ok(None),
        Maybe::NotYet => return Err(ApiError::Status(503, "the 6529 chain didn't answer in time".into())),
    };
    let mut bodies = Bodies { chain: Some(body), ..Bodies::default() };
    let awards = match api.get_maybe::<AwardsView>("/api/v1/awards")? {
        Maybe::Here { value, body } => {
            bodies.awards = Some(body);
            Awards::Here(Box::new(value))
        }
        Maybe::None => Awards::NoAccount,
        Maybe::NotYet => Awards::NotRead,
    };
    let mut chain = Chain { view, awards, days: None, me: None };
    let today = chain.today(now);
    let range = match days {
        DaysAsked::None => None,
        DaysAsked::LastWeek => Some((today.saturating_sub(LAST_DAYS), today)),
        DaysAsked::One(d) => Some((d, d)),
    };
    if let (Some((from, to)), Awards::Here(_)) = (range, &chain.awards) {
        if let Maybe::Here { value, body } =
            api.get_maybe::<AwardDays>(&format!("/api/v1/awards/days?from={from}&to={to}"))?
        {
            chain.days = Some(value.days);
            bodies.days = Some(body);
        }
    }
    // This computer's keys are a side note: an answer that fails leaves
    // them out, never the figures.
    if me {
        if let Ok(Maybe::Here { value, body }) = api.get_maybe::<ChainMe>("/api/v1/chain/me") {
            chain.me = Some(value);
            bodies.me = Some(body);
        }
    }
    Ok(Some((chain, bodies)))
}

/// What `validator status` shows of the chain, best effort: `None` when the
/// running validator gave nothing to show, `Some(None)` when it runs no
/// chain. When another route fails, the chain's own view still gives its
/// state and the rule changes coming.
pub fn for_status(api: &Api, verbose: bool, now: u64) -> Option<Option<Chain>> {
    match read(api, DaysAsked::None, verbose, now) {
        Ok(got) => Some(got.map(|(c, _)| c)),
        Err(_) => match api.get_maybe::<ChainView>("/api/v1/chain").ok()? {
            Maybe::Here { value, .. } => {
                Some(Some(Chain { view: value, awards: Awards::Unknown, days: None, me: None }))
            }
            Maybe::None => Some(None),
            Maybe::NotYet => None,
        },
    }
}

// ------------------------------------------------------------------ words

/// An amount of base units with `decimals` decimals, as the page shows a
/// balance or an award: rounded down to `dp` places, so it never shows more
/// than there is, with thousands separators.
pub fn amount_text(a: Amount, decimals: u8, dp: u8) -> String {
    // 10^38 is the largest power of ten a u128 holds.
    let dp = dp.min(38);
    let q = if decimals >= dp {
        10u128.checked_pow(u32::from(decimals - dp)).map_or(0, |unit| a.0 / unit)
    } else {
        10u128.checked_pow(u32::from(dp - decimals)).map_or(u128::MAX, |m| a.0.saturating_mul(m))
    };
    let p = 10u128.pow(u32::from(dp));
    let whole = group(&(q / p).to_string());
    if dp == 0 {
        whole
    } else {
        format!("{whole}.{:0width$}", q % p, width = usize::from(dp))
    }
}

/// A number of cents as the page writes it: `18,199.04` (chain.js
/// `centsText`).
fn cents_text(c: u128) -> String {
    format!("{}.{:02}", group(&(c / 100).to_string()), c % 100)
}

/// Digits with a comma before each group of three.
fn group(digits: &str) -> String {
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn count(n: u32, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{} {many}", thousands(u64::from(n)))
    }
}

/// A day beside today: `today`, `tomorrow`, or its date, `Tue 24 Nov`.
fn day_name(day: u32, today: u32) -> String {
    if day == today {
        "today".into()
    } else if day == today.saturating_add(1) {
        "tomorrow".into()
    } else {
        weekday_date_of(u64::from(day))
    }
}

/// A day with its year, `Sun 22 Nov 2026`, as `validator status --day`
/// heads a day.
fn day_with_year(day: u32) -> String {
    format!("{} {}", weekday_date_of(u64::from(day)), &date_of(u64::from(day))[..4])
}

/// A moment in Unix ms: `12:30 UTC` on the day of `now`, else with its day.
fn when_ms(ms: u64, now: u64) -> String {
    common::when_of(ms / 1000, now)
}

/// The block-counting states, where the account's figures mean something:
/// the page shows its awards in these and only a sentence in the others.
fn running(state: ChainState) -> bool {
    matches!(state, ChainState::Live | ChainState::Stalled | ChainState::NoPeers)
}

/// The chain's state in a few words: what `validator status`'s row and
/// `validator awards` begin with.
pub fn state_words(v: &ChainView, now: u64) -> String {
    match v.state {
        ChainState::Live => "following".into(),
        ChainState::Stalled => match &v.finalized {
            Some(f) => format!("following, not final since {}", when_ms(f.time, now)),
            None => "following, nothing final yet".into(),
        },
        // No peer that serves the chain: other validators may be connected
        // for daily TDH signing.
        ChainState::NoPeers => "no other validator on the chain is connected".into(),
        ChainState::CatchingUp => match &v.catch_up {
            Some(k) if k.target > 0 => {
                let left = k.seconds_left.map(|s| format!(", about {} left", ago(s))).unwrap_or_default();
                format!("catching up, block {} of about {}{left}", thousands(k.have), thousands(k.target))
            }
            _ => "catching up".into(),
        },
        ChainState::BeforeStart => match v.start_time {
            Some(t) => format!("starts {} at {}", weekday_date_of(t / DAY_MS), common::clock_here(t / 1000)),
            None => "not started".into(),
        },
        ChainState::Stopped => "stopped, because this release can't follow its blocks".into(),
        ChainState::Off => match v.reason {
            Some(ChainReason::Config) => "turned off in config.toml".into(),
            Some(ChainReason::Error) => "off after an error".into(),
            _ => "off".into(),
        },
    }
}

/// What follows the state when the chain counts no blocks here: what goes
/// on, and the step there is.
fn idle_words(state: ChainState) -> Option<&'static str> {
    match state {
        ChainState::BeforeStart => Some("Nothing is earned before it starts."),
        ChainState::CatchingUp => Some("The awards show once this computer has the latest blocks."),
        ChainState::Stopped => Some(
            "Daily TDH signing goes on while this release still reads Ethereum. validator update check looks for \
                 a release that follows the chain.",
        ),
        ChainState::Off => Some("Daily TDH signing goes on while this release still reads Ethereum."),
        ChainState::Live | ChainState::Stalled | ChainState::NoPeers => None,
    }
}

/// The newest block, the newest safe one and the newest final one, by
/// height.
fn blocks_words(v: &ChainView, now: u64) -> Option<String> {
    let h = v.head.as_ref()?;
    let fin = match &v.finalized {
        Some(f) => format!("final up to block {}", thousands(f.height)),
        None => "none final yet".into(),
    };
    let safe = safe_above_final(v).map(|s| format!("safe up to block {}, ", thousands(s.height))).unwrap_or_default();
    Some(format!("newest block {} at {}, {safe}{fin}", thousands(h.height), when_ms(h.time, now)))
}

/// The safe block (rc.26, fork choice's justified checkpoint's), when it
/// is above the final one: at the final block it says nothing more, and a
/// node before rc.26 names none.
fn safe_above_final(v: &ChainView) -> Option<&SafePoint> {
    v.safe.as_ref().filter(|s| v.finalized.as_ref().map_or(s.height > 0, |f| s.height > f.height))
}

/// The switch to $6529 deletes a $fake6529 payout on or after its day: the
/// page shows none then (awards.js `headline`).
fn deleted_by_switch(v: &ChainView, day: u32) -> bool {
    v.currency.test && v.switch.as_ref().is_some_and(|s| day >= s.day)
}

/// vestRule 2 with no schedule from the node (a validator before rc.18,
/// whose next payout is still rule version 1's arithmetic): the page shows
/// "—" for the next payout and no curve (chain.js `linearFallback`).
fn no_schedule(v: &ChainView, a: &AwardsView) -> bool {
    v.rules.vest_rule == 2 && a.projection.is_none()
}

/// The page's words for [`no_schedule`].
const NO_SCHEDULE: &str = "This validator can't show the schedule of what's vesting right now.";

/// The next payout, from the node's `next_payout`: `11,968.38, tomorrow
/// after 00:04 UTC`, `30,000.00 for Mon 16 to Wed 18 Nov, tomorrow after
/// 00:04 UTC`, or off the roster `about 92,180, expected around Mon 30 Nov`.
/// `None` with nothing vesting, when the switch deletes it first, or with
/// no schedule from the node.
fn next_payout(c: &Chain, a: &AwardsView, now: u64) -> Option<String> {
    let np: &NextPayout = a.next_payout.as_ref()?;
    if deleted_by_switch(&c.view, np.day) || no_schedule(&c.view, a) {
        return None;
    }
    let today = c.today(now);
    if np.expected {
        let about = amount_text(np.amount, c.view.currency.decimals, 0);
        let still = if np.day <= today { ", still coming" } else { "" };
        return Some(format!("about {about}, expected around {}{still}", weekday_date_of(u64::from(np.day))));
    }
    // The settle's start, the node's; a node that couldn't say gives 0, and
    // then only the day is said.
    let after = if np.time > 0 { format!(" after {}", common::clock_here(np.time / 1000)) } else { String::new() };
    let when = if np.day > today {
        format!("{}{after}", day_name(np.day, today))
    } else if np.day == today && (np.time == 0 || np.time / 1000 > now) {
        format!("today{after}")
    } else if np.day == today {
        format!("today, under way since {}", common::clock_here(np.time / 1000))
    } else {
        format!("due {}{after}, still coming", weekday_date_of(u64::from(np.day)))
    };
    let amount = c.cents(np.amount);
    if np.last_day > np.first_day {
        return Some(format!("{amount} for {}, {when}", span_words(np.first_day, np.last_day)));
    }
    Some(format!("{amount}, {when}"))
}

/// `Mon 16 to Wed 18 Nov`, or with both months when they differ.
fn span_words(first: u32, last: u32) -> String {
    let a = weekday_date_of(u64::from(first));
    let b = weekday_date_of(u64::from(last));
    if a.get(a.len().saturating_sub(3)..) == b.get(b.len().saturating_sub(3)..) {
        format!("{} to {b}", &a[..a.len().saturating_sub(4)])
    } else {
        format!("{a} to {b}")
    }
}

/// When all of what is vesting now is released if nothing more is earned,
/// from the node's schedule under vestRule 2 (`projection`): its n-th
/// figure is released by the morning after day `from_day + n`. `None`
/// under vestRule 1, which has no such day, with nothing vesting, or with no
/// schedule from the node.
fn end_words(c: &Chain, a: &AwardsView) -> Option<String> {
    let p = a.projection.as_ref()?;
    let last = *p.released.last()?;
    if a.vesting.0 == 0 {
        return None;
    }
    let by = |n: usize| p.from_day.saturating_add(u32::try_from(n).unwrap_or(u32::MAX)).saturating_add(1);
    if let Some(n) = p.released.iter().position(|r| *r >= a.vesting) {
        return Some(format!(
            "All of what's vesting now is released by {}, if nothing more is earned.",
            weekday_date_of(u64::from(by(n)))
        ));
    }
    // The list ends before all of it: at the switch for a test currency,
    // or after 182 days. What is left is the vesting shown less what is
    // released by then, each rounded down to the cent, so the two add up to
    // the vesting shown (as the page's figure).
    let date = weekday_date_of(u64::from(by(p.released.len() - 1)));
    let (cent, released) = (c.cent(), last.0 / c.cent());
    match c.view.switch.as_ref().filter(|_| c.view.currency.test) {
        Some(sw) => Some(format!(
            "{} of what's vesting now is released by {date}. The rest, {}, is deleted on {} with every {} balance.",
            cents_text(released),
            cents_text((a.vesting.0 / cent).saturating_sub(released)),
            weekday_date_of(u64::from(sw.day)),
            c.view.currency.symbol
        )),
        None => Some(format!("{} of what's vesting now is released by {date}.", cents_text(released))),
    }
}

/// How vesting works, by the chain's vestRule (P61 7.4): rule version 1's
/// daily share of what is vesting, or from rule version 3 each award in
/// equal parts (awards.js `vestWords`).
pub fn vest_words(v: &ChainView) -> String {
    let r = &v.rules;
    // 0 is a node with no rules yet.
    let d = match r.vest_divisor {
        0 if r.vest_rule == 2 => 90,
        0 => 91,
        d => d,
    };
    if r.vest_rule == 2 {
        return format!("Each award is released in equal parts over {d} days, one part each day at 00:04 UTC.");
    }
    let curve = if d == 91 { " About 63% of an award is released after 3 months." } else { "" };
    format!(
        "Each award joins what's vesting. Every day at 00:04 UTC, 1/{d} of what's vesting is released, rounded \
         up.{curve}"
    )
}

/// Before rule version 3's day, while it is among the chain's coming rule
/// changes: the day vesting moves to equal parts (awards.js
/// `vestChangeWords`). GET /chain's `pending` names a version and its day,
/// not its rules, so the 90 days are rule version 3's, as the page has
/// them.
fn vest_change_words(v: &ChainView) -> Option<String> {
    if v.rules.vest_rule == 2 {
        return None;
    }
    let p = v.pending.iter().find(|p| p.rule_version == 3)?;
    Some(format!(
        "From {}, what's vesting then and each new award are released in equal parts over 90 days.",
        weekday_date_of(u64::from(p.day))
    ))
}

/// The rule version in force and those coming, each from its day.
fn rules_words(v: &ChainView) -> String {
    let now = format!("Rule version {} in force", v.rule_version);
    if v.pending.is_empty() {
        return format!("{now}; no rule change scheduled.");
    }
    let each: Vec<String> = v
        .pending
        .iter()
        .map(|p| {
            format!(
                "rule version {} from {} at {}",
                p.rule_version,
                weekday_date_of(u64::from(p.day)),
                common::clock_here(p.time / 1000)
            )
        })
        .collect();
    format!("{now}; {}. This release has those rules.", each.join(", "))
}

/// Why this computer makes no blocks, when it makes none.
fn proposes_words(v: &ChainView) -> Option<&'static str> {
    if v.proposes {
        return None;
    }
    Some(match v.proposes_why {
        Some(ProposesWhy::TorNoPadding) => {
            "This validator only votes for now, and makes no blocks: over Tor, a block's size could show which \
             computer made it."
        }
        None => "This validator only votes for now, and makes no blocks.",
    })
}

/// A chain fault the chain recorded against the account.
fn incident_words(a: &AwardsView) -> Option<String> {
    let i = a.incident.as_ref()?;
    let kind = match i.kind {
        IncidentKind::DoubleVote => "a double vote",
        IncidentKind::SurroundVote => "a surround vote",
        IncidentKind::DoubleProposal => "a double proposal",
    };
    Some(format!(
        "The chain recorded {kind} by key {} on {}, in block {}.",
        i.key,
        weekday_date_of(u64::from(i.day)),
        thousands(i.evidence_height)
    ))
}

/// Where the account stands on the roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seat {
    On,
    /// Off it: the best-effort walk pays it (`next_payout.expected`), or
    /// the head's state says so after a run on it.
    Off,
    /// Not on it yet: authorized, never voted, nothing earned (the page's
    /// first days, awards.js `firstDays`).
    NotYet,
}

fn seat(a: &AwardsView) -> Seat {
    let r = &a.roster;
    let expected = a.next_payout.as_ref().is_some_and(|n| n.expected);
    if r.on && !expected {
        return Seat::On;
    }
    let nothing = a.vesting.0 == 0 && a.spendable.0 == 0 && a.next_payout.is_none();
    if !r.on && r.last_vote_day.is_none() && r.left_day.is_none() && nothing {
        return Seat::NotYet;
    }
    Seat::Off
}

/// Off the roster, or back on it with days still to pay (awards.js
/// `offRosterLine`, `rejoinedLine`), or not on it yet.
fn roster_words(a: &AwardsView) -> Option<String> {
    let r = &a.roster;
    match seat(a) {
        Seat::NotYet => {
            Some("This validator isn't on the chain's roster yet. It earns from the day its key joins.".into())
        }
        Seat::Off => {
            let what = match (r.last_vote_day, r.left_day) {
                (Some(v), Some(l)) => format!(
                    "This validator last voted on {} and left the roster on {}.",
                    weekday_date_of(u64::from(v)),
                    weekday_date_of(u64::from(l))
                ),
                _ => "This validator is off the roster.".into(),
            };
            Some(format!(
                "{what} The chain pays accounts off it a few at a time, every few days and at most a week apart. \
                 Nothing is lost."
            ))
        }
        Seat::On => {
            let since = r.since_day?;
            a.next_payout.as_ref().filter(|n| n.first_day < since).map(|_| {
                format!("This validator is back on the roster and earning from {}.", weekday_date_of(u64::from(since)))
            })
        }
    }
}

/// The account when this computer's keys don't sign for it: its figures
/// are the account's, earned by keys elsewhere.
fn role_words(a: &AwardsView) -> Option<&'static str> {
    match a.role {
        Role::Signer => None,
        Role::Watcher => Some(
            "None of this computer's keys votes for this account on the chain; these figures come from its keys on \
             other computers. The page's Keys tab shows which keys the chain names for it.",
        ),
        Role::Excluded => Some("This account is excluded after a chain fault."),
    }
}

/// No account for this computer, and where to look.
const NO_ACCOUNT: &str = "This computer has no account on the 6529 chain yet, so there are no awards to show. \
                          Awards and Keys on the page say how it joins; validator open --print prints the page's \
                          link.";

/// No account, on a computer with no chain key at all (a Sentry or a
/// Bootstrap, or one before its key).
const NO_KEY: &str = "No chain key on this computer, so it has no account on the 6529 chain.";

/// The awards not read yet.
const NOT_READ: &str = "The chain hasn't read this validator's awards yet. Try again in a minute.";

/// `validator status` only: the awards' answer couldn't be read.
const UNKNOWN: &str = "Its awards couldn't be read this time; validator awards says why.";

/// Today so far: `263 blocks and 396 votes, about 595,240.43 earned`. The
/// blocks are left out at 0, as the page does.
fn today_words(c: &Chain, t: &Today, with_symbol: bool) -> String {
    let blocks = if t.blocks > 0 { format!("{} and ", count(t.blocks, "block", "blocks")) } else { String::new() };
    let symbol = if with_symbol { format!(" {}", c.view.currency.symbol) } else { String::new() };
    format!("{blocks}{}, about {}{symbol} earned", count(t.votes, "vote", "votes"), c.cents(t.estimate))
}

/// When today's award starts vesting: the settle's start, as the node
/// gives it (`today.settles_at`, `tomorrow after 00:04 UTC`), else the next
/// day.
fn settle_words(t: &Today, today: u32) -> String {
    if t.settles_at == 0 {
        return day_name(t.day.saturating_add(1), today);
    }
    format!("{} after {}", day_name(day_of_ms(t.settles_at), today), common::clock_here(t.settles_at / 1000))
}

// ------------------------------------------------------------------ validator status

/// The 6529 chain's row in `validator status`: its state, and while blocks
/// come, today so far, what is vesting and the next payout.
pub fn status_row(c: &Chain, now: u64) -> String {
    let mut s = state_words(&c.view, now);
    // The chain fetched again from the release's checkpoint, its store set
    // aside: said until it is followed again, as one of the row's clauses.
    if let Some(r) = &c.view.refetch {
        let w = r.words.trim_end_matches('.');
        let mut chars = w.chars();
        let first = chars.next().map(|f| f.to_lowercase().collect::<String>()).unwrap_or_default();
        let _ = write!(s, "; {first}{}", chars.as_str());
    }
    if !running(c.view.state) {
        return s;
    }
    if let Some(h) = c.view.head.as_ref().filter(|_| c.view.state == ChainState::NoPeers) {
        let _ = write!(s, "; newest block at {}", when_ms(h.time, now));
    }
    let a = match &c.awards {
        Awards::Here(a) => a,
        Awards::NoAccount => return s + "; no account on it for this computer yet",
        Awards::NotRead => return s + "; its awards aren't read yet",
        Awards::Unknown => return s,
    };
    match a.role {
        Role::Signer => {}
        Role::Watcher => return s + "; none of this computer's keys votes on it",
        Role::Excluded => return s + "; this account is excluded after a chain fault",
    }
    match (seat(a), &a.today) {
        (Seat::NotYet, _) => return s + "; not on its roster yet",
        (Seat::Off, _) => s.push_str("; off the roster, so it earns nothing today"),
        (Seat::On, Some(t)) => {
            let _ = write!(s, "; today {} so far", today_words(c, t, false));
        }
        (Seat::On, None) => {}
    }
    let _ = write!(s, "; {} vesting", c.cents(a.vesting));
    if let Some(n) = next_payout(c, a, now) {
        let _ = write!(s, ", next payout {n}");
    }
    s
}

/// The 6529 chain in `validator status --verbose`: a heading line, then
/// the rest indented.
pub fn status_section(c: &Chain, now: u64) -> Vec<String> {
    let v = &c.view;
    let mut o = vec![format!("6529 chain: {}", state_words(v, now))];
    if let Some(r) = &v.refetch {
        o.push(format!("  {}", r.words));
    }
    if let Some(w) = idle_words(v.state) {
        o.push(format!("  {w}"));
    }
    let test = if v.currency.test { ", a test currency" } else { "" };
    o.push(format!("  Currency: {}{test}.", v.currency.symbol));
    if let Some(h) = &v.head {
        let fin = match &v.finalized {
            Some(f) => format!(
                "final up to block {} (slot {}), made at {}",
                thousands(f.height),
                thousands(f.slot),
                when_ms(f.time, now)
            ),
            None => "none final yet".into(),
        };
        // Safe: more than two thirds of the weight voted for it or a block
        // built on it, and it is final about an epoch later.
        let safe = safe_above_final(v)
            .map(|s| format!("safe up to block {} (slot {}); ", thousands(s.height), thousands(s.slot)))
            .unwrap_or_default();
        o.push(format!(
            "  Newest block {} (slot {}) at {}; {safe}{fin}.",
            thousands(h.height),
            thousands(h.slot),
            when_ms(h.time, now)
        ));
    }
    o.push(format!("  {}", rules_words(v)));
    // A computer with no chain key at all: said once, as why it has no
    // account.
    let keyless = c.me.as_ref().is_some_and(|m| m.keys.is_empty()) && matches!(c.awards, Awards::NoAccount);
    if running(v.state) {
        match &c.awards {
            Awards::NoAccount if keyless => o.push(format!("  {NO_KEY}")),
            Awards::NoAccount => o.push(format!("  {NO_ACCOUNT}")),
            Awards::NotRead => o.push(format!("  {NOT_READ}")),
            Awards::Unknown => o.push(format!("  {UNKNOWN}")),
            Awards::Here(a) => {
                for w in [role_words(a).map(str::to_string), roster_words(a), incident_words(a)].into_iter().flatten() {
                    o.push(format!("  {w}"));
                }
                if let Some(t) = a.today.as_ref().filter(|_| seat(a) != Seat::NotYet) {
                    let date = weekday_date_of(u64::from(t.day));
                    match seat(a) {
                        Seat::On => o.push(format!("  Today, {date}, so far: {}.", today_words(c, t, true))),
                        _ => o.push(format!("  Today, {date}: off the roster, so it earns nothing.")),
                    }
                }
                o.push(format!("  To spend {}; vesting {}.", c.cents(a.spendable), c.cents(a.vesting)));
                if let Some(n) = next_payout(c, a, now) {
                    o.push(format!("  Next payout: {n}."));
                } else if no_schedule(v, a) && a.vesting.0 > 0 {
                    o.push(format!("  {NO_SCHEDULE}"));
                }
                if let Some(w) = end_words(c, a) {
                    o.push(format!("  {w}"));
                }
                if let Some(w) = proposes_words(v).filter(|_| a.role == Role::Signer && seat(a) == Seat::On) {
                    o.push(format!("  {w}"));
                }
            }
        }
    }
    o.push(format!("  {}", vest_words(v)));
    if let Some(w) = vest_change_words(v) {
        o.push(format!("  {w}"));
    }
    // TODO(own turns): the slots this computer's keys were drawn to make a
    // block in, made and missed, today and this epoch, once the node's
    // chain API gives them. The node's turns watch (node::chain_engine::
    // turns) judges each turn in the log only; GET /api/v1/chain says
    // whether this computer proposes, not its turns.
    if let Some(me) = c.me.as_ref().filter(|_| !keyless) {
        o.push(format!("  {}", keys_words(me)));
    }
    if running(v.state) && matches!(c.awards, Awards::Here(_)) {
        o.push("  For each day: validator awards".into());
    }
    o
}

/// This computer's chain keys, and the wallet whose chain authorization
/// names each.
fn keys_words(me: &ChainMe) -> String {
    if me.keys.is_empty() {
        return "No chain key on this computer.".into();
    }
    let each: Vec<String> = me
        .keys
        .iter()
        .map(|k| match &k.wallet {
            Some(w) => format!("{} (for {})", k.code, common::short_hex(w)),
            None => format!("{} (no wallet names it yet)", k.code),
        })
        .collect();
    format!("Chain keys on this computer: {}.", each.join(", "))
}

// ------------------------------------------------------------------ validator awards

/// `validator awards`: the chain, today so far, the last days, the totals.
pub fn render(c: &Chain, now: u64) -> String {
    let mut o = String::new();
    let v = &c.view;
    match blocks_words(v, now).filter(|_| running(v.state)) {
        Some(b) => {
            let _ = writeln!(o, "6529 chain: {}; {b}.", state_words(v, now));
        }
        None => {
            let _ = writeln!(o, "6529 chain: {}.", state_words(v, now));
        }
    }
    if let Some(w) = idle_words(v.state) {
        let _ = writeln!(o, "{w}");
        return o;
    }
    let a = match &c.awards {
        Awards::Here(a) => a,
        Awards::NoAccount => return o + NO_ACCOUNT + "\n",
        Awards::NotRead | Awards::Unknown => return o + NOT_READ + "\n",
    };
    let cur = &v.currency.symbol;
    let test = if v.currency.test { ", a test currency" } else { "" };
    let _ = writeln!(o, "Awards for {}, in {cur}{test}.", a.account);
    if let Some(sw) = v.switch.as_ref().filter(|_| v.currency.test) {
        let _ = writeln!(
            o,
            "On {} all {cur} is deleted, both the balance and what's still vesting.",
            day_with_year(sw.day)
        );
    }
    for w in [role_words(a).map(str::to_string), incident_words(a), roster_words(a)].into_iter().flatten() {
        let _ = writeln!(o, "{w}");
    }
    let today = c.today(now);
    if let Some(t) = a.today.as_ref().filter(|_| seat(a) != Seat::NotYet) {
        let date = weekday_date_of(u64::from(t.day));
        if seat(a) == Seat::On {
            let _ = writeln!(
                o,
                "\nToday, {date}, so far: {}. Today's award starts vesting {}.",
                today_words(c, t, false),
                settle_words(t, today)
            );
            if let Some(w) = proposes_words(v).filter(|_| a.role == Role::Signer) {
                let _ = writeln!(o, "{w}");
            }
        } else {
            let _ = writeln!(o, "\nToday, {date}: off the roster, so this validator earns nothing.");
        }
    }
    o.push_str(&days_table(c, today));
    // The days the next payout holds aren't listed until it settles them
    // (awards.js `eachDay`): off the roster, every day since its first; on
    // it, a payout that pays several days together.
    if let Some(np) = a.next_payout.as_ref().filter(|n| !deleted_by_switch(v, n.day)) {
        if np.expected {
            let _ = writeln!(
                o,
                "Not settled yet: the days since {}, paid together around {}.",
                weekday_date_of(u64::from(np.first_day)),
                weekday_date_of(u64::from(np.day))
            );
        } else if np.first_day < np.last_day {
            let _ = writeln!(
                o,
                "Not settled yet: {}, paid together {}.",
                span_words(np.first_day, np.last_day),
                day_name(np.day, today)
            );
        }
    }
    o.push_str(&totals(c, a, now));
    let _ = writeln!(o, "\n{}", vest_words(v));
    if let Some(w) = vest_change_words(v) {
        let _ = writeln!(o, "{w}");
    }
    // The newest day the table lists, so the command it names has a day to
    // show.
    let from = today.saturating_sub(LAST_DAYS);
    if let Some(d) = c.days.as_ref().and_then(|d| d.iter().find(|d| d.day >= from && d.day < today)) {
        let _ = writeln!(o, "For one day in detail: validator awards --day {}", date_of(u64::from(d.day)));
    }
    o
}

/// The settled days before today, newest first, each with its award, the
/// award's parts for blocks and for votes, what was released and what was
/// still vesting after it.
fn days_table(c: &Chain, today: u32) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "\nThe last {LAST_DAYS} days:");
    let Some(all) = &c.days else {
        let _ = writeln!(o, "  The chain hasn't read them yet. Try again in a minute.");
        return o;
    };
    let from = today.saturating_sub(LAST_DAYS);
    let days: Vec<&AwardDay> = all.iter().filter(|d| d.day >= from && d.day < today).collect();
    if days.is_empty() {
        let _ = writeln!(o, "  None has settled yet.");
        return o;
    }
    let head = ["Day", "Earned", "For blocks", "For votes", "Released", "Still vesting"];
    let rows: Vec<[String; 6]> = days
        .iter()
        .map(|d| {
            [
                weekday_date_of(u64::from(d.day)),
                c.cents(d.award.total),
                c.cents(d.award.blocks_part),
                c.cents(d.award.votes_part),
                c.cents(d.released),
                c.cents(d.vesting_after),
            ]
        })
        .collect();
    let width = |i: usize| rows.iter().map(|r| r[i].chars().count()).chain([head[i].len()]).max().unwrap_or(0);
    let w: Vec<usize> = (0..6).map(width).collect();
    let line = |cells: [&str; 6]| {
        let mut l = format!("  {:<w0$}", cells[0], w0 = w[0]);
        for i in 1..6 {
            let _ = write!(l, "  {:>wi$}", cells[i], wi = w[i]);
        }
        l
    };
    let _ = writeln!(o, "{}", line(head));
    for (d, r) in days.iter().zip(&rows) {
        let mut l = line([&r[0], &r[1], &r[2], &r[3], &r[4], &r[5]]);
        if d.currency != c.view.currency.symbol {
            let _ = write!(l, "  in {}", d.currency);
        }
        if !d.final_ {
            l.push_str("  not final yet");
        }
        let _ = writeln!(o, "{l}");
    }
    o
}

/// The ledger's lines in cents, as the page's (chain.js `ledgerLines`):
/// still vesting, forfeited, fees earned, received, sent, fees paid and to
/// spend each rounded down on its own; released is to spend less the others
/// and earned is released plus still vesting and forfeited, so both sums
/// add up as shown. `None` when the node's totals don't add up, or released
/// would read below zero: then each line is shown on its own.
fn ledger(c: &Chain, a: &AwardsView) -> Option<[(char, &'static str, u128); 9]> {
    let t = &a.totals;
    let holds = t.earned.0.checked_sub(a.vesting.0)?.checked_sub(t.forfeited.0)? == t.released.0
        && t.released
            .0
            .checked_add(t.fees_earned.0)?
            .checked_add(t.received.0)?
            .checked_sub(t.sent.0)?
            .checked_sub(t.fees_paid.0)?
            == a.spendable.0;
    if !holds {
        return None;
    }
    let cent = c.cent();
    let (vesting, forfeited) = (a.vesting.0 / cent, t.forfeited.0 / cent);
    let (fees_earned, received, sent, fees_paid) =
        (t.fees_earned.0 / cent, t.received.0 / cent, t.sent.0 / cent, t.fees_paid.0 / cent);
    let spendable = a.spendable.0 / cent;
    // What comes in is taken off last, so only a released figure below zero
    // gives up, as on the page.
    let released =
        spendable.checked_add(sent)?.checked_add(fees_paid)?.checked_sub(fees_earned.checked_add(received)?)?;
    let earned = released.checked_add(vesting)?.checked_add(forfeited)?;
    Some([
        (' ', "Earned", earned),
        ('-', "Still vesting", vesting),
        ('-', "Forfeited", forfeited),
        ('=', "Released", released),
        ('+', "Fees earned", fees_earned),
        ('+', "Received", received),
        ('-', "Sent", sent),
        ('-', "Fees paid", fees_paid),
        ('=', "To spend", spendable),
    ])
}

/// The totals since the first day the node's ledger covers, in the page's
/// order, then the next payout and when all of what is vesting is released.
fn totals(c: &Chain, a: &AwardsView, now: u64) -> String {
    let mut o = String::new();
    let v = &c.view;
    // As the page's ledger: from the switch's day after it, from the chain's
    // first day before, and from the ledger's own first day when later.
    let base = match &v.switch {
        Some(sw) if !v.currency.test => Some(sw.day),
        _ => v.start_day,
    };
    let from = match (a.totals_from_day, base) {
        (Some(f), Some(b)) if f > b => Some(f),
        (Some(f), None) => Some(f),
        _ => base,
    };
    let since = from.map_or("the start".to_string(), |d| weekday_date_of(u64::from(d)));
    let _ = writeln!(o, "\nSince {since}:");
    let t = &a.totals;
    let (lines, signs): (Vec<(char, &str, String)>, bool) = match ledger(c, a) {
        Some(l) => (l.iter().map(|(op, label, x)| (*op, *label, cents_text(*x))).collect(), true),
        None => (
            [
                ("Earned", t.earned),
                ("Still vesting", a.vesting),
                ("Forfeited", t.forfeited),
                ("Released", t.released),
                ("Fees earned", t.fees_earned),
                ("Received", t.received),
                ("Sent", t.sent),
                ("Fees paid", t.fees_paid),
                ("To spend", a.spendable),
            ]
            .iter()
            .map(|(label, x)| (' ', *label, c.cents(*x)))
            .collect(),
            false,
        ),
    };
    // The lines that are 0 and change neither sum stay out, as Forfeited
    // does on the page.
    let always = ["Earned", "Still vesting", "Released", "To spend"];
    let shown: Vec<&(char, &str, String)> =
        lines.iter().filter(|(_, label, x)| always.contains(label) || x != "0.00").collect();
    let w = shown.iter().map(|(_, _, x)| x.chars().count()).max().unwrap_or(0);
    for (op, label, x) in shown {
        if signs {
            let _ = writeln!(o, "  {op} {label:<13}  {x:>w$}");
        } else {
            let _ = writeln!(o, "  {label:<13}  {x:>w$}");
        }
    }
    if let Some(n) = next_payout(c, a, now) {
        let _ = writeln!(o, "Next payout: {n}.");
    } else if no_schedule(v, a) && a.vesting.0 > 0 {
        let _ = writeln!(o, "{NO_SCHEDULE}");
    }
    if let Some(w) = end_words(c, a) {
        let _ = writeln!(o, "{w}");
    }
    o
}

/// `validator awards --day DATE`: one day in detail. Today's is the day so
/// far; a settled day's is its award and its two parts, its blocks, when it
/// started vesting, and what was released.
///
/// # Errors
///
/// A day still to come (usage), or one the node holds no award for.
pub fn render_day(c: &Chain, day: u32, now: u64) -> Res<String> {
    let today = c.today(now);
    if day > today {
        return Err(Fail::usage(format!("--day: {} hasn't come yet", day_with_year(day))));
    }
    let v = &c.view;
    if !running(v.state) {
        let mut o = format!("6529 chain: {}.\n", state_words(v, now));
        if let Some(w) = idle_words(v.state) {
            let _ = writeln!(o, "{w}");
        }
        return Ok(o);
    }
    let a = match &c.awards {
        Awards::Here(a) => a,
        Awards::NoAccount => return Ok(format!("{NO_ACCOUNT}\n")),
        Awards::NotRead | Awards::Unknown => return Ok(format!("{NOT_READ}\n")),
    };
    let mut o = String::new();
    if day == today {
        let Some(t) = a.today.as_ref() else {
            return Err(Fail::failed(format!("the 6529 chain has no award for {} yet", day_with_year(day))));
        };
        let _ = writeln!(o, "{}, today so far, in {}:", day_with_year(day), v.currency.symbol);
        match seat(a) {
            Seat::NotYet => {
                let _ = writeln!(o, "  Not on the chain's roster yet, so this validator earns nothing today.");
            }
            Seat::Off => {
                let _ = writeln!(o, "  Off the roster, so this validator earns nothing today.");
            }
            Seat::On => {
                let _ = writeln!(o, "  Blocks made      {}", thousands(u64::from(t.blocks)));
                let _ = writeln!(o, "  Votes            {}", thousands(u64::from(t.votes)));
                let _ = writeln!(o, "  Earned so far    about {}", c.cents(t.estimate));
                let _ = writeln!(o, "  Starts vesting   {}, when the day settles", settle_words(t, today));
            }
        }
        return Ok(o);
    }
    let Some(days) = &c.days else {
        return Ok("The chain hasn't read this validator's days yet. Try again in a minute.\n".into());
    };
    if let Some(d) = days.iter().find(|d| d.day == day) {
        let _ = writeln!(o, "{}, in {}:", day_with_year(day), d.currency);
        let _ = writeln!(
            o,
            "  Award            {}: {} for blocks, {} for votes",
            c.cents(d.award.total),
            c.cents(d.award.blocks_part),
            c.cents(d.award.votes_part)
        );
        let blocks = d.blocks.map_or("not known for this day".to_string(), |b| thousands(u64::from(b)));
        let _ = writeln!(o, "  Blocks made      {blocks}");
        // A day is paid in the block that settles it, so the day of that
        // block is the day its award started vesting; a day that paid
        // nothing names no block's day (`paid_day` null).
        let fin = if d.final_ { "final" } else { "not final yet" };
        let started = match d.paid_day {
            Some(p) => format!("{}, in block {} ({fin})", weekday_date_of(u64::from(p)), thousands(d.settled_height)),
            None => format!("in block {} ({fin})", thousands(d.settled_height)),
        };
        let _ = writeln!(o, "  Started vesting  {started}");
        let _ = writeln!(o, "  Released         {} that day", c.cents(d.released));
        if d.fees.0 > 0 {
            let _ = writeln!(o, "  Fees earned      {}", c.cents(d.fees));
        }
        if d.forfeited.0 > 0 {
            let _ = writeln!(o, "  Forfeited        {}", c.cents(d.forfeited));
        }
        let _ = writeln!(o, "  Still vesting    {} after that day", c.cents(d.vesting_after));
        match d.off_ms {
            Some(0) => {
                let _ = writeln!(o, "This computer ran the validator all that day.");
            }
            Some(ms) if ms >= 60_000 => {
                let _ = writeln!(o, "This computer wasn't running the validator for {} that day.", ago(ms / 1000));
            }
            _ => {}
        }
        return Ok(o);
    }
    let pending = |n: &&NextPayout| (n.first_day..=n.last_day).contains(&day) || (n.expected && day >= n.first_day);
    if let Some(np) = a.next_payout.as_ref().filter(pending) {
        let _ = writeln!(
            o,
            "{}: not settled yet. Its release comes with the next payout, {} {}.",
            day_with_year(day),
            if np.expected { "expected around" } else { "on" },
            weekday_date_of(u64::from(np.day))
        );
        return Ok(o);
    }
    if let Some(start) = v.start_day.filter(|s| day < *s) {
        return Err(Fail::failed(format!(
            "{} is before the 6529 chain's first day, {}",
            day_with_year(day),
            day_with_year(start)
        )));
    }
    if let Some(first) = a.totals_from_day.filter(|f| day < *f) {
        return Err(Fail::failed(format!(
            "{} is before this validator's records of the 6529 chain, which start on {}",
            day_with_year(day),
            day_with_year(first)
        )));
    }
    Err(Fail::failed(format!("this validator holds no award for {}", day_with_year(day))))
}

// ------------------------------------------------------------------ JSON

/// `--json`: the routes' bodies as the node sent them, unchanged, in one
/// object: `chain`, `awards`, `days` and `me`, each `null` when the node
/// had none to give. One line with `one_line` (for `--watch`), else
/// indented, with every key in the node's order.
pub fn json_text(b: &Bodies, one_line: bool) -> String {
    let part = |x: &Option<Vec<u8>>| {
        x.as_deref().map_or_else(|| "null".to_string(), |b| String::from_utf8_lossy(b).into_owned())
    };
    let all = format!(
        "{{\"chain\":{},\"awards\":{},\"days\":{},\"me\":{}}}",
        part(&b.chain),
        part(&b.awards),
        part(&b.days),
        part(&b.me)
    );
    reformat(&all, !one_line)
}

/// JSON with the whitespace between its tokens removed, and with `indent`
/// laid out as serde_json's pretty printer lays it out. What is inside its
/// strings, and the order of its keys, stay as they are.
fn reformat(json: &str, indent: bool) -> String {
    let mut out = String::with_capacity(json.len() * 2);
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut chars = json.chars().peekable();
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    };
    while let Some(ch) = chars.next() {
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                out.push(ch);
            }
            c if c.is_whitespace() => {}
            '{' | '[' => {
                out.push(ch);
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
                let close = if ch == '{' { '}' } else { ']' };
                if chars.peek() == Some(&close) {
                    out.push(close);
                    chars.next();
                } else {
                    depth += 1;
                    if indent {
                        newline(&mut out, depth);
                    }
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if indent {
                    newline(&mut out, depth);
                }
                out.push(ch);
            }
            ',' => {
                out.push(ch);
                if indent {
                    newline(&mut out, depth);
                }
            }
            ':' => {
                out.push(':');
                if indent {
                    out.push(' ');
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

// ------------------------------------------------------------------ the command

/// `validator awards`.
pub fn run(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    common::readable(&data, "awards", &[])?;
    // UTC, or this computer's time beside it, as the page (B134).
    common::set_local_time(common::local_time_setting(&data));
    let day = match p.get("--day") {
        Some(d) => Some(common::parse_day(d).map_err(|e| Fail::usage(format!("--day {d:?}: {e}")))?),
        None => None,
    };
    let Some(every) = common::watch_secs(p)? else { return once(p, &data, day, false) };
    loop {
        if !p.has("--json") && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
            // Clear the screen and go home, then draw; never into a pipe
            // or a file.
            print!("\x1b[2J\x1b[H");
        }
        match once(p, &data, day, true) {
            Ok(()) => {}
            Err(f) if f.code == crate::cli::exit::WAITING => {
                if !f.msg.is_empty() {
                    eprintln!("validator awards: {}", f.msg);
                }
            }
            Err(f) => return Err(f),
        }
        std::thread::sleep(Duration::from_secs(every));
    }
}

/// One pass: ask the running validator, then print.
fn once(p: &Parsed, data: &DataDir, day: Option<u32>, one_line: bool) -> Res<()> {
    let json = p.has("--json");
    if !json {
        println!("{}", common::data_dir_line(data));
    }
    let not_running = || {
        Fail::waiting(format!(
            "the validator isn't running. Open 6529 Validator to start it, or run `validator run{}`",
            common::data_dir_flag(data)
        ))
    };
    let api = match Api::from_data_dir(data) {
        Ok(api) => api,
        // `validator run --no-ui` holds the folder and serves no API.
        Err(ApiError::NotRunning(_)) if crate::status::holds_lock(data) => {
            return Err(Fail::failed(
                "the validator runs without its page (validator run --no-ui), so it has no local API to read the \
                 chain from",
            ))
        }
        Err(ApiError::NotRunning(_)) => return Err(not_running()),
        Err(e) => return Err(Fail::failed(e.to_string())),
    };
    let now = common::unix_now();
    let asked = day.map_or(DaysAsked::LastWeek, DaysAsked::One);
    // This computer's chain keys go in the JSON; the words don't name them.
    let got = read(&api, asked, json, now).map_err(|e| match e {
        ApiError::NotRunning(_) => not_running(),
        e => Fail::failed(e.to_string()),
    })?;
    if json {
        let bodies = got.map(|(_, b)| b).unwrap_or_default();
        println!("{}", json_text(&bodies, one_line));
        return Ok(());
    }
    let Some((chain, _)) = got else {
        println!("The 6529 chain isn't running on this computer.");
        return Ok(());
    };
    match day {
        Some(d) => print!("{}", render_day(&chain, d, now)?),
        None => print!("{}", render(&chain, now)),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
