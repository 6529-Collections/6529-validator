//! `GET /v1/identities/{p}/validators` and `GET /v1/wallets/{W}/validators`:
//! an identity's validators as the chain's state holds them at the read, so
//! an identity page shows what the validator page shows without reading
//! anyone's validator. The wallet route answers for the identity the wallet
//! is in. Both refuse a missing identity with 404 `no_identity`, never
//! `not_found`, which a gateway without these routes gives for an unknown
//! route.
//!
//! An identity runs a validator while one of its accounts is a live
//! candidate, the accounts the roster fix considers for a seat (8.1 step
//! 1), each test from state alone:
//! 1. the account is the identity's: a bound wallet's address account
//!    (`roster::is_address_account`), or the identity's own account, its
//!    principal id;
//! 2. its applied authorization names a key: `ValidatorAuth.keys` 1 or
//!    more;
//! 3. it is on the candidate list (CandidateAt 0x0C15, `candidateAt` not
//!    0), the list the fix walks: the lapse sweep takes a lapsed account
//!    off it, and a vote from its keys doesn't put it back, so an account
//!    swept off reads `applied` until it authorizes again;
//! 4. its lease has not ended at the read's block time:
//!    `max(authorizedMs, lastVoteMs) + leaseMs` after it (`lapse::ended`),
//!    under the `leaseMs` in force at that time (`lapse::lease_ms_at`);
//! 5. its weight is above 0.
//!
//! `count` sums the named keys of the accounts that run, the identity's
//! own included. It is not "seated today": the one-seat rule, a fault
//! exclusion or the roster's size can keep a running validator off a
//! day's list, and it still runs.
//!
//! Each wallet's row: `state` `candidate` (it runs), `applied` (a
//! ValidatorAuth that doesn't run: lapsed, off the list, no key named, or
//! no weight) or `none`; `runs`; `leaseEndsMs`; `authVersion`; `weight`
//! (its last roster weight); `spendable`, its balance in the currency
//! asset; and its keys in KeyAuthAt order (0x0C14), each with KeyAuth's
//! (0x0C13) share and status (`named`, `dropped`), its code
//! (`node_api::hex::key_code`, the page's), and `namedDay`: for a NAMED
//! key, KeyAuth's `changedDay`, the day an authorization of this account
//! named it, kept while it stays named (`consensus::auth`'s step 3); null
//! for any other. A barred key leaves its account's list, so it isn't
//! shown. A key's `awards` come from its bucket (Bucket 0x0916):
//! `lastDay`, the last day it earned or was credited; `settledDay`, the
//! day its walk has settled through (`Bucket.cycle`), for a new bucket the
//! day before it first earned; `lastAmount`, the award of its last settled
//! span (`Bucket.award`), 0 before one, and a passed span moves
//! `settledDay`, not `lastAmount`; `vesting`, the bucket's UNVESTED
//! balance; null with no bucket. `identityAccount` is the identity's own
//! account's row, with `account` for `wallet` and `spendable` the
//! identity's own balance (its Principal holder), and null without a
//! ValidatorAuth: only a rule set whose identities authorize makes one
//! (native membership refuses it, AUTH check 6).
//!
//! `standsFor`: which account stands for the identity on the chain,
//! `{wallet, account, how}`. `chosen`: the identity's ValidatorSeat
//! (0x0134), the wallet it names whether or not it runs: the fix then
//! seats none for the identity, so a page reads that row's `runs`.
//! `default`: rule version 12's single-wallet default, the identity read's
//! `seatDefault`. `chain`: before rule version 12, or for an identity with
//! no policy, the identity's own account where the fix takes it, else the
//! chain's seat (`roster::cid_seats_by`) among the wallets the fix takes:
//! the greater AuthSource (`refBlockNumber`, `authVersion`) from rule
//! version 2, then the later `authorizedMs`, then the lower account, a
//! fenced wallet left out under rule version 12. `chain` and `default` are
//! judged at one point, the next roster fix (`reads::next_fix_at`): the
//! fix takes an account by `roster::admits_at` (listed, naming keys, with
//! weight, its lease running at the fix's time, and not excluded from the
//! fix's roster day for a fault), and the fence is read at the fix's time.
//! So a wallet that runs at the read can be passed over: one excluded for
//! a fault, or whose lease ends before the fix. Null with none: under rule
//! version 12 an identity with a policy that names none and has no
//! default, or no account the fix takes. The fix also reads the TDH list's
//! cluster, so on a day a wallet joins or leaves its pick can differ.
//!
//! Not here: whether a key is on a day's list, and the identity's share of
//! the day's agreement. The list is kept beside the state
//! (`consensus::RosterStore`) under the Roster record's root;
//! `/v1/validators/days/{day}` reads it ([`super::validator_days`]), by
//! keyId, with each key's account and identity. The days each of an
//! identity's keys signed and missed, of the closed days, are
//! `/v1/identities/{p}/validators/days` ([`super::key_days`]), from the
//! node's own record.

use chain_exec::consensus::lapse;
use chain_exec::consensus::roster::{self, Place, SeatAt, SeatIn, SourceOf};
use chain_exec::typed::{self, Bucket, KeyAuth, KeyAuthAt, ValidatorAuth};
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::State;
use chain_tx::hash::{address_word, word_address, B32};
use node_api::hex::{h, h32, key_code};
use serde_json::{json, Value as J};

use super::reads::{self, ApiError, Ctx};

/// What the read takes from the rule schedule.
#[derive(Clone, Copy, Debug)]
pub struct At {
    /// `leaseMs` at the read's block time, the lease test's.
    pub lease_ms: u64,
    /// The currency asset at the read's slot, the balances'.
    pub currency: B32,
    /// The next roster fix, `standsFor`'s `chain` (`reads::next_fix_at`).
    pub fix: SeatAt,
    /// That fix orders a seat by AuthSource first: rule version 2 on.
    pub by_source: bool,
}

/// One account of the identity: a wallet's address account, or the
/// identity's own.
struct Account {
    account: B32,
    wallet: Option<[u8; 20]>,
    auth: Option<ValidatorAuth>,
}

impl Account {
    /// Tests 2 to 5 at `now_ms` (test 1 is how the account was taken).
    fn runs(&self, now_ms: u64, lease_ms: u64) -> bool {
        self.auth.as_ref().is_some_and(|va| {
            let keys = va.keys >= 1;
            let listed = va.candidate_at != 0;
            let lease = !lapse::ended(va.authorized_ms, va.last_vote_ms, now_ms, lease_ms);
            let weight = va.weight > 0;
            keys && listed && lease && weight
        })
    }

    /// Whether the fix at `fix` takes it (`roster::admits_at`).
    fn admitted(&self, s: &State, fix: SeatAt) -> Result<bool, ApiError> {
        match self.auth.as_ref() {
            Some(va) => Ok(roster::admits_at(s, &self.account, va, fix)?),
            None => Ok(false),
        }
    }
}

fn opt<R: typed::Record>(s: &State, key: &[u8]) -> Result<Option<R>, ApiError> {
    if !records::exists(s, key)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<R, _>(s, key)?))
}

/// No identity has `what`: 404 `no_identity`.
pub fn no_identity(what: &str) -> ApiError {
    ApiError::new(404, "no_identity", format!("no identity has {what}"))
}

/// Identity `p`'s validators at the read `c`.
pub fn of(c: &Ctx<'_>, p: &B32, at: At) -> Result<J, ApiError> {
    let s = c.state;
    if !records::exists(s, &keys::principal(p))? {
        return Err(no_identity("that principal id"));
    }
    let now = c.at.time_ms;
    let mut wallets = Vec::new();
    for w in chain_exec::bindings::bound_wallets(s, p)? {
        let a = address_word(&w);
        // A Principal under the same word makes it that identity's account,
        // not this wallet's.
        let auth = match roster::is_address_account(s, &a)? {
            true => opt::<ValidatorAuth>(s, &keys::validator_auth(&a))?,
            false => None,
        };
        wallets.push(Account { account: a, wallet: Some(w), auth });
    }
    let own_auth = opt::<ValidatorAuth>(s, &keys::validator_auth(p))?;
    let own = own_auth.map(|va| Account { account: *p, wallet: None, auth: Some(va) });
    let count: u32 = wallets
        .iter()
        .chain(own.as_ref())
        .filter(|x| x.runs(now, at.lease_ms))
        .map(|x| u32::from(x.auth.as_ref().map_or(0, |va| va.keys)))
        .sum();
    let rows = wallets.iter().map(|x| account_json(s, x, now, at)).collect::<Result<Vec<_>, _>>()?;
    let own_row = own.as_ref().map(|x| account_json(s, x, now, at)).transpose()?;
    Ok(json!({
        "principalId": h32(p),
        "day": chain_exec::tdh::current_day(s)?.map(|d| d.day),
        "standsFor": stands_for(c, p, &wallets, own.as_ref(), at)?,
        "count": count,
        "wallets": rows,
        "identityAccount": own_row,
    }))
}

/// One account's row: a wallet's with `wallet`, the identity's own with
/// `account`.
fn account_json(s: &State, x: &Account, now_ms: u64, at: At) -> Result<J, ApiError> {
    let runs = x.runs(now_ms, at.lease_ms);
    let va = x.auth.as_ref();
    let state = match va {
        None => "none",
        Some(_) if runs => "candidate",
        Some(_) => "applied",
    };
    let keys = match va {
        Some(va) => keys_json(s, &x.account, va, at)?,
        None => Vec::new(),
    };
    // A wallet's money is its address account's; the identity's own is its
    // Principal holder's.
    let holder = if x.wallet.is_some() { HolderKind::Address } else { HolderKind::Principal };
    let spendable = chain_exec::money::balance(s, holder, &x.account, &at.currency)?;
    let mut j = json!({
        "state": state,
        "runs": runs,
        "leaseEndsMs": va.map(|v| v.authorized_ms.max(v.last_vote_ms).saturating_add(at.lease_ms)),
        "authVersion": va.map(|v| v.auth_version),
        "weight": va.map(|v| v.weight.to_string()),
        "spendable": spendable.to_string(),
        "keys": keys,
    });
    match x.wallet {
        Some(w) => j["wallet"] = json!(h(&w)),
        None => j["account"] = json!(h32(&x.account)),
    }
    Ok(j)
}

/// Account `a`'s keys, NAMED and DROPPED, in its KeyAuthAt order: a
/// barred key leaves the list.
fn keys_json(s: &State, a: &B32, va: &ValidatorAuth, at: At) -> Result<Vec<J>, ApiError> {
    let mut out = Vec::with_capacity(usize::from(va.listed));
    for i in 0..va.listed {
        let Some(entry) = opt::<KeyAuthAt>(s, &keys::key_auth_at(a, i))? else { continue };
        let Some(ka) = opt::<KeyAuth>(s, &keys::key_auth(&entry.key_id))? else { continue };
        if ka.account != *a {
            continue;
        }
        let status = status_word(ka.status);
        out.push(json!({
            "keyId": h32(&entry.key_id),
            "code": key_code(&ka.pubkey.0),
            "share": ka.share,
            "status": status,
            "namedDay": (ka.status == KeyAuth::NAMED).then_some(ka.changed_day),
            "awards": awards_json(s, a, &entry.key_id, at)?,
        }));
    }
    Ok(out)
}

/// A KeyAuth status as the routes say it.
fn status_word(status: u8) -> &'static str {
    match status {
        KeyAuth::NAMED => "named",
        KeyAuth::DROPPED => "dropped",
        _ => "other",
    }
}

/// One validator key of an identity, as `of` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdKey {
    pub key_id: B32,
    /// Its code, the page's (`node_api::hex::key_code`).
    pub code: String,
    /// Its account's wallet; `None` for the identity's own account.
    pub wallet: Option<[u8; 20]>,
    pub account: B32,
    /// KeyAuth's status: `named`, `dropped` or `other`.
    pub status: &'static str,
}

/// Identity `p`'s validator keys in `of`'s order: each bound wallet's
/// address account's, then the identity's own account's, each account's
/// in its KeyAuthAt order, NAMED and DROPPED (a barred key leaves the
/// list). 404 `no_identity` for no such identity.
pub fn identity_keys(s: &State, p: &B32) -> Result<Vec<IdKey>, ApiError> {
    if !records::exists(s, &keys::principal(p))? {
        return Err(no_identity("that principal id"));
    }
    let mut accounts = Vec::new();
    for w in chain_exec::bindings::bound_wallets(s, p)? {
        let a = address_word(&w);
        // A Principal under the same word makes it that identity's account.
        if roster::is_address_account(s, &a)? {
            accounts.push((a, Some(w)));
        }
    }
    accounts.push((*p, None));
    let mut out = Vec::new();
    for (a, wallet) in accounts {
        let Some(va) = opt::<ValidatorAuth>(s, &keys::validator_auth(&a))? else { continue };
        for i in 0..va.listed {
            let Some(entry) = opt::<KeyAuthAt>(s, &keys::key_auth_at(&a, i))? else { continue };
            let Some(ka) = opt::<KeyAuth>(s, &keys::key_auth(&entry.key_id))? else { continue };
            if ka.account != a {
                continue;
            }
            let (key_id, code, status) = (entry.key_id, key_code(&ka.pubkey.0), status_word(ka.status));
            out.push(IdKey { key_id, code, wallet, account: a, status });
        }
    }
    Ok(out)
}

/// Key `k`'s bucket under account `a`, null with none.
fn awards_json(s: &State, a: &B32, k: &B32, at: At) -> Result<J, ApiError> {
    let Some(b) = opt::<Bucket>(s, &keys::bucket(a, k))? else { return Ok(J::Null) };
    let holder = chain_exec::awards::holder(a, k);
    let vesting = chain_exec::money::balance(s, HolderKind::Unvested, &holder, &at.currency)?;
    Ok(json!({
        "lastDay": (b.last_day != 0).then_some(b.last_day),
        "settledDay": (b.cycle != 0).then_some(b.cycle),
        "lastAmount": b.award.to_string(),
        "vesting": vesting.to_string(),
    }))
}

/// `{wallet, account, how}`: the module doc's `standsFor`.
fn stand(account: &B32, how: &str) -> J {
    json!({ "wallet": word_address(account).map(|w| h(&w)), "account": h32(account), "how": how })
}

/// The module doc's `standsFor`, under the rule set at the read's next
/// slot, as a transaction sent now meets it; `chain` at the next fix
/// `at.fix`, where `default` is judged.
fn stands_for(c: &Ctx<'_>, p: &B32, wallets: &[Account], own: Option<&Account>, at: At) -> Result<J, ApiError> {
    let s = c.state;
    if let Some(seat) = chain_exec::validator_seat::of(s, p)? {
        return Ok(stand(&seat.account, "chosen"));
    }
    let seat_rule = c.rules.is_some_and(|r| r.validator_seat());
    if seat_rule && reads::has_policy(s, p)? {
        return Ok(reads::seat_default_account(c, p)?.map_or(J::Null, |a| stand(&a, "default")));
    }
    // The identity's own account is a party of its own (`Place::Identity`).
    let own_admitted = match own {
        Some(o) => o.admitted(s, at.fix)?,
        None => false,
    };
    if own_admitted {
        return Ok(stand(p, "chain"));
    }
    // The wallets the fix takes, as one cluster: the chain's own seat
    // among them, in its own order.
    let mut ins = Vec::new();
    for x in wallets {
        let (Some(w), Some(va)) = (x.wallet, x.auth.as_ref()) else { continue };
        if !x.admitted(s, at.fix)? {
            continue;
        }
        if seat_rule && chain_exec::wallet::fence_of(s, &w)?.at(at.fix.fence_ms) {
            continue;
        }
        let place = Place::Cluster(*p, u64::MAX);
        ins.push(SeatIn { account: x.account, weight: 1, authorized_ms: va.authorized_ms, place });
    }
    let mut source = |a: &B32| roster::seat_key(s, a);
    let read: Option<SourceOf<'_>> = if at.by_source { Some(&mut source) } else { None };
    let seats = roster::cid_seats_by(&ins, read)?;
    Ok(seats.keys().next().map_or(J::Null, |a| stand(a, "chain")))
}
