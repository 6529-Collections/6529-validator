//! A replayer for the ledger's vector format, `6529-ledger-vectors/1`
//! (the Lean lane's `vectors/sm/ledger/README.md`), for the record families
//! and ops chain-econ moves: Balance, IssuedTotal, DailyRecord, FeeShare,
//! SettleUnderWay and AwardDelivery; `blockEnd` and the `system` ops
//! REWARD_AND_FEE_SETTLE, in one step or with `chunk`, and SETTLE_CHUNK.
//! The writers build each case's `post` by running its ops here, the replay
//! test runs the pinned files through it again, and the Python reference
//! (`reference/ledger.py`) replays them on its own.
//!
//! A case may name `Meta`, which no settle or block's end reads: it passes
//! through unchanged. A case's records compare family by family in any
//! order (`in_any_order`).
//!
//! A settle's buckets are its walk (P61 7.5, the Lean lane's draft A):
//! the accounts in their list's order, each account's key buckets
//! (`validatorKeyId` their key, each held by another than the account, with
//! a `lastDay`) and then its own bucket (`validatorKeyId` zero or absent,
//! held by the account), last. A key bucket whose `lastDay` is below the
//! day folds into the own bucket and writes no record. A bucket whose key
//! and holder disagree is no vector.
//!
//! A case that names `AwardDelivery` gives each account's award mode in the
//! chain's form (P61 1.13, the draft rules lines 3032-3033
//! and 3038-3040): `{account, mode}`, CLAIM's alone, since no record reads as
//! AUTO and AUTO deletes it. An account's claimable, in either mode, is its
//! Balance of holder kind 27, CLAIMABLE, with the account as holder (lines
//! 3056-3059): a balance like any other, so the sum of every
//! balance is the issued total as it is. There is no CLAIM_POOL. The Lean
//! lane's files take this form since draft D. The replayer reads and writes
//! the record and the balance over chain-econ's `delivery`, as chain-exec
//! does. A settled bucket's payout follows the mode of the account it reaches,
//! the bucket's account, its principal once an address account's address is
//! bound, or the principal it merged into: in CLAIM it joins that account's
//! claimable, in AUTO it goes to `rewardTo`, and an own bucket in AUTO adds
//! its account's claimable, whose balance goes. A state in the old form, a
//! CLAIM_POOL balance or an AwardDelivery that carries a `claimable`, is
//! refused (`from_json`).
//!
//! The settle's credits are its caller's (chain-exec's): this replayer
//! stands in for it, crediting each bucket's `rewardTo` as P61 §1.10
//! credits a transfer, so a bound address's releases and fees reach its
//! principal. A case that names `AddressBinding` gives the bindings, and
//! its `Pending` records pass through unchanged. Its `Receivable` records
//! gain each address a settle pays as `rewardTo`, bound or not, when the
//! settle becomes due, as the Lean model's settle proves it. That is the spec
//! lane's ruling: the settle proves the reward addresses it pays. The
//! proof really comes from P61 section 8, whose validator authorization
//! proves every address it names; proving at due gives the same result.
//!
//! A credit to a merged principal goes on to its `mergedInto` (P61 5.7):
//! a `rewardTo` that names one, and a bound address whose principal is
//! one, in the one-step settle and in each chunk when it runs. A case that
//! names `Principal` gives its principals with their `mergedInto`, null
//! for one that has not merged, which nothing here changes.
//!
//! A starting state is refused, as the Lean lane's runner refuses it, when
//! a principal is listed twice in `Principal` or a `mergedInto` names a
//! principal with no record there; and when a `mergedInto` names a
//! principal that has merged itself, so one step through `mergedInto`
//! reaches a principal that has not merged. Binding proves no address
//! (P61 draft E), so a bound address may have no `Receivable`.

#![allow(dead_code)]

use std::collections::BTreeMap;

use chain_econ::awards::{block_end, epoch_v1, FeeShare, VoteWindow, INCLUSION_EPOCHS_V1};
use chain_econ::delivery::{self, Delivery, Payout};
use chain_econ::settle::{check_incidents, settle_chunk, settle_day, settle_due, Bucket, Day, Fold, Key, SettleRun};
use chain_econ::vesting::{DayRecord, IncidentStep, Vesting};
use serde_json::{json, Value};

pub mod switch_walk;

pub const FORMAT: &str = "6529-ledger-vectors/1";

/// $fake6529, rule version 1's one asset (P61 §1.6).
pub const ASSET: &str = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e";

/// The system accounts, holder kind 11, by their ids on the chain:
/// `SystemAccount("FEE_POOL")` and `SystemAccount("FORFEIT_POOL")` (P31
/// §2.8), as the format writes every holder; `system_accounts` checks
/// them against chain-tx's hashing.
pub const FEE_POOL: &str = "0x3be96b3d8f6ad45aba08da7cb4f40a23fa66a5305324d3cb58579db215f11162";
pub const FORFEIT_POOL: &str = "0xdfd4d37e5023f5bca966a2047ec0b502a20b5b9444165e310543a9d58e36f48b";
/// `SystemAccount("CLAIM_POOL")`, which held every claimable before
/// the reference. No state holds it (1.13), so a Balance
/// of it marks a file in the old form, which `from_json` refuses.
pub const OLD_CLAIM_POOL: &str = "0xf21edaa6341095a57b7469943c45be49d30a226036ef74473b1fced9da714501";

pub const PRINCIPAL: u8 = 1;
pub const ADDRESS: u8 = 2;
pub const UNVESTED: u8 = 3;
pub const FEE_ACCRUAL: u8 = 4;
pub const SYSTEM: u8 = 11;
/// An account's claimable (P61 1.6 and 1.13).
pub const CLAIMABLE: u8 = delivery::CLAIMABLE;

/// The holder kinds the cases use (P61 1.6, the draft rules
/// lines 951-968): rule version 1's 2, 3, 4 and 11, and [L]'s 1 PRINCIPAL
/// and 27 CLAIMABLE. A record of another kind is invalid.
pub const OPEN_KINDS: [u8; 6] = [PRINCIPAL, ADDRESS, UNVESTED, FEE_ACCRUAL, SYSTEM, CLAIMABLE];

/// Rule version 1's proposer share, 5,000 basis points (P61 0x0903).
pub const PROPOSER_SHARE_BPS: u16 = 5_000;

/// One coin, 10^18 base units.
pub const C: u128 = 1_000_000_000_000_000_000;

/// A validator account's id in the vectors: `0x00..00a0nn`. In a settle it
/// is the holder of the account's key's bucket, and the account itself is
/// `owner_of` it.
pub fn account(n: u8) -> String {
    format!("0x{}a0{:02x}", "0".repeat(60), n)
}

/// The account whose key's bucket `account(n)` holds, and the holder of
/// its own bucket: `0x00..00acnn`, as the Lean lane's cases name them. A
/// key's bucket `0xbb00..00nn` of another account gets `0xbc00..00nn`, a
/// stand-in its case replaces with that account.
pub fn owner_of(holder: &str) -> String {
    if let Some(rest) = holder.strip_prefix("0xbb") {
        return format!("0xbc{rest}");
    }
    assert_eq!(&holder[..64], format!("0x{}a0", "0".repeat(60)), "not a key's bucket of the vectors: {holder}");
    format!("0x{}ac{}", "0".repeat(60), &holder[64..])
}

/// The key whose bucket `holder` is in a settle: `0x6b` and the holder's
/// last 31 bytes, so the keys ascend as their buckets do.
pub fn key_for(holder: &str) -> String {
    format!("0x6b{}", &holder[4..])
}

/// A principal: `0x00..0051nn`.
pub fn principal(n: u8) -> String {
    format!("0x{}51{:02x}", "0".repeat(60), n)
}

/// An address word: twelve zero bytes, then `0xad..ad nn`.
pub fn address(n: u8) -> String {
    format!("0x{}{}{:02x}", "0".repeat(24), "ad".repeat(19), n)
}

pub fn dec(v: &Value) -> u128 {
    v.as_str().unwrap_or_else(|| panic!("not a decimal string: {v}")).parse().unwrap()
}

fn dec64(v: &Value) -> u64 {
    v.as_str().and_then(|x| x.parse().ok()).unwrap_or_else(|| panic!("not a decimal u64: {v}"))
}

pub fn s(x: u128) -> Value {
    Value::String(x.to_string())
}

fn hex32(v: &Value) -> String {
    let h = v.as_str().unwrap_or_else(|| panic!("not hex: {v}"));
    assert!(
        h.len() == 66
            && h.starts_with("0x")
            && h[2..].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    h.to_string()
}

/// The records of the four families, keyed as P31 keys them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    /// `(holderKind, holder)` to amount, in $fake6529; never zero.
    pub balances: BTreeMap<(u8, String), u128>,
    pub issued: u128,
    /// `(cycle, account)` to the day's record.
    pub daily: BTreeMap<(u32, String), DayRecord>,
    /// The live FeeShares, by slot.
    pub shares: BTreeMap<u64, FeeShare>,
    /// `AddressBinding`, address word to principal, when the case names
    /// the family; with it, `Receivable` and `Pending` as the case gives
    /// them, which nothing here changes.
    pub bindings: Option<Bindings>,
    /// `Principal`, when the case names it: each principal, in the case's
    /// order, with the principal it merged into, if any. Read only.
    pub principals: Option<Vec<(String, Option<String>)>>,
    /// `Meta`, when the case names it: nothing here reads or changes it.
    pub meta: Option<Value>,
    /// `AwardDelivery`, when the case names it (P61 1.13): each record's
    /// account and mode, CLAIM's, since no record reads as AUTO. The
    /// claimable is no field of it: it is the account's CLAIMABLE balance.
    pub delivery: Option<BTreeMap<String, u8>>,
    /// The day's settle under way in chunks, if any.
    pub settling: Option<Run>,
    /// The cycle the next settle must name, 0 for any: one past the last
    /// settle's, which a settle with no bucket moves on too, as the Lean
    /// model's `nextCycle`. A starting state takes it from its
    /// DailyRecords, as the format does.
    pub next_cycle: u32,
    /// Whether the case names `SettleUnderWay`: a case whose settle runs
    /// in chunks does.
    pub names_settling: bool,
}

/// A settle under way: its run, with each bucket's shares fixed when it
/// became due, and the `rewardTo` each bucket named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub run: SettleRun<String>,
    pub reward_to: BTreeMap<String, (u8, String)>,
    /// Each bucket's account, and whether it is the account's own.
    pub owner: BTreeMap<String, (String, bool)>,
}

/// The key a vote or a key bucket names, and the zero keyId of an own
/// bucket.
const ZERO_KEY: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// The binding families of a case that names them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bindings {
    pub bound: BTreeMap<String, String>,
    pub receivable: Value,
    pub pending: Value,
}

/// An address word, from a 20-byte address.
fn address_word(a: &str) -> String {
    assert!(a.len() == 42 && a.starts_with("0x"), "not an address: {a}");
    format!("0x{}{}", "0".repeat(24), &a[2..])
}

impl Ledger {
    /// The next cycle as a starting state gives it: one past its last
    /// DailyRecord's, or any with none.
    pub fn reset_next_cycle(&mut self) {
        self.next_cycle = self.daily.keys().map(|(c, _)| c + 1).max().unwrap_or(0);
    }

    /// A settle proves each unbound address it pays as `rewardTo` (the
    /// Lean model's `rewardAddrs`), so a case that names `Receivable` lists
    /// it after, in the order the settle names them. See the module's docs:
    /// section 8 defines what the proof covers.
    pub fn prove(&mut self, reward_to: &BTreeMap<String, (u8, String)>, order: &[String]) {
        let Some(b) = self.bindings.as_mut() else { return };
        for id in order {
            let (kind, word) = &reward_to[id];
            if *kind != ADDRESS {
                continue;
            }
            let entry = json!({ "address": format!("0x{}", &word[26..]) });
            let list = b.receivable.as_array_mut().expect("Receivable");
            if !list.contains(&entry) {
                list.push(entry);
            }
        }
    }

    pub fn get(&self, kind: u8, holder: &str) -> u128 {
        self.balances.get(&(kind, holder.to_string())).copied().unwrap_or(0)
    }

    pub fn set(&mut self, kind: u8, holder: &str, amount: u128) {
        assert!(OPEN_KINDS.contains(&kind));
        if amount == 0 {
            self.balances.remove(&(kind, holder.to_string()));
        } else {
            self.balances.insert((kind, holder.to_string()), amount);
        }
    }

    pub fn credit(&mut self, kind: u8, holder: &str, amount: u128) {
        let v = self.get(kind, holder).checked_add(amount).expect("balance past u128");
        self.set(kind, holder, v);
    }

    /// Issues `amount` to a holder, as a case's starting state does.
    pub fn mint(&mut self, kind: u8, holder: &str, amount: u128) {
        self.credit(kind, holder, amount);
        self.issued += amount;
    }

    /// Every balance, of every holder kind, CLAIMABLE among them, adds up to
    /// the issued total (7.4; 1.13's claimable is a balance like any other,
    /// lines 3056-3059), and FEE_POOL holds at least what
    /// its live FeeShares owe.
    pub fn conserved(&self) -> bool {
        let owed: u128 = self.shares.values().map(|f| f.unpaid()).sum();
        self.balances.values().sum::<u128>() == self.issued && self.get(SYSTEM, FEE_POOL) >= owed
    }

    /// An account's delivery as chain-exec reads it: its AwardDelivery
    /// record's mode, AUTO for none, and its CLAIMABLE balance.
    fn delivery_of(&self, account: &str) -> Delivery {
        let mode = self.delivery.as_ref().and_then(|d| d.get(account)).copied();
        Delivery::read(mode, self.get(CLAIMABLE, account)).expect("an AwardDelivery no rule writes")
    }

    /// An account's delivery written back: its record, deleted for AUTO,
    /// and its CLAIMABLE balance, deleted at 0 (4.1).
    fn set_delivery(&mut self, account: &str, d: Delivery) {
        match (self.delivery.as_mut(), d.record()) {
            (Some(all), Some(mode)) => {
                all.insert(account.to_string(), mode);
            }
            (Some(all), None) => {
                all.remove(account);
            }
            (None, record) => assert_eq!(record, None, "an AwardDelivery record in a case that names none"),
        }
        self.set(CLAIMABLE, account, d.claimable());
    }

    /// The account a payout of `account`'s buckets reaches (P61 1.13): an
    /// address account's principal once its address is bound, and a
    /// merged principal's `mergedInto`.
    pub fn receiver(&self, account: &str) -> String {
        let bound = self.bindings.as_ref().is_some_and(|b| b.bound.contains_key(account));
        self.credited(if bound { ADDRESS } else { PRINCIPAL }, account).1
    }

    /// A settled bucket's payout, `released + fees` (P61 1.13, 7.5): an own
    /// bucket of an account in AUTO adds the account's claimable, whose
    /// CLAIMABLE balance goes; then the payout follows the mode of the
    /// account it reaches: in CLAIM it joins that account's CLAIMABLE
    /// balance, in AUTO it is credited to the bucket's `rewardTo`.
    pub fn pay(&mut self, account: &str, own: bool, x: u128, reward_to: &(u8, String)) {
        let mut x = x;
        if own {
            let (owed, after) = delivery::own_bucket(self.delivery_of(account));
            self.set_delivery(account, after);
            x += owed;
        }
        let to = self.receiver(account);
        match delivery::payout(x, self.delivery_of(&to)).expect("a claimable past u128") {
            Payout::Nothing => {}
            Payout::Claimable(after) => self.set_delivery(&to, after),
            Payout::Routes => {
                let (kind, holder) = self.credited(reward_to.0, &reward_to.1);
                self.credit(kind, &holder, x);
            }
        }
    }

    /// A chunk's folds, then its records: each folded bucket's `U` left
    /// after its forfeit, which the chunk's `forfeit_pool` holds, and its
    /// fees move to the bucket it folds into; each settled bucket's `U` is
    /// its record's, its fees 0, and its payout goes as `pay` says.
    fn apply_units(&mut self, cycle: u32, folds: &[Fold<String>], records: Vec<(String, DayRecord)>, run: &Run) {
        for f in folds {
            for (kind, x) in [(UNVESTED, f.unvested), (FEE_ACCRUAL, f.fees)] {
                self.set(kind, &f.bucket, 0);
                self.credit(kind, &f.into, x);
            }
        }
        for (id, r) in records {
            self.set(UNVESTED, &id, r.unvested);
            self.set(FEE_ACCRUAL, &id, 0);
            let (account, own) = run.owner[&id].clone();
            self.pay(&account, own, r.released + r.fees, &run.reward_to[&id]);
            self.daily.insert((cycle, id), r);
        }
    }

    pub fn from_json(state: &Value) -> Ledger {
        let mut l = Ledger::default();
        for b in state["Balance"].as_array().expect("Balance") {
            assert_eq!(b["asset"].as_str(), Some(ASSET));
            let amount = dec(&b["amount"]);
            assert!(amount > 0, "a Balance of 0 does not exist");
            let kind = b["holderKind"].as_u64().unwrap();
            assert!(OPEN_KINDS.iter().any(|k| u64::from(*k) == kind), "holder kind {kind} is not open");
            let holder = hex32(&b["holder"]);
            if kind == u64::from(SYSTEM) {
                assert_ne!(
                    holder, OLD_CLAIM_POOL,
                    "a CLAIM_POOL balance, the old form: the claimable amount belongs in a Balance with holder kind 27 (1.13)"
                );
                assert!([FEE_POOL, FORFEIT_POOL].contains(&holder.as_str()), "system account {holder}");
            }
            let key = (kind as u8, holder);
            assert!(l.balances.insert(key, amount).is_none(), "a Balance twice");
        }
        let issued = state["IssuedTotal"].as_array().expect("IssuedTotal");
        assert_eq!(issued.len(), 1);
        assert_eq!(issued[0]["asset"].as_str(), Some(ASSET));
        l.issued = dec(&issued[0]["total"]);
        for r in state["DailyRecord"].as_array().expect("DailyRecord") {
            let key = (r["cycle"].as_u64().unwrap() as u32, hex32(&r["account"]));
            let rec = DayRecord {
                cycle: key.0,
                award: dec(&r["award"]),
                released: dec(&r["released"]),
                fees: dec(&r["fees"]),
                forfeited: dec(&r["forfeited"]),
                unvested: dec(&r["unvested"]),
            };
            assert!(l.daily.insert(key, rec).is_none(), "a DailyRecord twice");
        }
        for f in state["FeeShare"].as_array().expect("FeeShare") {
            let share = FeeShare::new(dec(&f["amount"]), dec(&f["totalWeight"]), dec(&f["paid"])).unwrap();
            assert!(l.shares.insert(dec64(&f["slot"]), share).is_none(), "a FeeShare twice");
        }
        if let Some(bs) = state.get("AddressBinding") {
            let mut b = Bindings {
                receivable: state["Receivable"].clone(),
                pending: state["Pending"].clone(),
                ..Bindings::default()
            };
            assert!(
                b.receivable.is_array() && b.pending.is_array(),
                "AddressBinding comes with Receivable and Pending"
            );
            for x in bs.as_array().expect("AddressBinding") {
                let word = address_word(x["address"].as_str().expect("address"));
                assert!(b.bound.insert(word, hex32(&x["principalId"])).is_none(), "an address bound twice");
            }
            l.bindings = Some(b);
        }
        if let Some(ps) = state.get("Principal") {
            let mut list: Vec<(String, Option<String>)> = Vec::new();
            for p in ps.as_array().expect("Principal") {
                let id = hex32(&p["principal"]);
                assert!(!list.iter().any(|(q, _)| *q == id), "a Principal twice");
                list.push((id, (!p["mergedInto"].is_null()).then(|| hex32(&p["mergedInto"]))));
            }
            for into in list.iter().filter_map(|(_, into)| into.as_ref()) {
                match list.iter().find(|(q, _)| q == into) {
                    None => panic!("a mergedInto that names a principal with no record: {into}"),
                    Some((_, Some(_))) => panic!("a mergedInto that names a merged principal: {into}"),
                    Some((_, None)) => {}
                }
            }
            l.principals = Some(list);
        }
        l.meta = state.get("Meta").cloned();
        if let Some(ds) = state.get("AwardDelivery") {
            let mut all = BTreeMap::new();
            for d in ds.as_array().expect("AwardDelivery") {
                // The chain's record, `{account, mode}` (1.13,
                // line 3032). A `claimable` in it is the old form.
                assert!(
                    d.get("claimable").is_none(),
                    "an AwardDelivery with a claimable, the old form: the claimable amount belongs in a Balance with holder kind 27 (1.13)"
                );
                assert_eq!(d.as_object().map(|o| o.len()), Some(2), "an AwardDelivery is account and mode: {d}");
                let mode = u8::try_from(d["mode"].as_u64().expect("mode")).expect("mode");
                // No record reads as AUTO and AUTO deletes it, so a record
                // is CLAIM's (1.13, lines 3038-3040).
                assert_eq!(mode, delivery::CLAIM, "an AwardDelivery no rule writes: mode {mode}");
                assert!(all.insert(hex32(&d["account"]), mode).is_none(), "an AwardDelivery twice");
            }
            l.delivery = Some(all);
        }
        l.reset_next_cycle();
        if let Some(run) = state.get("SettleUnderWay") {
            // A run's shares are fixed when it becomes due and no record
            // holds them, so a starting state has none under way.
            assert_eq!(run, &json!([]), "a settle under way in a starting state");
            l.names_settling = true;
        }
        l
    }

    /// Where a credit to `(kind, holder)` lands (P61 §1.10, 5.7): a bound
    /// address's at its principal, a merged principal's at its
    /// `mergedInto`, any other where it names. One step through
    /// `mergedInto` is enough, as the starting state's check makes it.
    pub fn credited(&self, kind: u8, holder: &str) -> (u8, String) {
        let (kind, holder) = match self.bindings.as_ref().and_then(|b| b.bound.get(holder)) {
            Some(p) if kind == ADDRESS => (PRINCIPAL, p.clone()),
            _ => (kind, holder.to_string()),
        };
        let into = self.principals.as_ref().and_then(|ps| ps.iter().find(|(p, _)| *p == holder)?.1.as_ref());
        match into {
            Some(into) if kind == PRINCIPAL => (PRINCIPAL, into.clone()),
            _ => (kind, holder),
        }
    }

    /// The four families, each sorted by its key, and the binding families
    /// when the case names them.
    pub fn to_json(&self) -> Value {
        let mut v = self.families();
        if let Some(b) = &self.bindings {
            let bound: Vec<Value> = b
                .bound
                .iter()
                .map(|(word, p)| json!({ "address": format!("0x{}", &word[26..]), "principalId": p }))
                .collect();
            v["AddressBinding"] = Value::Array(bound);
            v["Receivable"] = b.receivable.clone();
            v["Pending"] = b.pending.clone();
        }
        if let Some(ps) = &self.principals {
            v["Principal"] =
                ps.iter().map(|(p, into)| json!({ "principal": p, "mergedInto": into })).collect::<Vec<_>>().into();
        }
        if let Some(m) = &self.meta {
            v["Meta"] = m.clone();
        }
        if let Some(all) = &self.delivery {
            v["AwardDelivery"] =
                all.iter().map(|(a, mode)| json!({ "account": a, "mode": mode })).collect::<Vec<_>>().into();
        }
        if self.names_settling {
            v["SettleUnderWay"] = match &self.settling {
                None => json!([]),
                Some(r) => {
                    json!([{ "cycle": r.run.cycle, "buckets": r.run.left.iter().map(|x| &x.bucket).collect::<Vec<_>>() }])
                }
            };
        }
        v
    }

    fn families(&self) -> Value {
        json!({
            "Balance": self.balances.iter().map(|((kind, holder), amount)| json!({
                "holderKind": kind, "holder": holder, "asset": ASSET, "amount": s(*amount),
            })).collect::<Vec<_>>(),
            "IssuedTotal": [ { "asset": ASSET, "total": s(self.issued) } ],
            "DailyRecord": self.daily.iter().map(|((cycle, acct), r)| json!({
                "cycle": cycle, "account": acct, "award": s(r.award), "released": s(r.released),
                "fees": s(r.fees), "forfeited": s(r.forfeited), "unvested": s(r.unvested),
            })).collect::<Vec<_>>(),
            // A share of amount 0 and totalWeight 0 is all zero and has no
            // record (P61 4.1, 7.3; the Lean lane's draft G), though it is
            // live.
            "FeeShare": self.shares.iter().filter(|(_, f)| f.amount() != 0 || f.total_weight() != 0).map(|(slot, f)| json!({
                "slot": slot.to_string(), "amount": s(f.amount()), "totalWeight": s(f.total_weight()), "paid": s(f.paid()),
            })).collect::<Vec<_>>(),
        })
    }

    /// Applies one op. An op the rules refuse changes nothing, and the
    /// error is the refusal's name: chain-econ's `Error` variant, or one of
    /// `SettleUnderWay`, `UnsettledAccount`, `CycleOrder`, `RewardToKind`,
    /// `IncidentStep`, `NoSettleUnderWay`, in the format's order.
    pub fn apply(&mut self, op: &Value) -> Result<(), String> {
        match op["op"].as_str() {
            Some("blockEnd") => self.block_end(op),
            Some("system") => match op["body"]["type"].as_str() {
                Some("REWARD_AND_FEE_SETTLE") => self.settle(&op["body"]),
                Some("SETTLE_CHUNK") => self.chunk(count(&op["body"]["buckets"])),
                t => panic!("system op {t:?} is not chain-econ's"),
            },
            o => panic!("op {o:?} is not chain-econ's"),
        }
    }

    /// The block's end (D171; P61's "Settled for sections 5 to 7"): the
    /// votes it first includes are credited from their slots' FeeShares to
    /// the keys' accounts' FEE_ACCRUAL; the shares no later block can pay
    /// close; the block's slot opens a share of what FEE_POOL holds
    /// unassigned. Epochs are 8 slots from slot 0 (one schedule entry).
    fn block_end(&mut self, op: &Value) -> Result<(), String> {
        // Each vote is a key's, in the block's order (P61 7.3): its floor
        // goes to the holder the vote names, the key's bucket. chain-econ's
        // block end refuses in the format's order: SlotWeight (W past a
        // uint64), SlotOrder, VoteTwice, then vote by vote VoteSlotZero,
        // VoteOutsideWindow and WeightsAboveTotal. The key alone is its K,
        // so one key's two votes for a slot are twice.
        let all = op["votes"].as_array().expect("votes");
        let every: Vec<(u64, String, u128)> =
            all.iter().map(|v| (dec64(&v["slot"]), hex32(&v["keyId"]), dec(&v["weight"]))).collect();
        let slot = dec64(&op["slot"]);
        let pool = self.get(SYSTEM, FEE_POOL);
        let window = VoteWindow { inclusion_epochs: INCLUSION_EPOCHS_V1, epoch: &epoch_v1 };
        let total = dec(&op["totalWeight"]);
        // A vote of a key no authorization names, holder 0, is paid
        // nothing, and its share keeps that part (P61 7.3; the Lean lane's
        // draft G). Every vote of the block is checked, so the refusals
        // are the whole block's; only the named ones are credited.
        block_end(window, &self.shares, pool, slot, total, &every).map_err(|e| format!("{e:?}"))?;
        let named: Vec<usize> = (0..all.len()).filter(|i| hex32(&all[*i]["holder"]) != ZERO_KEY).collect();
        let votes: Vec<(u64, String, u128)> = named.iter().map(|i| every[*i].clone()).collect();
        let holders: Vec<String> = named.iter().map(|i| hex32(&all[*i]["holder"])).collect();
        let out = block_end(window, &self.shares, pool, slot, total, &votes).map_err(|e| format!("{e:?}"))?;
        let paid: u128 = out.credits.iter().map(|c| c.1).sum();
        // One credit per vote whose slot has a share, in the votes' order.
        let with_share: Vec<&String> =
            votes.iter().zip(&holders).filter(|((s, _, _), _)| self.shares.contains_key(s)).map(|(_, h)| h).collect();
        assert_eq!(with_share.len(), out.credits.len());
        for (holder, (_, amount)) in with_share.into_iter().zip(&out.credits) {
            let holder = holder.clone();
            self.credit(FEE_ACCRUAL, &holder, *amount);
        }
        self.set(SYSTEM, FEE_POOL, pool - paid);
        self.shares = out.shares;
        Ok(())
    }

    /// REWARD_AND_FEE_SETTLE: every bucket with an unvested balance, fees
    /// or a key with weight is listed, and no other; the day's awards are
    /// split over the keys. A bucket that names no `account` is its
    /// account's own. With `chunk`, the settle becomes due and its first
    /// chunk runs at once; a refused first chunk refuses the whole op.
    fn settle(&mut self, body: &Value) -> Result<(), String> {
        if self.settling.is_some() {
            return Err("SettleUnderWay".into());
        }
        let cycle = body["cycle"].as_u64().expect("cycle") as u32;
        let mut buckets = Vec::new();
        let mut order = Vec::new();
        let mut reward_to = BTreeMap::new();
        let mut owner = BTreeMap::new();
        for b in body["buckets"].as_array().expect("buckets") {
            let id = hex32(&b["holder"]);
            let account = b.get("account").map_or_else(|| id.clone(), hex32);
            // validatorKeyId, zero or absent for the account's own bucket,
            // whose holder is the account; a key's holder is another. The
            // runner refuses a bucket where they disagree: no vector has one.
            let key_id = b.get("validatorKeyId").map(hex32).filter(|k| k != ZERO_KEY);
            assert_eq!(key_id.is_none(), id == account, "a bucket's validatorKeyId disagrees with its holder");
            // A key bucket's lastDay; the own bucket has none.
            let last_day = b.get("lastDay").map_or(0, |d| u32::try_from(d.as_u64().expect("lastDay")).unwrap());
            let kind = b["rewardTo"]["holderKind"].as_u64().expect("rewardTo");
            if !matches!(kind, 1 | 2) {
                return Err("RewardToKind".into());
            }
            let incident = match b["incident"].as_u64().expect("incident") {
                0 => None,
                v => Some(u8::try_from(v).ok().and_then(IncidentStep::from_u8).ok_or("IncidentStep")?),
            };
            // Where it folds (7.5), as the format names it since the Lean
            // lane's draft H: `foldTo`, absent for none. An own bucket's
            // payout reaches another account once its address is bound or
            // its principal has merged (`receiver`), and then it folds.
            let fold_to = b.get("foldTo").map(hex32).filter(|t| t != ZERO_KEY);
            let reaches = key_id.is_none().then(|| self.receiver(&account)).filter(|r| *r != account);
            owner.insert(id.clone(), (account.clone(), key_id.is_none()));
            buckets.push(Bucket {
                id: id.clone(),
                account,
                key_id,
                last_day,
                unvested: self.get(UNVESTED, &id),
                fees: self.get(FEE_ACCRUAL, &id),
                incident,
                fold_to,
                reaches,
            });
            order.push(id.clone());
            reward_to.insert(id, (kind as u8, hex32(&b["rewardTo"]["holder"])));
        }
        let keys: Vec<Key<String, String>> = body["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .map(|k| Key {
                id: hex32(&k["keyId"]),
                bucket: hex32(&k["bucket"]),
                proposer_weight: dec(&k["proposerWeight"]),
                voter_weight: dec(&k["voterWeight"]),
            })
            .collect();
        check_incidents(&buckets).map_err(|e| format!("{e:?}"))?;
        for (kind, holder) in self.balances.keys() {
            if matches!(*kind, UNVESTED | FEE_ACCRUAL) && !reward_to.contains_key(holder) {
                return Err("UnsettledAccount".into());
            }
        }
        let bps = body["proposerShareBps"].as_u64().expect("proposerShareBps");
        let day = Day {
            vesting: Vesting::V1,
            cycle,
            issuance: dec(&body["issuance"]),
            issued_total: self.issued,
            forfeit_pool: self.get(SYSTEM, FORFEIT_POOL),
            proposer_share_bps: u16::try_from(bps).unwrap_or(u16::MAX),
            proposer_total: dec(&body["proposerTotal"]),
            voter_total: dec(&body["voterTotal"]),
            buckets: &buckets,
            keys: &keys,
        };
        if let Some(k) = body.get("chunk") {
            let run = settle_due(&day).map_err(|e| format!("{e:?}"))?;
            self.cycle_order(cycle)?;
            let mut next = self.clone();
            next.prove(&reward_to, &order);
            next.next_cycle = cycle + 1;
            next.settling = Some(Run { run, reward_to, owner });
            next.chunk(count(k))?;
            *self = next;
            return Ok(());
        }
        let out = settle_day(&day).map_err(|e| format!("{e:?}"))?;
        self.cycle_order(cycle)?;
        self.prove(&reward_to, &order);
        self.next_cycle = cycle + 1;
        let run = Run { run: SettleRun { cycle, left: vec![], vesting: Vesting::V1 }, reward_to, owner };
        self.apply_units(cycle, &out.folds, out.records, &run);
        self.set(SYSTEM, FORFEIT_POOL, out.forfeit_pool);
        self.issued += out.issued;
        Ok(())
    }

    /// One settle settles every bucket of its cycle, and P61 5.1 makes
    /// every ended day's settle due, so once a cycle is settled the next
    /// settle is the cycle after it: none is skipped or repeated, a settle
    /// with no bucket included.
    fn cycle_order(&self, cycle: u32) -> Result<(), String> {
        if self.next_cycle != 0 && cycle != self.next_cycle {
            return Err("CycleOrder".into());
        }
        Ok(())
    }

    /// SETTLE_CHUNK: the next `k` buckets of the settle under way, each
    /// with its `U` and accrued fees as they are now, credited as the
    /// one-step settle credits them, its record under the settle's cycle.
    /// Refused in the format's order: `NoSettleUnderWay`, `EmptyChunk`,
    /// then `ChunkUnbacked`, which also covers a `rewardTo` that is not a
    /// principal or an address.
    fn chunk(&mut self, k: usize) -> Result<(), String> {
        let Some(r) = self.settling.clone() else { return Err("NoSettleUnderWay".into()) };
        let (run, reward_to) = (&r.run, &r.reward_to);
        let found: Vec<(u128, u128)> =
            run.next(k).iter().map(|x| (self.get(UNVESTED, &x.bucket), self.get(FEE_ACCRUAL, &x.bucket))).collect();
        let pool = self.get(SYSTEM, FORFEIT_POOL);
        let out = settle_chunk(run, k, &found, pool, self.issued).map_err(|e| format!("{e:?}"))?;
        if run.next(k).iter().any(|x| !matches!(reward_to[&x.bucket].0, PRINCIPAL | ADDRESS)) {
            return Err("ChunkUnbacked".into());
        }
        self.apply_units(run.cycle, &out.folds, out.records, &r);
        self.set(SYSTEM, FORFEIT_POOL, out.forfeit_pool);
        self.issued += out.issued;
        self.settling = out.rest.map(|run| Run { run, ..r });
        Ok(())
    }
}

/// JSON with sorted keys and no spaces, as Python's `json.dumps(v,
/// sort_keys=True, separators=(",", ":"))` writes it.
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(&m[k.as_str()])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => serde_json::to_string(other).unwrap(),
    }
}

/// A case's records as the format compares them ("Comparing a case" in the
/// Lean lane's README): each family's records in any order. Each family's
/// list is sorted here by its records' canonical JSON, as
/// `reference/ledger.py`'s `in_any_order` sorts them.
pub fn in_any_order(records: &Value) -> Value {
    let mut v = records.clone();
    if let Some(m) = v.as_object_mut() {
        for x in m.values_mut() {
            if let Some(a) = x.as_array_mut() {
                a.sort_by_cached_key(canonical);
            }
        }
    }
    v
}

/// Whether every op of a case is one this replayer runs: a block's end,
/// a settle or a chunk. The Lean lane's files hold transactions too, which
/// chain-exec's replayer runs.
pub fn econ_ops_only(c: &Value) -> bool {
    matches!(c["kind"].as_str(), Some("settle" | "blockEnd" | "conservation"))
        && c["ops"].as_array().unwrap().iter().all(|o| {
            o["op"] == "blockEnd"
                || (o["op"] == "system"
                    && matches!(o["body"]["type"].as_str(), Some("REWARD_AND_FEE_SETTLE" | "SETTLE_CHUNK")))
        })
}

/// A count in an op: a JSON number.
fn count(v: &Value) -> usize {
    usize::try_from(v.as_u64().unwrap_or_else(|| panic!("not a count: {v}"))).unwrap()
}

// ------------------------------------------------------------ the ops

/// A vote a block first includes: `(slot, holder, weight)`, the holder an
/// account; its key is `key_of(holder)`.
pub type Vote<'a> = (u64, &'a str, u128);

/// The test key that votes for a holder: one key per holder here.
pub fn key_of(holder: &str) -> String {
    chain_tx::hash::hex(&chain_tx::hash::keccak256(format!("key of {holder}").as_bytes()))
}

/// A block's end, its votes in key order. Tips reach the proposer's
/// FEE_ACCRUAL as each transaction pays them, so the op names no proposer.
pub fn block_end_op(slot: u64, total_weight: u128, votes: &[Vote<'_>]) -> Value {
    let mut v: Vec<(u64, String, &str, u128)> = votes.iter().map(|(sl, h, w)| (*sl, key_of(h), *h, *w)).collect();
    v.sort();
    block_end_raw(slot, total_weight, &v)
}

/// A block's end with its votes as given: `(slot, keyId, holder, weight)`.
pub fn block_end_raw(slot: u64, total_weight: u128, votes: &[(u64, String, &str, u128)]) -> Value {
    json!({
        "op": "blockEnd",
        "slot": slot.to_string(),
        "totalWeight": s(total_weight),
        "votes": votes.iter().map(|(sl, k, h, w)| json!({
            "slot": sl.to_string(), "keyId": k, "holder": h, "weight": s(*w),
        })).collect::<Vec<_>>(),
    })
}

/// One account in a settle with the one key that earns into its key's
/// bucket: the key bucket's holder, rewardTo `(kind, holder)`, the key's
/// proposer weight and voter weight, the incident step (0 for none). The
/// key is `key_for(holder)`, listed only when it has weight. The walk takes
/// the key's bucket, its `lastDay` the settle's cycle so it does not fold,
/// then the account's own bucket, `owner_of(holder)`, last (P61 7.5).
pub type Settling<'a> = (&'a str, (u8, &'a str), u128, u128, u8);

/// A settle at rule version 1's proposer share; `totals` are the day's
/// slots and the weight of every slot's committees.
pub fn settle(cycle: u32, issuance: u128, totals: (u128, u128), accounts: &[Settling<'_>]) -> Value {
    settle_bps(cycle, issuance, PROPOSER_SHARE_BPS, totals, accounts)
}

pub fn settle_bps(cycle: u32, issuance: u128, bps: u16, totals: (u128, u128), accounts: &[Settling<'_>]) -> Value {
    let buckets: Vec<Value> = accounts
        .iter()
        .flat_map(|(a, (k, h), _, _, inc)| {
            let owner = owner_of(a);
            let reward_to = json!({ "holderKind": k, "holder": h });
            [
                json!({
                    "holder": a, "account": owner, "validatorKeyId": key_for(a), "lastDay": cycle,
                    "rewardTo": reward_to, "incident": inc,
                }),
                json!({
                    "holder": owner, "account": owner, "validatorKeyId": ZERO_KEY, "lastDay": 0,
                    "rewardTo": reward_to, "incident": inc,
                }),
            ]
        })
        .collect();
    let mut keys: Vec<(String, Value)> = accounts
        .iter()
        .filter(|(_, _, pw, vw, _)| *pw > 0 || *vw > 0)
        .map(|(a, _, pw, vw, _)| {
            let k = key_for(a);
            (k.clone(), json!({ "keyId": k, "bucket": a, "proposerWeight": s(*pw), "voterWeight": s(*vw) }))
        })
        .collect();
    keys.sort_by(|x, y| x.0.cmp(&y.0));
    json!({
        "op": "system",
        "body": {
            "type": "REWARD_AND_FEE_SETTLE",
            "cycle": cycle,
            "issuance": s(issuance),
            "proposerShareBps": bps,
            "proposerTotal": s(totals.0),
            "voterTotal": s(totals.1),
            "buckets": buckets,
            "keys": keys.into_iter().map(|k| k.1).collect::<Vec<_>>(),
        },
    })
}

/// A REWARD_AND_FEE_SETTLE op that makes the settle due and runs its first
/// chunk of `chunk` buckets.
pub fn chunked(mut op: Value, chunk: u64) -> Value {
    op["body"]["chunk"] = json!(chunk);
    op
}

/// SETTLE_CHUNK: the next `buckets` buckets of the settle under way.
pub fn chunk_op(buckets: u64) -> Value {
    json!({ "op": "system", "body": { "type": "SETTLE_CHUNK", "buckets": buckets } })
}

/// Whether an op runs the settle in chunks, so its case names
/// SettleUnderWay.
fn in_chunks(op: &Value) -> bool {
    op["body"]["type"] == "SETTLE_CHUNK" || op["body"].get("chunk").is_some()
}

/// A case: `post` is what the ops leave of `pre`, and every state on the
/// way conserves. The DailyRecords already in `pre` are left out, so a
/// case's records are its own days'.
pub fn case(id: &str, kind: &str, note: &str, pre: &Ledger, ops: Vec<Value>) -> Value {
    let mut pre = pre.clone();
    pre.daily.clear();
    pre.reset_next_cycle();
    assert!(pre.settling.is_none(), "{id}: a settle under way in pre");
    pre.names_settling |= ops.iter().any(in_chunks);
    assert!(pre.conserved(), "{id}: pre");
    let mut l = pre.clone();
    for (i, op) in ops.iter().enumerate() {
        l.apply(op).unwrap_or_else(|e| panic!("{id}: op {i}: {e}"));
        assert!(l.conserved(), "{id}: after op {i}");
    }
    json!({ "id": id, "kind": kind, "note": note, "pre": pre.to_json(), "ops": ops, "post": l.to_json() })
}

/// A case whose one op the rules refuse: `post` is `pre`, and `expect`
/// names the refusal. `pre` keeps its DailyRecords, which a refusal may
/// read.
pub fn refused(id: &str, kind: &str, note: &str, pre: &Ledger, op: Value) -> Value {
    let mut pre = pre.clone();
    pre.reset_next_cycle();
    let mut l = pre.clone();
    let why = l.apply(&op).expect_err(id);
    assert_eq!(l, pre, "{id}: a refused op changed nothing");
    json!({
        "id": id, "kind": kind, "note": note, "pre": pre.to_json(), "ops": [op], "post": pre.to_json(),
        "expect": { "refused": why },
    })
}

/// A case whose one op among several the rules refuse: the refused op
/// changes nothing and the others run, so `post` is what they leave.
/// `expect` names the refusal. `pre` keeps its DailyRecords.
pub fn refused_among(id: &str, kind: &str, note: &str, pre: &Ledger, ops: Vec<Value>) -> Value {
    let mut pre = pre.clone();
    pre.reset_next_cycle();
    assert!(pre.settling.is_none(), "{id}: a settle under way in pre");
    pre.names_settling |= ops.iter().any(in_chunks);
    let mut l = pre.clone();
    let mut why = Vec::new();
    for op in &ops {
        let before = l.clone();
        if let Err(e) = l.apply(op) {
            assert_eq!(l, before, "{id}: a refused op changed nothing");
            why.push(e);
        }
        assert!(l.conserved(), "{id}");
    }
    assert_eq!(why.len(), 1, "{id}: one op refused");
    json!({
        "id": id, "kind": kind, "note": note, "pre": pre.to_json(), "ops": ops, "post": l.to_json(),
        "expect": { "refused": why[0] },
    })
}

/// Writes a vector file when `CHAIN_ECON_WRITE_VECTORS` is set, and checks
/// the pinned file equals what this crate makes.
pub fn pin(name: &str, v: &Value) {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let mut text = serde_json::to_string_pretty(v).unwrap();
    text.push('\n');
    if std::env::var_os("CHAIN_ECON_WRITE_VECTORS").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let pinned = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(pinned.replace("\r\n", "\n"), text, "vectors/{name} differs from this crate's output");
}

pub fn file(cases: Vec<Value>) -> Value {
    let mut ids = std::collections::BTreeSet::new();
    for c in &cases {
        assert!(ids.insert(c["id"].as_str().unwrap().to_string()), "id twice: {}", c["id"]);
    }
    json!({ "format": FORMAT, "ruleVersion": 1, "cases": cases })
}

/// The JSON text with every integer of more than 15 digits outside a
/// string turned into a string, so none passes through an f64. A number
/// with a fraction or an exponent stays as it is: `int` refuses one.
pub fn exact(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 1024);
    let (mut in_str, mut escaped) = (false, false);
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_str = false,
                _ => {}
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
            continue;
        }
        // A negative number keeps its sign with its digits: move 4's
        // foldWalk gives a difference past 2^64 (`ZPaidMore`, the network
        // draft I), which must parse as a string too.
        let negative = c == '-' && chars.get(i + 1).is_some_and(|d| d.is_ascii_digit());
        if c.is_ascii_digit() || negative {
            let start = i;
            i += usize::from(negative);
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let digits: String = chars[start..i].iter().collect();
            if i < chars.len() && matches!(chars[i], '.' | 'e' | 'E') {
                // A number with a fraction or an exponent, such as section
                // 3's deletionSize hours: no count or
                // amount, so it stays as written.
                out.push_str(&digits);
                while i < chars.len() && matches!(chars[i], '0'..='9' | '.' | 'e' | 'E' | '+' | '-') {
                    out.push(chars[i]);
                    i += 1;
                }
                continue;
            }
            if digits.len() > 15 {
                out.push('"');
                out.push_str(&digits);
                out.push('"');
            } else {
                out.push_str(&digits);
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// An integer the file gives as a number or, past 15 digits, as a string.
pub fn int(v: &Value) -> u128 {
    match v {
        Value::Number(n) => u128::from(n.as_u64().unwrap_or_else(|| panic!("not a whole number: {n}"))),
        Value::String(s) => s.parse().unwrap_or_else(|_| panic!("not a decimal: {s}")),
        other => panic!("not an integer: {other}"),
    }
}
