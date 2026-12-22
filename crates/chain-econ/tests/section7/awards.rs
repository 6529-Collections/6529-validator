//! Section 1's award delivery logs (1.13) on the section 7 model: what an
//! award log adds to a section 7 log's replay. Its accounts by the names
//! its AwardDelivery tables use, the default routes and wallets its first
//! state holds, the stand-ins for what chain-exec runs (holds, merges,
//! bindings, IDENTITY_CREATE), and each AWARD_DELIVERY_SET and
//! AWARD_CLAIM: step 9's claim checks and fee coverage, the charge and
//! refund at the floors, the handler's record and listing. An account's
//! delivery is its AwardDelivery mode (`State::mode`) and its claimable,
//! `Balance[CLAIMABLE, account]` (holder kind 27), as chain-econ's
//! `delivery` reads them.

use std::collections::{BTreeMap, BTreeSet};

use chain_econ::delivery::{self, Delivery, Recipient};
use chain_econ::fees::{FeeRules, Payer, RefundTo, TxTerms};
use chain_tx::codes;
use chain_tx::envelope::SignedTx;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use serde_json::Value;

use super::model::{Principal, State, ACTIVE, AUTO, CLAIMABLE, ZERO};
use super::replay::{b32, int};
use super::B32;

/// Principal.status (5.7): HELD, MERGING, MERGED.
const HELD: u8 = 2;
const MERGING: u8 = 3;
const MERGED: u8 = 4;

fn hx(s: &str, at: usize, n: usize) -> u128 {
    u128::from_str_radix(&s[at..at + n], 16).unwrap()
}

fn word(s: &str, at: usize) -> B32 {
    b32(&Value::String(s[at..at + 64].into()))
}

fn bytes(v: &Value) -> Vec<u8> {
    let h = v.as_str().unwrap().trim_start_matches("0x");
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

/// An account's delivery in the model: its mode, AUTO with no record, and
/// its claimable.
pub fn delivery_of(st: &State, a: &B32) -> Delivery {
    Delivery { mode: st.mode.get(a).copied().unwrap_or(AUTO), claimable: st.bal(CLAIMABLE, a) }
}

/// An account's delivery written: a mode other than AUTO is a record, and
/// the claimable is its balance.
pub fn set_delivery(st: &mut State, a: B32, d: Delivery) {
    if d.mode == AUTO {
        st.mode.remove(&a);
    } else {
        st.mode.insert(a, d.mode);
    }
    st.set(CLAIMABLE, a, d.claimable);
}

/// An account's delivery as the award logs show it, `(mode, claimable)`,
/// or none for AUTO with nothing claimable, which has neither record.
pub fn view(d: &Delivery) -> Option<(u8, u128)> {
    (*d != Delivery::default()).then_some((d.mode, d.claimable))
}

pub fn delivery_view(j: &Value) -> Option<(u8, u128)> {
    match j {
        Value::Null => None,
        r => Some((int(&r["mode"]) as u8, int(&r["claimable"]))),
    }
}

/// A route's recipients: (kind, id, bps), kind 1 ACCOUNT, 2 ADDRESS.
type Recipients = Vec<(u8, B32, u16)>;

/// A PayoutRoute record (1.11): `current`, `next` and `nextFromDay`.
struct Route {
    current: Recipients,
    next: Recipients,
    next_from_day: u32,
}

impl Route {
    /// The value's hex, `0907 0001 || CE(current, next, nextFromDay)`.
    fn decode(v: &str) -> Route {
        let list = |at: &mut usize| -> Recipients {
            let n = hx(v, *at, 8) as usize;
            *at += 8;
            (0..n)
                .map(|_| {
                    let r = (hx(v, *at, 2) as u8, word(v, *at + 2), hx(v, *at + 66, 4) as u16);
                    *at += 70;
                    r
                })
                .collect()
        };
        let mut at = 8;
        let current = list(&mut at);
        let next = list(&mut at);
        let next_from_day = hx(v, at, 8) as u32;
        assert_eq!(at + 8, v.len(), "a route's value");
        Route { current, next, next_from_day }
    }

    /// The recipients in force for `cycle`, a due `next` read without
    /// being moved, as AWARD_CLAIM reads it (1.13).
    fn at(&self, cycle: u32) -> &Recipients {
        if self.next_from_day != 0 && self.next_from_day <= cycle {
            &self.next
        } else {
            &self.current
        }
    }
}

/// What an award delivery log adds to a section 7 log's replay.
pub struct Award {
    names: BTreeMap<String, B32>,
    routes: BTreeMap<B32, Route>,
    wallets: BTreeMap<B32, u64>,
    fees: FeeRules,
    floors: Vec<(u8, u128)>,
    rules: Rules,
    /// Each address's `Balance[ADDRESS a]`, by its word: the log's first
    /// state, less what an address account's AWARD_DELIVERY_SET pays, with
    /// what claims credit to addresses; a binding moves it to the
    /// principal (6.3, 1.13).
    addresses: BTreeMap<B32, u128>,
    /// What the replay saw: claims past step 9, mode switches, claimables
    /// moved.
    pub claims: usize,
    pub sets: usize,
    pub moves: usize,
    pub txs: usize,
}

fn put_name(names: &mut BTreeMap<String, B32>, n: &str, id: B32) {
    assert_eq!(*names.entry(n.to_string()).or_insert(id), id, "{n}: two accounts");
}

impl Award {
    /// The names: the log's `accounts`; each transaction's principal, or
    /// for principal zero its wallet's name in capitals; the identity an
    /// IDENTITY_CREATE makes; an address account's wallet; and the one
    /// AwardDelivery record of the first state no other names.
    pub fn new(x: &Value, log: &[Value]) -> Award {
        let (mut routes, mut wallets, mut held_ids) = (BTreeMap::new(), BTreeMap::new(), BTreeSet::new());
        let mut addresses = BTreeMap::new();
        for r in log[0]["initialRecords"].as_array().unwrap() {
            let k = r["stateKey"].as_str().unwrap().trim_start_matches("0x");
            let v = r["valueBytes"].as_str().unwrap().trim_start_matches("0x");
            match &k[..4] {
                // Balance[(ADDRESS, holder, asset)]: holder kind 2.
                "0901" if &k[4..6] == "02" => {
                    addresses.insert(word(k, 6), hx(v, 8, 32));
                }
                "0907" => {
                    assert_eq!(word(k, 68), ZERO, "no key route in the award logs");
                    routes.insert(word(k, 4), Route::decode(v));
                }
                "0103" => *wallets.entry(word(k, 4)).or_insert(0) += 1,
                "0919" => {
                    held_ids.insert(word(k, 4));
                }
                _ => {}
            }
        }
        let mut names = BTreeMap::new();
        for (n, id) in x.get("accounts").and_then(Value::as_object).into_iter().flatten() {
            put_name(&mut names, n, b32(id));
        }
        for step in &log[1..] {
            let txs = &step["txs"];
            for t in txs["transactions"].as_array().unwrap() {
                let tx = SignedTx::decode(&bytes(&t["signedTx"])).unwrap();
                match t["principal"].as_str().unwrap() {
                    "zero" => put_name(&mut names, &t["signers"][0].as_str().unwrap().to_uppercase(), tx.header.key_id),
                    p => put_name(&mut names, p, tx.header.principal),
                }
            }
            for (k, v) in txs.get("standIn").and_then(Value::as_object).into_iter().flatten() {
                if let Some(z) = k.strip_prefix("identityCreateBy") {
                    put_name(&mut names, &format!("P{z}"), b32(&v["principal"]));
                }
            }
        }
        let all: BTreeSet<String> =
            log[1..].iter().flat_map(|s| s["awardDelivery"].as_object().unwrap().keys().cloned()).collect();
        for n in &all {
            let Some(w) = x["wallets"].get(n.to_lowercase()) else { continue };
            let mut id = ZERO;
            id[12..].copy_from_slice(&bytes(w));
            if !names.contains_key(n) && held_ids.contains(&id) {
                put_name(&mut names, n, id);
            }
        }
        let named: BTreeSet<B32> = names.values().copied().collect();
        let left: Vec<&String> = all.iter().filter(|n| !names.contains_key(*n)).collect();
        let ids: Vec<B32> = held_ids.iter().filter(|i| !named.contains(*i)).copied().collect();
        match (left.as_slice(), ids.as_slice()) {
            ([], _) => {}
            ([n], [id]) => put_name(&mut names, n, *id),
            _ => panic!("names with no account: {left:?}"),
        }
        let fees = FeeRules::v1();
        let floors = fees.first_base_fees();
        // The award logs' transactions are the later rule versions'
        // (CHAIN-SPEC's [L] text): award delivery is not rule version 1's.
        let rules = Rules::with_later_ops(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
        Award { names, routes, wallets, fees, floors, rules, addresses, claims: 0, sets: 0, moves: 0, txs: 0 }
    }

    /// The bucket an award log's balance label names when its account is
    /// one of the log's names: "<account> own", or "<account> <key>" for
    /// the one key the account's authorization names in the log (switchLog's
    /// W1 K1).
    pub fn bucket(&self, stem: &str, keys_of: &BTreeMap<B32, BTreeSet<B32>>) -> Option<(B32, B32)> {
        let (a, k) = stem.split_once(' ')?;
        let a = *self.names.get(a)?;
        if k == "own" {
            return Some((a, ZERO));
        }
        let keys = &keys_of[&a];
        assert_eq!(keys.len(), 1, "{stem}: one key");
        Some((a, *keys.iter().next().unwrap()))
    }

    /// A claimable moved (1.13): the source's record goes, the receiver in
    /// AUTO is listed, and the source's payouts reach the receiver from
    /// now on (an address's binding, a principal's merge). Returns what
    /// moved and the move's work.
    fn moved(&mut self, st: &mut State, from: B32, to: B32) -> (u128, u64) {
        let mv = delivery::move_claimable(delivery_of(st, &from), delivery_of(st, &to)).unwrap();
        set_delivery(st, from, Delivery::default());
        set_delivery(st, to, mv.to);
        if mv.lists {
            st.list_account(to);
        }
        if from[..12] == [0; 12] {
            // An address's balance moves to the principal with it.
            self.addresses.remove(&from);
            st.binding.insert(from, to);
        } else {
            st.principal.entry(from).or_insert(Principal { status: ACTIVE, merged_into: ZERO }).merged_into = to;
        }
        self.moves += 1;
        (mv.moved, mv.work)
    }

    fn status(st: &mut State, a: B32, status: u8) {
        st.principal.entry(a).or_insert(Principal { status: ACTIVE, merged_into: ZERO }).status = status;
    }

    /// A block's stand-ins for what chain-exec runs (5.7): holds, merges,
    /// bindings and IDENTITY_CREATE, before its transactions.
    pub fn stand_in(&mut self, st: &mut State, txs: &Value, at: &str) {
        let Some(si) = txs.get("standIn").and_then(Value::as_object) else { return };
        let names = self.names.clone();
        let id = |n: &str| *names.get(n).unwrap_or_else(|| panic!("{at}: {n}"));
        let pair = |t: &str, sep: &str| {
            let (a, b) = t.split_once(sep).unwrap_or_else(|| panic!("{at}: {t}"));
            (id(a), id(b))
        };
        for (k, v) in si {
            let text = v.as_str().unwrap_or_default();
            match k.as_str() {
                "held" => Self::status(st, id(text), HELD),
                "active" => Self::status(st, id(text), ACTIVE),
                // q is MERGING: its payouts reach p from now. The merge's
                // start: 5,000, and a binding with its read for each wallet
                // it moves.
                "mergeStep1" => {
                    let (q, p) = pair(text, " into ");
                    Self::status(st, q, MERGING);
                    st.principal.get_mut(&q).unwrap().merged_into = p;
                    let want = 5_000 + delivery::work::BINDING * self.wallets[&q];
                    assert_eq!(int(&si["ru"]) as u64, want, "{at}: the merge's start");
                }
                // MERGE_WORK's step 2: q's claimable joins p's.
                "merged" | "merge" => {
                    let (q, p) = pair(text.trim_end_matches(", to its end"), " into ");
                    let (moved, _) = self.moved(st, q, p);
                    Self::status(st, q, MERGED);
                    if let Some(notes) = si.get("mergeNotes") {
                        let two = notes.as_array().unwrap().iter().find(|n| int(&n["stage"]) == 2).unwrap();
                        assert_eq!(int(&two["claimableMoved"]), moved, "{at}: MERGE_WORK step 2");
                    }
                }
                // A binding: the address's claimable joins its principal's.
                "bound" => {
                    let (a, p) = pair(text, "'s address to ");
                    self.moved(st, a, p);
                }
                k if k.starts_with("bound") => {
                    let (a, p) = pair(k.trim_start_matches("bound"), "To");
                    let (_, work) = self.moved(st, a, p);
                    let want = work + chain_econ::daily::work::INCIDENT_MOVE;
                    assert_eq!(int(&v["ru"]) as u64, want, "{at}: the binding's reads and move");
                }
                // IDENTITY_CREATE by an address account's wallet: its
                // claimable moves to the new identity, at 27,300, its read
                // and move, and the wallet's incident move (5.7).
                k if k.starts_with("identityCreateBy") => {
                    let z = id(k.trim_start_matches("identityCreateBy"));
                    let p = b32(&v["principal"]);
                    st.principal.entry(p).or_insert(Principal { status: ACTIVE, merged_into: ZERO });
                    let (_, work) = self.moved(st, z, p);
                    let want = 27_300 + work + chain_econ::daily::work::INCIDENT_MOVE;
                    assert_eq!(int(&v["opWork"]) as u64, want, "{at}: IDENTITY_CREATE");
                }
                // 5.7's split: the claimable stays with the principal. A
                // policy's pending change (1.9) is chain-exec's.
                "unbound" | "ru" | "mergeNotes" | "policySet" => {}
                other => panic!("{at}: a stand-in {other}"),
            }
        }
    }

    /// Step 9's credit count for an AWARD_CLAIM by principal `p` of `x`
    /// on `cycle` (1.13): its default route in force, each ACCOUNT
    /// recipient expanded by its own, read only when the count reaches it,
    /// the count stopping once it passes `stop`, the claim's `maxCredits`.
    /// Assumption: every ACCOUNT recipient of the logs is ACTIVE; the one
    /// there is, F1, signs in the log.
    fn credits(&self, p: &B32, x: u128, cycle: u32, fee: u128, max: u16, stop: u16) -> u32 {
        let route = self.routes.get(p).map(|r| r.at(cycle).clone()).unwrap_or_default();
        let recipients: Vec<Recipient> = route
            .iter()
            .map(|(kind, _, bps)| match kind {
                1 => Recipient::Account { bps: *bps },
                _ => Recipient::Address { bps: *bps },
            })
            .collect();
        let read = |i: usize| {
            let q = self.routes.get(&route[i].1).map(|r| r.at(cycle).iter().map(|e| e.2).collect());
            Ok::<_, chain_econ::Error>(q.unwrap_or_default())
        };
        delivery::claim_credits(x, &recipients, fee, max, stop, read).unwrap()
    }

    /// One transaction of an award log (1.13, 6.3): step 9's claim checks
    /// and fee coverage, the charge and refund at the floors, and the
    /// handler's record, the CLAIMABLE balance and listing. Its base joins
    /// FEE_POOL and its credits' fees; it returns its tip, for the
    /// proposer's key.
    pub fn transaction(
        &mut self,
        st: &mut State,
        t: &Value,
        at: &str,
        cycle: u32,
        fee: u128,
        max_credits: u16,
    ) -> u128 {
        let at = format!("{at}: {}", t["step"].as_str().unwrap());
        self.txs += 1;
        let code_of = |v: &Value| u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let raw = bytes(&t["signedTx"]);
        let a = chain_tx::envelope::admit(&raw, &self.rules).unwrap_or_else(|e| panic!("{at}: {e}"));
        let h = &a.tx.header;
        let account = if h.principal == ZERO { h.key_id } else { h.principal };
        let want = (code_of(&t["code"]), int(&t["detail"]) as u32);
        // Refused at step 9 before the claim's checks: 5.7's identity
        // checks and the signers, chain-exec's.
        if !matches!(want.0, 0 | codes::INSUFFICIENT_BALANCE | codes::CLAIM_CREDITS_EXCEEDED | codes::FEE_UNCOVERED) {
            assert!(t["result"].as_str().is_some_and(|r| r.starts_with("inadmissible")), "{at}");
            return 0;
        }
        let before = delivery_of(st, &account);
        let refused = |r: chain_tx::codes::Reject| (r.code, r.detail);
        let claim = match &a.op {
            Op::AwardClaim(c) => {
                let x = match c.claimed(before.claimable) {
                    Ok(x) => x,
                    Err(r) => {
                        assert_eq!(refused(r), want, "{at}");
                        return 0;
                    }
                };
                // An address account's claim needs no credit.
                let n = if h.principal == ZERO {
                    0
                } else {
                    self.credits(&h.principal, x, cycle, fee, max_credits, c.max_credits)
                };
                if let Err(r) = c.check_credits(n) {
                    assert_eq!(refused(r), want, "{at}: the route's {n} credits");
                    return 0;
                }
                Some((x, n, c.max_credits))
            }
            Op::AwardDeliverySet(_) => None,
            _ => panic!("{at}: not an award operation"),
        };
        let payer = match (&a.op, h.principal == ZERO) {
            (Op::AwardClaim(_), _) => Payer::ClaimedAmount,
            (_, true) => Payer::AddressAccount,
            _ => Payer::Principal,
        };
        // What the payer holds: a claim's claimed amount, an address
        // account's own balance, and a principal any balance the log's
        // fees fit in.
        let balance = match (claim, payer) {
            (Some(c), _) => c.0,
            (None, Payer::AddressAccount) => self.addresses.get(&account).copied().unwrap_or(0),
            _ => u128::MAX,
        };
        let terms = TxTerms::new(raw.len() as u64, h.max_work, h.max_fee, h.tip_per_ru);
        let f = self.fees.fee(&self.floors, terms, payer, balance, None).unwrap();
        if let Err(r) = f.cover(None) {
            assert_eq!((r.code, r.detail), want, "{at}: fee coverage");
            return 0;
        }
        assert_eq!(want, (0, 0), "{at}");
        assert_eq!((f.worst(), f.reserve()), (int(&t["worst"]), int(&t["reserve"])), "{at}");
        // The vectors name an address account's claimable apart.
        let payer_name = match (payer, h.principal == ZERO) {
            (Payer::ClaimedAmount, false) => "claimable",
            (Payer::ClaimedAmount, true) => "claimableAddress",
            (Payer::AddressAccount, _) => "address",
            _ => "principal",
        };
        assert_eq!(t["payer"].as_str(), Some(payer_name), "{at}");
        let handler = code_of(&t["handlerCode"]);
        let c = f.charge(int(&t["ruUsed"]) as u64, handler).unwrap();
        assert_eq!(
            (c.base, c.tip, c.charge, c.refund),
            (int(&t["base"]), int(&t["tip"]), int(&t["feePaid"]), int(&t["refund"])),
            "{at}: the charge"
        );
        let refund_to = match payer.refund_to(handler == 0) {
            RefundTo::Claimable => "claimable",
            RefundTo::Address => "address",
            RefundTo::Principal => "principal",
            other => panic!("{at}: {other:?}"),
        };
        assert_eq!(t["refundTo"][0].as_str(), Some(refund_to), "{at}: the refund");
        st.fee_pool += c.base;
        if payer == Payer::AddressAccount {
            *self.addresses.get_mut(&account).expect("an address account's balance") -= c.charge;
        }
        let after = match (&a.op, claim) {
            (Op::AwardDeliverySet(o), _) => {
                assert_eq!(handler, 0, "{at}");
                let set = delivery::set_mode(before, o.mode).unwrap();
                // With the policy read of a principal that holds one (5.4).
                let policy = t.get("policyReadBytes").map_or(0, |b| chain_tx::work::policy_read(int(b) as usize));
                assert_eq!(set.op_work + policy, int(&t["opWork"]) as u64, "{at}: opWork");
                if set.lists {
                    st.list_account(account);
                }
                self.sets += 1;
                set.delivery
            }
            (Op::AwardClaim(_), Some((x, n, max))) => {
                // The reservation leaves the claimable before the handler,
                // which takes the rest; a failed handler takes none. The
                // refund returns to the claimable (6.3).
                let reserved = before.take(f.reserve()).unwrap();
                let rest = delivery::claim_rest(x, f.reserve()).unwrap();
                let paid = if handler == 0 {
                    let credits = t["result"].as_array().unwrap();
                    let fees: u128 = credits.iter().filter_map(|c| c.get("fee")).map(int).sum();
                    let sum: u128 = credits.iter().map(|c| int(&c["amount"])).sum();
                    assert_eq!(sum + fees, rest, "{at}: the rest");
                    assert_eq!(credits.is_empty(), rest == 0, "{at}: a rest of 0 makes no credit");
                    // The rest's parts need no more credits than step 9
                    // counted for the claimed amount (1.13); in these logs
                    // each claim with a rest needs as many. Each counted
                    // credit pays the fee, also one whose rest goes to the
                    // claimant, which the vectors show as one credit with
                    // those fees (edgeLog's E3).
                    let want = if rest > 0 { u128::from(n) * fee } else { 0 };
                    assert_eq!(fees, want, "{at}: step 9's count, {n}, at the fee");
                    assert!(n <= u32::from(max), "{at}");
                    st.fee_pool += fees;
                    for c in credits.iter().filter(|c| c["to"] == "address") {
                        let mut w = ZERO;
                        w[12..].copy_from_slice(&bytes(&c["id"]));
                        *self.addresses.entry(w).or_insert(0) += int(&c["amount"]);
                    }
                    rest
                } else {
                    0
                };
                self.claims += 1;
                // The refund: an account in AUTO is listed, so its own
                // bucket's next unit pays it (edgeLog's U2).
                let r = delivery::claim_refund(reserved.take(paid).unwrap(), c.refund).unwrap();
                if r.lists {
                    st.list_account(account);
                }
                r.delivery
            }
            _ => unreachable!(),
        };
        assert_eq!(view(&after), delivery_view(&t["record"]), "{at}: the record");
        set_delivery(st, account, after);
        c.tip
    }

    /// After each block: every account's delivery the log shows, its mode
    /// and its CLAIMABLE balance, and each address account's own balance,
    /// which its AWARD_DELIVERY_SET at principal zero pays from.
    pub fn check(&self, st: &State, step: &Value, at: &str) {
        for (n, rec) in step["awardDelivery"].as_object().unwrap() {
            let mine = view(&delivery_of(st, &self.names[n]));
            assert_eq!(mine, delivery_view(rec), "{at}: {n}'s AwardDelivery");
        }
        for (n, id) in &self.names {
            if let (true, Some(b)) = (id[..12] == [0; 12], step["balances"].get(n)) {
                assert_eq!(self.addresses.get(id).copied().unwrap_or(0), int(b), "{at}: {n}'s address balance");
            }
        }
    }
}
