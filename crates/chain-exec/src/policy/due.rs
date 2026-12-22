//! A policy's waiting change that a contract wallet signed (rule version
//! 19, proposed, P61 "A contract wallet's delegate: rule version 19", "A
//! policy's waiting change"): a WEAKENING or RECOVERY that a keyType-3 or
//! keyType-24 entry signed waits for an item of its own, and comes into
//! force or lapses when the item runs, as a control change does (1.40).
//!
//! - **What is written** (`of_signers`, `write`). POLICY_SET or
//!   RECOVERY_START at opVersion 1 or 2 whose entry 0 or a co-signer is
//!   keyType 3 or 24 (a mode-2 sponsor's entry is no signer of the
//!   change), where the change waits: the pending change with bit 7 of its
//!   `kind` (`PendingPolicy::BY_CONTRACT_WALLET`), `PendingTerms[account]`
//!   over whatever is there, PENDING, and the POLICY_DUE item, due at the
//!   change's `appliesAtMs` with `data` the count of terms. `flags` has
//!   BY_CONTRACT_WALLET, and BY_DELEGATE when a delegate signed; `terms`
//!   one pair for each keyType-24 entry, in the list's order: its wallet
//!   and the `seq` of its WalletDelegate record as admission read it
//!   (`Cx::signed`). A change that keys alone signed, or one that applies
//!   at once, writes none of this. PROPOSAL_EXECUTE at opVersion 3 writes
//!   its own terms from the counted bits' marks.
//! - **It waits whatever the time** (`PendingPolicy::waits`): 1.9's lazy
//!   rule and 1.29's lazy apply take a pending change as the policy in
//!   force only with bit 7 clear, so a POLICY_CANCEL of its kind deletes it
//!   even after `appliesAtMs`, and the fence flips nothing by the clock
//!   (`wallet::fence`).
//! - **The record is live** while its `status` is PENDING and the
//!   account's pending change has bit 7 and the record's `appliesAtMs`.
//!   Otherwise it is dead: no rule takes anything from it, its own item
//!   deletes it, or the account's next flagged change writes over it.
//! - **When it comes due** (`due`, 5.8), once its bucket has ended:
//!   1. `PendingTerms[account]`: with no record, a `status` that is not
//!      PENDING, an `appliesAtMs` that is not the item's `dueTime`, or a
//!      count of terms that is not the item's `data`, nothing.
//!   2. `AccountPolicy[account]`: with no record, no pending change, or
//!      one without bit 7 or with another `appliesAtMs`, the record of
//!      step 1 is dead and is deleted, and nothing else.
//!   3. The change is still valid when each term's `seq` is its wallet's
//!      WalletDelegate `seq` (reason 13, `control::lapse::TERM_ENDED`; an
//!      absent record fails it), and then when nothing stops a contract
//!      wallet's signers (reason 12, `control::lapse::SIGNERS_WAIT`):
//!      `ethInputFrozen` 0 and `approvalsContract` not zero.
//!   4. Still valid: AccountPolicy with bit 7 cleared, and PendingTerms
//!      deleted. From that block 1.9's lazy rule takes the change as the
//!      policy in force with `seq` + 1.
//!   5. Not valid: AccountPolicy with no pending change, as a cancel
//!      leaves it, and PendingTerms LAPSED with the first reason that
//!      failed and `lapsedMs` the block's time. The policy in force and
//!      `seq` stand.
//!
//!   A wallet's record is written through `wallet::put`, which keeps the
//!   fence on its CandidateAt entry. An item run before its due time, a
//!   `data` over 16 and a live record that doesn't decode are invariant
//!   failures, never a lapse.
//! - **Its price** (`work::policy_due_work`): 21,700 + 3,700 x n RU from
//!   the system budget, which the writer prepays
//!   (`work::flagged_change_work`, 32,800 + 3,700 x n); it changes at most
//!   4 records: its QueueItem, AccountPolicy, PendingTerms and a wallet's
//!   CandidateAt entry.

use chain_state::keys;
use chain_state::queue::{self, Item, EXPIRY};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{word_address, B32};
use chain_tx::rules::Rules;
use chain_tx::wallet_delegates as wd;

use crate::control::lapse;
use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::params::Env;
use crate::typed::{self, AccountPolicy, PendingPolicy, PendingTerm, PendingTerms};
use crate::wallet::{self, WalletRecord};
use crate::wallet_delegates::{self as wdx, Signed};

/// POLICY_DUE's queue item (5.8): `objectRef` the account, `data` one
/// byte, the count of terms, `dueTime` the change's `appliesAtMs` (`due`).
pub use chain_state::queue::POLICY_DUE;

/// A flagged change's flags and terms, as its signers give them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Terms {
    pub flags: u8,
    pub terms: Vec<PendingTerm>,
}

/// The flags and terms of a POLICY_SET or RECOVERY_START that `signed`
/// signed (`Cx::signed`) under `rules`: from rule version 19,
/// BY_CONTRACT_WALLET when entry 0 or a co-signer is keyType 3 or 24
/// (`wallet_delegates::CHANGE_ROLES`), and BY_DELEGATE with one term for
/// each keyType-24 one, in list order. `None` for a change that keys
/// alone signed, and under a rule set that runs no delegates, whose
/// `signed` is empty.
pub fn of_signers(rules: &Rules, signed: &[Signed]) -> Option<Terms> {
    if !rules.wallet_delegates() {
        return None;
    }
    let flags = wd::flags_of(signed.iter().map(|s| (s.role, s.key_type)), &wd::CHANGE_ROLES);
    if flags == 0 {
        return None;
    }
    let terms = signed
        .iter()
        .filter(|s| wd::CHANGE_ROLES.contains(&s.role) && s.key_type == wd::KEY_TYPE_DELEGATE)
        .map(|s| PendingTerm { wallet: s.wallet, seq: s.term })
        .collect();
    Some(Terms { flags, terms })
}

/// A waiting change of `kind`, WEAKENING or RECOVERY, of `account`, due at
/// `applies_at_ms`, that `t` gives terms to: its POLICY_DUE item's work
/// and the writer's reads first (`work::flagged_change_work`), then
/// `PendingTerms[account]` written over whatever is there, PENDING, and the
/// item queued. Returns the change's `kind` with bit 7. Terms that aren't
/// well formed, which admission rules out (a wallet signs once in a
/// list), stop the block.
pub fn write(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    account: &B32,
    kind: u8,
    applies_at_ms: u64,
    t: &Terms,
) -> Result<u8, Fail> {
    let n = t.terms.len() as u64;
    cx.meter.add(chain_tx::work::flagged_change_work(cx.params.prices(), n))?;
    let rec = PendingTerms {
        applies_at_ms,
        flags: t.flags,
        terms: t.terms.clone(),
        status: PendingTerms::PENDING,
        reason: 0,
        lapsed_ms: 0,
    };
    if !rec.well_formed() {
        return Err(Fail::Stop(ExecError::Invariant("a waiting change's terms that aren't well formed")));
    }
    typed::put(s, &keys::pending_terms(account), &rec)?;
    let item = Item { kind: POLICY_DUE, due_time: applies_at_ms, object_ref: *account, data: vec![n as u8] };
    queue::add(s, EXPIRY, cx.block.time_ms, item).map_err(ExecError::from)?;
    Ok(kind | PendingPolicy::BY_CONTRACT_WALLET)
}

/// POLICY_DUE's work from the system budget for item `it` at `rules`'
/// prices (`work::policy_due_work`), its `data` the count of terms. A
/// `data` that is no count, which `due` refuses as an invariant failure,
/// is priced at its most.
pub fn cost(it: &Item, prices: &chain_tx::work::Prices) -> u64 {
    let n = match it.data[..] {
        [n] if usize::from(n) <= PendingTerms::MAX_TERMS => u64::from(n),
        _ => PendingTerms::MAX_TERMS as u64,
    };
    chain_tx::work::policy_due_work(prices, n)
}

/// The account's record as POLICY_DUE reads it: an identity's or a
/// shared account's AccountPolicy, or, at an address account at
/// schemaVersion 2, its wallet's own rules.
enum Rec {
    Account(AccountPolicy),
    Wallet([u8; 20], WalletRecord),
}

impl Rec {
    fn read<V: StateView + ?Sized>(view: &V, account: &B32) -> Result<Option<Rec>, ExecError> {
        if crate::policy::holds_wallet_rules(view, account)? {
            let w = word_address(account).ok_or(ExecError::Invariant("a wallet's rules at no address account"))?;
            return Ok(wallet::record(view, &w)?.map(|r| Rec::Wallet(w, r)));
        }
        Ok(crate::policy::record(view, account)?.map(Rec::Account))
    }

    /// The pending change's `kind` and `appliesAtMs`, if one waits.
    fn pending(&self) -> Option<(u8, u64)> {
        match self {
            Rec::Account(r) => r.pending.as_ref().map(|p| (p.kind, p.applies_at_ms)),
            Rec::Wallet(_, r) => r.pending.as_ref().map(|p| (p.kind, p.applies_at_ms)),
        }
    }
}

/// POLICY_DUE (the module's doc, steps 1 to 5) for item `it` in the block
/// `env` gives.
pub fn due(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let now = env.block.time_ms;
    // The queue hands over no item before its bucket ends (5.8).
    if it.due_time > now {
        return Err(ExecError::Invariant("a POLICY_DUE item run before its due time"));
    }
    let n = match it.data[..] {
        [n] if usize::from(n) <= PendingTerms::MAX_TERMS => usize::from(n),
        _ => return Err(ExecError::Invariant("a POLICY_DUE item whose data is no count of terms")),
    };
    let account = it.object_ref;
    // 1. Its record, PENDING, of this due time and count. An absent one
    // reads as all zero, whose status is no status.
    let terms_key = keys::pending_terms(&account);
    let mut terms = typed::get::<PendingTerms, _>(&*s, &terms_key)?;
    if terms.status != PendingTerms::PENDING || terms.applies_at_ms != it.due_time || terms.terms.len() != n {
        return Ok(());
    }
    // 2. The account's flagged change of the record's due time, else the
    // record is dead.
    let rec = Rec::read(&*s, &account)?;
    let pending = rec.as_ref().and_then(Rec::pending);
    let live = pending.is_some_and(|(kind, at)| PendingPolicy::flagged(kind) && at == terms.applies_at_ms);
    let Some(rec) = rec.filter(|_| live) else {
        return Ok(records::remove(s, &terms_key)?);
    };
    // 3. Reason 13, then reason 12.
    let rules = &env.params.rules;
    let mut reason = 0;
    for t in &terms.terms {
        if !wdx::term_holds(&*s, &t.wallet, t.seq)? {
            reason = lapse::TERM_ENDED;
            break;
        }
    }
    if reason == 0 && wdx::signers_wait(rules) {
        reason = lapse::SIGNERS_WAIT;
    }
    let fences = rules.validator_seat();
    if reason == 0 {
        // 4. Bit 7 cleared; the record goes.
        match rec {
            Rec::Account(mut r) => {
                if let Some(p) = r.pending.as_mut() {
                    p.kind = PendingPolicy::base(p.kind);
                }
                crate::policy::put(s, &account, &r)?;
            }
            Rec::Wallet(w, mut r) => {
                if let Some(p) = r.pending.as_mut() {
                    p.kind = PendingPolicy::base(p.kind);
                }
                wallet::put(s, &w, &r, fences)?;
            }
        }
        return Ok(records::remove(s, &terms_key)?);
    }
    // 5. No pending change, as a cancel leaves it; the record LAPSED.
    match rec {
        Rec::Account(r) => crate::policy::put(s, &account, &AccountPolicy { pending: None, ..r })?,
        Rec::Wallet(w, mut r) => {
            let held = r.hold(now);
            r.locks.tidy(now, held);
            r.pending = None;
            r.locks.hold_ended(now);
            r.locks.tidy(now, false);
            wallet::put(s, &w, &r, fences)?;
        }
    }
    terms.status = PendingTerms::LAPSED;
    terms.reason = reason;
    terms.lapsed_ms = now;
    typed::put(s, &terms_key, &terms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_delegates::write_record;
    use crate::{Block, EntryOrdinal, Params};
    use chain_state::State;
    use chain_tx::hash::address_word;
    use chain_tx::ids::NETWORK_ID_CHAIN_1;
    use chain_tx::shared::{Policy, PolicyMember, PolicyNode, MEMBER_WALLET};

    const P: B32 = [0x71; 32];
    const W: [u8; 20] = [0x4e; 20];
    const D: [u8; 20] = [0x21; 20];
    /// The vectors' times: the change written, its appliesAtMs, its item
    /// run.
    const WRITTEN: u64 = 1_797_390_000_000;
    const T: u64 = 1_797_562_800_000;
    const NOW: u64 = 1_797_638_400_000;
    const FLAGGED: u8 = PendingPolicy::WEAKENING | PendingPolicy::BY_CONTRACT_WALLET;

    /// A rule set whose gate is open and whose Ethereum input runs, so
    /// something signs for a contract wallet.
    fn rules() -> Rules {
        let mut r = Rules::v1(NETWORK_ID_CHAIN_1);
        r.approvals_contract = [0x5a; 20];
        r
    }

    /// Wallet [k; 20] alone for MONEY and POLICY.
    fn policy(k: u8) -> Policy {
        let m = |i: u8| PolicyNode::new(1, vec![], vec![i]);
        let members = vec![PolicyMember { kind: 1, id: address_word(&[k; 20]) }];
        Policy::from_rules(members, vec![(1, vec![m(0)]), (2, vec![m(0)])])
    }

    /// W's term 1, as D's first appointment starts it.
    fn one() -> Vec<PendingTerm> {
        vec![PendingTerm { wallet: W, seq: 1 }]
    }

    /// A waiting change's record with `terms`, due at T.
    fn waiting(terms: Vec<PendingTerm>) -> PendingTerms {
        let flags = match terms.is_empty() {
            true => wd::BY_CONTRACT_WALLET,
            false => wd::BY_CONTRACT_WALLET | wd::BY_DELEGATE,
        };
        PendingTerms { applies_at_ms: T, flags, terms, status: PendingTerms::PENDING, reason: 0, lapsed_ms: 0 }
    }

    /// `waiting(one())` lapsed with `reason` at NOW.
    fn lapsed(reason: u8) -> PendingTerms {
        PendingTerms { status: PendingTerms::LAPSED, reason, lapsed_ms: NOW, ..waiting(one()) }
    }

    /// P's record: policy 1 in force at seq 4, policy 2 waiting as `kind`
    /// until T. W's delegate D in its first term, and `pt` as P's
    /// PendingTerms.
    fn world(kind: u8, pt: Option<PendingTerms>) -> State {
        let mut s = State::new();
        let change = PendingPolicy { kind, policy: policy(2), applies_at_ms: T };
        crate::policy::put(&mut s, &P, &AccountPolicy { policy: policy(1), pending: Some(change), seq: 4 }).unwrap();
        write_record(&mut s, &W, D, WRITTEN).unwrap();
        if let Some(pt) = pt {
            typed::put(&mut s, &keys::pending_terms(&P), &pt).unwrap();
        }
        s
    }

    fn item(n: u8) -> Item {
        Item { kind: POLICY_DUE, due_time: T, object_ref: P, data: vec![n] }
    }

    /// POLICY_DUE for `it` in a block at `now` under `r`.
    fn run(s: &mut State, it: &Item, now: u64, r: Rules) -> Result<(), ExecError> {
        let params = Params::new(r);
        let tdh = crate::tdh::HeldLists::new();
        let ord = EntryOrdinal::new();
        let env = Env { block: Block { height: 9, time_ms: now }, params: &params, tdh: &tdh, entry_ordinal: &ord };
        due(s, it, &env)
    }

    /// PendingTerms is 27 + 28 x n bytes of value with n terms (P61 "A
    /// policy's waiting change", "Its state", the draft rules lines
    /// 34758-34761) and reads back as written; the
    /// writer's state is 441 + 28 x n. A record that isn't well formed
    /// stops a typed read.
    #[test]
    fn pending_terms_bytes_and_round_trip() {
        let k = keys::pending_terms(&P);
        for n in [0u8, 1, 2, 16] {
            let terms = (0..n).map(|i| PendingTerm { wallet: [0x40 + i; 20], seq: 1 + u64::from(i) }).collect();
            let rec = waiting(terms);
            assert!(rec.well_formed(), "{n}");
            let mut s = State::new();
            typed::put(&mut s, &k, &rec).unwrap();
            let bytes = s.get(&k).unwrap().unwrap();
            assert_eq!(bytes.len(), 27 + 28 * usize::from(n), "{n}");
            assert_eq!(typed::get::<PendingTerms, _>(&s, &k).unwrap(), rec, "{n}");
            assert_eq!(chain_tx::work::flagged_change_state(u64::from(n)), 441 + 28 * u64::from(n), "{n}");
        }
        let mut s = State::new();
        typed::put(&mut s, &k, &lapsed(lapse::TERM_ENDED)).unwrap();
        assert_eq!(typed::get::<PendingTerms, _>(&s, &k).unwrap(), lapsed(lapse::TERM_ENDED));
        typed::put(&mut s, &k, &PendingTerms { flags: wd::BY_CONTRACT_WALLET, ..waiting(one()) }).unwrap();
        let got = typed::get::<PendingTerms, _>(&s, &k);
        assert!(matches!(got, Err(ExecError::Invariant(_))), "a term, no BY_DELEGATE");
    }

    /// A change with bit 7 waits whatever the time, for 1.9's lazy rule
    /// over an account's record and for 1.29's over a wallet's own rules,
    /// and its fence flips nothing by the clock. Without the bit it is due
    /// at its appliesAtMs.
    #[test]
    fn a_flagged_change_waits_for_both_readers_whatever_the_time() {
        assert_eq!(FLAGGED, 0x81);
        let rec = |kind| AccountPolicy {
            policy: policy(1),
            pending: Some(PendingPolicy { kind, policy: policy(2), applies_at_ms: T }),
            seq: 4,
        };
        for t in [T - 1, T, NOW, u64::MAX] {
            assert_eq!(crate::policy::settled(rec(FLAGGED), t).unwrap(), rec(FLAGGED), "{t}");
            assert!(rec(FLAGGED).pending.unwrap().waits_at(t), "{t}");
        }
        let due = crate::policy::settled(rec(PendingPolicy::WEAKENING), T).unwrap();
        assert_eq!((due.policy, due.pending, due.seq), (policy(2), None, 5));
        // W's own rules, with W's key a member that the change drops.
        let plain = wallet::fence_record(&W, Some(MEMBER_WALLET), Some((None, T)));
        let mut w = plain.clone();
        if let Some(p) = w.pending.as_mut() {
            p.kind = FLAGGED;
        }
        for t in [T, NOW, u64::MAX] {
            assert_eq!(w.pending_kind(t), Some(PendingPolicy::WEAKENING), "{t}");
            assert_eq!(wallet::settled(w.clone(), t).unwrap(), w, "{t}");
        }
        assert_eq!(wallet::fence(&w, &W), wallet::Fence { fenced: false, flip_ms: 0 });
        assert_eq!(plain.pending_kind(T), None);
        assert_eq!(wallet::fence(&plain, &W), wallet::Fence { fenced: false, flip_ms: T });
    }

    /// The item at an identity's record: W's term the same, the change
    /// comes into force by the clock with bit 7 cleared, and its record
    /// goes. W's delegate named again, it lapses with reason 13. Nothing
    /// signing for a contract wallet, reason 12, after 13. A lapse leaves
    /// the policy in force and its seq, and no change waiting.
    #[test]
    fn the_item_clears_the_bit_or_lapses_the_change() {
        let k = keys::pending_terms(&P);
        let mut s = world(FLAGGED, Some(waiting(one())));
        run(&mut s, &item(1), NOW, rules()).unwrap();
        let rec = crate::policy::record(&s, &P).unwrap().unwrap();
        assert_eq!(rec.pending.as_ref().map(|p| p.kind), Some(PendingPolicy::WEAKENING));
        assert!(!records::exists(&s, &k).unwrap());
        let settled = crate::policy::settled(rec, NOW).unwrap();
        assert_eq!((settled.policy, settled.seq), (policy(2), 5));
        let frozen = Rules { eth_input_frozen: 1, ..rules() };
        let closed = Rules { approvals_contract: [0; 20], ..rules() };
        let cases = [
            (true, rules(), lapse::TERM_ENDED),
            (true, frozen.clone(), lapse::TERM_ENDED),
            (false, frozen, lapse::SIGNERS_WAIT),
            (false, closed, lapse::SIGNERS_WAIT),
        ];
        for (named_again, r, reason) in cases {
            let mut s = world(FLAGGED, Some(waiting(one())));
            if named_again {
                write_record(&mut s, &W, D, T).unwrap();
            }
            run(&mut s, &item(1), NOW, r).unwrap();
            let rec = crate::policy::record(&s, &P).unwrap().unwrap();
            assert_eq!((rec.policy, rec.pending, rec.seq), (policy(1), None, 4), "{reason}");
            assert_eq!(typed::get::<PendingTerms, _>(&s, &k).unwrap(), lapsed(reason), "{reason}");
        }
        // By approval alone, no term: only reason 12 can lapse it.
        let mut s = world(FLAGGED, Some(waiting(vec![])));
        run(&mut s, &item(0), NOW, Rules { eth_input_frozen: 1, ..rules() }).unwrap();
        assert_eq!(typed::get::<PendingTerms, _>(&s, &k).unwrap().reason, lapse::SIGNERS_WAIT);
    }

    /// A replacement, removal or return to the original delegate cannot
    /// revive an old term. The account keeps its policy when the item runs.
    #[test]
    fn a_changed_delegate_lapses_the_waiting_change() {
        for delegates in [vec![[8; 20]], vec![[0; 20]], vec![[8; 20], D]] {
            let mut state = world(FLAGGED, Some(waiting(one())));
            for delegate in delegates {
                write_record(&mut state, &W, delegate, T).unwrap();
            }
            run(&mut state, &item(1), NOW, rules()).unwrap();
            let account = crate::policy::record(&state, &P).unwrap().unwrap();
            assert_eq!((account.policy, account.pending, account.seq), (policy(1), None, 4));
            let stored = typed::get::<PendingTerms, _>(&state, &keys::pending_terms(&P)).unwrap();
            assert_eq!(stored, lapsed(lapse::TERM_ENDED));
        }
    }

    /// The item does nothing where its record is absent, lapsed, or of
    /// another due time or count. It deletes a record whose change is gone,
    /// has no bit 7 or another due time, and nothing else. Run before its
    /// due time, with a `data` that is no count, or over a live record that
    /// isn't well formed, it stops the block.
    #[test]
    fn the_item_does_nothing_deletes_a_dead_record_or_stops() {
        let k = keys::pending_terms(&P);
        let later = PendingTerms { applies_at_ms: T + 1, ..waiting(one()) };
        let nothing = [
            (None, item(1)),
            (Some(lapsed(lapse::SIGNERS_WAIT)), item(1)),
            (Some(later), item(1)),
            (Some(waiting(one())), item(2)),
        ];
        for (i, (pt, it)) in nothing.into_iter().enumerate() {
            let mut s = world(FLAGGED, pt);
            let before = s.roots();
            run(&mut s, &it, NOW, rules()).unwrap();
            assert_eq!(s.roots(), before, "case {i}");
        }
        let other = PendingPolicy { kind: FLAGGED, policy: policy(2), applies_at_ms: T + 1 };
        let dead = [Some(PendingPolicy { kind: PendingPolicy::WEAKENING, ..other.clone() }), Some(other), None];
        for (i, change) in dead.into_iter().enumerate() {
            let mut s = world(FLAGGED, Some(waiting(one())));
            let rec = AccountPolicy { policy: policy(1), pending: change, seq: 4 };
            crate::policy::put(&mut s, &P, &rec).unwrap();
            run(&mut s, &item(1), NOW, rules()).unwrap();
            assert!(!records::exists(&s, &k).unwrap(), "case {i}");
            assert_eq!(crate::policy::record(&s, &P).unwrap(), Some(rec), "case {i}");
        }
        let mut s = world(FLAGGED, Some(waiting(one())));
        records::remove(&mut s, &keys::account_policy(&P)).unwrap();
        run(&mut s, &item(1), NOW, rules()).unwrap();
        assert!(!records::exists(&s, &k).unwrap(), "no record of P's");
        let mut s = world(FLAGGED, Some(waiting(one())));
        let stops = |r: Result<(), ExecError>| matches!(r, Err(ExecError::Invariant(_)));
        assert!(stops(run(&mut s, &item(1), T - 1, rules())), "before its due time");
        for data in [vec![], vec![17], vec![1, 0]] {
            assert!(stops(run(&mut s, &Item { data: data.clone(), ..item(1) }, NOW, rules())), "{data:?}");
        }
        let mut bad = world(FLAGGED, Some(PendingTerms { flags: wd::BY_CONTRACT_WALLET, ..waiting(one()) }));
        assert!(stops(run(&mut bad, &item(1), NOW, rules())), "a term without BY_DELEGATE");
    }

    /// The item at W's own rules writes them through `wallet::put`: bit 7
    /// cleared, so the change comes into force by the clock, or, lapsed, no
    /// change waiting, the policy in force and its seq as they were.
    #[test]
    fn the_item_at_a_wallets_own_rules() {
        let a = address_word(&W);
        let k = keys::pending_terms(&a);
        let mut rec = wallet::fence_record(&W, Some(MEMBER_WALLET), Some((None, T)));
        if let Some(p) = rec.pending.as_mut() {
            p.kind = FLAGGED;
        }
        let of = |rec: &WalletRecord| {
            let mut s = State::new();
            wallet::put(&mut s, &W, rec, false).unwrap();
            write_record(&mut s, &W, D, WRITTEN).unwrap();
            typed::put(&mut s, &k, &waiting(one())).unwrap();
            s
        };
        let it = Item { object_ref: a, ..item(1) };
        let mut s = of(&rec);
        run(&mut s, &it, NOW, rules()).unwrap();
        let got = wallet::record(&s, &W).unwrap().unwrap();
        assert_eq!(got.pending.as_ref().map(|p| p.kind), Some(PendingPolicy::WEAKENING));
        assert_eq!(got.pending_kind(NOW), None, "due by the clock");
        assert!(!records::exists(&s, &k).unwrap());
        let mut s = of(&rec);
        write_record(&mut s, &W, D, T).unwrap();
        run(&mut s, &it, NOW, rules()).unwrap();
        let got = wallet::record(&s, &W).unwrap().unwrap();
        assert_eq!((got.policy, got.pending, got.seq), (rec.policy.clone(), None, rec.seq));
        assert_eq!(typed::get::<PendingTerms, _>(&s, &k).unwrap().reason, lapse::TERM_ENDED);
    }

    /// The item's price from its `data` (P61, "The item's price",
    /// the draft rules): 21,700 +
    /// 3,700 x n at the rule set's read price, and a `data` that is no
    /// count at the most.
    #[test]
    fn the_items_price() {
        let r = Rules::control_preview([0; 32], 0);
        let p = r.prices();
        assert_eq!(p.read(), 3_700);
        assert_eq!(cost(&item(0), r.prices()), 21_700);
        assert_eq!(cost(&item(1), r.prices()), 25_400);
        assert_eq!(cost(&item(16), r.prices()), 80_900);
        assert_eq!(cost(&Item { data: vec![17], ..item(1) }, r.prices()), 80_900);
        assert_eq!(chain_tx::work::flagged_change_work(p, 1), 36_500);
    }

    fn joint_delegate_rules() -> Rules {
        let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
        for v in 1..=19 {
            r.version = v;
            r.define(chain_tx::versions::definition(v).unwrap());
            if let Some(delta) = chain_tx::versions::entry_params(v) {
                r.apply_params(&delta).unwrap();
            }
            if v < 19 {
                assert!(!r.wallet_delegates());
                assert!(!r.runs(0x0126, 1) && !r.runs(0x0127, 1));
            }
        }
        assert!(r.joint_19() && r.wallet_delegates());
        assert_eq!(r.approvals_contract, [0; 20]);
        r
    }

    #[test]
    fn joint_delegates_due_uses_the_term_and_the_gate() {
        let mut r = joint_delegate_rules();
        r.approvals_contract = chain_tx::approvals::APPROVALS_CONTRACT;
        assert!(r.joint_19());
        assert_eq!(POLICY_DUE, 0x0F47);
        assert_eq!(keys::PENDING_TERMS_FAMILY, 0x0138);
        let signer = Signed { role: 0, key_type: 24, wallet: W, term: 1 };
        let terms = of_signers(&r, &[signer]).unwrap();
        assert_eq!(terms.terms, one());
        assert_eq!(terms.flags, wd::BY_CONTRACT_WALLET | wd::BY_DELEGATE);
        let approved = Signed { role: 0, key_type: 3, wallet: W, term: 0 };
        assert_eq!(of_signers(&r, &[approved]).unwrap(), Terms { flags: wd::BY_CONTRACT_WALLET, terms: vec![] });
        let mut unchanged = world(FLAGGED, Some(waiting(one())));
        run(&mut unchanged, &item(1), NOW, r.clone()).unwrap();
        assert!(!records::exists(&unchanged, &keys::pending_terms(&P)).unwrap());
        for (changes, close, reason) in [
            (vec![[8; 20], D], false, lapse::TERM_ENDED),
            (vec![[0; 20]], false, lapse::TERM_ENDED),
            (vec![], true, lapse::SIGNERS_WAIT),
        ] {
            let mut st = world(FLAGGED, Some(waiting(one())));
            for next in changes {
                write_record(&mut st, &W, next, T).unwrap();
            }
            let mut active = r.clone();
            if close {
                active.approvals_contract = [0; 20];
            }
            run(&mut st, &item(1), NOW, active).unwrap();
            let rec = crate::policy::record(&st, &P).unwrap().unwrap();
            assert_eq!((rec.policy, rec.pending, rec.seq), (policy(1), None, 4));
            assert_eq!(typed::get::<PendingTerms, _>(&st, &keys::pending_terms(&P)).unwrap(), lapsed(reason));
        }
    }
}
