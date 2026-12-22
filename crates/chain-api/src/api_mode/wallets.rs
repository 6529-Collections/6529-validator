//! `GET /v1/wallets/{W}`: a 6529 wallet's rules as this node's chain state
//! holds them at the read (rule version 9, proposed: P61 "Passkeys and
//! native wallets", DESIGN B4): its policy in force, the lock and its
//! cooldown list, the EVERYDAY bucket at the read's block time, a waiting
//! change or recovery, `lastSoloStopMs` and its balance. Everything comes
//! from `AccountPolicy[ADDRESS W]`, `EverydaySpend[W]` and
//! `Balance[ADDRESS W]`; nothing is fetched from anywhere else. A wallet
//! with no policy is 404 (`no_rules`): its own key signs alone, and the
//! page shows its balance from the account route. One whose record or
//! bucket can't be read is 422 (`unreadable_rules`), with the words the
//! chain's refusal of its transactions gives.
//!
//! The answer reads the record as in force at the read's time, as step 9
//! would (`chain_exec::wallet::settled`): a change due by then is the
//! policy, and a recovery that came into force has ended the lock.

use chain_exec::wallet::{self, WalletRecord};
use chain_exec::ExecError;
use chain_state::keys::HolderKind;
use chain_state::records::AccessError;
use chain_state::State;
use chain_tx::hash::{address_word, word_address, B32};
use chain_tx::shared::{class, node, PolicyNode, MEMBER_ACCOUNT, MEMBER_HELPER, MEMBER_HELPER_ACCOUNT, MEMBER_WALLET};
use chain_tx::wallet_rules::{Bucket, WalletPolicy, DAY_MS, LOCK_COOLDOWN_MS, SOLO_STOP_EVERY_MS, SOLO_STOP_NONE};
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::ApiError;

/// A class's name in the answer.
pub fn class_name(c: u8) -> &'static str {
    match c {
        class::MONEY => "money",
        class::POLICY => "policy",
        class::RECOVERY => "recovery",
        class::EVERYDAY => "everyday",
        class::STOP => "stop",
        _ => "unknown",
    }
}

fn kind_name(k: u8) -> &'static str {
    match k {
        MEMBER_WALLET => "wallet",
        MEMBER_ACCOUNT => "account",
        MEMBER_HELPER => "helper",
        MEMBER_HELPER_ACCOUNT => "helperAccount",
        _ => "unknown",
    }
}

/// A class's rule as a tree, from its run's last node (the root):
/// `{ "member": i }`, `{ "all": [..] }`, `{ "any": [..] }` or
/// `{ "atLeast": k, "of": [..] }`. Inputs name earlier nodes of the run
/// (1.9's flat form), so the walk ends; depth is at most 4 (step 6).
fn tree(run: &[&PolicyNode], i: usize, depth: u8) -> J {
    let Some(n) = run.get(i) else { return J::Null };
    if depth > 8 {
        return J::Null;
    }
    let kids = || -> Vec<J> { n.inputs.iter().map(|&j| tree(run, usize::from(j), depth + 1)).collect() };
    match n.op {
        node::MEMBER => json!({ "member": n.arg.first().copied() }),
        node::ALL => json!({ "all": kids() }),
        node::ANY => json!({ "any": kids() }),
        node::AT_LEAST => json!({ "atLeast": n.arg.first().copied(), "of": kids() }),
        op => json!({ "op": op }),
    }
}

/// A Policy v2 as the page reads it: the members (index, kind, key
/// address), the flat nodes as they are stored, each class's rule as a
/// tree, and the limits.
pub fn policy_json(p: &WalletPolicy) -> J {
    let members: Vec<J> = p
        .policy
        .members
        .iter()
        .enumerate()
        .map(|(i, m)| {
            json!({
                "index": i,
                "kind": m.kind,
                "kindName": kind_name(m.kind),
                "id": h32(&m.id),
                "address": word_address(&m.id).map(|a| h(&a)),
            })
        })
        .collect();
    let nodes: Vec<J> = p
        .policy
        .nodes
        .iter()
        .map(|n| json!({ "class": n.class, "op": n.op, "inputs": n.inputs, "arg": h(&n.arg) }))
        .collect();
    let mut rules = serde_json::Map::new();
    for c in [class::MONEY, class::POLICY, class::RECOVERY, class::EVERYDAY, class::STOP] {
        let run: Vec<&PolicyNode> = p.policy.nodes.iter().filter(|n| n.class == c).collect();
        if let Some(last) = run.len().checked_sub(1) {
            rules.insert(class_name(c).to_string(), tree(&run, last, 0));
        }
    }
    json!({
        "version": p.policy.version,
        "members": members,
        "nodes": nodes,
        "rules": rules,
        "dailyLimit": p.daily_limit.to_string(),
        "recoveryDelayDays": p.recovery_delay_days,
        "soloStop": (p.solo_stop != SOLO_STOP_NONE).then_some(p.solo_stop),
    })
}

/// The EVERYDAY bucket at `t_ms` under `daily_limit`: what was used and
/// when, what is used and left now (chain-tx's `Bucket`, the rule step 9
/// applies), and when it is full again: as soon as the refill covers
/// `used`, and never later than a day after `atMs` (B4: the bucket is full
/// a day after its last payment, a lowered limit included). With
/// `dailyLimit` 0 nothing refills, and the used amount still clears a day
/// after the payment, so that is when it is full.
pub fn everyday_json(b: &Bucket, daily_limit: u128, t_ms: u64) -> J {
    let used_now = b.used_now(daily_limit, t_ms);
    let full_at = if used_now == 0 {
        Some(t_ms)
    } else if daily_limit == 0 {
        b.at_ms.checked_add(DAY_MS)
    } else {
        // The least elapsed e with dailyLimit x e / DAY >= used, floored as
        // the refill is: e = ceil(used x DAY / dailyLimit). dailyLimit is
        // below 2^96 and used is a u128 the chain wrote, so the product is
        // taken in two steps to stay in range.
        let day = u128::from(DAY_MS);
        let e = b.used.checked_mul(day).map_or(day, |p| p.div_ceil(daily_limit).min(day));
        b.at_ms.checked_add(u64::try_from(e).unwrap_or(DAY_MS))
    };
    json!({
        "dailyLimit": daily_limit.to_string(),
        "used": b.used.to_string(),
        "atMs": b.at_ms,
        "usedNow": used_now.to_string(),
        "left": daily_limit.saturating_sub(used_now).to_string(),
        "fullAtMs": full_at,
    })
}

/// The lock and its cooldown list at `t_ms`: the lock with whether it is
/// live and whether a waiting recovery holds it past its lapse; the
/// cooldown entries still running, with a lapsed lock's locker added as
/// the next write would add it.
pub fn lock_json(rec: &WalletRecord, t_ms: u64) -> (J, J) {
    let held = rec.hold(t_ms);
    let live = rec.locks.live(t_ms, held);
    let lock = rec.locks.lock.map(|l| {
        json!({
            "locker": h(&l.locker),
            "confirmed": u8::from(l.confirmed),
            "sinceMs": l.since_ms,
            "lapseAtMs": (!l.confirmed).then_some(l.lapse_at_ms),
            "live": live,
            "heldByRecovery": held && !l.confirmed && t_ms >= l.lapse_at_ms,
        })
    });
    let mut cool: Vec<([u8; 20], u64)> = rec.locks.cooldown.iter().copied().filter(|(_, u)| *u > t_ms).collect();
    if let Some(l) = rec.locks.lock.filter(|l| !l.confirmed && !live) {
        let until = l.lapse_at_ms.saturating_add(LOCK_COOLDOWN_MS);
        if until > t_ms {
            cool.retain(|(m, _)| *m != l.locker);
            cool.push((l.locker, until));
        }
    }
    cool.sort();
    let cool: Vec<J> = cool.iter().map(|(m, u)| json!({ "member": h(m), "untilMs": u })).collect();
    // A lapsed lock is no lock: the page shows it in the cooldown list.
    (if live { lock.unwrap_or(J::Null) } else { J::Null }, J::Array(cool))
}

/// A read of a wallet's rules record or its bucket that stopped, as the
/// answer: 422 `unreadable_rules` when the record itself can't be read (it
/// doesn't decode, its fields don't fit, or its `seq` can't move on), at any
/// rule version, never a 500; any other stop as before.
pub fn read_error(e: ExecError) -> ApiError {
    match e {
        ExecError::State(AccessError::Record(_)) | ExecError::Invariant(_) => {
            ApiError::new(422, "unreadable_rules", crate::words::UNREADABLE_RULES)
        }
        e => e.into(),
    }
}

/// `GET /v1/wallets/{W}` over `state` read at `t_ms`, with the currency
/// `currency`. A record or bucket that can't be read is 422
/// (`read_error`).
pub fn wallet(state: &State, w: &[u8; 20], t_ms: u64, currency: &B32) -> Result<J, ApiError> {
    let Some(raw) = wallet::record(state, w).map_err(read_error)? else {
        return Err(ApiError::new(404, "no_rules", format!("{}: this wallet has no rules; its own key signs", h(w))));
    };
    let rec = wallet::settled(raw, t_ms).map_err(read_error)?;
    let balance = chain_exec::money::balance(state, HolderKind::Address, &address_word(w), currency)?;
    let bucket = wallet::bucket(state, w).map_err(read_error)?;
    let (lock, cooldown) = lock_json(&rec, t_ms);
    // A change with bit 7 (rule version 19) is the same kind, still waiting.
    let pending = rec.pending.as_ref().map(|p| {
        let recovery = chain_exec::typed::PendingPolicy::base(p.kind) == chain_exec::typed::PendingPolicy::RECOVERY;
        json!({
            "kind": if recovery { "recovery" } else { "weakening" },
            "waitsForItem": chain_exec::typed::PendingPolicy::flagged(p.kind),
            "appliesAtMs": p.applies_at_ms,
            "policy": policy_json(&p.policy),
        })
    });
    let solo_next = (rec.last_solo_stop_ms != 0).then(|| rec.last_solo_stop_ms.saturating_add(SOLO_STOP_EVERY_MS));
    Ok(json!({
        "wallet": h(w),
        "balance": balance.to_string(),
        "timeMs": t_ms,
        "policy": policy_json(&rec.policy),
        "seq": rec.seq,
        "lock": lock,
        "lockCooldown": cooldown,
        "pending": pending,
        "everyday": everyday_json(&bucket, rec.policy.daily_limit, t_ms),
        "lastSoloStopMs": rec.last_solo_stop_ms,
        "soloStopAgainAtMs": solo_next,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::shared::PolicyMember;
    use chain_tx::wallet_rules::{Lock, LockRecord};

    const T: u64 = 1_764_720_000_000;
    const X18: u128 = 1_000_000_000_000_000_000;

    #[test]
    fn the_bucket_left_now_and_when_it_is_full_again() {
        let lim = 100 * X18;
        // Empty: full now.
        let j = everyday_json(&Bucket::default(), lim, T);
        assert_eq!((j["left"].as_str(), j["fullAtMs"].as_u64()), (Some("100000000000000000000"), Some(T)));
        // 40 used at T: 6 hours later 25 has refilled; full again 9.6 hours after T.
        let b = Bucket { used: 40 * X18, at_ms: T };
        let j = everyday_json(&b, lim, T + 21_600_000);
        assert_eq!(j["usedNow"], "15000000000000000000");
        assert_eq!(j["left"], "85000000000000000000");
        assert_eq!(j["fullAtMs"].as_u64(), Some(T + 34_560_000));
        // At fullAtMs the bucket is empty, a millisecond before it isn't.
        assert_eq!(b.used_now(lim, T + 34_560_000), 0);
        assert!(b.used_now(lim, T + 34_559_999) > 0);
        // A limit lowered to 10 after 100 was used: 12 hours on, 95 is still
        // used and nothing is left; a day after the payment the bucket is
        // full (chain-tx's Bucket, the spec's fix).
        let low = Bucket { used: 100 * X18, at_ms: T };
        let j = everyday_json(&low, 10 * X18, T + DAY_MS / 2);
        assert_eq!((j["usedNow"].as_str(), j["left"].as_str()), (Some("95000000000000000000"), Some("0")));
        assert_eq!(j["fullAtMs"].as_u64(), Some(T + DAY_MS));
        let j = everyday_json(&low, 10 * X18, T + DAY_MS);
        assert_eq!((j["usedNow"].as_str(), j["left"].as_str()), (Some("0"), Some("10000000000000000000")));
        assert_eq!(j["fullAtMs"].as_u64(), Some(T + DAY_MS));
        // A limit of 0 with something used (a limit lowered to 0): nothing
        // refills, and the used amount clears a day after the payment.
        let zero = Bucket { used: 1, at_ms: T };
        let j = everyday_json(&zero, 0, T + 1_000);
        assert_eq!((j["usedNow"].as_str(), j["left"].as_str()), (Some("1"), Some("0")));
        assert_eq!(j["fullAtMs"].as_u64(), Some(T + DAY_MS));
        assert_eq!(zero.used_now(0, T + DAY_MS - 1), 1);
        assert_eq!(zero.used_now(0, T + DAY_MS), 0, "at fullAtMs it is clear");
        let j = everyday_json(&zero, 0, T + DAY_MS);
        assert_eq!((j["usedNow"].as_str(), j["fullAtMs"].as_u64()), (Some("0"), Some(T + DAY_MS)));
        // Nothing used: full now, whatever the limit.
        assert_eq!(everyday_json(&Bucket::default(), 0, T)["fullAtMs"].as_u64(), Some(T));
    }

    /// P (0xAA) and B (0xBB): EVERYDAY P; MONEY and POLICY ALL [P, B];
    /// RECOVERY B; `soloStop` P.
    fn two_signer() -> WalletPolicy {
        let m = |b: u8| PolicyMember { kind: MEMBER_WALLET, id: address_word(&[b; 20]) };
        let one = |i: u8| vec![PolicyNode::new(node::MEMBER, vec![], vec![i])];
        let both = || {
            vec![
                PolicyNode::new(node::MEMBER, vec![], vec![0]),
                PolicyNode::new(node::MEMBER, vec![], vec![1]),
                PolicyNode::new(node::ALL, vec![0, 1], vec![]),
            ]
        };
        WalletPolicy::from_rules(
            vec![m(0xAA), m(0xBB)],
            vec![(class::MONEY, both()), (class::POLICY, both()), (class::RECOVERY, one(1)), (class::EVERYDAY, one(0))],
            100 * X18,
            7,
        )
        .with_solo_stop(0)
    }

    fn rec_with(lock: Option<Lock>, cooldown: Vec<([u8; 20], u64)>) -> WalletRecord {
        let mut r = WalletRecord::first(two_signer());
        r.locks = LockRecord { lock, cooldown };
        r
    }

    #[test]
    fn the_policy_reads_as_members_nodes_and_a_tree_per_class() {
        let j = policy_json(&two_signer());
        assert_eq!(j["version"], 2);
        assert_eq!(j["members"][1]["address"], h(&[0xBB; 20]));
        assert_eq!(j["members"][0]["kindName"], "wallet");
        assert_eq!(j["rules"]["money"], json!({ "all": [{ "member": 0 }, { "member": 1 }] }));
        assert_eq!(j["rules"]["everyday"], json!({ "member": 0 }));
        assert!(j["rules"].get("stop").is_none(), "no STOP rule: POLICY stops");
        assert_eq!(j["dailyLimit"], "100000000000000000000");
        assert_eq!((j["recoveryDelayDays"].as_u64(), j["soloStop"].as_u64()), (Some(7), Some(0)));
        assert_eq!(j["nodes"].as_array().map(Vec::len), Some(8));
    }

    #[test]
    fn a_lapsed_lock_shows_as_its_lockers_cooldown() {
        let a = [0xAA; 20];
        let lock = Lock { locker: a, confirmed: false, since_ms: T, lapse_at_ms: T + 7 * DAY_MS };
        let r = rec_with(Some(lock), vec![([0xBB; 20], T + DAY_MS)]);
        let (l, c) = lock_json(&r, T + DAY_MS / 2);
        assert_eq!(l["live"], true);
        assert_eq!(c.as_array().map(Vec::len), Some(1));
        let (l, c) = lock_json(&r, T + 8 * DAY_MS);
        assert!(l.is_null(), "lapsed: no lock");
        assert_eq!(c, json!([{ "member": h(&a), "untilMs": T + 14 * DAY_MS }]), "B's entry expired, A waits");
    }

    /// A recovery with bit 7 (rule version 19) still waits after its
    /// appliesAtMs, until its POLICY_DUE item has run: the wallet reads it
    /// as a recovery that waits, not a weakening.
    #[test]
    fn a_flagged_recovery_reads_as_a_recovery_that_waits() {
        use chain_exec::typed::PendingPolicy;
        let w = [0x5d; 20];
        let mut rec = WalletRecord::first(two_signer());
        let kind = PendingPolicy::RECOVERY | PendingPolicy::BY_CONTRACT_WALLET;
        rec.pending = Some(wallet::WalletPending { kind, policy: two_signer(), applies_at_ms: T - 1 });
        let mut s = State::new();
        wallet::put(&mut s, &w, &rec, false).unwrap();
        let j = wallet(&s, &w, T, &[0; 32]).unwrap();
        assert_eq!((&j["pending"]["kind"], &j["pending"]["waitsForItem"]), (&json!("recovery"), &json!(true)));
        assert_eq!(j["pending"]["appliesAtMs"].as_u64(), Some(T - 1));
    }
}
