//! P61's wallet-rule vectors (`vectors-passkeys.json`, made by the
//! reference's `vectors_passkeys.py` from `passkeys.py`; the fixture manifest
//! pins the copy), replayed against chain-tx's `wallet_rules`:
//!
//! - `transactions.typeHashes`: POLICY_SET and RECOVERY_START at opVersion
//!   2 and WALLET_LOCK, as this registry hashes them;
//! - `transactions.signUp`: the three sign-up transactions decode, encode
//!   back to the same bytes and carry their txIds; the first's policy is
//!   the two-signer wallet's (P and B, `soloStop` P), the contact added
//!   later;
//! - `policy`: the default and two-signer policies' bytes both ways,
//!   step 6's limits (an identity's version-1 policy by 1.9's check), and
//!   the AccountPolicy value bound;
//! - `everyday`: the bucket's refill, what is left, the record a payment
//!   writes, and the reserve;
//! - `recovery`: the starters rule and the delay each set earns;
//! - `strengthening`: which changes apply at once;
//! - `lock`: the lock and lockCooldown through LOCK, UNLOCK, takeovers, a
//!   lapse, recoveries that hold the lock and their stop or replacement,
//!   step by step against `LockRecord` as the executor drives it.
//!
//! - `safetyLanes`: lanes 8 to 15 admit any WALLET_LOCK, LOCK or UNLOCK,
//!   and a payment only by signers meeting POLICY, RECOVERY or STOP.
//! - `cooldownBound`: lockCooldown kept to the members of the policy in
//!   force at every write, through takeovers, a recovery that replaces
//!   all sixteen members, an immediate change and a waiting one.
//!
//! The signer and solo stop vectors are judged in `wallet_rules`' unit
//! tests.

use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::hash::{address_word, hex, unhex, word_address, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{
    self as wr, strengthens, Bucket, Delay, LockRecord, WalletPolicy, WalletState, EVERYDAY_RESERVE, MAX_POLICY2_BYTES,
    WALLET_POLICY_READ_MAX, WALLET_POLICY_VALUE_MAX_BYTES,
};
use serde_json::Value as Json;

const NET: [u8; 32] = [0x6b; 32];
const POLICY_DELAY_MS: u64 = 172_800_000;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-passkeys.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("a string: {j}"))
}

fn b(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap()
}

fn n(j: &Json) -> u128 {
    s(j).parse().unwrap()
}

fn rules() -> Rules {
    let mut r = Rules::multisig_preview(NET);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    wr::open(&mut d);
    r.define(&d);
    r
}

fn policy(bytes: &[u8]) -> WalletPolicy {
    let mut rd = Reader::new(bytes);
    let v = registry().decode(&Ty::Struct("Policy2"), &mut rd).unwrap();
    assert_eq!(rd.position(), bytes.len(), "the whole policy read");
    WalletPolicy::from_value(&v).unwrap()
}

#[test]
fn type_hashes() {
    let v = file();
    let th = v["transactions"]["typeHashes"].as_object().unwrap();
    assert_eq!(th.len(), 3);
    for (name, want) in th {
        assert_eq!(hex(&registry().type_hash(name)), s(want), "{name}");
    }
}

#[test]
fn the_sign_up_transactions() {
    let v = file();
    let su = &v["transactions"]["signUp"];
    let two = policy(&b(&v["policy"]["twoSigners"]["bytes"]));
    for name in ["policySet", "identityCreate", "handleClaim"] {
        let c = &su[name];
        let bytes = b(&c["bytes"]);
        let tx = SignedTx::decode(&bytes).unwrap_or_else(|r| panic!("{name}: {r:?}"));
        assert_eq!(hex(&tx.tx_id().unwrap()), s(&c["txId"]), "{name}: txId");
        assert_eq!(tx.encode().unwrap(), bytes, "{name}: the same bytes back");
        assert_eq!(format!("0x{:04x}", tx.op_type), s(&c["opType"]).to_lowercase(), "{name}");
        assert_eq!(u64::from(tx.op_version), c["opVersion"].as_u64().unwrap(), "{name}");
        assert_eq!(hex(&tx.header.principal), s(&c["principal"]), "{name}");
        assert_eq!(tx.header.nonce, c["nonce"].as_u64().unwrap(), "{name}");
        assert_eq!(bytes.len() as u64, c["length"].as_u64().unwrap(), "{name}");
    }
    let tx = SignedTx::decode(&b(&su["policySet"]["bytes"])).unwrap();
    match Op::from_value(tx.op_type, &tx.body) {
        Some(Op::PolicySet2(p)) => assert_eq!(p, two),
        other => panic!("{other:?}"),
    }
    assert_eq!(hex(&address_word(&unhex(s(&su["wallet"])).unwrap().try_into().unwrap())), hex(&tx.header.key_id));
}

#[test]
fn the_policies_and_their_limits() {
    let v = file();
    let r = rules();
    for name in ["default", "twoSigners"] {
        let bytes = b(&v["policy"][name]["bytes"]);
        let p = policy(&bytes);
        assert_eq!(p.encode().unwrap(), bytes, "{name}");
        assert_eq!(p.check(&r), Ok(()), "{name}");
    }
    assert_eq!(v["policy"]["default"]["length"].as_u64().unwrap(), b(&v["policy"]["default"]["bytes"]).len() as u64);
    for c in v["policy"]["limits"].as_array().unwrap() {
        let (id, bytes) = (s(&c["id"]), b(&c["bytes"]));
        let passes = match s(&c["expect"]) {
            "passes" => true,
            "0x010D" => false,
            o => panic!("{id}: {o}"),
        };
        let got = if id.contains("(version 1)") {
            // An identity's policy, CHAIN-SPEC 1.9's check.
            let mut rd = Reader::new(&bytes);
            let val = registry().decode(&Ty::Struct("Policy"), &mut rd).unwrap();
            Policy::from_value(&val).unwrap().check(&r).is_ok()
        } else {
            policy(&bytes).check(&r).is_ok()
        };
        assert_eq!(got, passes, "{id}");
    }
    let vb = &v["policy"]["valueBound"];
    assert_eq!(vb["policyMax"].as_u64().unwrap(), MAX_POLICY2_BYTES as u64);
    assert_eq!(vb["accountPolicyV2Max"].as_u64().unwrap(), WALLET_POLICY_VALUE_MAX_BYTES);
    assert_eq!(vb["policyRead"].as_u64().unwrap(), WALLET_POLICY_READ_MAX);
}

#[test]
fn the_everyday_bucket() {
    let v = file();
    for c in v["everyday"].as_array().unwrap() {
        let id = s(&c["id"]);
        let limit = n(&c["dailyLimit"]);
        if c.get("t").is_none() {
            // The bound: dailyLimit below 2^96 for 400 days refills all.
            let full = Bucket { used: limit, at_ms: 0 };
            assert_eq!(full.used_now(limit, 400 * 86_400_000), 0, "{id}");
            assert_eq!(limit - full.used_now(limit, 400 * 86_400_000), n(&c["refill"]), "{id}");
            continue;
        }
        let t = c["t"].as_u64().unwrap();
        let bk = Bucket { used: n(&c["used"]), at_ms: c["atMs"].as_u64().unwrap() };
        let now = bk.used_now(limit, t);
        assert_eq!(now, n(&c["usedNow"]), "{id}: usedNow");
        let amount = n(&c["amount"]);
        let spendable = match c.get("balance") {
            Some(bal) => {
                assert_eq!(n(&c["everydayReserve"]), EVERYDAY_RESERVE, "{id}");
                n(bal).saturating_sub(n(&c["fee"])).saturating_sub(EVERYDAY_RESERVE)
            }
            None => u128::MAX,
        };
        let passes = amount <= bk.left(limit, t) && amount <= spendable;
        assert_eq!(passes, s(&c["expect"]) == "passes", "{id}");
        if passes {
            let rec = bk.after(limit, t, amount);
            let want = c["record"].as_array().unwrap();
            assert_eq!((rec.used, rec.at_ms), (n(&want[0]), want[1].as_u64().unwrap()), "{id}: the record");
        } else {
            assert_eq!(s(&c["expect"]), "0x0217", "{id}");
        }
    }
}

#[test]
fn the_recovery_starters_and_delays() {
    // Each case carries its policy's bytes: members P, B, R (a helper) and,
    // where `kinds` has four, X.
    let v = file();
    let who = |x: &Json| match s(x) {
        "P" => 0u16,
        "B" => 1,
        "R" => 2,
        "X" => 3,
        o => panic!("{o}"),
    };
    for c in v["recovery"].as_array().unwrap() {
        let id = s(&c["id"]);
        let pol = policy(&b(&c["policy"]));
        let kinds: Vec<u8> = c["kinds"].as_array().unwrap().iter().map(|k| k.as_u64().unwrap() as u8).collect();
        assert_eq!(pol.policy.members.iter().map(|m| m.kind).collect::<Vec<_>>(), kinds, "{id}: the members' kinds");
        let set = c["signers"].as_array().unwrap().iter().fold(0u16, |a, x| a | 1 << who(x));
        let got = pol.starters_ok(set);
        if s(&c["expect"]) == "admitted" {
            let kind = got.unwrap_or_else(|| panic!("{id}: admitted"));
            assert_eq!(kind == Delay::Fast, c["fast"].as_bool().unwrap(), "{id}: the fast path");
            assert_eq!(pol.delay_ms(kind, POLICY_DELAY_MS), c["delayMs"].as_u64().unwrap(), "{id}: the delay");
        } else {
            assert_eq!(s(&c["expect"]), "0x0212", "{id}");
            assert_eq!(got, None, "{id}: refused");
        }
    }
}

#[test]
fn which_changes_strengthen() {
    let v = file();
    let default = policy(&b(&v["policy"]["default"]["bytes"]));
    let two = policy(&b(&v["policy"]["twoSigners"]["bytes"]));
    for c in v["strengthening"].as_array().unwrap() {
        let id = s(&c["id"]);
        let old = if id.starts_with("on the two-signer policy") { &two } else { &default };
        let new = policy(&b(&c["bytes"]));
        let at_once = strengthens(old, &new) && !c["helperSigned"].as_bool().unwrap();
        assert_eq!(at_once, s(&c["result"]) == "at once", "{id}");
    }
}

/// The vectors' people as key addresses.
fn who(name: &str) -> [u8; 20] {
    match name.split(' ').next().unwrap() {
        "P" => [0x11; 20],
        "B" => [0x22; 20],
        "R" => [0x33; 20],
        o => panic!("{o}"),
    }
}

/// A wallet's lock as the executor keeps it: the record's lock and
/// cooldown, and the pending change (kind, appliesAtMs), which a due
/// RECOVERY clears with the lock (chain-exec's `wallet::settled`).
#[derive(Clone, Debug, Default)]
struct Locked {
    rec: LockRecord,
    pending: Option<(u8, u64)>,
}

impl Locked {
    fn settled(&self, t: u64) -> Locked {
        let mut out = self.clone();
        if let Some((kind, at)) = out.pending {
            if at <= t {
                out.pending = None;
                if kind == 2 {
                    out.rec.lock = None;
                }
            }
        }
        out
    }

    fn held(&self, t: u64) -> bool {
        self.rec.lock.is_some() && self.pending.is_some_and(|(k, at)| k == 2 && at > t)
    }

    fn check(&self, id: &str, want: &Json) {
        let lock = self.rec.lock.map(|l| (l.locker, u64::from(l.confirmed), l.since_ms, l.lapse_at_ms));
        let want_lock = want["lock"]
            .as_array()
            .map(|l| (who(s(&l[0])), l[1].as_u64().unwrap(), l[2].as_u64().unwrap(), l[3].as_u64().unwrap()));
        assert_eq!(lock, want_lock, "{id}: the lock");
        let mut cool = self.rec.cooldown.clone();
        let mut want_cool: Vec<([u8; 20], u64)> =
            want["cooldown"].as_array().unwrap().iter().map(|c| (who(s(&c[0])), c[1].as_u64().unwrap())).collect();
        cool.sort_unstable();
        want_cool.sort_unstable();
        assert_eq!(cool, want_cool, "{id}: lockCooldown");
        let want_pending = want["pending"].as_array().map(|p| (p[0].as_u64().unwrap() as u8, p[1].as_u64().unwrap()));
        assert_eq!(self.pending, want_pending, "{id}: the pending change");
    }
}

#[test]
fn the_lock_vectors() {
    let v = file();
    let mut w = Locked::default();
    for c in v["lock"].as_array().unwrap() {
        let id = s(&c["id"]);
        let t = c["t"].as_u64().unwrap();
        if let Some(action) = c.get("action") {
            // Step 9 and the handler: the record in force, then the lock's
            // transition on a copy; a refusal writes nothing.
            let now = w.settled(t);
            let held = now.held(t);
            let by = s(&c["by"]);
            let money = by.ends_with("with MONEY");
            let action = if s(action) == "LOCK" { wr::LOCK } else { wr::UNLOCK };
            let mut next = now.clone();
            let got = next.rec.apply(action, who(by), money, t, held);
            match s(&c["expect"]) {
                "admitted" => {
                    assert_eq!(got, Ok(()), "{id}");
                    w = next;
                }
                code => {
                    assert_eq!(format!("0x{:04X}", got.unwrap_err().code), code, "{id}");
                }
            }
            w.check(id, &c["record"]);
            let after = w.settled(t);
            assert_eq!(after.rec.live(t, after.held(t)), c["live"].as_bool().unwrap(), "{id}: live");
        } else if let Some(rec) = c.get("record") {
            // A RECOVERY_START (new, or replacing a waiting one) or a
            // POLICY_CANCEL of it, as chain-exec's handlers write the lock.
            let mut now = w.settled(t);
            let held = now.held(t);
            now.rec.tidy(t, held);
            if id.contains("starts a recovery") || id.contains("replaces it") {
                now.rec.hold_ended(t);
                now.pending = rec["pending"].as_array().map(|p| (2, p[1].as_u64().unwrap()));
            } else {
                assert!(id.contains("stops the recovery"), "{id}");
                now.pending = None;
                now.rec.hold_ended(t);
                now.rec.tidy(t, false);
            }
            w = now;
            w.check(id, rec);
            assert_eq!(w.rec.live(t, w.held(t)), c["live"].as_bool().unwrap(), "{id}: live");
        } else {
            // A read: the record in force at t, nothing written.
            let now = w.settled(t);
            if let Some(live) = c.get("live") {
                assert_eq!(now.rec.live(t, now.held(t)), live.as_bool().unwrap(), "{id}: live");
            }
            let r = who("R");
            assert_eq!(now.rec.on_cooldown(&r, t, now.held(t)), c["rOnCooldown"].as_bool().unwrap(), "{id}: R");
        }
    }
}

/// `safetyLanes`: on lanes 8 to 15 any WALLET_LOCK, LOCK or UNLOCK, and
/// otherwise only signers meeting POLICY, RECOVERY or STOP (0x0212), over
/// a policy whose MONEY signers meet none of the three.
#[test]
fn the_safety_lanes() {
    let v = file();
    let x = &v["safetyLanes"];
    let pol = policy(&b(&x["policy"]));
    let r = rules();
    let who = |n: &str| {
        let i = ["P", "B", "X"].iter().position(|m| *m == n).unwrap_or_else(|| panic!("{n}"));
        word_address(&pol.policy.members[i].id).unwrap()
    };
    let cases = x["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let id = s(&c["id"]);
        let op = match s(&c["operation"]) {
            "lock" => Op::WalletLock(wr::WalletLock { action: wr::LOCK }),
            "unlock" => Op::WalletLock(wr::WalletLock { action: wr::UNLOCK }),
            "transfer" => Op::BalanceTransfer(BalanceTransfer {
                asset_id: r.currency_asset,
                amount: 1,
                recipient_kind: RECIPIENT_ADDRESS,
                recipient: address_word(&[0x99; 20]),
                memo: ZERO32,
            }),
            o => panic!("{id}: {o}"),
        };
        let header = TxHeader {
            rule_version: 9,
            key_type: 1,
            key_id: address_word(&who("P")),
            nonce_lane: c["lane"].as_u64().unwrap() as u32,
            expires_at: 1,
            ..TxHeader::default()
        };
        let tx = SignedTx {
            network_id: NET,
            header,
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let a = Admitted { tx, op, tx_id: [9; 32], size: 0 };
        let st = WalletState {
            policy: &pol,
            pending: None,
            locked: false,
            bucket_left: pol.daily_limit,
            spendable: u128::MAX,
            solo_ok: true,
            escrow: wr::EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        let signers: Vec<[u8; 20]> = c["signers"].as_array().unwrap().iter().map(|n| who(s(n))).collect();
        let got = wr::judge(&st, &a, &signers, 1_000, &r).map(|_| ()).map_err(|e| format!("0x{:04X}", e.code));
        match s(&c["expect"]) {
            "admitted" => assert_eq!(got, Ok(()), "{id}"),
            code => assert_eq!(got, Err(code.to_string()), "{id}"),
        }
    }
}

/// A policy whose members are `who`, all wallets: what `members_only`
/// reads.
fn members_policy(who: &[[u8; 20]]) -> WalletPolicy {
    let n = |op, inputs: Vec<u8>, arg: Vec<u8>| PolicyNode::new(op, inputs, arg);
    let both = || {
        let m = |i: u8| n(node::MEMBER, vec![], vec![i]);
        vec![m(0), m(1), n(node::ALL, vec![0, 1], vec![])]
    };
    WalletPolicy::from_rules(
        who.iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect(),
        vec![(class::MONEY, both()), (class::POLICY, both())],
        0,
        7,
    )
}

/// One write of a wallet's record at `t`: `change` on the lock record,
/// then `lockCooldown` cut to the members of the policy in force
/// (chain-exec's `wallet::put`).
fn write(rec: &mut LockRecord, pol: &WalletPolicy, change: impl FnOnce(&mut LockRecord)) {
    change(rec);
    rec.members_only(pol);
}

#[test]
fn the_cooldown_bound() {
    let v = file();
    let c = &v["cooldownBound"];
    const MINUTE: u64 = 60_000;
    let t0 = 1_764_720_000_000u64;
    let day = 86_400_000u64;
    // Sixteen members take the lock over in turn, a fast-path recovery
    // brings sixteen new ones, and they take it over in turn.
    let old: Vec<[u8; 20]> = (0..16u8).map(|i| [0x10 + i; 20]).collect();
    let new: Vec<[u8; 20]> = (0..16u8).map(|i| [0x40 + i; 20]).collect();
    let (old_pol, new_pol) = (members_policy(&old), members_policy(&new));
    let mut rec = LockRecord::default();
    let mut longest = 0;
    for (i, m) in old.iter().enumerate() {
        let t = t0 + i as u64 * MINUTE;
        write(&mut rec, &old_pol, |r| r.apply(wr::LOCK, *m, false, t, false).unwrap());
        longest = longest.max(rec.cooldown.len());
    }
    // The recovery starts (it holds the lock until it applies) and comes
    // into force two days on, ending the lock; the new members are the
    // policy in force from then.
    let t1 = t0 + 20 * MINUTE;
    write(&mut rec, &old_pol, |r| {
        r.tidy(t1, false);
        r.hold_ended(t1);
    });
    let t2 = t1 + 2 * day;
    rec.lock = None;
    for (i, m) in new.iter().enumerate() {
        let t = t2 + i as u64 * MINUTE;
        write(&mut rec, &new_pol, |r| r.apply(wr::LOCK, *m, false, t, false).unwrap());
        longest = longest.max(rec.cooldown.len());
    }
    assert_eq!(longest as u64, c["longestList"].as_u64().unwrap(), "the longest list");
    assert_eq!(rec.cooldown.len() as u64, c["after"]["cooldown"].as_u64().unwrap());
    let old_left = rec.cooldown.iter().filter(|(m, _)| old.contains(m)).count() as u64;
    assert_eq!(old_left, c["after"]["oldMembersLeft"].as_u64().unwrap());
    // The member set follows every change that comes into force.
    let [a, b, cc, d] = [[0x70u8; 20], [0x71; 20], [0x72; 20], [0x73; 20]];
    let name = |m: &[u8; 20]| ["A", "B", "C", "D"][usize::from(m[0] - 0x70)];
    let steps = c["policyChanges"].as_array().unwrap();
    let check = |rec: &LockRecord, pol: &WalletPolicy, step: &Json| {
        let id = s(&step["id"]);
        let mut members: Vec<&str> = pol.policy.members.iter().map(|m| name(&word_address(&m.id).unwrap())).collect();
        members.sort_unstable();
        let want: Vec<&str> = step["members"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(members, want, "{id}: the members in force");
        let mut got: Vec<(&str, u64)> = rec.cooldown.iter().map(|(m, u)| (name(m), *u)).collect();
        let mut want: Vec<(&str, u64)> =
            step["cooldown"].as_array().unwrap().iter().map(|e| (s(&e[0]), e[1].as_u64().unwrap())).collect();
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want, "{id}: lockCooldown");
    };
    let abc = members_policy(&[a, b, cc]);
    let mut rec = LockRecord::default();
    write(&mut rec, &abc, |r| r.apply(wr::LOCK, a, false, t0, false).unwrap());
    write(&mut rec, &abc, |r| r.apply(wr::LOCK, b, false, t0 + MINUTE, false).unwrap());
    check(&rec, &abc, &steps[0]);
    // An immediate POLICY_SET removes A: its entry goes at once.
    let bc = members_policy(&[b, cc]);
    write(&mut rec, &bc, |r| r.tidy(t0 + 2 * MINUTE, false));
    check(&rec, &bc, &steps[1]);
    // C takes over; at the next minute a WEAKENING adding D waits (the
    // policy in force stays).
    write(&mut rec, &bc, |r| r.apply(wr::LOCK, cc, false, t0 + 3 * MINUTE, false).unwrap());
    write(&mut rec, &bc, |r| r.tidy(t0 + 4 * MINUTE, false));
    check(&rec, &bc, &steps[2]);
    // Two days on the change is due: D, a member now, takes the lock over.
    let bcd = members_policy(&[b, cc, d]);
    let t3 = steps[3]["t"].as_u64().unwrap();
    write(&mut rec, &bcd, |r| r.apply(wr::LOCK, d, false, t3, false).unwrap());
    check(&rec, &bcd, &steps[3]);
}

#[test]
fn the_everyday_reserve_range() {
    // `everydayReserveRange`: the spec's check_rule_set over everydayReserve
    // where the rule set holds 0x0690 (`Rules::everyday_reserve_rule`).
    let v = file();
    let cases = v["everydayReserveRange"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        let r = Rules { everyday_reserve: n(&c["everydayReserve"]), ..rules() };
        let got: Vec<&str> = r.everyday_reserve_rule(true).into_iter().collect();
        let want: Vec<&str> = c["faults"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(got, want, "{}", s(&c["everydayReserve"]));
    }
}
