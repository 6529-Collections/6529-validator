//! `GET /v1/wallets/{W}` (rule version 9, proposed): a 6529 wallet's rules
//! from this node's state at the read, the bucket at the read's block time,
//! and 404 `no_rules` for a wallet whose own key signs alone.

use chain_exec::typed::{Balance, EverydaySpend};
use chain_exec::wallet::{self as wallet_state, WalletPending, WalletRecord};
use chain_state::keys::HolderKind;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::wallet_rules::{Lock, LockRecord, WalletPolicy, DAY_MS};

use super::*;

const X18: u128 = 1_000_000_000_000_000_000;

fn p() -> [u8; 20] {
    [0xA1; 20]
}
fn b() -> [u8; 20] {
    [0xB1; 20]
}
fn r() -> [u8; 20] {
    [0xC1; 20]
}

/// The default personal wallet: EVERYDAY P; MONEY ALL [P, B]; POLICY ANY
/// [ALL [P, B], ALL [P, R]]; RECOVERY ANY [B, R]; R a helper.
fn default_policy() -> WalletPolicy {
    let m = |a: [u8; 20], kind| PolicyMember { kind, id: address_word(&a) };
    let n = |op, inputs: Vec<u8>, arg: Vec<u8>| PolicyNode::new(op, inputs, arg);
    let money =
        vec![n(node::MEMBER, vec![], vec![0]), n(node::MEMBER, vec![], vec![1]), n(node::ALL, vec![0, 1], vec![])];
    let policy = vec![
        n(node::MEMBER, vec![], vec![0]),
        n(node::MEMBER, vec![], vec![1]),
        n(node::ALL, vec![0, 1], vec![]),
        n(node::MEMBER, vec![], vec![2]),
        n(node::ALL, vec![0, 3], vec![]),
        n(node::ANY, vec![2, 4], vec![]),
    ];
    let recovery =
        vec![n(node::MEMBER, vec![], vec![1]), n(node::MEMBER, vec![], vec![2]), n(node::ANY, vec![0, 1], vec![])];
    WalletPolicy::from_rules(
        vec![m(p(), MEMBER_WALLET), m(b(), MEMBER_WALLET), m(r(), MEMBER_HELPER)],
        vec![
            (class::MONEY, money),
            (class::POLICY, policy),
            (class::RECOVERY, recovery),
            (class::EVERYDAY, vec![n(node::MEMBER, vec![], vec![0])]),
        ],
        100 * X18,
        7,
    )
}

fn hub_over(name: &str, s: &State) -> Arc<Hub> {
    let hub = hub(name);
    hub.set_views(views_of(s, None));
    hub
}

fn cur() -> B32 {
    Rules::v1(NID).currency_asset
}

#[test]
fn a_wallet_with_no_rules_is_404_and_a_bad_address_400() {
    let hub = hub("wallets-none");
    let r = get(&hub, &format!("/v1/wallets/{}?at=head", h(&p())));
    assert_eq!(r.status, 404, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["code"], "no_rules");
    assert_eq!(get(&hub, "/v1/wallets/0x12").status, 400);
}

#[test]
fn a_wallets_rules_read_from_its_records_at_the_heads_time() {
    let mut s = state();
    let head_ms = views_of(&s, None).head.at.time_ms;
    let w = p();
    let mut rec = WalletRecord::first(default_policy());
    rec.seq = 3;
    rec.last_solo_stop_ms = head_ms - DAY_MS;
    wallet_state::put(&mut s, &w, &rec, false).unwrap();
    typed::put(&mut s, &keys::balance(HolderKind::Address, &address_word(&w), &cur()), &Balance { amount: 250 * X18 })
        .unwrap();
    // 40 used 6 hours before the head: 25 has refilled since.
    typed::put(
        &mut s,
        &keys::everyday_spend(&address_word(&w)),
        &EverydaySpend { used: 40 * X18, at_ms: head_ms - 21_600_000 },
    )
    .unwrap();
    let hub = hub_over("wallets-read", &s);
    let j = ok(&hub, &format!("/v1/wallets/{}?at=head", h(&w)));
    let d = &j["data"];
    assert_eq!(d["wallet"], h(&w));
    assert_eq!(d["balance"], (250 * X18).to_string());
    assert_eq!(d["timeMs"].as_u64(), Some(head_ms));
    assert_eq!(d["seq"], 3);
    assert_eq!(d["policy"]["members"][2]["kindName"], "helper");
    assert_eq!(
        d["policy"]["rules"]["policy"],
        json!({ "any": [{ "all": [{ "member": 0 }, { "member": 1 }] }, { "all": [{ "member": 0 }, { "member": 2 }] }] })
    );
    assert_eq!(d["policy"]["soloStop"], J::Null);
    assert_eq!(d["everyday"]["usedNow"], (15 * X18).to_string());
    assert_eq!(d["everyday"]["left"], (85 * X18).to_string());
    assert_eq!(d["everyday"]["fullAtMs"].as_u64(), Some(head_ms - 21_600_000 + 34_560_000));
    assert_eq!((d["lock"].is_null(), d["pending"].is_null()), (true, true));
    assert_eq!(d["lockCooldown"], json!([]));
    assert_eq!(d["soloStopAgainAtMs"].as_u64(), Some(head_ms + 29 * DAY_MS));
    // The finalized read is its own block's: the same records, its time.
    let f = ok(&hub, &format!("/v1/wallets/{}", h(&w)));
    assert_eq!(f["read"]["at"], "finalized");
    assert!(f["data"]["timeMs"].as_u64() < Some(head_ms));
}

#[test]
fn a_lock_held_by_a_waiting_recovery_and_a_due_change_in_force() {
    let mut s = state();
    let head_ms = views_of(&s, None).head.at.time_ms;
    let w = p();
    // B locked 8 days ago (lapsed a day ago), but R's recovery, started
    // before the lapse, still waits: the lock holds.
    let mut rec = WalletRecord::first(default_policy());
    rec.locks = LockRecord {
        lock: Some(Lock {
            locker: b(),
            confirmed: false,
            since_ms: head_ms - 8 * DAY_MS,
            lapse_at_ms: head_ms - DAY_MS,
        }),
        cooldown: vec![(r(), head_ms + DAY_MS), ([0xEE; 20], head_ms - 1)],
    };
    let recovered = WalletPolicy::from_rules(
        vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(&[0xD1; 20]) }],
        vec![
            (class::MONEY, vec![PolicyNode::new(node::MEMBER, vec![], vec![0])]),
            (class::POLICY, vec![PolicyNode::new(node::MEMBER, vec![], vec![0])]),
        ],
        10 * X18,
        7,
    );
    rec.pending = Some(WalletPending { kind: 2, policy: recovered.clone(), applies_at_ms: head_ms + 6 * DAY_MS });
    wallet_state::put(&mut s, &w, &rec, false).unwrap();
    let hub = hub_over("wallets-lock", &s);
    let d = ok(&hub, &format!("/v1/wallets/{}?at=head", h(&w)))["data"].clone();
    assert_eq!(d["lock"]["locker"], h(&b()));
    assert_eq!((d["lock"]["live"].as_bool(), d["lock"]["heldByRecovery"].as_bool()), (Some(true), Some(true)));
    assert_eq!(d["lockCooldown"], json!([{ "member": h(&r()), "untilMs": head_ms + DAY_MS }]), "expired entry dropped");
    assert_eq!(d["pending"]["kind"], "recovery");
    assert_eq!(d["pending"]["appliesAtMs"].as_u64(), Some(head_ms + 6 * DAY_MS));
    assert_eq!(d["pending"]["policy"]["dailyLimit"], (10 * X18).to_string());

    // Once due, the recovery is the policy in force, seq + 1, and the lock
    // has ended with it.
    let mut s2 = state();
    rec.pending = Some(WalletPending { kind: 2, policy: recovered, applies_at_ms: head_ms - 1 });
    wallet_state::put(&mut s2, &w, &rec, false).unwrap();
    let hub = hub_over("wallets-due", &s2);
    let d = ok(&hub, &format!("/v1/wallets/{}?at=head", h(&w)))["data"].clone();
    assert_eq!((d["seq"].as_u64(), d["pending"].is_null(), d["lock"].is_null()), (Some(1), true, true));
    assert_eq!(d["policy"]["members"][0]["address"], h(&[0xD1; 20]));
}
