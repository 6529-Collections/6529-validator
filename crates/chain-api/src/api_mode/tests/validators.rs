//! `GET /v1/identities/{p}/validators` and `/v1/wallets/{W}/validators`:
//! an identity's validators from this node's state, by the five tests of
//! an account that runs one; which wallet stands for it, judged at the
//! next roster fix; 404 `no_identity` for no such identity on both, and
//! `not_found` only for a path no route has; pinned reads; and a node's
//! identity route answering as API mode.

use chain_exec::money::credit;
use chain_exec::typed::{AuthSource, BlsKey, Bucket, Incident, KeyAuth, KeyAuthAt, ValidatorAuth, ValidatorSeat};
use chain_exec::wallet::WalletRecord;
use chain_state::keys::HolderKind;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::wallet_rules::WalletPolicy;

use super::*;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// One key of an account's list: its id's last byte, which is also every
/// byte of its public key (so its code is that byte four times), its
/// share, its status and its KeyAuth day.
struct K {
    id: u8,
    share: u16,
    status: u8,
    day: u32,
}

fn named(id: u8, share: u16, day: u32) -> K {
    K { id, share, status: KeyAuth::NAMED, day }
}

fn dropped(id: u8, day: u32) -> K {
    K { id, share: 0, status: KeyAuth::DROPPED, day }
}

fn key_id(n: u8) -> B32 {
    let mut k = [0x6b; 32];
    k[31] = n;
    k
}

/// What an account's ValidatorAuth holds besides its keys.
struct Auth {
    version: u64,
    weight: u64,
    authorized_ms: u64,
    last_vote_ms: u64,
}

/// Account `a`'s applied authorization with `list` in KeyAuthAt order:
/// ValidatorAuth with its NAMED count, its list's length and a candidate
/// place while it names one; each key's KeyAuthAt and KeyAuth.
fn applied(s: &mut State, a: &B32, w: [u8; 20], list: &[K], x: Auth) {
    let named = list.iter().filter(|k| k.status == KeyAuth::NAMED).count() as u8;
    let va = ValidatorAuth {
        auth_version: x.version,
        auth_day: 2,
        wallet: w,
        keys: named,
        listed: list.len() as u8,
        candidate_at: u32::from(named > 0),
        weight: x.weight,
        weight_day: TDH_DAY,
        authorized_ms: x.authorized_ms,
        last_vote_ms: x.last_vote_ms,
        ..ValidatorAuth::default()
    };
    typed::put(s, &keys::validator_auth(a), &va).unwrap();
    for (i, k) in list.iter().enumerate() {
        let id = key_id(k.id);
        typed::put(s, &keys::key_auth_at(a, i as u8), &KeyAuthAt { key_id: id }).unwrap();
        let ka = KeyAuth {
            account: *a,
            pubkey: BlsKey([k.id; 48]),
            share: k.share,
            status: k.status,
            changed_day: k.day,
            index: i as u8,
        };
        typed::put(s, &keys::key_auth(&id), &ka).unwrap();
    }
}

/// The finalized read's block time, and the `leaseMs` and currency of the
/// rule set at its slot.
fn read_at(sched: &Schedule) -> (u64, u64, B32) {
    let v = views_with(&State::new(), None, sched.clone());
    let r = sched.rules_at(v.finalized.at.slot).unwrap();
    (v.finalized.at.time_ms, r.lease_ms, r.currency_asset)
}

fn path(p: &B32) -> String {
    format!("/v1/identities/{}/validators", h32(p))
}

fn stand(w: [u8; 20], how: &str) -> J {
    json!({ "wallet": h(&w), "account": h32(&address_word(&w)), "how": how })
}

/// A one-member policy for MONEY and POLICY, its member wallet `w`.
fn one(w: [u8; 20]) -> typed::AccountPolicy {
    let member = PolicyMember { kind: 1, id: address_word(&w) };
    let node = vec![PolicyNode::new(1, vec![], vec![0])];
    typed::AccountPolicy {
        policy: Policy::from_rules(vec![member], vec![(1, node.clone()), (2, node)]),
        pending: None,
        seq: 0,
    }
}

/// Identity A's wallets: wallet 1 runs two validators (5,000 and 5,000,
/// a third key dropped), kept running by its keys' last vote though it
/// authorized more than a lease ago; wallet 2's authorization lapsed at
/// the read's time exactly. Key 0x1a's bucket, its vesting and wallet 1's
/// balance.
fn two_wallets() -> State {
    let mut s = state();
    let (now, lease, cur) = read_at(&schedule());
    let (a1, a2) = (address_word(&wallet(1)), address_word(&wallet(2)));
    let list = [named(0x1a, 5_000, 2), named(0x1b, 5_000, 3), dropped(0x1c, 3)];
    let x = Auth { version: 4, weight: 900, authorized_ms: now - lease - DAY, last_vote_ms: now - HOUR };
    applied(&mut s, &a1, wallet(1), &list, x);
    let x = Auth { version: 2, weight: 400, authorized_ms: now - lease - DAY, last_vote_ms: now - lease };
    applied(&mut s, &a2, wallet(2), &[named(0x2a, 10_000, 1)], x);
    let b = Bucket { index: 1, last_day: 3, cycle: 2, award: 1_234, ..Bucket::default() };
    typed::put(&mut s, &keys::bucket(&a1, &key_id(0x1a)), &b).unwrap();
    credit(&mut s, HolderKind::Unvested, &chain_exec::awards::holder(&a1, &key_id(0x1a)), &cur, 48).unwrap();
    credit(&mut s, HolderKind::Address, &a1, &cur, 9).unwrap();
    s
}

#[test]
fn an_identitys_validators_by_id_and_by_wallet() {
    let s = two_wallets();
    let (now, lease, _) = read_at(&schedule());
    let hub = hub("validators-two");
    hub.set_views(views_of(&s, None));
    let p = pid(1);
    let j = ok(&hub, &path(&p));
    let d = &j["data"];
    assert_eq!(d["principalId"], h32(&p));
    assert_eq!(d["day"], TDH_DAY);
    assert_eq!(d["count"], 2, "wallet 1's two named keys; wallet 2's lease ended: {d}");
    assert_eq!(d["standsFor"], stand(wallet(1), "chain"));
    assert_eq!(d["identityAccount"], J::Null);
    let k = |n: u8, share: u16, status: &str, day: J, awards: J| {
        json!({
            "keyId": h32(&key_id(n)),
            "code": format!("{n:02x}{n:02x}{n:02x}{n:02x}"),
            "share": share,
            "status": status,
            "namedDay": day,
            "awards": awards,
        })
    };
    let awards = json!({ "lastDay": 3, "settledDay": 2, "lastAmount": "1234", "vesting": "48" });
    assert_eq!(
        d["wallets"],
        json!([
            {
                "wallet": h(&wallet(1)),
                "state": "candidate",
                "runs": true,
                "leaseEndsMs": now - HOUR + lease,
                "authVersion": 4,
                "weight": "900",
                "spendable": "9",
                "keys": [
                    k(0x1a, 5_000, "named", json!(2), awards),
                    k(0x1b, 5_000, "named", json!(3), J::Null),
                    k(0x1c, 0, "dropped", J::Null, J::Null),
                ],
            },
            {
                "wallet": h(&wallet(2)),
                "state": "applied",
                "runs": false,
                "leaseEndsMs": now,
                "authVersion": 2,
                "weight": "400",
                "spendable": "0",
                "keys": [k(0x2a, 10_000, "named", json!(1), J::Null)],
            },
        ])
    );
    assert_eq!(d["wallets"][0]["keys"][0]["code"], "1a1a1a1a", "node-ui's code: the key's last 4 bytes");
    // By either wallet: the same answer.
    for w in [wallet(1), wallet(2)] {
        let by = ok(&hub, &format!("/v1/wallets/{}/validators", h(&w)));
        assert_eq!(by["data"], j["data"]);
    }
    // One millisecond more of lease and wallet 2 runs too.
    let mut s = s;
    let x = Auth { version: 2, weight: 400, authorized_ms: now - lease - DAY, last_vote_ms: now - lease + 1 };
    applied(&mut s, &address_word(&wallet(2)), wallet(2), &[named(0x2a, 10_000, 1)], x);
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &path(&p))["data"].clone();
    assert_eq!((d["count"].clone(), d["wallets"][1]["state"].clone()), (json!(3), json!("candidate")));
}

/// Tests 2 and 5: a wallet whose authorization names no key, or whose
/// weight is 0, is applied and doesn't run, with its lease alive.
#[test]
fn a_wallet_with_no_named_key_or_no_weight_does_not_run() {
    let mut s = state();
    let (now, _, _) = read_at(&schedule());
    let p = pid(5);
    identity(&mut s, &p, &[wallet(5), wallet(6)], "");
    let (a5, a6) = (address_word(&wallet(5)), address_word(&wallet(6)));
    let alive = |weight| Auth { version: 1, weight, authorized_ms: now - HOUR, last_vote_ms: 0 };
    applied(&mut s, &a5, wallet(5), &[named(0x5a, 10_000, 2)], alive(0));
    applied(&mut s, &a6, wallet(6), &[dropped(0x6a, 3)], alive(500));
    let hub = hub("validators-not-running");
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &path(&p))["data"].clone();
    let states = |d: &J| (d["wallets"][0]["state"].clone(), d["wallets"][1]["state"].clone());
    assert_eq!(states(&d), (json!("applied"), json!("applied")), "{d}");
    assert_eq!((d["wallets"][0]["runs"].clone(), d["wallets"][1]["runs"].clone()), (json!(false), json!(false)));
    assert_eq!((d["count"].clone(), d["standsFor"].clone()), (json!(0), J::Null));
    assert_eq!(d["wallets"][0]["weight"], "0");
    assert_eq!(d["wallets"][1]["keys"][0]["status"], "dropped");
    // Weight above 0: wallet 5 runs.
    applied(&mut s, &a5, wallet(5), &[named(0x5a, 10_000, 2)], alive(1));
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &path(&p))["data"].clone();
    assert_eq!(states(&d), (json!("candidate"), json!("applied")));
    assert_eq!((d["count"].clone(), d["standsFor"].clone()), (json!(1), stand(wallet(5), "chain")));
    // A named key: wallet 6 runs too.
    applied(&mut s, &a6, wallet(6), &[named(0x6a, 10_000, 3)], alive(500));
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &path(&p))["data"].clone();
    assert_eq!((states(&d), d["count"].clone()), ((json!("candidate"), json!("candidate")), json!(2)));
}

#[test]
fn an_identity_with_no_validators_reads_count_0() {
    let hub = hub("validators-none");
    let p = pid(2);
    let d = ok(&hub, &path(&p))["data"].clone();
    assert_eq!(
        d,
        json!({
            "principalId": h32(&p),
            "day": TDH_DAY,
            "standsFor": null,
            "count": 0,
            "wallets": [{
                "wallet": h(&wallet(3)),
                "state": "none",
                "runs": false,
                "leaseEndsMs": null,
                "authVersion": null,
                "weight": null,
                "spendable": "0",
                "keys": [],
            }],
            "identityAccount": null,
        })
    );
    assert_eq!(ok(&hub, &format!("/v1/wallets/{}/validators", h(&wallet(3))))["data"], d);
}

/// Test 1 (the module doc's): the identity's own account, its principal
/// id, runs a validator as its wallets do, and its named keys count. Its
/// row's `spendable` is the identity's own balance, its Principal
/// holder's.
#[test]
fn an_identitys_own_account_runs_and_counts() {
    let mut s = state();
    let (now, lease, cur) = read_at(&schedule());
    let p = pid(3);
    let x = Auth { version: 1, weight: 700, authorized_ms: now - HOUR, last_vote_ms: 0 };
    applied(&mut s, &p, [0; 20], &[named(0x3a, 10_000, 2)], x);
    credit(&mut s, HolderKind::Principal, &p, &cur, 11).unwrap();
    let hub = hub("validators-own");
    hub.set_views(views_of(&s, None));
    // Only the identity's own account runs.
    let d = ok(&hub, &path(&p))["data"].clone();
    assert_eq!(d["count"], 1, "{d}");
    assert_eq!(d["wallets"][0]["state"], "none");
    assert_eq!(d["standsFor"], json!({ "wallet": null, "account": h32(&p), "how": "chain" }));
    assert_eq!(
        d["identityAccount"],
        json!({
            "account": h32(&p),
            "state": "candidate",
            "runs": true,
            "leaseEndsMs": now - HOUR + lease,
            "authVersion": 1,
            "weight": "700",
            "spendable": "11",
            "keys": [{
                "keyId": h32(&key_id(0x3a)),
                "code": "3a3a3a3a",
                "share": 10_000,
                "status": "named",
                "namedDay": 2,
                "awards": null,
            }],
        })
    );
    // Its wallet runs two more: three in all, the own account still the one.
    let a4 = address_word(&wallet(4));
    let x = Auth { version: 1, weight: 300, authorized_ms: now - HOUR, last_vote_ms: 0 };
    applied(&mut s, &a4, wallet(4), &[named(0x4a, 5_000, 2), named(0x4b, 5_000, 2)], x);
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &path(&p))["data"].clone();
    assert_eq!((d["count"].clone(), d["standsFor"]["account"].clone()), (json!(3), json!(h32(&p))));
    // The own account's lease ended: the wallet's two, and it stands.
    let x = Auth { version: 1, weight: 700, authorized_ms: now - lease, last_vote_ms: 0 };
    applied(&mut s, &p, [0; 20], &[named(0x3a, 10_000, 2)], x);
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &path(&p))["data"].clone();
    assert_eq!((d["count"].clone(), d["standsFor"].clone()), (json!(2), stand(wallet(4), "chain")));
    let own = &d["identityAccount"];
    assert_eq!((own["state"].clone(), own["runs"].clone()), (json!("applied"), json!(false)));
}

/// No such identity is 404 `no_identity` on both routes, never
/// `not_found`: a gateway without these routes answers `not_found` (no
/// such route), so a page tells the two apart. A path below them is
/// `not_found` here too.
#[test]
fn no_identity_on_both_routes_and_not_found_only_for_no_route() {
    let hub = hub("validators-refusals");
    let code = |path: &str| {
        let r = get(&hub, path);
        (r.status, r.json()["error"]["code"].clone())
    };
    let no_identity = (404, json!("no_identity"));
    assert_eq!(code(&path(&[0xEE; 32])), no_identity);
    assert_eq!(code(&format!("/v1/wallets/{}/validators", h(&wallet(9)))), no_identity, "a wallet in no identity");
    let not_found = (404, json!("not_found"));
    assert_eq!(code(&format!("{}/x", path(&pid(1)))), not_found);
    assert_eq!(code(&format!("/v1/wallets/{}/validators/x", h(&wallet(1)))), not_found);
    assert_eq!(get(&hub, "/v1/identities/0x12/validators").status, 400);
    assert_eq!(get(&hub, "/v1/wallets/0x12/validators").status, 400);
}

/// `at` and `?height=`: a pinned read takes the views that held the
/// height, the head its own.
#[test]
fn a_validators_read_pinned_to_a_height_takes_the_views_that_held_it() {
    let hub = hub("validators-pinned");
    let then = two_wallets();
    hub.set_views(views_of(&then, None));
    // A later pass: wallet 1 dropped key 0x1b and finality moved to 20.
    let mut s = then.fork();
    let (now, lease, _) = read_at(&schedule());
    let list = [named(0x1a, 10_000, 2), dropped(0x1b, 4)];
    let x = Auth { version: 5, weight: 900, authorized_ms: now - lease - DAY, last_vote_ms: now - HOUR };
    applied(&mut s, &address_word(&wallet(1)), wallet(1), &list, x);
    let mut v = views_of(&s, None);
    v.finalized.at.height = 20;
    v.head.at.height = 22;
    hub.set_views(v);
    let p = pid(1);
    let at = |q: &str| {
        let j = ok(&hub, &format!("{}{q}", path(&p)));
        (j["read"]["height"].clone(), j["data"]["count"].clone(), j["data"]["wallets"][0]["authVersion"].clone())
    };
    assert_eq!(at(""), (json!(20), json!(1), json!(5)));
    assert_eq!(at("?height=10"), (json!(10), json!(2), json!(4)));
    assert_eq!(at("?at=head"), (json!(22), json!(1), json!(5)));
    let by_wallet = ok(&hub, &format!("/v1/wallets/{}/validators?height=10", h(&wallet(2))));
    assert_eq!((by_wallet["read"]["height"].clone(), by_wallet["data"]["count"].clone()), (json!(10), json!(2)));
    let gone = get(&hub, &format!("{}?height=3", path(&p)));
    assert_eq!((gone.status, gone.json()["error"]["code"].clone()), (409, json!("height_gone")));
}

/// Before rule version 12, or for an identity with no policy, the chain's
/// seat picks among the running wallets: the greater AuthSource, then the
/// later authorization, then the lower account.
#[test]
fn the_chain_stands_the_running_wallet_with_the_greater_source_then_the_later_authorization() {
    let mut s = state();
    let (now, lease, _) = read_at(&schedule());
    let (a1, a2) = (address_word(&wallet(1)), address_word(&wallet(2)));
    let x = |authorized_ms| Auth { version: 1, weight: 500, authorized_ms, last_vote_ms: 0 };
    applied(&mut s, &a1, wallet(1), &[named(0x1a, 10_000, 2)], x(now - DAY));
    applied(&mut s, &a2, wallet(2), &[named(0x2a, 10_000, 2)], x(now - HOUR));
    let source = |s: &mut State, a: &B32, r: u64| {
        let rec = AuthSource { source: AuthSource::CHAIN, ref_block_number: r, auth_version: 1 };
        typed::put(s, &keys::auth_source(a), &rec).unwrap();
    };
    source(&mut s, &a1, 40);
    source(&mut s, &a2, 40);
    let hub = hub("validators-chain-order");
    let stands = |s: &State| {
        hub.set_views(views_of(s, None));
        ok(&hub, &path(&pid(1)))["data"]["standsFor"].clone()
    };
    assert_eq!(stands(&s), stand(wallet(2), "chain"), "the same source: the later authorization");
    source(&mut s, &a1, 50);
    assert_eq!(stands(&s), stand(wallet(1), "chain"), "the greater source, its authorization older");
    // The same source and the same authorization time: the lower account.
    source(&mut s, &a1, 40);
    applied(&mut s, &a1, wallet(1), &[named(0x1a, 10_000, 2)], x(now - HOUR));
    assert!(a1 < a2);
    assert_eq!(stands(&s), stand(wallet(1), "chain"), "a tie: the lower account");
    applied(&mut s, &a1, wallet(1), &[named(0x1a, 10_000, 2)], x(now - lease));
    assert_eq!(stands(&s), stand(wallet(2), "chain"), "a wallet that doesn't run never stands");
    applied(&mut s, &a2, wallet(2), &[named(0x2a, 10_000, 2)], x(now - lease));
    assert_eq!(stands(&s), J::Null, "none runs");
}

/// Rule version 12: an identity with a policy stands the wallet it names
/// (`chosen`), else its single-wallet default (`default`, the identity
/// read's `seatDefault`), else none; one with no policy the chain's
/// order.
#[test]
fn under_the_seat_rule_a_policy_stands_its_chosen_or_default_wallet() {
    let sched = schedule().map_rule_sets(|r| r.clone().into_control_preview(0).with_seat());
    assert!(sched.rules_at(11).unwrap().validator_seat(), "the seat rule");
    let mut s = state();
    let (now, lease, _) = read_at(&sched);
    let (a1, a2) = (address_word(&wallet(1)), address_word(&wallet(2)));
    let x = |authorized_ms| Auth { version: 1, weight: 500, authorized_ms, last_vote_ms: 0 };
    applied(&mut s, &a1, wallet(1), &[named(0x1a, 10_000, 2)], x(now - DAY));
    applied(&mut s, &a2, wallet(2), &[named(0x2a, 10_000, 2)], x(now - HOUR));
    identity(&mut s, &pid(6), &[wallet(6)], "");
    applied(&mut s, &address_word(&wallet(6)), wallet(6), &[named(0x6a, 10_000, 2)], x(now - HOUR));
    let hub = hub("validators-seat");
    let stands = |s: &State, p: &B32| {
        hub.set_views(views_with(s, None, sched.clone()));
        ok(&hub, &path(p))["data"]["standsFor"].clone()
    };
    assert_eq!(stands(&s, &pid(1)), stand(wallet(2), "chain"), "no policy: the chain's order");
    chain_exec::policy::put(&mut s, &pid(1), &one(wallet(1))).unwrap();
    assert_eq!(stands(&s, &pid(1)), J::Null, "a policy over two wallets that names none");
    typed::put(&mut s, &keys::validator_seat(&pid(1)), &ValidatorSeat { account: a1, set_height: 6 }).unwrap();
    assert_eq!(stands(&s, &pid(1)), stand(wallet(1), "chosen"), "the seat it names, the older authorization");
    // The wallet it names stops running: still `chosen` (the fix seats
    // none for the identity), and its row says it doesn't run.
    applied(&mut s, &a1, wallet(1), &[named(0x1a, 10_000, 2)], x(now - lease));
    assert_eq!(stands(&s, &pid(1)), stand(wallet(1), "chosen"), "chosen whether or not it runs");
    let row = ok(&hub, &path(&pid(1)))["data"]["wallets"][0].clone();
    assert_eq!((row["wallet"].clone(), row["runs"].clone()), (json!(h(&wallet(1))), json!(false)));
    assert_eq!(stands(&s, &pid(6)), stand(wallet(6), "chain"), "one wallet, no policy");
    chain_exec::policy::put(&mut s, &pid(6), &one(wallet(6))).unwrap();
    assert_eq!(stands(&s, &pid(6)), stand(wallet(6), "default"), "one wallet under a policy");
    let seat_default = ok(&hub, &format!("/v1/identities/{}", h32(&pid(6))))["data"]["seatDefault"].clone();
    assert_eq!(seat_default, json!({ "account": h(&wallet(6)) }), "the identity read's");
}

/// Test 3: an account the lapse sweep took off the candidate list
/// (`candidateAt` 0) doesn't run, though its key is named, its keys' last
/// vote keeps its lease alive and its weight is above 0: no fix walks it.
#[test]
fn an_account_off_the_candidate_list_does_not_run() {
    let mut s = state();
    let (now, _, _) = read_at(&schedule());
    let p = pid(7);
    identity(&mut s, &p, &[wallet(7)], "");
    let a7 = address_word(&wallet(7));
    let x = Auth { version: 1, weight: 500, authorized_ms: now - 8 * DAY, last_vote_ms: now - HOUR };
    applied(&mut s, &a7, wallet(7), &[named(0x7a, 10_000, 2)], x);
    let hub = hub("validators-swept");
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &path(&p))["data"].clone();
    assert_eq!((d["wallets"][0]["state"].clone(), d["count"].clone()), (json!("candidate"), json!(1)), "{d}");
    assert_eq!(d["standsFor"], stand(wallet(7), "chain"));
    // The sweep takes it off the list; its keys still vote.
    let va: ValidatorAuth = typed::get(&s, &keys::validator_auth(&a7)).unwrap();
    typed::put(&mut s, &keys::validator_auth(&a7), &ValidatorAuth { candidate_at: 0, ..va }).unwrap();
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &path(&p))["data"].clone();
    let row = &d["wallets"][0];
    assert_eq!((row["state"].clone(), row["runs"].clone()), (json!("applied"), json!(false)), "{d}");
    assert_eq!((d["count"].clone(), d["standsFor"].clone()), (json!(0), J::Null));
    assert_eq!(row["keys"][0]["status"], "named", "its key still named");
}

/// `chain` is judged at the next roster fix, as `default` is: a wallet
/// that runs at the read is passed over when that fix won't take it,
/// excluded for a fault through the fix's roster day, or its lease ending
/// at the fix.
#[test]
fn the_chain_passes_over_a_wallet_the_next_fix_wont_take() {
    let mut s = state();
    let (now, lease, _) = read_at(&schedule());
    let (a1, a2) = (address_word(&wallet(1)), address_word(&wallet(2)));
    let x = |authorized_ms| Auth { version: 1, weight: 500, authorized_ms, last_vote_ms: 0 };
    applied(&mut s, &a1, wallet(1), &[named(0x1a, 10_000, 2)], x(now - DAY));
    applied(&mut s, &a2, wallet(2), &[named(0x2a, 10_000, 2)], x(now - HOUR));
    let hub = hub("validators-next-fix");
    let read = |s: &State| {
        hub.set_views(views_of(s, None));
        ok(&hub, &path(&pid(1)))["data"].clone()
    };
    assert_eq!(read(&s)["standsFor"], stand(wallet(2), "chain"), "the later authorization");
    // The next fix is today's, which makes tomorrow's roster.
    let today = u32::try_from(now / DAY).unwrap();
    let excluded = |s: &mut State, until| {
        let rec = Incident { excluded_until_day: until, ..Incident::default() };
        typed::put(s, &keys::incident(&a2), &rec).unwrap();
    };
    excluded(&mut s, today + 1);
    let d = read(&s);
    assert_eq!(d["standsFor"], stand(wallet(1), "chain"), "wallet 2 excluded through the fix's day: {d}");
    assert_eq!((d["count"].clone(), d["wallets"][1]["runs"].clone()), (json!(2), json!(true)), "it still runs");
    excluded(&mut s, today);
    assert_eq!(read(&s)["standsFor"], stand(wallet(2), "chain"), "an exclusion that ends before the fix's day");
    // Wallet 2's lease ends after the read, at the fix.
    let fix_ms = u64::from(today) * DAY + u64::from(schedule().rules_at(11).unwrap().roster_fix_ms);
    assert!(fix_ms > now);
    applied(&mut s, &a2, wallet(2), &[named(0x2a, 10_000, 2)], x(fix_ms - lease));
    let d = read(&s);
    assert_eq!(d["standsFor"], stand(wallet(1), "chain"), "a lease that ends at the fix: {d}");
    assert_eq!(d["wallets"][1]["runs"], true, "it runs at the read");
}

/// Before rule version 2 the chain's seat reads no AuthSource: the later
/// authorization, then the lower account, whatever the sources say.
#[test]
fn before_rule_version_2_the_seat_reads_no_source() {
    let v1 = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID);
    assert!(v1.rules_at(11).unwrap().version < chain_tx::rules::JOIN_RULE_VERSION);
    let mut s = state();
    let (now, _, _) = read_at(&v1);
    let (a1, a2) = (address_word(&wallet(1)), address_word(&wallet(2)));
    let x = |authorized_ms| Auth { version: 1, weight: 500, authorized_ms, last_vote_ms: 0 };
    applied(&mut s, &a1, wallet(1), &[named(0x1a, 10_000, 2)], x(now - DAY));
    applied(&mut s, &a2, wallet(2), &[named(0x2a, 10_000, 2)], x(now - HOUR));
    for (a, r) in [(a1, 50), (a2, 40)] {
        let rec = AuthSource { source: AuthSource::CHAIN, ref_block_number: r, auth_version: 1 };
        typed::put(&mut s, &keys::auth_source(&a), &rec).unwrap();
    }
    let hub = hub("validators-no-source");
    let stands = |s: &State, sched: &Schedule| {
        hub.set_views(views_with(s, None, sched.clone()));
        ok(&hub, &path(&pid(1)))["data"]["standsFor"].clone()
    };
    assert_eq!(stands(&s, &schedule()), stand(wallet(1), "chain"), "rule version 6: the greater source");
    assert_eq!(stands(&s, &v1), stand(wallet(2), "chain"), "rule version 1: the later authorization");
    applied(&mut s, &a1, wallet(1), &[named(0x1a, 10_000, 2)], x(now - HOUR));
    assert_eq!(stands(&s, &v1), stand(wallet(1), "chain"), "a tie: the lower account");
}

/// Under the seat rule a fenced wallet, its own key out of its rules,
/// never stands, though it runs.
#[test]
fn a_fenced_wallet_never_stands_under_the_seat_rule() {
    let sched = schedule().map_rule_sets(|r| r.clone().into_control_preview(0).with_seat());
    let mut s = state();
    let (now, _, _) = read_at(&sched);
    let (a1, a2) = (address_word(&wallet(1)), address_word(&wallet(2)));
    let x = |authorized_ms| Auth { version: 1, weight: 500, authorized_ms, last_vote_ms: 0 };
    applied(&mut s, &a1, wallet(1), &[named(0x1a, 10_000, 2)], x(now - DAY));
    applied(&mut s, &a2, wallet(2), &[named(0x2a, 10_000, 2)], x(now - HOUR));
    let hub = hub("validators-fence");
    let read = |s: &State| {
        hub.set_views(views_with(s, None, sched.clone()));
        ok(&hub, &path(&pid(1)))["data"].clone()
    };
    assert_eq!(read(&s)["standsFor"], stand(wallet(2), "chain"), "no fence: the later authorization");
    // Wallet 2's rules leave its own key out.
    let other = PolicyMember { kind: MEMBER_WALLET, id: address_word(&[0xAA; 20]) };
    let nodes = vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let classes = vec![(class::MONEY, nodes.clone()), (class::POLICY, nodes)];
    let rules = WalletPolicy::from_rules(vec![other], classes, 0, 7);
    chain_exec::wallet::put(&mut s, &wallet(2), &WalletRecord::first(rules), false).unwrap();
    assert!(chain_exec::wallet::fence_of(&s, &wallet(2)).unwrap().at(now), "fenced");
    let d = read(&s);
    assert_eq!(d["standsFor"], stand(wallet(1), "chain"), "the fenced wallet passed over: {d}");
    assert_eq!(d["wallets"][1]["runs"], true, "it still runs");
}

/// Test 1: a Principal under a wallet's word makes that account an
/// identity's own, not the wallet's: the wallet's row reads `none`, and
/// the ValidatorAuth under that word neither runs for the wallet nor
/// stands.
#[test]
fn a_principal_under_a_wallets_word_is_not_that_wallets_account() {
    let mut s = state();
    let (now, _, _) = read_at(&schedule());
    let p = pid(8);
    identity(&mut s, &p, &[wallet(8)], "");
    let a8 = address_word(&wallet(8));
    let x = Auth { version: 1, weight: 500, authorized_ms: now - HOUR, last_vote_ms: 0 };
    applied(&mut s, &a8, wallet(8), &[named(0x8a, 10_000, 2)], x);
    let hub = hub("validators-principal-word");
    hub.set_views(views_of(&s, None));
    assert_eq!(ok(&hub, &path(&p))["data"]["count"], 1, "the wallet's account runs");
    // A record of all zero fields is deleted, not written: the Principal
    // names a kind and a status.
    let pr = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&a8), &pr).unwrap();
    assert!(records::exists(&s, &keys::principal(&a8)).unwrap(), "a Principal under the wallet's word");
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &path(&p))["data"].clone();
    assert_eq!(d["wallets"][0]["state"], "none", "{d}");
    assert_eq!((d["count"].clone(), d["standsFor"].clone()), (json!(0), J::Null));
}

fn info() -> crate::ChainInfo {
    crate::ChainInfo {
        state: node_api::chain::ChainState::Live,
        reason: None,
        off_detail: None,
        proposes: true,
        proposes_why: None,
        network_id: Some(NID),
        registry_domain: [0x77; 32],
        start_day: None,
        start_ms: Some(T0),
        currency: node_api::chain::Currency {
            symbol: "$fake6529".into(),
            asset_id: "0x00".into(),
            decimals: 18,
            test: true,
        },
        switch: None,
        catch_up: None,
        schedule: None,
        sync: None,
        refetch: None,
        own_turns: Vec::new(),
        own_turns_day: None,
        tdh_days: None,
    }
}

/// A node's `/api/v1/chain/id/` routes (`ChainApi::identity_route` over
/// its own hub) answer both validators routes byte for byte as API mode
/// does over the same state, refusals included.
#[test]
fn a_nodes_identity_route_answers_the_validators_as_api_mode_does() {
    use node_api::chain::ChainApi;
    let s = two_wallets();
    let local = Hub::local();
    local.set_views(views_of(&s, None));
    local.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    let own = local.clone();
    let hub_fn: crate::HubFn = Arc::new(move || Some(own.clone()));
    let node = crate::EngineChainApi::new(Arc::new(|| None), Arc::new(info)).with_identity(hub_fn);
    let api = hub("validators-node");
    api.set_views(views_of(&s, None));
    let q = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
    for (route, query, status) in [
        (format!("identities/{}/validators", h32(&pid(1))), vec![], 200),
        (format!("identities/{}/validators", h32(&pid(1))), q("at", "head"), 200),
        (format!("wallets/{}/validators", h(&wallet(2))), vec![], 200),
        (format!("identities/{}/validators", h32(&pid(2))), vec![], 200),
        (format!("identities/{}/validators", h32(&[0xEE; 32])), vec![], 404),
        (format!("wallets/{}/validators", h(&wallet(9))), vec![], 404),
    ] {
        let mine = node.identity_route("GET", &route, &query, b"");
        let req = Request { method: "GET".into(), path: format!("/v1/{route}"), query, ..Request::default() };
        let theirs = routes::handle(&api, &req, &limits());
        assert_eq!(mine.status, status, "{route}: {}", String::from_utf8_lossy(&mine.body));
        assert_eq!(mine.body, theirs.body, "{route}");
    }
}
