//! P61's read routes of a private group (rule version 18),
//! `private-groups/{g}` and `private-groups/by-wave/{wave}`, over a state
//! built here: wave W with group G at epoch 2 (top epoch 3, its window
//! full, part of today's cap spent), paid by identity 1 from its second
//! wallet; wave W2 with no group. The rule set is the one with private
//! groups (`chain_tx::private_groups::preview`). The payer index's routes,
//! `private-groups/by-payer/{p}` and `by-payer-wallet/{address}`, read the
//! same state with two groups more (`payers_state`).

use chain_exec::typed::{GroupMark, KeyEpoch, PrivateGroup, Wave, WaveGroup};
use chain_tx::ops::code;
use chain_tx::private_groups as pg;
use chain_tx::wave_ops::wave;

use super::*;
use crate::api_mode::private_groups as route;

const G: B32 = [0x47; 32];
const W: B32 = [0x57; 32];
const W2: B32 = [0x58; 32];
const G2: B32 = [0x49; 32];
const G3: B32 = [0x4a; 32];
const HOUR: u64 = 3_600_000;

/// The finalized read's block time (slot 10), which every route here reads.
fn tau() -> u64 {
    schedule().slot_start_ms(10).unwrap()
}

fn groups_state() -> State {
    let mut s = state();
    let now = tau();
    let open = |controller: B32| Wave { controller, status: wave::OPEN, policy_version: 3, ..Wave::default() };
    typed::put(&mut s, &keys::wave(&W), &open(pid(1))).unwrap();
    typed::put(&mut s, &keys::wave(&W2), &open(pid(2))).unwrap();
    let today = u32::try_from(now / pg::DAY_MS).unwrap();
    let group = PrivateGroup {
        wave_id: W,
        class: pg::RULE,
        disclosure: pg::PUBLIC,
        epoch: 2,
        top_epoch: 3,
        commit_key: [9; 32],
        key_source: pg::EXPORTER,
        inbox_key: [5; 32],
        relay: [6; 32],
        payer: pid(1),
        payer_wallet: wallet(2),
        pay_until_ms: now + pg::DAY_MS,
        cap_asset: pg::preview(NID).currency_asset,
        day_cap: 1_000,
        day: today,
        day_spent: 700,
        window_start_ms: now - HOUR / 2,
        commits_in_window: pg::MAX_COMMITS_PER_HOUR,
        created_ms: now - 3 * HOUR,
        status: pg::ACTIVE,
        ..PrivateGroup::default()
    };
    typed::put(&mut s, &keys::private_group(&G), &group).unwrap();
    typed::put(&mut s, &keys::wave_group(&W), &WaveGroup { g: G }).unwrap();
    for (n, status, included_ms) in
        [(1, pg::PENDING, now - 2 * HOUR), (2, pg::PENDING, now - HOUR / 6), (3, pg::REPAIRED, now - HOUR / 12)]
    {
        let k = KeyEpoch {
            entry_hash: [n as u8; 32],
            ref_slot: 4,
            included_ms,
            status,
            proposals: 1,
            ..KeyEpoch::default()
        };
        typed::put(&mut s, &keys::key_epoch(&G, n), &k).unwrap();
    }
    let mark = GroupMark { last_repair_ms: now - HOUR / 4, last_join_ms: 0 };
    typed::put(&mut s, &keys::group_mark(&G, &pid(1)), &mark).unwrap();
    s
}

fn groups_hub(name: &str) -> Arc<Hub> {
    hub_over(name, &groups_state())
}

/// A hub whose views read `s` under the rule set with private groups.
fn hub_over(name: &str, s: &State) -> Arc<Hub> {
    let hub = hub(name);
    hub.set_views(group_views(s));
    hub
}

/// Views of `s` under the rule set with private groups.
fn group_views(s: &State) -> Views {
    let sched =
        Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|_| pg::preview(NID));
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

/// A group by its handle: its record with the window and day as the next
/// check rolls them, its key's id, its payer able to pay, its KeyEpoch
/// records (FINAL by W_FINAL), the wave's state, and what a commit and a
/// proposal reserve; `?for=` adds the identity's rights and marks.
#[test]
fn a_group_reads_by_its_handle_with_its_epochs_wave_and_reserves() {
    let hub = groups_hub("groups-route-handle");
    let d = ok(&hub, &format!("/v1/private-groups/{}?for={}", h32(&G), h32(&pid(1))))["data"].clone();
    let g = &d["group"];
    assert_eq!((g["epoch"].clone(), g["topEpoch"].clone()), (json!(2), json!(3)));
    assert_eq!(g["commitKeyId"], h32(&pg::epoch_key_id(&[9; 32])));
    assert_eq!((g["class"].clone(), g["disclosure"].clone()), (json!("rule"), json!("public")));
    assert_eq!((g["payer"].clone(), g["payerWallet"].clone()), (json!(h32(&pid(1))), json!(h(&wallet(2)))));
    assert_eq!((g["payerActive"].clone(), g["capInForce"].clone()), (json!(true), json!(true)));
    assert_eq!((g["dayCap"].clone(), g["spentToday"].clone()), (json!("1000"), json!("700")));
    assert_eq!((g["commitsThisHour"].clone(), g["windowFull"].clone()), (json!(12), json!(true)));
    assert_eq!((g["status"].clone(), g["successor"].clone()), (json!("active"), J::Null));
    let epochs = d["epochs"].as_array().unwrap();
    assert_eq!(epochs.iter().map(|e| e["n"].as_u64().unwrap()).collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(
        epochs.iter().map(|e| e["final"].clone()).collect::<Vec<_>>(),
        [json!(true), json!(false), json!(false)]
    );
    assert_eq!(epochs[2]["status"], "repaired");
    let w = &d["wave"];
    assert_eq!((w["open"].clone(), w["controller"].clone()), (json!(true), json!(h32(&pid(1)))));
    assert_eq!((w["policyVersion"].clone(), w["readGroupSet"].clone()), (json!(3), json!(false)));
    let f = &d["for"];
    assert_eq!((f["isManager"].clone(), f["lastRepairMs"].clone()), (json!(true), json!(tau() - HOUR / 4)));
    let (commit, proposal) = (&d["reserve"]["commit"], &d["reserve"]["proposal"]);
    assert!(commit.as_str().unwrap().parse::<u128>().unwrap() > proposal.as_str().unwrap().parse::<u128>().unwrap());
    assert_eq!(get(&hub, &format!("/v1/private-groups/{}", h32(&[0x48; 32]))).status, 404);
}

/// A wave's group by the wave's id; a wave with none reads `group: null`
/// and no epochs; no such wave is 404.
#[test]
fn a_waves_group_reads_by_the_wave() {
    let hub = groups_hub("groups-route-wave");
    let d = ok(&hub, &format!("/v1/private-groups/by-wave/{}", h32(&W)))["data"].clone();
    assert_eq!(d["group"]["g"], h32(&G));
    let d = ok(&hub, &format!("/v1/private-groups/by-wave/{}?for={}", h32(&W2), h32(&pid(2))))["data"].clone();
    assert_eq!((d["group"].clone(), d["epochs"].clone()), (J::Null, json!([])));
    assert_eq!((d["wave"]["controller"].clone(), d["for"]["isManager"].clone()), (json!(h32(&pid(2))), json!(true)));
    assert_eq!(d["for"]["lastRepairMs"], 0);
    assert_eq!(get(&hub, &format!("/v1/private-groups/by-wave/{}", h32(&[0x59; 32]))).status, 404);
}

/// The group's payer made a champion since it began to pay pays for no
/// entry (step 9's "No champion"), so the read says `payerActive` false.
#[test]
fn a_champion_payer_reads_as_not_paying() {
    let mut s = groups_state();
    let p = typed::get::<Principal, _>(&s, &keys::principal(&pid(1))).unwrap();
    let champion = Principal { flags: chain_tx::champions::PRINCIPAL_CHAMPION, ..p };
    typed::put(&mut s, &keys::principal(&pid(1)), &champion).unwrap();
    let hub = hub_over("groups-route-champion", &s);
    let d = ok(&hub, &format!("/v1/private-groups/{}", h32(&G)))["data"].clone();
    assert_eq!(d["group"]["payerActive"], json!(false));
}

/// What a commit reserves: the vectors' `defaultCap` (vectors-private-
/// groups.json): a commit is 463 bytes, and at its ceiling maxWork it
/// reserves 463 b1 + ceiling b2, here at the floors.
#[test]
fn a_commit_reserves_its_bytes_and_ceiling_at_the_base_fees() {
    let rules = pg::preview(NID);
    let fee_rules = chain_node::read::fee_rules_of(&rules).unwrap();
    let (b1, b2) = fee_rules.txs_base_fees(&crate::fees::floors(&fee_rules)).unwrap();
    let (_, ceiling) = pg::max_work_range(code::KEY_EPOCH_COMMIT, &rules).unwrap();
    let bytes = route::entry_bytes(&NID, &route::widest_commit(), ceiling).unwrap();
    assert_eq!(bytes, 463);
    let (commit, proposal) = route::reserves(&rules, None).unwrap();
    assert_eq!(commit, u128::from(bytes) * b1 + u128::from(ceiling) * b2);
    assert!(proposal < commit);
}

/// [`groups_state`] with two groups more: G2, restarted into G, paid by
/// identity 1 from its first wallet; and G3, of wave W2, paid by identity
/// 2 from its wallet.
fn payers_state() -> State {
    let mut s = groups_state();
    let g = typed::get::<PrivateGroup, _>(&s, &keys::private_group(&G)).unwrap();
    let g2 = PrivateGroup { payer_wallet: wallet(1), status: pg::RESTARTED, successor: G, ..g.clone() };
    let g3 = PrivateGroup { wave_id: W2, payer: pid(2), payer_wallet: wallet(3), ..g };
    typed::put(&mut s, &keys::private_group(&G2), &g2).unwrap();
    typed::put(&mut s, &keys::private_group(&G3), &g3).unwrap();
    s
}

/// The handles a page of the payer index lists, in order.
fn handles(page: &J) -> Vec<J> {
    page["data"].as_array().unwrap().iter().map(|r| r["g"].clone()).collect()
}

/// The payer index (P61 "Private groups", outside consensus): the groups
/// an identity pays for and those a wallet pays for, by handle, each as
/// `private-groups/{g}` shows it, a restarted one by its status. One that
/// pays for none reads an empty list; a page of one gives its cursor, and
/// the page after it the rest.
#[test]
fn the_payer_index_lists_the_groups_an_identity_or_a_wallet_pays_for() {
    let hub = hub_over("groups-route-payers", &payers_state());
    let by_payer = |p: &B32, query: &str| ok(&hub, &format!("/v1/private-groups/by-payer/{}{query}", h32(p)));
    let by_wallet = |w: &[u8; 20]| ok(&hub, &format!("/v1/private-groups/by-payer-wallet/{}", h(w)));
    let d = by_payer(&pid(1), "");
    assert_eq!(handles(&d), [json!(h32(&G)), json!(h32(&G2))]);
    assert_eq!(d["data"][0]["status"], "active");
    assert_eq!(d["data"][1]["status"], "restarted");
    assert_eq!(d["data"][0]["payerWallet"], h(&wallet(2)));
    assert_eq!(d["next"], J::Null);
    let d = by_payer(&pid(2), "");
    assert_eq!(handles(&d), [json!(h32(&G3))]);
    assert_eq!(d["data"][0]["waveId"], h32(&W2));
    assert_eq!(d["data"][0]["payerActive"], json!(true));
    for (w, g) in [(wallet(2), G), (wallet(1), G2), (wallet(3), G3)] {
        assert_eq!(handles(&by_wallet(&w)), [json!(h32(&g))], "{}", h(&w));
    }
    assert_eq!(by_payer(&pid(3), "")["data"], json!([]));
    assert_eq!(by_wallet(&wallet(4))["data"], json!([]));
    let first = by_payer(&pid(1), "?limit=1");
    assert_eq!((handles(&first), first["next"].clone()), (vec![json!(h32(&G))], json!(h32(&G))));
    let rest = by_payer(&pid(1), &format!("?limit=1&after={}", h32(&G)));
    assert_eq!((handles(&rest), rest["next"].clone()), (vec![json!(h32(&G2))], J::Null));
    assert_eq!(get(&hub, "/v1/private-groups/by-payer-wallet/0x12").status, 400);
}

/// The hub keeps a state's payer index by the state's two roots, so a read
/// of a state whose records differ builds it again: after a PAYER_SET
/// makes identity 1 G3's payer from its second wallet, identity 2 pays for
/// nothing and identity 1 for G3 as well; the first state, read again,
/// still has G3 under identity 2.
#[test]
fn the_payer_index_follows_the_state_it_reads() {
    let before = payers_state();
    let mut after = before.fork();
    let g3 = typed::get::<PrivateGroup, _>(&after, &keys::private_group(&G3)).unwrap();
    let moved = PrivateGroup { payer: pid(1), payer_wallet: wallet(2), ..g3 };
    typed::put(&mut after, &keys::private_group(&G3), &moved).unwrap();
    let hub = hub_over("groups-route-payers-follow", &before);
    let paid_by = |p: u8| handles(&ok(&hub, &format!("/v1/private-groups/by-payer/{}", h32(&pid(p)))));
    let by_wallet = |w: [u8; 20]| handles(&ok(&hub, &format!("/v1/private-groups/by-payer-wallet/{}", h(&w))));
    assert_eq!(paid_by(2), [json!(h32(&G3))]);
    hub.set_views(group_views(&after));
    assert_eq!(paid_by(2), Vec::<J>::new());
    assert_eq!(paid_by(1), [json!(h32(&G)), json!(h32(&G2)), json!(h32(&G3))]);
    assert_eq!(by_wallet(wallet(3)), Vec::<J>::new());
    assert_eq!(by_wallet(wallet(2)), [json!(h32(&G)), json!(h32(&G3))]);
    hub.set_views(group_views(&before));
    assert_eq!(paid_by(2), [json!(h32(&G3))]);
}
