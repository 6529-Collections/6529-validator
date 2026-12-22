//! CHAIN-SPEC 8.9's `v1Weight` at identity weight: 8.1's address-account
//! weight over a day's leaves, through `consensus::weight`, case by case
//! as the vector lists them:
//! - each named wallet's weight (`address_weight`, and `account_weight`
//!   for its address account on the day `Meta.tdhCycleCurrent` names): its
//!   leaf's `identityTDH`, the `walletTDH` of a leaf of a cluster above 16
//!   wallets, 0 with no leaf; and its leaf as the day holds it;
//! - `clusterP`: both wallets of one cluster authorized, each storing the
//!   cluster's weight, and 8.1 step 3's one seat a cid, the later
//!   authorization (`roster::cid_seats`); p1 authorized alone counts it;
//! - `hotWalletKind1`: a wallet with no TDH of its own in a cluster that
//!   has some passes check 9 at its cluster's weight;
//! - `mutation`: the per-wallet share the vector's mutation stores, which
//!   these weights are not.

mod common;

use chain_exec::consensus::roster::{cid_seats, Place, SeatIn};
use chain_exec::consensus::weight::{account_weight, address_weight};
use chain_exec::tdh::{HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{self, Meta};
use chain_state::{keys, State};
use chain_tx::hash::{unhex, unhex32, B32};
use chain_tx::ops::code;
use chain_tx::rules::Rules;
use serde_json::Value as Json;

const DAY: u32 = 20_770;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

fn n(v: &Json) -> u64 {
    u64::try_from(common::int(v)).unwrap()
}

fn wallet(v: &Json) -> [u8; 20] {
    unhex(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn leaf(w: [u8; 20], j: &Json) -> TdhLeaf {
    TdhLeaf {
        wallet: w,
        cid: unhex32(j["cid"].as_str().unwrap()).unwrap(),
        identity_tdh: n(&j["identityTDH"]),
        wallet_tdh: n(&j["walletTDH"]),
        wallet_count: n(&j["walletCount"]) as u8,
    }
}

fn account_of(w: &[u8; 20]) -> B32 {
    let mut a = [0u8; 32];
    a[12..].copy_from_slice(w);
    a
}

#[test]
fn v1_weight() {
    let v = vectors();
    let x = &v["8"]["v1Weight"];
    let leaves: Vec<TdhLeaf> = x["leaves"].as_array().unwrap().iter().map(|l| leaf(wallet(&l["wallet"]), l)).collect();
    let mut held = HeldLists::new();
    let day = held.insert_lists(DAY, Lists { leaves, ..Lists::default() }).unwrap();
    let mut s = State::new();
    typed::put(&mut s, &keys::tdh_day(DAY), &day.tdh_day()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
    // Each named case, as many as the vector lists.
    let cases = x["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    let mut by_name = std::collections::BTreeMap::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let w = wallet(&c["wallet"]);
        let want = n(&c["weight"]);
        assert_eq!(address_weight(&held, &day, &w).unwrap(), want, "{name}");
        assert_eq!(account_weight(&s, &held, &account_of(&w)).unwrap(), want, "{name}: its address account");
        match &c["leaf"] {
            Json::Null => {
                assert_eq!(want, 0, "{name}: no leaf, no weight");
                assert_eq!(chain_exec::tdh::leaf_now(&s, &held, &w).unwrap(), None, "{name}");
            }
            l => assert_eq!(leaf(w, l), chain_exec::tdh::leaf_now(&s, &held, &w).unwrap().unwrap(), "{name}"),
        }
        assert!(by_name.insert(name.to_string(), (w, want)).is_none(), "{name} twice");
    }
    let weight = |name: &str| by_name[name].1;
    // clusterP: p1 and p2 store the cluster's weight; step 3 seats the
    // later authorization, at it, and leaves the other out; p1 alone
    // counts it.
    let p = &x["clusterP"];
    let both = &p["bothAuthorized"];
    let cid_p = leaf(by_name["p1"].0, &cases.iter().find(|c| c["name"] == "p1").unwrap()["leaf"]).cid;
    let seat_in = |name: &str| SeatIn {
        account: account_of(&by_name[name].0),
        weight: weight(name),
        authorized_ms: n(&both["authorizedMs"][name]),
        place: Place::Cluster(cid_p, weight(name)),
    };
    for name in ["p1", "p2"] {
        assert_eq!(weight(name), n(&both["stored"][name]), "clusterP: {name} stores the cluster's weight");
    }
    let seats = cid_seats(&[seat_in("p1"), seat_in("p2")]);
    for name in ["p1", "p2"] {
        let got = seats.get(&account_of(&by_name[name].0)).copied().unwrap_or(0);
        assert_eq!(got, n(&both["counted"][name]), "clusterP: {name}'s count with both authorized");
    }
    let alone = cid_seats(&[seat_in("p1")]);
    assert_eq!(
        alone.get(&account_of(&by_name["p1"].0)).copied(),
        Some(n(&p["p1Alone"]["counted"])),
        "clusterP: p1 alone"
    );
    // hotWalletKind1: a wallet of no TDH of its own in a cluster of some
    // weighs its cluster's, above 0, so check 9 passes it.
    let hot = &x["hotWalletKind1"];
    let hw = wallet(&hot["wallet"]);
    let check9 = account_weight(&s, &held, &account_of(&hw)).unwrap();
    assert_eq!(check9, n(&hot["check9Weight"]));
    assert!(check9 > 0 && by_name.values().any(|(w, _)| *w == hw));
    // The mutation's per-wallet weights are not these.
    let m = &x["mutation"];
    for (name, mw) in m["weights"].as_object().unwrap() {
        assert_ne!(weight(name), n(mw), "the mutation's {name}");
    }
    // The gate: rule version 1 accepts BALANCE_TRANSFER alone, so no
    // identity exists to weigh, and every account it weighs is an address
    // account.
    let v1 = Rules::v1([0; 32]);
    assert_eq!(v1.ops, vec![(code::BALANCE_TRANSFER, 1)]);
    assert!(!v1.ops.iter().any(|(c, _)| *c == code::IDENTITY_CREATE));
}
