//! A day's roster by account for the certificate ring's popups
//! (`CycleDetail::accounts`, `node_api::ring`): on a real devnet day the
//! list adds up to the record's certificates at every moment through the
//! signing window, not only after the final pass; the one account above
//! the limit says it was cut; this node's own account is marked as the
//! certificate counts it.

mod common;

use common::*;
use node_api::ring::{RingAccount, RingLimit};
use node_api::status::{CertificateView, CycleDetail};
use node_api::Clock;
use protocol::messages::boundary;

/// The page's checks (node_api::ring): every weight adds up to W, and for
/// each of the record's certificates the accounts' signed weights are its
/// own weights, this node's apart.
fn check(d: &CycleDetail, cert: &CertificateView) -> Result<(), String> {
    let a = &d.accounts;
    let signed = |x: &RingAccount| {
        x.signed.iter().find(|s| s.root == cert.cycle_root).map(|s| (s.keys, s.weight)).unwrap_or((0, 0))
    };
    let sum: u64 = a.iter().map(|x| x.weight).sum();
    if sum != cert.w {
        return Err(format!("weights {sum} vs W {}", cert.w));
    }
    let mut others: Vec<u64> = a.iter().filter(|x| !x.own).map(|x| signed(x).1).filter(|w| *w > 0).collect();
    others.sort_unstable_by(|x, y| y.cmp(x));
    if others != cert.signer_weights {
        return Err(format!("signed {others:?} vs signer_weights {:?}", cert.signer_weights));
    }
    let own: u64 = a.iter().filter(|x| x.own).map(|x| signed(x).1).sum();
    if own != cert.own_signed {
        return Err(format!("own signed {own} vs {}", cert.own_signed));
    }
    let keys: u32 = a.iter().map(|x| signed(x).0).sum();
    if keys != cert.signed_keys {
        return Err(format!("signed keys {keys} vs {}", cert.signed_keys));
    }
    Ok(())
}

#[test]
fn the_ring_accounts_add_up_to_the_days_certificate() {
    // Six accounts, so the limit applies (P53 §6.3); the first holds more
    // than half of the TDH, so the limit cuts it.
    let ids: Vec<Identity> =
        (0..6).map(|i| Identity::new(&format!("id {i}"), if i == 0 { 6_000 } else { 1_000 })).collect();
    let keys: Vec<_> = (0..6).map(|i| bls(&format!("key {i}"))).collect();
    let specs = keys.iter().map(|k| Spec::keys(vec![k.clone()])).collect();
    let mut sim = Sim::new("ring", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let day = D0 + 1;
    // Through the day's signing window, every ten minutes: whatever the
    // record says then, the list adds up to it (certificates merge from
    // peers between this node's certificate passes).
    sim.run_until(boundary(day), 600);
    let mut checked = 0;
    while sim.clock.now() < after_final(day) {
        sim.run_until(sim.clock.now() + 600, 600);
        let d = sim.node(1).status_api().cycle(day).expect("the day's detail");
        for cert in d.record.certificate.iter().chain(d.record.other_roots.iter()) {
            check(&d, cert).unwrap_or_else(|e| panic!("at {}: {e}", sim.clock.now()));
            checked += 1;
        }
    }
    assert!(checked > 3, "the record held a certificate through the window: {checked}");
    let d = sim.node(1).status_api().cycle(day).expect("the day's detail");
    let cert = d.record.certificate.clone().expect("the day's certificate");
    let a = &d.accounts;
    assert_eq!(a.len(), cert.roster_accounts as usize, "one entry per account on the roster: {a:?}");
    assert_eq!(a.iter().map(|x| x.keys).sum::<u32>(), cert.key_count, "every key on the roster");
    let own: Vec<_> = a.iter().filter(|x| x.own).collect();
    assert_eq!(own.len(), 1, "this node's own account: {a:?}");
    assert_eq!(own[0].wallet, ids[1].wallet.to_string());
    assert_eq!(Some(own[0].weight), cert.own_weight);
    // Each signature that reached this node has a time; its own, when it
    // signed.
    for x in a.iter() {
        let s = x.signed.iter().find(|s| s.root == cert.cycle_root).expect("every account signed the day");
        assert!(s.first_unix.is_some_and(|t| t >= boundary(day)), "{x:?}");
    }
    // The limit: the large account cut, the others counted whole.
    let big = a.iter().find(|x| x.wallet == ids[0].wallet.to_string()).expect("the large account");
    assert_eq!(big.limit, RingLimit::Cut, "{big:?}");
    assert_eq!(big.tdh, 6_000);
    assert!(big.weight < big.tdh, "{big:?}");
    for x in a.iter().filter(|x| x.wallet != big.wallet) {
        assert_eq!(x.limit, RingLimit::NotLimited, "{x:?}");
        assert_eq!(x.tdh, x.weight, "{x:?}");
    }
    // Heaviest first, ties by wallet; no names before rc.14.
    assert!(a
        .windows(2)
        .all(|w| w[0].weight > w[1].weight || (w[0].weight == w[1].weight && w[0].wallet < w[1].wallet)));
    assert!(a.iter().all(|x| x.name.is_none()));
    // Read by the page as the API serves it.
    let json = serde_json::to_value(&d).unwrap();
    assert_eq!(json["accounts"][0]["limit"], "CUT");
    assert!(json["accounts"][0].get("name").is_none());
    // After a restart no certificate pass runs again for the certified
    // day: its signers come from its certificate, held or stored, and the
    // list still adds up to the record.
    sim.kill(1);
    sim.start(1);
    sim.run_until(sim.clock.now() + 1200, 600);
    let after = sim.node(1).status_api().cycle(day).expect("the day's detail after a restart");
    let cert = after.record.certificate.clone().expect("the day's certificate after a restart");
    assert_eq!(after.accounts.len(), cert.roster_accounts as usize, "{:?}", after.accounts);
    check(&after, &cert).unwrap_or_else(|e| panic!("after a restart: {e}"));
    assert!(after.accounts.iter().all(|x| !x.signed.is_empty()), "signers after a restart: {:?}", after.accounts);
}
