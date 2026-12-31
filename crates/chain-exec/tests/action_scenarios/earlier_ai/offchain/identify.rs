//! AI_IDENTIFY has no published typed data. The tag, fields and order
//! below belong only to this test vector. They define no wire format.
//! No service issues a token here or promises freshness for a free frame.
use super::*;
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
struct Vector {
    principal: B32,
    grant: B32,
    purpose: Purpose,
    day: Option<u64>,
}

impl Vector {
    fn digest(self, network: B32) -> B32 {
        let start =
            Abi::tagged("6529.TestOnly.AiIdentity").bytes32(&network).bytes32(&self.principal).bytes32(&self.grant);
        match self.purpose {
            Purpose::FirstContact { request } => start.uint(1).bytes32(&request),
            Purpose::Issue { provider, batch } => {
                start.uint(2).bytes32(&provider).uint(self.day.unwrap().into()).bytes32(&batch)
            }
            Purpose::Free { provider, request } => {
                start.uint(3).bytes32(&provider).uint(self.day.unwrap().into()).bytes32(&request)
            }
        }
        .hash()
    }

    fn accepts(self, x: &Run, expected: Purpose, sig: &[u8; 64]) -> bool {
        if !matches_day(x, self.purpose, expected, self.day)
            || !verified(x, self.grant, self.principal, IDENTIFY, self.digest(x.p.rules.network_id), sig)
        {
            return false;
        }
        if !matches!(expected, Purpose::FirstContact { .. }) {
            return true;
        }
        let k = keys::rating_total(ops::TARGET_PRINCIPAL, &self.principal, ops::MATTER_NIC, &ZERO32);
        typed::get::<typed::RatingTotal, _>(&x.s, &k).unwrap().sum > 0
            || chain_exec::ratings::cap::cap(&x.s, &x.lists, &self.principal).unwrap() > 0
    }

    fn first_contact(self, x: &Run, bid: &Bid, sig: &[u8; 64]) -> bool {
        let Some(wallet) = chain_tx::hash::word_address(&bid.payer) else {
            return false;
        };
        bid.current(x)
            && money::bound_to(&x.s, &wallet).unwrap() == Some(self.principal)
            && self.accepts(x, Purpose::FirstContact { request: bid.digest(x.p.rules.network_id) }, sig)
    }
}

#[test]
fn first_contact_binds_a_live_request_and_requires_positive_tdh_or_nic() {
    let mut x = trial(Profile::Bids);
    let net = x.p.rules.network_id;
    x.funded_day();
    let model = provider::model(91);
    let model_id = models::model_id(&model).unwrap();
    address(&mut x, SELLER, &Op::ModelRegister(Box::new(model)), 0);
    for i in [1, 6] {
        let key = SessionKey::from_seed(&[58, i]);
        let grant = list(&mut x, i, request(&key, vec![PAY_SIGN, IDENTIFY]));
        let bid = Bid { payer: addr(i), models: vec![model_id], days: 7, expires: T + HOUR };
        let hash = bid.digest(net);
        let msg = Vector { principal: person(i), grant, purpose: Purpose::FirstContact { request: hash }, day: None };
        let sig = key.sign(&msg.digest(net));
        assert!(valid_bid(&x, grant, &bid, &key.sign(&hash)));
        assert!(!msg.first_contact(&x, &bid, &key.sign(&hash)));
        assert!(!valid_bid(&x, grant, &bid, &sig));
        assert_eq!(msg.first_contact(&x, &bid, &sig), i == 1);
        if i == 6 {
            // This wallet has no TDH in the applied day. A signed NIC
            // rating makes the same unexpired proof eligible.
            let rating = Op::RatingSet(ops::RatingSet {
                matter: ops::MATTER_NIC,
                target_kind: ops::TARGET_PRINCIPAL,
                target: person(i),
                category: ZERO32,
                category_name: String::new(),
                value: 1,
                prior_version: 0,
            });
            signed(&mut x, 3, &rating, 0);
        }
        let before = x.s.roots();
        assert!(msg.first_contact(&x, &bid, &sig));
        assert!(!msg.first_contact(&x, &Bid { days: 8, ..bid.clone() }, &sig));
        assert!(!msg.first_contact(&x, &bid, &key.sign(&msg.digest(actions::NET))));
        assert_eq!(x.s.roots(), before);
        if i == 6 {
            x.now = bid.expires;
            assert!(!msg.first_contact(&x, &bid, &sig));
        }
    }
}

#[test]
fn the_issuer_and_free_request_bind_different_purposes_to_the_provider_and_named_day() {
    let mut x = trial(Profile::Bids);
    let net = x.p.rules.network_id;
    let principal = person(1);
    let key = SessionKey::from_seed(b"trial identification key");
    let grant = list(&mut x, 1, request(&key, vec![IDENTIFY]));
    let provider = person(3);
    let batch = [47; 32];
    let purpose = Purpose::Issue { provider, batch };
    let day = T / DAY;
    let issue = Vector { principal, grant, purpose, day: Some(day) };
    let free = Vector { purpose: Purpose::Free { provider, request: batch }, ..issue };
    let issue_sig = key.sign(&issue.digest(net));
    let free_sig = key.sign(&free.digest(net));
    let midnight = (day + 1) * DAY;
    x.now = midnight;
    let before = x.s.roots();
    assert!(issue.accepts(&x, purpose, &issue_sig));
    assert!(free.accepts(&x, free.purpose, &free_sig));
    assert!(!free.accepts(&x, free.purpose, &issue_sig));
    assert!(!issue.accepts(&x, purpose, &free_sig));
    for alternate in [
        Vector { purpose: Purpose::Issue { provider: person(4), batch }, ..issue },
        Vector { purpose: Purpose::Issue { provider, batch: [48; 32] }, ..issue },
        Vector { day: Some(day + 1), ..issue },
        Vector { grant: [77; 32], ..issue },
        Vector { principal: person(4), ..issue },
    ] {
        assert!(!alternate.accepts(&x, alternate.purpose, &issue_sig));
    }
    // This is local issuer bookkeeping. The service counts the day
    // named in the signature even during the first epoch of the next day.
    let mut batches = BTreeSet::new();
    let mut accept = |v: Vector| {
        let sig = key.sign(&v.digest(net));
        v.accepts(&x, v.purpose, &sig) && batches.insert((provider, v.principal, v.day.unwrap()))
    };
    assert!(accept(issue));
    assert!(!accept(Vector { purpose: Purpose::Issue { provider, batch: [48; 32] }, ..issue }));
    assert!(accept(Vector { day: Some(day + 1), ..issue }));
    assert!(!accept(Vector { day: Some(day + 2), ..issue }));
    assert_eq!(x.s.roots(), before);
    x.now += u64::from(x.p.rules.slot_ms) * u64::from(x.p.rules.slots_per_epoch);
    assert!(!issue.accepts(&x, purpose, &issue_sig));
    assert!(!free.accepts(&x, free.purpose, &free_sig));
    let current = Vector { day: Some(day + 1), ..free };
    let valid = key.sign(&current.digest(net));
    assert!(current.accepts(&x, current.purpose, &valid));
    signed(&mut x, 1, &revoke(grant), 0);
    assert!(!current.accepts(&x, current.purpose, &valid));
}
