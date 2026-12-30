//! The combined clock refuses these grant entries. Only the separate
//! fixtures in `agents` can list them.
use super::*;
use chain_tx::{
    ai_models as models,
    envelope::domain_separator,
    hash::{keccak256, keccak256_parts},
    ops::{self, CapabilityGrant},
    schema::{Registry, Ty},
    sig,
};

#[path = "offchain/agents.rs"]
mod agents;

#[test]
fn the_reserved_codes_are_neither_transactions_nor_open_grant_rights() {
    let mut x = Run::new();
    let key = SessionKey::from_seed(b"offline bids");
    let grant = |op| {
        Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: ops::GRANTEE_KEY,
            grantee: key.key_id(),
            grantee_key_type: 2,
            grantee_public_key: key.public_key().to_vec(),
            ops: vec![op],
            flags: 0,
            scopes: vec![],
            budgets: vec![],
            not_before: 0,
            expires_at: T + 7 * DAY,
            accept_mode: ops::ACCEPT_NONE,
        })
    };
    let before = x.s.roots();
    for right in [0x10f0, 0x10f1, 0x10f2] {
        assert!(!x.p.rules.accepts_op(right, 1));
        assert!(!x.p.rules.grant_ops.contains(&right));
        let message = grant(right);
        x.uncharged(
            1,
            person(1),
            (message.code(), message.version()),
            message.to_value(),
            codes::Reject::field(codes::FIELD_RULE, 5, 1),
        );
        assert_eq!(x.s.roots(), before);
        println!("OFFCHAIN|{right:04X}|grant refused");
    }
}

// AI.3.4. These bytes are for a provider reading an off-chain bid request.
// They never enter the envelope registry. The fixture uses a payer wallet.
const TYPE: &str = concat!(
    "AiChannelRequest(bytes32 requestId,bytes32 payer,bytes32[] modelIds,uint8 classes,",
    "uint64 volumeIn,uint64 volumeOut,uint32 termDays,uint128 maxPriceInPerM,",
    "uint128 maxPriceOutPerM,uint32 maxTtftMs,uint32 minTokensPerSec,uint16 maxConcurrent,",
    "uint8 transport,bytes32 termsHash,bytes32 replyKey,uint64 expiresAt)"
);

fn bid_registry() -> Registry {
    use Ty::{BytesN as B, Uint as U};
    Registry::with_structs(vec![(
        "AiChannelRequest",
        vec![
            ("requestId", B(32)),
            ("payer", B(32)),
            ("modelIds", Ty::List(Box::new(B(32)), 8)),
            ("classes", U(8)),
            ("volumeIn", U(64)),
            ("volumeOut", U(64)),
            ("termDays", U(32)),
            ("maxPriceInPerM", U(128)),
            ("maxPriceOutPerM", U(128)),
            ("maxTtftMs", U(32)),
            ("minTokensPerSec", U(32)),
            ("maxConcurrent", U(16)),
            ("transport", U(8)),
            ("termsHash", B(32)),
            ("replyKey", B(32)),
            ("expiresAt", U(64)),
        ],
    )])
}

#[derive(Clone)]
struct Bid {
    payer: B32,
    models: Vec<B32>,
    days: u32,
    expires: u64,
}

impl Bid {
    fn digest(&self, network: B32) -> B32 {
        let value = S(vec![
            b([77; 32]),
            b(self.payer),
            L(self.models.iter().copied().map(b).collect()),
            N(1),
            N(4096),
            N(8192),
            N(self.days.into()),
            N(COIN),
            N(2 * COIN),
            N(750),
            N(30),
            N(4),
            N(1),
            b([78; 32]),
            b([79; 32]),
            N(self.expires.into()),
        ]);
        let registry = bid_registry();
        assert_eq!(registry.encode_type("AiChannelRequest"), TYPE);
        let hash = registry.hash_struct("AiChannelRequest", &value).unwrap();
        let manual = Abi::tagged(TYPE)
            .bytes32(&[77; 32])
            .bytes32(&self.payer)
            .bytes32(&keccak256(&self.models.concat()))
            .uint(1)
            .uint(4096)
            .uint(8192)
            .uint(self.days.into())
            .uint(COIN)
            .uint(2 * COIN)
            .uint(750)
            .uint(30)
            .uint(4)
            .uint(1)
            .bytes32(&[78; 32])
            .bytes32(&[79; 32])
            .uint(self.expires.into())
            .hash();
        assert_eq!(hash, manual);
        keccak256_parts(&[b"\x19\x01", &domain_separator(&network), &hash])
    }

    fn current(&self, x: &Run) -> bool {
        (1..=8).contains(&self.models.len())
            && (1..=90).contains(&self.days)
            && self.expires.checked_sub(x.now).is_some_and(|n| (1..=DAY).contains(&n))
            && self.models.iter().all(|id| {
                typed::get::<typed::ModelEntry, _>(&x.s, &keys::model_entry(id)).unwrap().status
                    == models::status::REGISTERED
            })
    }
}

#[test]
fn the_offline_bid_binds_registered_models_order_dates_and_network() {
    let mut x = Run::new();
    let mut bid = Bid { payer: addr(1), models: vec![], days: 1, expires: T + DAY };
    assert!(!bid.current(&x));
    for n in 1..=8 {
        let model = provider::model(n);
        bid.models.push(models::model_id(&model).unwrap());
        assert!(!bid.current(&x));
        address(&mut x, SELLER, &Op::ModelRegister(Box::new(model)), 0);
        assert!(bid.current(&x));
    }
    let old = x.s.roots();
    let digest = bid.digest(actions::NET);
    let signature = wallet(1).sign(&digest);
    let payer = |d| sig::recover_secp256k1(&d, &signature).ok() == Some(wallet(1).address());
    assert!(payer(digest));
    assert!(!payer(bid.digest([72; 32])));
    // A correct session signature alone grants no permission.
    let session = SessionKey::from_seed(b"offline bids");
    let proof = session.sign(&digest);
    sig::verify_ed25519(&session.public_key(), &digest, &proof).unwrap();
    assert!(!x.p.rules.grant_ops.contains(&0x10f0));
    bid.models.swap(0, 1);
    assert!(!payer(bid.digest(actions::NET)));
    assert!(sig::verify_ed25519(&session.public_key(), &bid.digest(actions::NET), &proof).is_err());
    bid.models.swap(0, 1);
    bid.models.push(bid.models[0]);
    assert!(!bid.current(&x));
    bid.models.pop();
    for (days, ok) in [(0, false), (91, false), (90, true)] {
        bid.days = days;
        assert_eq!(bid.current(&x), ok);
        assert!(!payer(bid.digest(actions::NET)));
    }
    bid.days = 1;
    for (expires, ok) in [(T, false), (T + 1, true), (T + DAY + 1, false)] {
        bid.expires = expires;
        assert_eq!(bid.current(&x), ok);
        assert!(!payer(bid.digest(actions::NET)));
    }
    bid.expires = T + DAY;
    assert_eq!(old, x.s.roots());
    address(&mut x, SELLER, &Op::ModelWithdraw(models::ModelWithdraw { model_id: bid.models[0] }), 0);
    assert!(payer(bid.digest(actions::NET)));
    assert!(!bid.current(&x));
}

// The deposit key, independent of the reserved grant right, signs the
// full conditional ticket including the network and whole seconds.
pub(super) fn check_ticket(ticket: &chain_tx::ai_payments::Ticket, key: &SessionKey) {
    let hash = Abi::tagged(concat!(
        "AiTicket(bytes32 depositId,bytes32 provider,bytes32 networkId,uint128 faceValue,",
        "uint64 winProb,bytes32 providerRandHash,uint64 nonce,uint64 expiresAt,",
        "uint64 expiresAtSeconds,bytes32 receiptRef)"
    ))
    .bytes32(&ticket.id)
    .bytes32(&ticket.provider)
    .bytes32(&actions::NET)
    .uint(ticket.face)
    .uint(ticket.prob.into())
    .bytes32(&keccak256(&ticket.rand))
    .uint(ticket.nonce.into())
    .uint(ticket.expires.into())
    .uint((ticket.expires / 1000).into())
    .bytes32(&ticket.receipt)
    .hash();
    let digest = keccak256_parts(&[b"\x19\x01", &ao::grant_domain_separator(), &hash]);
    assert_eq!(digest, ticket.digest(&actions::NET));
    let sig = ticket.sig.as_slice().try_into().unwrap();
    sig::verify_ed25519(&key.public_key(), &digest, sig).unwrap();
    assert!(sig::verify_ed25519(&key.public_key(), &ticket.digest(&[72; 32]), sig).is_err());
    let bid_key = SessionKey::from_seed(b"offline bids");
    assert!(sig::verify_ed25519(&bid_key.public_key(), &digest, sig).is_err());
}

// The identity message has no specified type name, domain or wire layout.
// Exercise only the catalogue's matching and day rule after authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Purpose {
    Issue { provider: B32, batch: B32 },
    FirstContact { request: B32 },
    Free { provider: B32, request: B32 },
}

fn matches_day(x: &Run, purpose: Purpose, expected: Purpose, day: Option<u64>) -> bool {
    if purpose != expected {
        return false;
    }
    if matches!(purpose, Purpose::FirstContact { .. }) {
        return day.is_none();
    }
    let latest = x.now / DAY;
    let first = x.p.epochs.epoch_at(x.now) == x.p.epochs.epoch_at(latest * DAY);
    day.is_some_and(|d| d == latest || first && latest.checked_sub(1) == Some(d))
}

#[test]
fn identity_purposes_are_separate_and_grace_keeps_the_day_named() {
    let mut x = Run::new();
    let provider = person(3);
    let request = [83; 32];
    let issue = Purpose::Issue { provider, batch: request };
    let free = Purpose::Free { provider, request };
    let hello = Purpose::FirstContact { request };
    let today = T / DAY;
    let midnight = today * DAY;
    let epoch = u64::from(x.p.rules.slot_ms) * u64::from(x.p.rules.slots_per_epoch);
    x.now = midnight + epoch - 1;
    assert!(matches_day(&x, hello, hello, None));
    assert!(!matches_day(&x, hello, Purpose::FirstContact { request: [84; 32] }, None));
    assert!(!matches_day(&x, issue, free, Some(today)));
    assert!(!matches_day(&x, free, Purpose::Free { provider: person(4), request }, Some(today)));
    for purpose in [issue, free] {
        assert!(!matches_day(&x, purpose, purpose, None));
        assert!(!matches_day(&x, purpose, purpose, Some(today + 1)));
        assert!(matches_day(&x, purpose, purpose, Some(today)));
        assert!(matches_day(&x, purpose, purpose, Some(today - 1)));
        assert!(!matches_day(&x, purpose, purpose, Some(today - 2)));
    }
    // The provider keys its one-batch limit by principal and the named day.
    let mut batches = std::collections::BTreeSet::new();
    let mut issue_once = |x: &Run, d| matches_day(x, issue, issue, Some(d)) && batches.insert((provider, person(1), d));
    assert!(issue_once(&x, today - 1));
    assert!(!issue_once(&x, today - 1));
    assert!(issue_once(&x, today));
    x.now += 1;
    assert!(!matches_day(&x, issue, issue, Some(today - 1)));
    assert!(!matches_day(&x, free, free, Some(today - 1)));
    assert!(!issue_once(&x, today));
}
