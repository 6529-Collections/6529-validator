//! Test the preview mandate on independent parents across missed slots.
//! A rejected transaction pays its fee. An invalid block pays nothing.
use super::*;
use chain_block::{copy::match_bytes, frame::apply_block, validity::Invalid as BlockError};
use chain_exec::{handlers::champion_lifecycle::active_mandate, ExecError};
use chain_tx::{champion_governance::VOTE, champions::DAY_MS};

const ID: B32 = [41; 32];
const OPEN: u64 = 6;
const CLOSE: u64 = OPEN + DAY_MS / SLOT_MS;
const START: u64 = T0 + OPEN * SLOT_MS;

fn request(m: &ch::Mandate, settle: bool, slot: u64, nonce: u64) -> Vec<u8> {
    let op = Op::from_value(
        ch::MANDATE,
        &Struct(vec![
            Value::b32(&ID),
            Uint(1),
            Bool(settle),
            Uint((START / DAY_MS).into()),
            Uint(m.sequence.into()),
            Value::b32(&m.recipient),
            Uint(m.per_act),
            Uint(m.per_day),
            Uint(m.expires.into()),
        ]),
    )
    .unwrap();
    signed_at(40, [40; 32], op, slot, nonce, 500_000).0
}

fn funds(c: &Chain, i: u8) -> u128 {
    money::balance(&c.state, HolderKind::Address, &word(i), &asset_fake6529()).unwrap()
}

fn proposed(m: &ch::Mandate) -> Body {
    let (create, reveal, _) = charter(ID, 4);
    let digest = ch::Proposal::Mandate(m.clone()).digest(&NID, &ID, 1, START / DAY_MS);
    let vote = Op::from_value(VOTE, &Struct(vec![Value::b32(&digest), Uint(1)])).unwrap();
    let txs = vec![
        signed_at(40, [40; 32], create, OPEN, 0, 500_000).0,
        signed_at(40, [40; 32], reveal, OPEN, 1, 500_000).0,
        request(m, false, OPEN, 2),
        signed_at(44, [44; 32], vote, OPEN, 0, 500_000).0,
        request(m, true, OPEN, 3),
    ];
    Body { txs, ..Body::default() }
}

#[test]
fn skipped_close_replays_only_on_its_parent_and_charges_rejections_once() {
    assert_ne!(NID, chain_tx::ids::NETWORK_ID_CHAIN_1);
    let mut c = devnet::setup();
    let mut peer = devnet::setup();
    let mut other = devnet::setup();
    let (first, _) = open(&mut c);
    peer.apply(&first);
    other.apply(&first);
    let m =
        ch::Mandate { sequence: 1, recipient: [42; 32], per_act: ONE, per_day: 2 * ONE, expires: START + 5 * DAY_MS };
    let altered = ch::Mandate { per_day: 3 * ONE, ..m.clone() };
    let original = c.build(OPEN, proposed(&m));
    let fork = other.build(OPEN, proposed(&altered));
    let executed = c.apply(&original);
    let expected = [0, 0, 0, 0, 0x311d];
    assert_eq!(executed.results.iter().map(|r| r.code).collect::<Vec<_>>(), expected);
    assert_eq!(peer.apply(&original).results, executed.results);
    assert_eq!(other.apply(&fork).results.iter().map(|r| r.code).collect::<Vec<_>>(), expected);
    assert_ne!(other.root, c.root);
    assert_eq!(peer.state.roots(), c.state.roots());

    // Skip the closing slot. Position zero would succeed but the second
    // item repeats its nonce, which invalidates the whole block.
    let at = CLOSE + 1;
    let now = T0 + at * SLOT_MS;
    let settle = request(&m, true, at, 4);
    let repeated = c.draft(at, Body { txs: vec![settle.clone(); 2], ..Body::default() });
    let before = (c.state.roots(), c.root, funds(&c, 40));
    assert!(matches!(invalid_of(c.run_draft(&repeated)), Invalid::Tx { item: 1, .. }));
    assert_eq!((c.state.roots(), c.root, funds(&c, 40)), before);
    assert_eq!(active_mandate(&c.state, &ID, now).unwrap(), None);

    // A valid failed operation cannot spend the approval. The exact
    // proposal succeeds next. Reusing it then fails at a fresh nonce.
    let txs = vec![request(&altered, true, at, 4), request(&m, true, at, 5), request(&m, true, at, 6)];
    let b = c.build(at, Body { txs, ..Body::default() });
    let matched = match_bytes(&b.block.encode(), &NID, &other.sched, &Keyed).unwrap();
    let untouched = other.state.roots();
    assert!(matches!(apply_block(&other.parent(), &matched, at, &other.inputs()), Err(ExecError::Invariant(_))));
    assert_eq!(other.state.roots(), untouched);
    // The body is unchanged. Keep its commitment from the original builder.
    // Owned::with would decode every preview action under the general rules.
    let mut wrong_results = b.clone();
    wrong_results.header().results_root[0] ^= 1;
    let claim = chain_block::roots::proposal_digest(&NID, at, &wrong_results.root());
    wrong_results.header().signature = sign(&claim, &[(&wrong_results.signer, 1)]);
    assert_eq!(invalid_of(c.judge(&wrong_results)), Invalid::Block(BlockError::ResultsRoot));
    assert_eq!((c.state.roots(), c.root, funds(&c, 40)), before);

    let voter = funds(&c, 44);
    let recipient = funds(&c, 42);
    let result = c.apply(&b);
    assert_eq!(result.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0x311d, 0, 0x311d]);
    assert!(result.results.iter().all(|r| r.fee_paid > 0 && r.ru_used > 0));
    assert_eq!(before.2 - funds(&c, 40), result.results.iter().map(|r| r.fee_paid).sum::<u128>());
    assert_eq!(funds(&c, 44), voter);
    assert_eq!(funds(&c, 42), recipient);
    assert_eq!(peer.apply(&b).results, result.results);
    assert_eq!((peer.state.roots(), peer.root), (c.state.roots(), c.root));
    assert_eq!(active_mandate(&c.state, &ID, now).unwrap(), Some(m.clone()));
    assert_eq!(active_mandate(&c.state, &ID, m.expires).unwrap(), None);
    assert_eq!(active_mandate(&other.state, &ID, now).unwrap(), None);
}
