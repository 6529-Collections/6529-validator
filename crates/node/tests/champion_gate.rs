//! The gate p2p keeps for a devnet's champion signing topic, held to the
//! champion-keys crate whose messages the topic carries. p2p never depends
//! on the crate: it keeps its own list of the first bytes a message may open
//! with (`check_champion_keys`) and its own size cap
//! (`MAX_CHAMPION_KEYS_BYTES`). The node has both crates, so this test
//! checks the two against the crate's own kinds, constants and encoders:
//! every message the crate makes passes the gate, another first byte is
//! Ignored, as a later version may send it, and nothing over its largest
//! size passes.

use champion_keys::lists::{Ask, ASK, MAX_ASKED};
use champion_keys::service::{Proposal, Record, PROPOSAL, RECORD};
use champion_keys::wire::{Envelope, Kind, MAX_BODY};
use champion_keys::{Session, MAX_SEATS};
use p2p::chain::{precheck, MAX_CHAMPION_KEYS_BYTES};
use p2p::validation::Validation;
use p2p::{ChainBudget, ChainConfig, ChainTag, ChainTopic};

const TOPIC: ChainTopic = ChainTopic::ChampionKeys;

/// A devnet host's chain config, the champion signing topic on.
fn gate() -> ChainConfig {
    ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion()).with_champion_keys()
}

fn session() -> Session {
    Session { network_id: [1; 32], champion_id: [2; 32], term: 3, attempt: 4 }
}

/// A message of `body` bytes in the crate's envelope.
fn envelope(body: usize) -> Envelope {
    Envelope { session: session(), kind: Kind::Round2, seat: 7, body: vec![0x5A; body], sig: [9; 64] }
}

/// A runner's proposal of a transaction of `tx` bytes that leaves out the
/// most seats a proposal may name.
fn proposal(tx: usize) -> Proposal {
    let left_out = (0..MAX_SEATS).collect();
    Proposal { session: session(), collector: 7, left_out, tx: vec![0x5A; tx], proposer: [8; 32], sig: [9; 64] }
}

/// All 256 first bytes: the gate takes exactly the crate's message kinds,
/// a holder's record's, a runner's proposal's and an ask's, and Ignores
/// the rest.
#[test]
fn the_gate_takes_exactly_the_crates_first_bytes() {
    let c = gate();
    // The crate tells its four apart by the first byte alone.
    let others = [RECORD, PROPOSAL, ASK];
    assert!(others.iter().all(|b| Kind::from_code(*b).is_none()));
    const { assert!(RECORD != PROPOSAL && RECORD != ASK && PROPOSAL != ASK) };
    for first in 0..=u8::MAX {
        if let Some(k) = Kind::from_code(first) {
            assert_eq!(k.code(), first, "{k:?}");
        }
        let crates = Kind::from_code(first).is_some() || others.contains(&first);
        let mut m = vec![0x5A; 300];
        m[0] = first;
        let want = if crates { None } else { Some(Validation::Ignore) };
        assert_eq!(precheck(&c, TOPIC, &m), want, "first byte {first:#04x}");
    }
}

/// The cap is exactly the crate's largest message: a runner's proposal of
/// the largest transaction the crate takes passes the gate, and one byte
/// more is refused. The crate's other messages, an envelope of the largest
/// body, a holder's record and an ask for the most hashes, are no larger,
/// and the crate makes or takes no larger proposal, envelope or ask.
#[test]
fn max_champion_keys_bytes_fits_the_crates_largest_message() {
    let max = MAX_BODY as usize;
    let largest_envelope = envelope(max).encode().unwrap();
    let largest_proposal = proposal(max).encode().unwrap();
    let record = Record { network_id: [1; 32], key_id: [3; 32], message_key: [4; 32], enc_key: [5; 32], sig: [6; 96] };
    let record = record.encode();
    let ask = |count: usize| Ask { session: session(), hashes: vec![[7; 32]; count] };
    let largest_ask = ask(MAX_ASKED as usize).encode(u32::MAX).unwrap();
    assert!(Envelope::decode(&largest_envelope).is_ok() && Proposal::decode(&largest_proposal).is_ok());
    assert!(Record::decode(&record).is_ok() && Ask::decode(&largest_ask).is_ok());
    assert!(envelope(max + 1).encode().is_err(), "the crate makes no larger envelope");
    assert!(Proposal::decode(&proposal(max + 1).encode().unwrap()).is_err(), "the crate takes no larger proposal");
    let one_seat_more = Proposal { left_out: (0..=MAX_SEATS).collect(), ..proposal(max) };
    assert!(one_seat_more.encode().is_err(), "the crate makes no proposal leaving out more seats");
    assert!(ask(MAX_ASKED as usize + 1).encode(u32::MAX).is_err(), "the crate makes no larger ask");
    let largest = largest_envelope.len().max(largest_proposal.len()).max(record.len()).max(largest_ask.len());
    assert_eq!(largest, largest_proposal.len());
    assert_eq!(MAX_CHAMPION_KEYS_BYTES, largest, "the cap is the crate's largest message");
    let c = gate();
    assert_eq!(c.max_message_bytes(TOPIC), largest);
    for m in [&largest_envelope, &largest_proposal, &record, &largest_ask] {
        assert_eq!(precheck(&c, TOPIC, m), None, "{} bytes", m.len());
    }
    let mut one_more = largest_proposal;
    one_more.push(0);
    assert_eq!(precheck(&c, TOPIC, &one_more), Some(Validation::Reject), "one byte over the crate's largest");
}
