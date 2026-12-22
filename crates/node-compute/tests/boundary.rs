//! The identity switch's TDH boundary (P26 §6.0 and §6.6, tdh-v1.5; P61
//! 1.14; INTERFACES 9) on a synthetic chain, both programs every day:
//!
//! - day 24 (before the freeze): NFTDelegation's consolidations up to B_24,
//!   tdh-v1.4;
//! - day 25 (C): only those up to B_T = B_24, so a consolidation confirmed
//!   after the freeze doesn't group and day 25's clusters are day 24's;
//!   tdh-v1.5's rule id;
//! - day 26: the chain's membership, a five-wallet identity among it, and
//!   NFTDelegation's pairs ignored;
//!
//! the two programs agreeing on every value each day, an invalid membership
//! refused, and the chain's pair and actor lists following the source.

use commit::tdh::{rule_id, Sinks};
use eth::contracts::DELEGATION;
use eth::IngestedLog;
use ethverify::{Address, Bytes, B256};
use node_api::NetworkParams;
use node_compute::dual::{self, Together};
use node_compute::faults::Perturb;
use node_compute::synthetic::SyntheticChain;
use protocol::messages::DualRun;
use tdh_core::consolidation::{Source, RULE_VERSION_1_5};
use tdh_core::decode::TOPIC_REGISTER;

const SEED: u64 = 6529;
const FIRST: u32 = 20_745;
const LAST: u32 = 20_748;
/// TDH day 24, the file's tdhDay: B_T is its cutoff block.
const D24: u32 = FIRST + 1;
const D25: u32 = D24 + 1;
const D26: u32 = D25 + 1;

fn word(hex: &str) -> B256 {
    let h = hex.trim_start_matches("0x");
    let mut b = [0u8; 32];
    for (i, o) in b.iter_mut().enumerate() {
        *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    B256::from(b)
}

fn address_word(a: &[u8; 20]) -> B256 {
    let mut b = [0u8; 32];
    b[12..].copy_from_slice(a);
    B256::from(b)
}

fn uint_word(v: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&v.to_be_bytes());
    b
}

/// The all-collections address NFTDelegation uses.
const ALL: [u8; 20] = [0x88; 20];

/// `from` registers a consolidation (use case 999, all collections) toward
/// `to`, in its own block: `offset` blocks after B_`day`.
fn register(chain: &SyntheticChain, day: u32, offset: u64, from: &[u8; 20], to: &[u8; 20]) -> IngestedLog {
    let block = chain.cutoff(day).number + offset;
    IngestedLog {
        block_number: block,
        block_hash: chain.hash(block),
        block_timestamp: chain.timestamp(block),
        tx_index: 0,
        tx_hash: B256::from(uint_word(block ^ 0x6529)),
        log_index: 0,
        address: DELEGATION.address,
        topics: vec![word(TOPIC_REGISTER), address_word(from), address_word(&ALL), address_word(to)],
        data: Bytes::from([uint_word(999), uint_word(1), uint_word(0)].concat()),
    }
}

fn wallet(chain: &SyntheticChain, i: usize) -> [u8; 20] {
    let a: Address = chain.wallets[i];
    a.0 .0
}

/// The synthetic chain with two consolidations: wallets 0 and 1 a week
/// before the freeze, wallets 2 and 3 after it (during TDH day 25's
/// window, before B_25). Each in blocks no synthetic transfer uses (the
/// transfers sit in a day's first few hours).
fn chain() -> SyntheticChain {
    let mut c = SyntheticChain::new(SEED, FIRST, LAST).unwrap();
    let (w0, w1, w2, w3) = (wallet(&c, 0), wallet(&c, 1), wallet(&c, 2), wallet(&c, 3));
    let extra = vec![
        register(&c, D24 - 7, 3_000, &w0, &w1),
        register(&c, D24 - 7, 3_001, &w1, &w0),
        register(&c, D24, 3_000, &w2, &w3),
        register(&c, D24, 3_001, &w3, &w2),
    ];
    c.logs.extend(extra);
    c.logs.sort_by_key(|l| (l.block_number, l.log_index));
    c
}

struct Day {
    report: DualRun,
    differences: Vec<String>,
    clusters: Vec<Vec<[u8; 20]>>,
    rule: [u8; 32],
    events_for_chain: usize,
}

fn run(c: &SyntheticChain, day: u32, source: &Source) -> Result<Day, String> {
    let input = c.input(day)?;
    let net = NetworkParams::mainnet();
    let out =
        dual::dual_run_as(&input, day, &net.network_id, Sinks::Kept, source, Perturb::None, None, Together::InTurn)
            .map_err(|e| e.0)?;
    let mut clusters: Vec<Vec<[u8; 20]>> = out
        .core
        .output
        .clusters
        .clusters
        .iter()
        .filter(|c| c.len() > 1)
        .map(|c| c.iter().map(|w| w.0).collect())
        .collect();
    clusters.sort();
    let events = node_compute::chain_events_of(out.core.input.delegation_events.clone(), &out.core.input.consolidation);
    Ok(Day {
        report: out.report.outcome,
        differences: out.report.differences,
        clusters,
        rule: out.core.header.tdh_rule_id,
        events_for_chain: events.len(),
    })
}

fn sorted(mut ws: Vec<[u8; 20]>) -> Vec<[u8; 20]> {
    ws.sort();
    ws
}

#[test]
fn days_24_25_26_group_by_the_events_the_freeze_and_the_chain() {
    let c = chain();
    let reg = tdh_core::registry::Registry::v1_0();
    let v14 = rule_id(tdh_core::RULE_VERSION, &reg.registry_hash());
    let v15 = rule_id(RULE_VERSION_1_5, &reg.registry_hash());
    // P26 10's tdh-v1.5 id, pinned: a slip in program A's version string
    // shows here, apart from program B's.
    let hex: String = v15.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "e8b260b3ed1fd294ecc40c35eca110a58aea19a60df896a7a0851c6b95805de5");
    let w = |i| wallet(&c, i);
    let b_t = c.cutoff(D24).number;

    // Day 24: NFTDelegation up to B_24, tdh-v1.4.
    let d24 = run(&c, D24, &Source::Events).unwrap();
    assert_eq!(d24.report, DualRun::Agreed, "{:?}", d24.differences);
    assert_eq!(d24.clusters, vec![sorted(vec![w(0), w(1)])]);
    assert_eq!(d24.rule, v14);

    // Day 25 as tdh-v1.4 would have it: the pair confirmed after the freeze
    // groups. Under the freeze it doesn't, and day 25's clusters are day 24's.
    let unfrozen = run(&c, D25, &Source::Events).unwrap();
    let mut both = vec![sorted(vec![w(0), w(1)]), sorted(vec![w(2), w(3)])];
    both.sort();
    assert_eq!(unfrozen.clusters, both);
    let d25 = run(&c, D25, &Source::EventsThrough(b_t)).unwrap();
    assert_eq!(d25.report, DualRun::Agreed, "{:?}", d25.differences);
    assert_eq!(d25.clusters, d24.clusters, "day C's clusters are day 24's");
    assert_eq!(d25.rule, v15);
    assert_eq!(d25.events_for_chain, 2, "the chain's pair list keeps the two events up to B_T");

    // Day 26: the chain's membership, five wallets in one identity (two of
    // them joined on day 25), wallet 2 alone, wallet 3 unbound; NFTDelegation's
    // pair of 2 and 3 doesn't group.
    let five = sorted(vec![w(0), w(1), w(4), w(5), w(6)]);
    let members = vec![five.clone(), vec![w(2)]];
    let mut members = members;
    members.sort();
    let source = Source::Membership(
        members.iter().map(|id| id.iter().map(|x| tdh_core::types::Address(*x)).collect()).collect(),
    );
    let d26 = run(&c, D26, &source).unwrap();
    assert_eq!(d26.report, DualRun::Agreed, "{:?}", d26.differences);
    assert_eq!(d26.clusters, vec![five]);
    assert_eq!(d26.rule, v15);
    assert_eq!(d26.events_for_chain, 0, "no pair and no actor under the membership");
}

#[test]
fn a_membership_with_a_wallet_in_two_identities_has_no_result() {
    let c = chain();
    let w = |i| tdh_core::types::Address(wallet(&c, i));
    let mut a = vec![w(0), w(1)];
    a.sort();
    let mut b = vec![w(1), w(2)];
    b.sort();
    let mut ids = vec![a, b];
    ids.sort();
    assert!(run(&c, D26, &Source::Membership(ids)).is_err(), "program A refuses it, so the day has no result");
    // Program B refuses it too, on its own.
    let mut ids_b: Vec<Vec<tdh_b::Address>> = vec![vec![tdh_b::Address(wallet(&c, 0)), tdh_b::Address(wallet(&c, 1))]];
    ids_b.push(vec![tdh_b::Address(wallet(&c, 1)), tdh_b::Address(wallet(&c, 2))]);
    for id in ids_b.iter_mut() {
        id.sort();
    }
    ids_b.sort();
    let input = c.input(D26).unwrap();
    let logs: Vec<IngestedLog> = input.raw_logs().to_vec();
    let src =
        Source::Membership(ids_b.iter().map(|id| id.iter().map(|x| tdh_core::types::Address(x.0)).collect()).collect());
    assert!(dual::run_program_b(&input, D26, &logs, Sinks::Kept, &src).is_err());
}

#[test]
fn every_wallet_of_a_large_identity_and_sinks_alone() {
    // A sixteen-wallet identity is one cluster; the zero address in a list
    // is left alone (a sink is never consolidated).
    let c = chain();
    let mut big: Vec<tdh_core::types::Address> = (0..12).map(|i| tdh_core::types::Address(wallet(&c, i))).collect();
    for k in 0..4u8 {
        big.push(tdh_core::types::Address([0x40 + k; 20]));
    }
    big.sort();
    let with_zero = {
        let mut v = vec![tdh_core::types::Address([0; 20])];
        v.extend(big.iter().copied());
        v
    };
    let d = run(&c, D26, &Source::Membership(vec![with_zero])).unwrap();
    assert_eq!(d.report, DualRun::Agreed, "{:?}", d.differences);
    assert_eq!(d.clusters, vec![big.iter().map(|a| a.0).collect::<Vec<_>>()]);
}
