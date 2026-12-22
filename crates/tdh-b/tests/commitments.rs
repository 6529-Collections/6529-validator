//! The cycle root from a result (P53 §4.1-§4.2, P28 §4.2-§4.3, §4.12): which
//! wallet and token leaves a result yields, `identityCount` and `totalTDH`,
//! sinks excluded, and the header's binding of the registry and the cutoff.
//!
//! One cycle, every value derived by hand (P26 §5-§8, `tdh-v1.4`):
//!
//! | Wallet | Holds at T | Record |
//! | --- | --- | --- |
//! | A | 6 x Meme 1, 100 days | raw 600, rate 1.00, base 600, beta 1.00, final 600 |
//! | B1 | 4 x Meme 2, 50 days; Gradient 7, 30 days | Meme 2 base 500, Gradient base 300; beta 1.02 (one Gradient): 510 + 306 = 816 |
//! | C1 | nothing; consolidated with B1 | zeros; identity {B1, C1} = B1's tokens, beta 1.02, final 816 |
//! | D | 1 x Meme 1 since T - 1 h | balance 1, raw 0, final 0: a leaf, but no token leaf |
//! | E | Meme 3, first minted under a day before T | not eligible: no record, no leaf |
//! | DEAD | 2 x Meme 1, 40 days (burned) | final 80: a sink, no leaf |
//! | ZERO | 1 x Meme 1, 20 days (burned) | final 20: a sink, no leaf |
//!
//! `H = E[1] = 10`, `E[2] = 4`, `G = 1`: rates 1.00 (Meme 1), 2.50 (Meme 2),
//! 10.00 (Gradient). `n_memes = 2`, so only season 1 is listed and it is
//! current: no season boost. Totals: 1,516 with sinks, 1,416 without.

use tdh_b::commit::{
    cid, export_summary, tdh_rule_id, validator_v1, CommitError, Cutoff, CycleHeader, Sinks, TokenLeaf, WalletLeaf,
};
use tdh_b::decode::{DelegationEvent, DelegationKind, Transfer};
use tdh_b::primitives::{keccak256, Address, B256, DEAD};
use tdh_b::tdh::{compute_cycle, CycleInput, CycleResult};
use tdh_b::tree::lt_root;
use tdh_b::{Registry, RULE_VERSION, U256};

const B: u64 = 26_165_481;
const T: u64 = 1_791_676_799;
const DAY: u64 = 86_400;
const CYCLE_DAY: u32 = 20_737;
const CUTOFF_HASH: B256 = [0x42; 32];

fn wallet(b: u8) -> Address {
    Address([b; 20])
}

fn a() -> Address {
    wallet(0xa1)
}
fn b1() -> Address {
    wallet(0xb1)
}
fn c1() -> Address {
    wallet(0xc1)
}
fn d() -> Address {
    wallet(0xd1)
}
fn e() -> Address {
    wallet(0xe1)
}

fn input(reg: &Registry) -> CycleInput {
    let mut block = 1_000;
    let mut t = |contract: Address, id: u64, from: Address, to: Address, amount: u64, age: u64| {
        block += 1;
        Transfer {
            block,
            tx_index: 0,
            log_index: 0,
            batch_pos: 0,
            timestamp: T - age,
            tx_hash: [0x11; 32],
            contract,
            token_id: U256::from_u64(id),
            from,
            to,
            amount,
        }
    };
    let (memes, zero) = (reg.memes, Address::ZERO);
    let transfers = vec![
        t(memes, 1, zero, a(), 10, 100 * DAY),
        t(memes, 2, zero, b1(), 4, 50 * DAY),
        t(memes, 1, a(), DEAD, 2, 40 * DAY),
        t(reg.gradients, 7, zero, b1(), 1, 30 * DAY),
        t(memes, 1, a(), zero, 1, 20 * DAY),
        t(memes, 3, zero, e(), 1, 3_600),
        t(memes, 1, a(), d(), 1, 3_600),
    ];
    let ev = |log_index: u64, w1: Address, w2: Address| DelegationEvent {
        block: 900,
        tx_index: 0,
        log_index,
        kind: DelegationKind::Register,
        w1,
        w2,
        collection: reg.memes,
        use_case: reg.consolidation_use_case,
        timestamp: None,
    };
    CycleInput {
        cutoff_block: B,
        cutoff_timestamp: T,
        transfers,
        delegation_events: vec![ev(0, b1(), c1()), ev(1, c1(), b1())],
        ..CycleInput::default()
    }
}

fn result_under(reg: &Registry) -> CycleResult {
    compute_cycle(&input(reg), reg).expect("a result")
}

fn cutoff() -> Cutoff {
    Cutoff { number: B, hash: CUTOFF_HASH, timestamp: T }
}

/// The result itself, so the leaf checks below rest on hand-derived values.
#[test]
fn the_scenario_computes_as_derived() {
    let res = result_under(&Registry::tdh_v1_4());
    let fin = |w: Address| res.wallets.get(&w).map(|r| r.final_tdh);
    assert_eq!((fin(a()), fin(b1()), fin(c1()), fin(d())), (Some(600), Some(816), Some(0), Some(0)));
    assert_eq!((fin(DEAD), fin(Address::ZERO), fin(e())), (Some(80), Some(20), None));
    assert_eq!(res.identities[&vec![b1(), c1()]].final_tdh, 816);
    assert_eq!(res.identities[&vec![b1(), c1()]].beta, 102);
    assert_eq!((res.totals.final_tdh, res.totals.final_excluding_sinks), (1_516, 1_416));
    assert_eq!(res.identities.len(), 5);
}

/// P28 §4.3: one leaf per wallet record whose identity is not a sink,
/// ascending by address, zero values kept; identity values on every wallet
/// of the identity.
#[test]
fn wallet_leaves_are_the_non_sink_wallet_records() {
    let res = result_under(&Registry::tdh_v1_4());
    let export = export_summary(&res, Sinks::Left).unwrap();
    let ca = cid(&[a()]).unwrap();
    let cb = cid(&[b1(), c1()]).unwrap();
    let cd = cid(&[d()]).unwrap();
    let leaf = |wallet, cid, identity_tdh, wallet_tdh, wallet_count| WalletLeaf {
        wallet,
        cid,
        identity_tdh,
        wallet_tdh,
        wallet_count,
    };
    let want = vec![
        leaf(a(), ca, 600, 600, 1),
        leaf(b1(), cb, 816, 816, 2),
        leaf(c1(), cb, 816, 0, 2),
        leaf(d(), cd, 0, 0, 1),
    ];
    assert_eq!(export.wallet_leaves, want);
    assert_eq!(export.wallet_count, 4);
    let hashes: Vec<B256> = want.iter().map(WalletLeaf::hash).collect();
    assert_eq!(export.wallet_root, lt_root("6529.TdhWalletRoot.v1", &hashes));
    // sinks have wallet records with TDH, and still no leaf
    assert!(res.wallets[&DEAD].final_tdh > 0 && res.wallets[&Address::ZERO].final_tdh > 0);
    assert!(export.wallet_leaves.iter().all(|l| l.wallet != DEAD && l.wallet != Address::ZERO));
}

/// P53 §4.2: identityCount counts non-sink identities with a wallet record
/// (D's, with zero TDH, included); totalTDH sums their identityTDH, so the
/// sinks' 100 are left out and each identity counts once, not per wallet.
#[test]
fn identity_count_and_total_tdh_exclude_sinks() {
    let res = result_under(&Registry::tdh_v1_4());
    let export = export_summary(&res, Sinks::Left).unwrap();
    assert_eq!(export.identity_count, 3);
    assert_eq!(export.total_tdh, 600 + 816);
    assert_eq!(export.total_tdh, res.totals.final_excluding_sinks);
    assert_ne!(export.total_tdh, res.totals.final_tdh);
    let per_leaf: u64 = export.wallet_leaves.iter().map(|l| l.identity_tdh).sum();
    assert_ne!(per_leaf, export.total_tdh, "P28 §4.1 rule 5: never sum identityTDH over leaves");
}

/// P28 §4.12: one leaf per non-sink identity and eligible token with positive
/// tokenTDH, the identity's boost applied, ascending by (cid, contract, tokenId).
#[test]
fn token_leaves_are_positive_non_sink_identity_tokens() {
    let reg = Registry::tdh_v1_4();
    let res = result_under(&reg);
    let export = export_summary(&res, Sinks::Left).unwrap();
    let ca = cid(&[a()]).unwrap();
    let cb = cid(&[b1(), c1()]).unwrap();
    let leaf = |cid, contract, id: u64, token_tdh| TokenLeaf { cid, contract, token_id: U256::from_u64(id), token_tdh };
    let mut want = vec![leaf(ca, reg.memes, 1, 600), leaf(cb, reg.memes, 2, 510), leaf(cb, reg.gradients, 7, 306)];
    want.sort_by_key(|x| (x.cid, x.contract, x.token_id));
    assert_eq!(export.token_leaves, want);
    assert_eq!(export.token_count, 3);
    let hashes: Vec<B256> = want.iter().map(TokenLeaf::hash).collect();
    assert_eq!(export.token_root, lt_root("6529.TdhTokenRoot.v1", &hashes));
    // D's token has final 0 and E's is not eligible: neither has a leaf
    let cd = cid(&[d()]).unwrap();
    assert!(export.token_leaves.iter().all(|l| l.cid != cd && l.token_id != U256::from_u64(3)));
    assert_eq!(res.identities[&vec![d()]].tokens.len(), 1);
}

/// P53 §4.2's field order, encoded by hand: abi.encode of static fields is
/// their 32-byte words in order, after TAG("6529.TdhCycleRoot.v1").
#[test]
fn cycle_root_from_a_result() {
    let reg = Registry::tdh_v1_4();
    let res = result_under(&reg);
    let (header, export) = CycleHeader::new(CYCLE_DAY, &cutoff(), &res, Sinks::Left).unwrap();
    assert_eq!(export, export_summary(&res, Sinks::Left).unwrap());
    let rule_id = tdh_rule_id(RULE_VERSION, &reg.hash());
    let word = |v: u64| U256::from_u64(v).to_be_bytes();
    let network = validator_v1::network_id();
    let fields: Vec<B256> = vec![
        keccak256(b"6529.TdhCycleRoot.v1"),
        network,
        word(u64::from(CYCLE_DAY)),
        word(1_791_676_800),
        rule_id,
        word(B),
        CUTOFF_HASH,
        word(T),
        export.wallet_root,
        word(4),
        word(3),
        word(1_416),
        export.token_root,
        word(3),
    ];
    assert_eq!(header.cycle_root(&network), keccak256(&fields.concat()));
    assert_eq!(header.tdh_rule_id, rule_id);
}

/// The header binds the registry the result was computed under: a registry
/// that changes no value (a season start beyond n_memes) still changes
/// tdhRuleId and the cycle root.
#[test]
fn header_binds_the_results_registry() {
    let reg = Registry::tdh_v1_4();
    let mut other = reg.clone();
    other.season_starts.push(U256::from_u64(600));
    let (res, res_other) = (result_under(&reg), result_under(&other));
    assert_eq!(CycleResult { registry_hash: res.registry_hash, ..res_other.clone() }, res);
    let (h, x) = CycleHeader::new(CYCLE_DAY, &cutoff(), &res, Sinks::Left).unwrap();
    let (h_other, x_other) = CycleHeader::new(CYCLE_DAY, &cutoff(), &res_other, Sinks::Left).unwrap();
    assert_eq!(x, x_other);
    assert_eq!(h.tdh_rule_id, tdh_rule_id(RULE_VERSION, &reg.hash()));
    assert_eq!(h_other.tdh_rule_id, tdh_rule_id(RULE_VERSION, &other.hash()));
    let network = validator_v1::network_id();
    assert_ne!(h.cycle_root(&network), h_other.cycle_root(&network));
}

/// P26 §4.2: `T = ts(B) < t_N`, and the header's cutoff is the result's.
#[test]
fn header_checks_t_against_the_cutoff() {
    let reg = Registry::tdh_v1_4();
    let res = result_under(&reg);
    // the result's T is cycle 20,737's last second; cycle 20,736 closed a day earlier
    assert_eq!(
        CycleHeader::new(CYCLE_DAY - 1, &cutoff(), &res, Sinks::Left).map(|_| ()),
        Err(CommitError::CutoffNotBeforeBoundary { cutoff_timestamp: T, boundary: 1_791_590_400 })
    );
    let other_block = Cutoff { number: B - 1, ..cutoff() };
    assert_eq!(
        CycleHeader::new(CYCLE_DAY, &other_block, &res, Sinks::Left).map(|_| ()),
        Err(CommitError::CutoffMismatch { result: (B, T), cutoff: (B - 1, T) })
    );
    let other_t = Cutoff { timestamp: T - 12, ..cutoff() };
    assert!(matches!(
        CycleHeader::new(CYCLE_DAY, &other_t, &res, Sinks::Left),
        Err(CommitError::CutoffMismatch { .. })
    ));
    // T exactly at the boundary is not before it
    let mut at_boundary = input(&reg);
    at_boundary.cutoff_timestamp = T + 1;
    let res = compute_cycle(&at_boundary, &reg).unwrap();
    let c = Cutoff { timestamp: T + 1, ..cutoff() };
    assert_eq!(
        CycleHeader::new(CYCLE_DAY, &c, &res, Sinks::Left).map(|_| ()),
        Err(CommitError::CutoffNotBeforeBoundary { cutoff_timestamp: T + 1, boundary: T + 1 })
    );
    assert!(CycleHeader::new(CYCLE_DAY + 1, &c, &res, Sinks::Left).is_ok());
}

/// D168: with the sinks kept, the zero and dead addresses' wallet records
/// are leaves like any other, the four non-sink leaves are unchanged,
/// identityCount counts five identities, and totalTDH is `total_final`.
#[test]
fn sinks_kept_add_their_leaves_and_nothing_else() {
    let res = result_under(&Registry::tdh_v1_4());
    let left = export_summary(&res, Sinks::Left).unwrap();
    let kept = export_summary(&res, Sinks::Kept).unwrap();
    let extra: Vec<&WalletLeaf> = kept.wallet_leaves.iter().filter(|l| !left.wallet_leaves.contains(l)).collect();
    assert_eq!(extra.len(), 2);
    assert_eq!(kept.wallet_leaves.len(), left.wallet_leaves.len() + 2);
    for (w, l) in [(Address::ZERO, extra[0]), (DEAD, extra[1])] {
        assert_eq!(l.wallet, w);
        assert_eq!(l.cid, cid(&[w]).unwrap());
        assert_eq!(
            (l.identity_tdh, l.wallet_tdh, l.wallet_count),
            (res.wallets[&w].final_tdh, res.wallets[&w].final_tdh, 1)
        );
    }
    assert_eq!(kept.identity_count, 5);
    assert_eq!(kept.total_tdh, res.totals.final_tdh);
    assert_eq!(kept.total_tdh, 1_516);
    assert!(left.token_leaves.iter().all(|t| kept.token_leaves.contains(t)));
    assert_eq!(kept.token_leaves.iter().map(|t| t.token_tdh).sum::<u64>(), kept.total_tdh);
}

/// tdh-v1.5's `tdhRuleId` under the tdh-v1.4 registry (P26 6.0 and 10):
/// pinned, so a slip in program B's rule version string shows here, apart
/// from program A's.
#[test]
fn tdh_v1_5_rule_id_is_p26s() {
    let id = tdh_rule_id(tdh_b::RULE_VERSION_1_5, &Registry::tdh_v1_4().hash());
    let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "e8b260b3ed1fd294ecc40c35eca110a58aea19a60df896a7a0851c6b95805de5");
    assert_ne!(id, tdh_rule_id(RULE_VERSION, &Registry::tdh_v1_4().hash()));
}
