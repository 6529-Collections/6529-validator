//! Signed mixed traffic. The selector sees the same envelope costs
//! regardless of what a transaction does or when a vote ends.
use super::*;
use chain_tx::nft_ops::*;

pub(super) fn operation(i: u8) -> Op {
    match i {
        7 => Op::DecisionOpen(chain_tx::wave_ops::DecisionOpen {
            decision_id: [13; 32],
            expected_config_version: 1,
            work_credit_au: 0,
            work_fund_tokens: 0,
        }),
        8 => Op::WorkCreate(Box::new(launch())),
        9 => Op::NftMint(NftMint {
            work_id: [14; 32],
            class_index: 1,
            mints: vec![MintEntry {
                recipient_kind: recipient::ADDRESS,
                recipient: address_word(&[9; 20]),
                quantity: 1,
            }],
            ..Default::default()
        }),
        _ => unreachable!(),
    }
}

fn launch() -> WorkCreate {
    let share = Share { recipient_kind: recipient::ADDRESS, recipient: address_word(&[8; 20]), bps: 10_000 };
    WorkCreate {
        creators: vec![[8; 32]],
        content_root: [5; 32],
        manifest_hash: [6; 32],
        storage_grade: storage_grade::STORED,
        mutability: mutability::FROZEN,
        conservation_tier: tier::CONSERVATION_WAIVED,
        rights: Rights { basis: 1, ..Rights::default() },
        powers: vec![
            PowerTerm { power: power::MINT, holder: holder::CREATOR, rule: rule::PRIMARY },
            PowerTerm { power: power::ROYALTY, holder: holder::CREATOR, rule: rule::PRIMARY },
        ],
        delay_days: 7,
        primary_split: vec![share.clone()],
        resale_split: vec![share],
        ..WorkCreate::default()
    }
}

#[test]
fn no_reserved_room_for_a_ballot_or_a_paid_count_during_a_launch() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let r = rules(version);
        // First the vote wins, then it loses to ordinary launch traffic,
        // then everyone pays the same rate. Each has a distinct nonce lane.
        for tips in [[9, 8, 7, 6, 5, 4, 3, 2, 1], [1, 2, 3, 4, 5, 6, 7, 8, 9], [3; 9]] {
            let mut pool = Mempool::new(cfg(), Policy::from(&r), B1, B2);
            let mut ranked = Vec::new();
            for (i, tip) in (1..=9).zip(tips) {
                let tx = signed(&r, i, tip);
                pool.apply(offer(tx, 0, Source::Chosen, NOW));
                let at = pool.eligible_at(&tx.tx_id).unwrap();
                assert!(at < CLOSE);
                ranked.push((std::cmp::Reverse(tip), at, tx.tx_id, u64::from(tx.bytes)));
            }
            ranked.sort();
            for at in [CLOSE - 1, CLOSE, CLOSE + 30_000] {
                for n in 0..=ranked.len() {
                    let selected: Vec<_> = ranked.iter().take(n).map(|e| e.2).collect();
                    let bytes = ranked.iter().take(n).map(|e| e.3).sum();
                    let ru = n as u64 * r.max_tx_work;
                    for budget in [
                        Budget { items: n as u32, bytes: u64::MAX, ru: u64::MAX },
                        Budget { items: 9, bytes, ru: u64::MAX },
                        Budget { items: 9, bytes: u64::MAX, ru },
                    ] {
                        assert_eq!(pool.select(at, at, budget), selected);
                    }
                }
            }
        }
    }
}
