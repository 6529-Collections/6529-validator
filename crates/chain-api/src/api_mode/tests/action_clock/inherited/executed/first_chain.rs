//! Rebuild the first chain schedule independently of the signed requests.
//! Only the test dates and Ethereum start record are synthetic.
use super::{actions, envelope, Arc, Rules, Schedule, SignedTx};
use chain_tx::{
    codes,
    ids::NETWORK_ID_CHAIN_1,
    rules::DAY_MS,
    schedule::{rule_entry, with_eth_start, Entry, TEST_ETH_START},
};
use std::sync::OnceLock;

fn calendar() -> &'static Arc<Schedule> {
    static CLOCK: OnceLock<Arc<Schedule>> = OnceLock::new();
    CLOCK.get_or_init(|| {
        let genesis = Rules::v1(NETWORK_ID_CHAIN_1);
        let day = genesis.issuance_start_day;
        let first = Entry::new(1, genesis.params(), 0, u64::from(day) * DAY_MS);
        let mut clock = Schedule::new(vec![first], NETWORK_ID_CHAIN_1);
        for version in 2..=20 {
            let next = rule_entry(&clock, version, Some(day + version - 1)).unwrap();
            let mut entries = clock.entries().to_vec();
            entries.push(if version == 13 { with_eth_start(next, &TEST_ETH_START) } else { next });
            clock = Schedule::new(entries, NETWORK_ID_CHAIN_1);
        }
        assert_eq!(clock.check(), Vec::<String>::new());
        let start = clock.entries().last().unwrap();
        let old = clock.rules_at(start.activation_slot - 1).unwrap();
        let new = clock.rules_at(start.activation_slot).unwrap();
        assert_eq!((old.version, new.version), (19, 20));
        assert_eq!((old.params().len(), new.params().len()), (297, 310));
        assert!(!old.nft_agreement_settings() && new.nft_agreement_settings());
        for (key, days) in (0x1052..=0x1056).zip([365u64, 30, 1, 30, 30]) {
            assert!(!old.keys_in_force().contains(&key));
            assert!(new.keys_in_force().contains(&key));
            assert_eq!(new.param(key), Some((days * DAY_MS).to_be_bytes().to_vec()));
        }
        // The codec can encode an empty section even on an older row.
        // Its presence in the committed parameter list is what matters.
        assert!(!old.keys_in_force().contains(&0x021d));
        assert!(new.keys_in_force().contains(&0x021d));
        assert_eq!(old.section_cap(13), Default::default());
        assert!(old.keys_in_force().contains(&0x021c) && new.keys_in_force().contains(&0x021c));
        assert_eq!(old.param(0x021c), new.param(0x021c));
        assert_eq!(actions::store_section(new), 13);
        assert_eq!(new.section_cap(13), actions::STORE_CAP);
        assert_eq!(new.param(0x021d), Some(chain_tx::params::encode_section_cap(&actions::STORE_CAP)));
        assert_eq!((old.ops.len(), new.ops.len()), (213, 308));
        assert_eq!(new.nft_bridges, [None; 3]);
        assert_eq!(new.max_nft_bridges, 1);
        assert_eq!((new.nft_window_sec, new.nft_return_wait_ms), (604_800, 30 * DAY_MS));
        assert_eq!(new.eth_known_until, new.approval_facts_until);
        assert_eq!(new.eth_known_until, 1_606_824_023 + 505_600 * 32 * 12);
        assert!(!actions::active(old) && actions::active(new));
        assert_eq!(new.currency_asset, old.currency_asset);
        assert_eq!(new.actions_since_ms, start.activation_time_ms);
        assert!(!new.action_fixture && !new.action_prefix);
        Arc::new(clock)
    })
}

const CLEANUP_DAY: u32 = 20_837;
const CLEANUP_AT: u64 = CLEANUP_DAY as u64 * DAY_MS;

// Only the cleanup history extends the ordinary test calendar through
// Rule 21. It keeps the action opening and stops at the currency change.
fn cleanup() -> &'static Arc<Schedule> {
    static CLOCK: OnceLock<Arc<Schedule>> = OnceLock::new();
    CLOCK.get_or_init(|| {
        let prior = calendar();
        let mut entries = prior.entries().to_vec();
        let first_day = prior.rules_at(0).unwrap().issuance_start_day;
        entries.push(rule_entry(prior, 21, Some(first_day + 20)).unwrap());
        let clock = Schedule::new(entries, NETWORK_ID_CHAIN_1);
        assert_eq!(clock.check(), Vec::<String>::new());
        let start = clock.entries().last().unwrap().activation_slot;
        let old = clock.rules_at(start - 1).unwrap();
        let new = clock.rules_at(start).unwrap();
        assert_eq!((old.version, new.version), (20, 21));
        assert_eq!(old.actions_since_ms, new.actions_since_ms);
        assert_eq!(old.ops, new.ops);
        assert!(actions::active(new));
        Arc::new(clock)
    })
}

pub(super) fn select(time: u64, version: u32, params: &str) -> Option<Arc<Schedule>> {
    let clock = match version {
        20 => calendar(),
        21 if time < CLEANUP_AT => cleanup(),
        _ => return None,
    };
    let rules = clock.rules_at(clock.slot_at_ms(time)?)?;
    (params.is_empty() && rules.version == version && actions::active(rules)).then(|| clock.clone())
}

// Restore the synthetic agreement rows only up to the sampled time.
// The first midnight can precede the first request of the story.
pub(super) fn agreement(time: u64, version: u32, height: u64, params: &str) -> Option<(&'static str, Arc<Schedule>)> {
    use chain_tx::{params::KEYS_NFT_AGREEMENTS, rules::HOUR_MS as HOUR};
    const T: u64 = 1_800_000_000_000;
    if version != 20 {
        return None;
    }
    let schedule = select(time, version, "")?;
    let base = schedule.rules_at(schedule.slot_at_ms(time)?)?;
    let start = schedule.slot_at_ms(T)?;
    let n = height.checked_sub(start)?;
    let elapsed = time.checked_sub(T)?;
    let day = DAY_MS;
    let original = [366 * day, 31 * day, day, 40 * day, day];
    let one = [day; 5];
    let three = [day, day, day, day, 3 * day];
    let midnight = T - T % day;
    let cases = [
        ("offers", [2 * HOUR, 3 * HOUR, HOUR, 2 * HOUR, day], None, n < 20 && elapsed == 0),
        ("original", original, None, n == 0 && elapsed == 0),
        (
            "shorter",
            [HOUR, HOUR, HOUR, HOUR, day],
            Some(original),
            (1..=5).contains(&n)
                && elapsed
                    == [0, midnight + day - T, 31 * day - 1, 397 * day - 2, 397 * day - 1, 399 * day - 1][n as usize],
        ),
        (
            "one-day",
            one,
            (n != 0).then_some(three),
            n == 0 && elapsed == 0 || matches!(n, 1 | 2) && elapsed == 3 * day - 1,
        ),
        ("three-days", three, (n != 0).then_some(one), n <= 3 && elapsed == [0, day - 1, day, day][n as usize]),
        ("longer", [3 * day; 5], Some(one), (1..=3).contains(&n) && elapsed == day),
    ];
    for (label, limits, predecessor, allowed) in cases {
        if !allowed {
            continue;
        }
        let values =
            KEYS_NFT_AGREEMENTS.into_iter().zip(limits).map(|(k, v)| (k, v.to_be_bytes().to_vec())).collect::<Vec<_>>();
        let delta = values
            .iter()
            .filter(|(k, v)| base.param(*k).as_ref() != Some(v))
            .map(|(k, v)| format!("{k}={}", super::h(v)))
            .collect::<Vec<_>>()
            .join(",");
        if params != delta {
            continue;
        }
        let mut rows = schedule.entries().to_vec();
        if let Some(terms) = predecessor {
            let earlier =
                KEYS_NFT_AGREEMENTS.into_iter().zip(terms).map(|(k, v)| (k, v.to_be_bytes().to_vec())).collect();
            rows.push(Entry::new(version, earlier, schedule.slot_at_ms(midnight)?, midnight));
        }
        let at = if predecessor.is_some() { midnight + day } else { midnight };
        let activation = schedule.slot_at_ms(at)?;
        rows.push(Entry::new(version, values, activation, at));
        let result = Schedule::new(rows, NETWORK_ID_CHAIN_1);
        assert!(result.check().is_empty());
        let before = result.rules_at(activation - 1)?;
        let r = result.rules_at(result.slot_at_ms(time)?)?;
        for (i, (k, v)) in KEYS_NFT_AGREEMENTS.into_iter().zip(limits).enumerate() {
            assert_eq!(r.param(k), Some(v.to_be_bytes().to_vec()));
            assert_eq!(before.param(k), predecessor.map(|p| p[i].to_be_bytes().to_vec()).or_else(|| base.param(k)));
        }
        assert!(r.faults().is_empty() && r.nft_agreement_settings());
        assert_eq!(r.ops, base.ops);
        return Some((label, Arc::new(result)));
    }
    None
}

pub(super) fn previous(time: u64, height: u64, version: u32, params: &str) -> Option<Arc<Schedule>> {
    let clock = calendar();
    let start = clock.entries().last()?.activation_slot;
    let slot = clock.slot_at_ms(time)?;
    let r = clock.rules_at(slot)?;
    (version == 19
        && r.version == version
        && (start - 7..start).contains(&slot)
        && slot == height
        && clock.slot_start_ms(slot)? == time
        && r.eth_start == TEST_ETH_START
        && params == format!("4609={}", super::h(&r.param(4609)?)))
    .then(|| clock.clone())
}

pub(super) fn prior_slot(clock: &Arc<Schedule>) -> bool {
    Arc::ptr_eq(clock, calendar())
}

// This currency change exists only in the synthetic cleanup history.
// Keep the daily definitions through 21 and require the exact funding,
// burn and receipt cases that follow the switch.
pub(super) fn switched(time: u64, height: u64, params: &str) -> Option<Arc<Schedule>> {
    use chain_tx::{ids::asset_6529, rules::FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH};
    let day = CLEANUP_DAY;
    let at = CLEANUP_AT;
    if time != at || !matches!(height, 100 | 111 | 113 | 115 | 116) {
        return None;
    }
    let prior = cleanup();
    let slot = prior.slot_at_ms(at)?;
    let mut entries = prior.entries().to_vec();
    let before = prior.rules_at(slot - 1)?;
    assert_eq!(before.version, 21);
    assert!(actions::active(before));
    let mut next = before.clone();
    next.issuance_start_day = day;
    next.min_tx_rule_version = SWITCH;
    next.currency_asset = asset_6529();
    let delta = next.params().into_iter().filter(|(k, v)| before.param(*k).as_ref() != Some(v)).collect();
    entries.push(Entry::new(SWITCH, delta, slot, at));
    let clock = Schedule::new(entries, NETWORK_ID_CHAIN_1);
    assert!(clock.check().is_empty());
    let r = clock.rules_at(slot)?;
    assert_eq!(r.version, SWITCH);
    assert_ne!(r.currency_asset, before.currency_asset);
    assert_eq!(r.currency_asset, asset_6529());
    assert_eq!(r.eth_start, TEST_ETH_START);
    assert_eq!(r.issuance_start_day, day);
    assert_eq!(r.min_tx_rule_version, SWITCH);
    let expected = format!("2306={},4609={}", super::h(&r.param(2306)?), super::h(&r.param(4609)?));
    (params == expected).then(|| Arc::new(clock))
}

#[test]
fn cleanup_keeps_the_registered_actions_until_the_synthetic_switch() {
    let at = 20_837 * DAY_MS;
    let first = cleanup().entries().last().unwrap().activation_time_ms;
    assert!(select(first - 1, 21, "").is_none());
    for time in [first, 1_800_000_000_000, at - 60_000, at - 1] {
        assert!(Arc::ptr_eq(cleanup(), &select(time, 21, "").unwrap()));
        assert!(Arc::ptr_eq(calendar(), &select(time, 20, "").unwrap()));
    }
    assert!(select(at, 21, "").is_none());
    assert!(select(first, 21, "4208=0x08").is_none());
    let start = chain_tx::params::encode_eth_start(&TEST_ETH_START);
    let params = format!("2306={},4609={}", super::h(&20_837u32.to_be_bytes()), super::h(&start));
    let clock = switched(at, 100, &params).unwrap();
    let slot = clock.slot_at_ms(at).unwrap();
    assert_eq!(slot, 195_840);
    assert!(actions::active(clock.rules_at(slot - 1).unwrap()));
    assert!(!actions::active(clock.rules_at(slot).unwrap()));
    assert!(switched(at, 100, "").is_none());
    assert!(switched(at, 101, &params).is_none());
}

pub(super) fn check(wire: &[u8], tx: &SignedTx, active: &Rules, trial: &Rules) {
    let clock = calendar();
    let start = clock.entries().last().unwrap().activation_slot;
    let before = clock.rules_at(start - 1).unwrap();
    let after = clock.rules_at(start).unwrap();
    assert_eq!(tx.network_id, NETWORK_ID_CHAIN_1);
    assert!(tx.action_registry(active).is_some());
    if active.version == 21 {
        assert!(tx.action_registry(after).is_none());
        assert!(envelope::admit(wire, after).is_err());
    } else {
        assert!(tx.action_registry(after).is_some());
    }
    assert!(tx.action_registry(before).is_none());
    assert!(tx.action_registry(trial).is_none());
    assert!(envelope::admit(wire, trial).is_err());
    let refused = envelope::admit(wire, before).expect_err("the preceding rule does not accept a new header");
    // Check the exact step-one selection separately. Some of the old
    // forms need their own header version even to decode. Others, like
    // ClassAdd2, pass the historical decoder and stop at the header.
    let expected = match SignedTx::decode_admitted(wire, before) {
        Err(e) if e.code == codes::UNKNOWN_OP => codes::UNKNOWN_OP,
        Err(e) if e.code == codes::UNKNOWN_VERSION => codes::UNKNOWN_VERSION,
        Ok(old) => {
            assert!(before.accepts_op(tx.op_type, tx.op_version));
            assert_eq!(&old, tx);
            codes::RULE_VERSION_NOT_ACCEPTED
        }
        Err(e) => panic!("unexpected wire error {e:?}"),
    };
    if chain_tx::beyond::DIRECT.contains(&tx.op_type) {
        assert_eq!(expected, codes::UNKNOWN_OP);
    }
    if (tx.op_type, tx.op_version) == (0x1411, 2) {
        assert_eq!(expected, codes::RULE_VERSION_NOT_ACCEPTED);
    }
    assert_eq!(refused.code, expected, "{:04X}.{}", tx.op_type, tx.op_version);
}

/// The original signed request used the admission minimum. Price the new
/// header with the same signature sizes, but never sign the larger draft.
pub(super) fn unsigned_margin(
    v: &super::Views,
    a: &envelope::Admitted,
    made: &super::J,
    next: u64,
    receipt: super::TxOutcome,
) {
    use super::{h32, submission};
    let clock = calendar();
    assert!(Arc::ptr_eq(&v.schedule, clock));
    let start = clock.entries().last().unwrap().activation_slot;
    let slot = v.head.at.slot + 1;
    let r = clock.rules_at(slot).unwrap();
    let block = chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    assert_eq!(clock.slot_start_ms(slot), Some(block.time_ms));
    let (code, version) = (a.tx.op_type, a.tx.op_version);
    let terms = match (code, version) {
        (0x1431, 2) => (start + 1, start + 8, 3_084_800, 3_234_800),
        (0x1809, 1) => (start + 6_261, start + 32, 140_500, 290_500),
        _ => panic!("unexpected first chain minimum {code:04X}.{version}"),
    };
    assert_eq!((slot, block.height, a.tx.header.max_work, next), terms);
    let wire = a.tx.encode().unwrap();
    let (original, paid) = submission::execute(&v.head.state, block, r, &wire);
    assert_eq!(original.tx_id, a.tx_id);
    assert_eq!((paid.code, paid.detail, paid.ru_used), (receipt.code, receipt.detail, receipt.ru_used));
    assert_eq!(paid.fee.unwrap().charge, receipt.fee_paid);
    let id = verify_unsigned(v, a, made, next);
    let bound = a.tx.header.max_work;
    println!("FIRST_CHAIN_QUOTE|{code:04X}|{version}|{bound}|{next}|{}|{}", h32(&a.tx_id), h32(&id));
}

pub(super) fn verify_unsigned(v: &super::Views, a: &envelope::Admitted, made: &super::J, next: u64) -> super::B32 {
    use super::{draft, h, h32, Native};
    let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    let block = chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    assert_eq!(r.network_id, NETWORK_ID_CHAIN_1);
    let mut draft = a.tx.clone();
    draft.signatures.clear();
    draft.header.max_work = next;
    let stored = chain_exec::tx::stored_for_admission(&v.head.state, &a.op, &a.tx.header.principal).unwrap();
    let bound =
        chain_tx::work::admission_bound_for_header(&a.op, &a.tx.signatures, r, false, &stored, &draft.header).unwrap();
    assert_eq!(bound, a.tx.header.max_work);
    let id = draft.tx_id().unwrap();
    assert_ne!(id, a.tx_id);
    assert_eq!(made["unsigned"], h(&draft.unsigned_bytes().unwrap()));
    assert_eq!(made["txId"], h32(&id));
    let blank = draft.encode().unwrap();
    assert!(draft::precheck(v, &blank).is_err());
    assert!(matches!(
        chain_exec::tx::admit_signed_at(&v.head.state, &blank, r, &block, &Native),
        Err(chain_exec::Fail::Rule(_))
    ));
    id
}

#[test]
fn the_first_chain_profile_starts_at_the_registered_slot_without_overrides() {
    let clock = calendar();
    let start = clock.entries().last().unwrap().activation_time_ms;
    assert!(select(start - 1, 19, "").is_none());
    assert!(select(start - 1, 20, "").is_none());
    assert!(select(start, 19, "").is_none());
    assert!(select(start, 21, "").is_none());
    assert!(select(start, 20, "4208=0x08").is_none());
    assert!(Arc::ptr_eq(clock, &select(start, 20, "").unwrap()));
    let slot = clock.entries().last().unwrap().activation_slot - 1;
    let time = clock.slot_start_ms(slot).unwrap();
    let params = format!("4609={}", super::h(&clock.rules_at(slot).unwrap().param(4609).unwrap()));
    assert!(previous(time, slot, 19, &params).is_some());
    assert!(previous(time + 1, slot, 19, &params).is_none());
    assert!(previous(time, slot - 1, 19, &params).is_none());
    assert!(previous(time, slot, 20, &params).is_none());
    assert!(previous(time, slot, 19, "").is_none());
    assert!(previous(time, slot, 19, &format!("{params},4208=0x08")).is_none());
}
