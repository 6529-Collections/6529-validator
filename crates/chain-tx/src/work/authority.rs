//! One ordinary signed transaction. The Champion pays for both independent
//! endorsements and the serving checks. The wallet relay pays no fee and
//! cannot authorize an installation. The tariff is independent of caches.
use super::{champions::LIST_COMPUTE, Prices, V6Signer};
use crate::{champion_keys::JOINT_SEATS, rules::Rules};

mod direct;
pub(crate) use direct::{act_base, act_nominal};

const RECEIPT: u64 = 218 + 159 + 126;
const TERM: u64 = 616 + 106;
const SEATS: u64 = JOINT_SEATS as u64;
// authority::flex::stored writes exactly the used payload, including the
// seat map even on a repeated draw. Each holder can occupy at most one row.
const fn setup_payload(n: u64) -> u64 {
    let fixed = 4 * 32 + 8 + 4 + 8 + 2;
    fixed + n + n * (48 + 32 + 8 + 2) + 32
}
const fn pages(n: u64) -> u64 {
    setup_payload(n).div_ceil(4096 - 4)
}
const fn setup_growth(n: u64) -> u64 {
    // Family, version, Champion, revision and page key, the four-byte
    // value envelope and the normal 64 bytes of record overhead.
    setup_payload(n) + pages(n) * (2 + 1 + 32 + 4 + 1 + 4 + 64)
}
pub(crate) const ROTATION_STATE_BYTES: u64 = RECEIPT + TERM + setup_growth(SEATS);
pub(crate) const ACT_STATE_BYTES: u64 = RECEIPT + 1510;

// Two disjoint cohorts, all keys distinct and cold. Each has two wallet
// bindings and two one-step merged principals, one active identity lookup
// and one committed current roster entry. Non-signers also face recusal.
const fn rotation_work(p: &Prices, n: u64) -> u64 {
    let f = p.faults();
    let key_decode = f.key() - f.vote();
    let proof = f.vote() + n * (f.signer() + key_decode);
    let members = 2 * n * (1 + 2 * 2 + 1);
    // Eight ballots, eight options, runner and auditor. The same immutable
    // exclusion set is used by both cohorts at this ordered position.
    let serving = 8 * 8 * 2;
    // Canonical branch search plus one proved incoming entry per occupied
    // seat and the release, switch, draws, list and checkpoint anchors.
    // Reuse both proved list entries. Redraw can retain a completed
    // second list, requiring its authenticated attempt cursor, two
    // crossing anchors and at most five additional finality positions.
    let history = 64 + n + 12 + 1 + 2 + 5;
    // Cold reservation through settlement, including overlay hits. Two
    // preflights check live, successor and both exact active grants.
    // The authority additionally vetoes stale parent or current keys.
    let admission = 57 + 2 * (3 + 5 + 2 * 7) + 2 * 7;
    // Roster records and serving pages, old term pages and vacancy checks.
    let records = 4 + 6 + 2 * pages(n);
    let reads = (members + serving + history + admission + records) * p.read();
    // Installation, nonce, settlement and receipt writes plus the retained
    // cohort. List endorsements were already checked in their own items.
    let writes = (14 + pages(n)) * p.commit();
    let compute = 4 * LIST_COMPUTE;
    V6Signer::Wallet.envelope(p.read(), p.absent()) + 2 * proof + reads + writes + compute
}
pub(crate) const fn rotation_nominal(p: &Prices) -> u64 {
    rotation_work(p, SEATS)
}

pub(crate) fn rotation_base(rules: &Rules) -> Option<u64> {
    if !rules.joint_19() || !rules.champion_keys() {
        return None;
    }
    let base = rotation_nominal(rules.joint_quotes()?.prices());
    let minimum = base.checked_add(super::SECP256K1_SIG_WORK)?.checked_add(
        (ROTATION_STATE_BYTES + super::ENVELOPE_STATE_BYTES).checked_mul(u64::from(rules.state_ru_per_byte))?,
    )?;
    (minimum <= rules.max_tx_work).then_some(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        champion_governance::rotation::FORM, devnet::Body, header::SigEntry, ids, ops::Op, schema::Value, versions,
    };

    mod rotation;

    fn profile(version: u32) -> Rules {
        let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
        for v in 1..=version {
            rules.version = v;
            rules.define(versions::definition(v).unwrap());
            if let Some(params) = versions::entry_params(v) {
                rules.apply_params(&params).unwrap();
            }
        }
        if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            rules.currency_asset = ids::asset_6529();
            rules.issuance_start_day = 20_810;
            rules.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
        rules
    }

    fn total(n: u64) -> u64 {
        rotation_work(profile(19).prices(), n)
            + super::super::SECP256K1_SIG_WORK
            + super::super::POLICY_READ_MAX
            + (super::super::ENVELOPE_STATE_BYTES + RECEIPT + TERM + setup_growth(n)) * 50
    }

    #[test]
    fn two_disjoint_cold_cohorts_and_exact_boundaries() {
        assert_eq!(pages(32), 1);
        assert_eq!(pages(64), 2);
        assert_eq!(pages(128), 3);
        assert_eq!(total(32), 5_905_566);
        assert_eq!(total(64), 9_192_018);
        assert_eq!(total(128), 15_745_222);
        assert!(total(SEATS) <= 6_150_000);
        assert_eq!(crate::champion_keys::JOINT_QUORUM, 22);
        assert_eq!(setup_payload(32), 3094);
        assert_eq!(setup_growth(32), 40 + 3098 + 64);
        assert_eq!(ROTATION_STATE_BYTES, 4427);
        assert_eq!(ACT_STATE_BYTES, 2013);
        // The daily fee rows are recorded by section 6 outside the meter.
        assert_eq!(ROTATION_STATE_BYTES + 151 + 102, 4680);
    }

    #[test]
    fn signed_wallet_rotation_uses_the_normal_work_bound_once() {
        let fields = Value::Struct(vec![
            Value::b32(&[1; 32]),
            Value::Uint(1),
            Value::Uint(2),
            Value::Uint(7),
            Value::b32(&[3; 32]),
            Value::b32(&[4; 32]),
            Value::b32(&[5; 32]),
            Value::Bytes(vec![3; 911 + 2 * (4 + 96)]),
        ]);
        let op = Op::Devnet(Body::rotation_v3(&fields).unwrap());
        let signatures = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        for v in [18, 19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut r = profile(v);
            if v < 19 {
                assert_eq!(rotation_base(&r), None);
                assert!(!r.accepts_op(FORM.0, FORM.1));
                continue;
            }
            assert_eq!((r.max_tx_work, r.txs_max_ru()), (6_150_000, 20_000_000));
            assert!(r.accepts_op(FORM.0, FORM.1));
            assert!(!r.accepts_op(FORM.0, 4));
            assert_eq!(rotation_base(&r), Some(rotation_nominal(r.prices())));
            assert_eq!(r.joint_quotes().unwrap().prices(), r.prices());
            assert_eq!(super::super::operation_base(&op, &r), Some(rotation_nominal(r.prices())));
            let min = super::super::admission_bound(&op, &signatures, &r, false).unwrap();
            let policy = super::super::admission_bound(&op, &signatures, &r, true).unwrap();
            assert_eq!(policy, total(SEATS));
            assert_eq!(policy, min + super::super::POLICY_READ_MAX);
            assert!(super::super::check_bound(min - 1, min).is_err());
            assert!(super::super::check_bound(min, min).is_ok());
            assert!(policy <= r.max_tx_work);
            r.max_tx_work = min - 1;
            assert_eq!(rotation_base(&r), None);
            r.max_tx_work = min;
            assert_eq!(rotation_base(&r), Some(rotation_nominal(r.prices())));
            use crate::rules::RuleSetKind;
            for prior in [RuleSetKind::V1, RuleSetKind::L] {
                r.price_table = prior.price_table();
                assert!(r.joint_quotes().is_none());
                assert_eq!(rotation_base(&r), None);
                assert_eq!(act_base(&r), None);
            }
        }
    }
}
