//! One personal ACT, paid once from the Champion's principal balance.
//! These bounds assume distinct cold holders and no optional reviewers.
//! The primary session signature and positive state growth are separate.
use super::ACT_STATE_BYTES;
use crate::{
    champion_keys::JOINT_SEATS,
    rules::Rules,
    work::{champions::LIST_COMPUTE, Prices, V6Signer, ED25519_SIG_WORK, ENVELOPE_STATE_BYTES, RATING_PER_CAP_WALLET},
};

const fn direct(p: &Prices, n: u64) -> u64 {
    let f = p.faults();
    let proof = f.vote() + n * (f.signer() + (f.key() - f.vote()));
    // Every holder can have distinct old and current wallets, with
    // a distinct binding and a merge on each. Roster and active status
    // are required for the actual signer. Charge every seat for both.
    let members = n * (2 * 2 + 1 + 1);
    let pages = (182 + n * (1 + 48 + 32 + 8 + 2)).div_ceil(4096 - 4);
    // Two duty pages, a release, eight pending ballots with eight pairs
    // each, one runner and current and prior roster records.
    let duties = 3 + 8 * 8 * 2 + 2 + 2 + 2;
    // Two calls to preflight_act. Each runs admission, live checks,
    // resolve_flex (immutable receipt and two charters), then receipt,
    // current term and both key checks. Count overlay reads again.
    let preflight = 2 * (7 + 3 + 2 + 14 + 2 + 2 + 7 + 7);
    // Direct NONE, immutable receipt and keys, accepted appointment,
    // original grant, page reads, and both indexed history lookups.
    let authority = 14 + 2 + 7 + 7 + 1 + 7 + pages + 2;
    // Runner only. Two inspections include principal, binding, current
    // owner, bars including all eight aliases, registration, provider,
    // bond, key and reverse owner. Evidence checks five records again.
    let inspect = 1 + 1 + 4 + 1 + (3 + 8) + 1 + 4;
    let service = 1 + 2 * inspect + 5;
    // Available receipt, principal funds, Before, term and unspent.
    // Payment checks include live level inputs over one Champion wallet.
    let reserve = 1 + 1 + 4 + 2 + 4;
    let payment = 3 + 7 + 4 + 2 + 2 + 1 + 1;
    // Repeat availability, balance, live checks, current key, unspent.
    // Then address movement, number registration and the wake.
    let apply = 1 + 1 + 3 + 7 + 4 + 5;
    // Final receipt absence, balance, three schedule rows and counters.
    let settle = 1 + 1 + 3 + 9;
    let reads = members + duties + preflight + authority + service + reserve + payment + apply + settle;
    // Address movement with new recipient, three schedule leaves,
    // three counters and one terminal receipt. Nonce and ordinary fee
    // reservation and refund are part of the ordinary driver.
    let writes = 8 + 3 + 3 + 1;
    V6Signer::Session.envelope(p.read(), p.absent())
        + proof
        + reads * p.read()
        + writes * p.commit()
        + ED25519_SIG_WORK
        + RATING_PER_CAP_WALLET
        + 2 * LIST_COMPUTE
}

pub(crate) const fn act_nominal(p: &Prices) -> u64 {
    direct(p, JOINT_SEATS as u64)
}

pub(crate) fn act_base(rules: &Rules) -> Option<u64> {
    if !rules.joint_19() || !rules.champion_keys() {
        return None;
    }
    let base = act_nominal(rules.joint_quotes()?.prices());
    let bound = base
        .checked_add(ED25519_SIG_WORK)?
        .checked_add((ACT_STATE_BYTES + ENVELOPE_STATE_BYTES).checked_mul(u64::from(rules.state_ru_per_byte))?)?;
    (bound <= rules.max_tx_work).then_some(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ids, versions};
    #[test]
    fn direct_act_includes_the_runner_and_cold_signers_once() {
        assert_eq!(JOINT_SEATS, 32);
        assert_eq!(ACT_STATE_BYTES, 2013);
        let cold = |n| direct(&Prices::W1, n) + ED25519_SIG_WORK + (ACT_STATE_BYTES + ENVELOPE_STATE_BYTES) * 50;
        assert_eq!((cold(32), cold(64), cold(128)), (3_722_726, 5_227_802, 8_234_254));
        assert!(cold(32) < cold(64));
        assert!(cold(64) < 6_150_000);
        assert!(cold(128) > 6_150_000);
        for v in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
            for n in 1..=v {
                r.version = n;
                r.define(versions::definition(n).unwrap());
                if let Some(entries) = versions::entry_params(n) {
                    r.apply_params(&entries).unwrap();
                }
            }
            if v == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                r.currency_asset = ids::asset_6529();
                r.issuance_start_day = 20_810;
                r.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            }
            assert!(r.joint_19(), "rule {v}");
            assert_eq!(act_base(&r), Some(act_nominal(r.prices())));
            r.max_tx_work = cold(32) - 1;
            assert_eq!(act_base(&r), None);
            r.max_tx_work = cold(32);
            assert_eq!(act_base(&r), Some(act_nominal(r.prices())));
            r.price_table = crate::rules::PriceTable::L;
            assert_eq!(act_base(&r), None);
        }
    }
}
