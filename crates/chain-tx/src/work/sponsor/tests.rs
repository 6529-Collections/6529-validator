use super::*;
use crate::rules::Rules;
use crate::sponsor::{member, FeeSponsorRevoke, FeeSponsorSet};
use crate::wave_ops::Member;

/// The section's figures, at the table the fee sponsors' row keeps (rule
/// version 7's, `PriceTable::W1`).
#[test]
fn the_sections_prices() {
    let r = Rules::row7_preview([0; 32]);
    let p = r.prices();
    let (read, absent, c) = (p.read(), p.absent(), credit(p));
    let envelope = 5 * read + 3 * absent;
    assert_eq!(envelope, 25_700, "rule version 7's wallet envelope");
    assert_eq!(c, 3 * read, "7.5's credit: a Balance, an IdToNumber, a NumberCounter");
    assert_eq!(SET, envelope + 3 * read + absent + 18_200);
    assert_eq!(REVOKE, envelope + 2 * read + 15_700);
    assert_eq!(SPONSOR_END, 5_000 + 2 * read + c + MAX_BENEFICIARIES * read);
    let set = |kinds: &[u8]| {
        Op::FeeSponsorSet(Box::new(FeeSponsorSet {
            beneficiaries: kinds
                .iter()
                .enumerate()
                .map(|(i, &kind)| Member { kind, value: [i as u8 + 1; 32] })
                .collect(),
            ..FeeSponsorSet::default()
        }))
    };
    let principals = [member::PRINCIPAL; 8];
    assert_eq!(admission(&set(&principals), p), Some(140_100), "its SPONSOR_END's 53,100 included");
    assert_eq!(admission(&set(&[member::ADDRESS, member::PRINCIPAL]), p), Some(SET + read + SPONSOR_END));
    assert_eq!(admission(&Op::FeeSponsorRevoke(FeeSponsorRevoke { allowance_id: [7; 32] }), p), Some(89_500));
    assert_eq!(admission(&Op::IdentityKeep, p), None);
    assert_eq!((base(0x0A01), base(0x0A02), base(0x0B01)), (Some(SET), Some(REVOKE), None));
    assert_eq!((SET_STATE_BYTES, REVOKE_STATE_BYTES), (1_045, 151));
    assert_eq!((sponsor_work(1, p), sponsor_work(2, p), sponsor_work(3, p)), (11_100, 7_400, 0));
    assert_eq!((sponsor_state(1), sponsor_state(2), sponsor_state(3)), (156, 90, 0));
    // The least maxWork with no tip, at sigWork 90,000 and stateRuPerByte
    // 50.
    let least = |op: u64, bytes: u64| op + 90_000 + (236 + bytes) * 50;
    assert_eq!(least(140_100, SET_STATE_BYTES), 294_150);
    assert_eq!(least(89_500, REVOKE_STATE_BYTES), 198_850);
    assert_eq!(RECORD_151, crate::held_money::FIRST_HELD_RECORD_STATE_BYTES);
    assert_eq!(sponsor_state(2) + 146, 236, "a Receivable is the envelope's 236 less a Nonce's 146");
}

/// From rule version 12 (`Rules::mode2_no_rules`) fee mode 2 reads whether
/// the sponsor's AccountPolicy exists: charged at the absent price, since a
/// present one refuses the transaction free, and bound at the present
/// price. Mode 2's `sponsorWork` is then 9,800 charged and 11,100 in the
/// bound; mode 1, mode 3 and a rule set without the refusal add nothing.
#[test]
fn mode_2s_read_of_the_sponsors_rules_is_charged_absent_and_bound_present() {
    let r = Rules::row7_preview([0; 32]);
    let p = r.prices();
    assert_eq!(rules_read(2, true, p), (p.absent(), p.read()));
    assert_eq!(rules_read(2, true, p), (2_400, 3_700));
    let (charged, bound) = rules_read(2, true, p);
    assert_eq!((sponsor_work(2, p) + charged, sponsor_work(2, p) + bound), (9_800, 11_100));
    for (mode, no_rules) in [(2, false), (1, true), (1, false), (3, true), (3, false)] {
        assert_eq!(rules_read(mode, no_rules, p), (0, 0), "fee mode {mode}, refusal {no_rules}");
    }
}
