//! Admission bounds for the extended work operations. Admission sees
//! only the operation body. Execution meters the paths actually taken.
use super::market;
use crate::{ops::Op, rules::Rules};

const POT: u64 = super::nft::DATED_RECEIPT_END;
const LEAVE: u64 = 38_000;
const TREE: u64 = 146_000;
/// NF7.1 and NF8 use the catalogue's relative charges when active.
/// A court's check and its actual charge must use the same child and return
/// terms. The separate reads of holdings still use the cold read charge.
#[derive(Clone, Copy)]
pub struct NftQuotes {
    pub rewrite: u64,
    pub child: u64,
    pub gate_signer: u64,
    pub gate_other: u64,
    pub unit_gone: u64,
    pub release_limit: u64,
    pub role_vote: u64,
    pub tag_limit: u64,
}

impl NftQuotes {
    pub const W1: Self = Self {
        rewrite: 13_200,
        // A gated child adds the signer's group check and three records.
        child: 67_000 + 3_000,
        // NF4.13 adds the binding check to the C.2 membership charge.
        // Reading a buyer other than the signer costs one more lookup.
        gate_signer: 2_000 + 67_000,
        gate_other: 2_000 + 68_000,
        unit_gone: 35_000,
        release_limit: 14_000,
        role_vote: 18_200 + 8 * 1_000,
        tag_limit: 22_200,
    };
}
const PROFILE: u64 = 155;
const ISSUE: u64 = 17_000;
const STEP: u64 = 145;
const DAY: u64 = 131;
const INDEX: u64 = 34 + 37 + 34;

pub(super) fn extra(op: &Op, r: &Rules) -> (u64, u64) {
    let code = op.code();
    let q = NftQuotes::W1;
    if !matches!(code,0x1400..=0x1468 | 0x1801..=0x188e)
        || !(crate::actions::active(r) || crate::r19_bridge::prior_mirror_exit(code, r))
    {
        return (0, 0);
    }
    match code {
        // Class creation may also produce the live seat/vote declaration.
        0x1411 if op.version() < 3 => (1_000, INDEX + 1024),
        // NF4.4: resolve the static group only for a GATED declaration.
        0x1411
            if matches!(op, Op::Devnet(v) if v.fields().get(10).and_then(crate::schema::Value::as_uint)
            == Some(u128::from(crate::beyond::classes::GATED))) =>
        {
            (3_000, INDEX)
        }
        0x1411 | 0x1432 | 0x1804 | 0x1840 | 0x1880 | 0x1884 | 0x188b => (0, INDEX),
        0x1408 => {
            let (entries, units) = match op {
                Op::NftMint(o) => counts(o),
                Op::Devnet(v) => crate::beyond::mint(v.value()).as_ref().map_or((16, 16), counts),
                _ => (16, 16),
            };
            let approval =
                if op.version() == 2 { ISSUE + 3_000 + 3_000 + 1_500 * u64::from(r.max_split_recipients) } else { 0 };
            let leaves =
                if op.version() == 2 { units * STEP + DAY + 135 + 151 * u64::from(r.max_split_recipients) } else { 0 };
            // Opening folds once. Numbered mints can then leave one
            // prepaid return for every unit, pooled mints one per row.
            // All direct recipients belong to the same signer. One group
            // check covers the entire transaction, including a mixed mint.
            (POT + units * POT + entries * 4_000 + approval + 69_000, entries * PROFILE + leaves)
        }
        0x1409 => (2 * POT + TREE + 4_000 + 2_000, PROFILE),
        0x1413 => (POT + TREE + 4_000 + 69_000, PROFILE),
        0x140a => (POT + LEAVE + q.unit_gone + 3_000, 0),
        0x1415 if op.version() == 3 => (u64::from(r.max_work_creators) * r.prices().read(), 0),
        0x1440 | 0x1442 => (LEAVE, 0),
        0x1446 => (q.release_limit, 0),
        // A candidate count plus a key, header, length and 32 class/serial rows.
        0x1447 | 0x1449 => (314_000, 149 + 1 + 34 + 5 + 32 * 9),
        0x1448 | 0x144a => (q.child, 0),
        0x144b => (1_225_000 + 4 * POT + 16 * q.unit_gone + 7 * q.unit_gone, 2844 + PROFILE),
        0x144c => (3_000, 0),
        0x144e => (2_000, 0),
        0x144d => (15_000, 0),
        0x1452..=0x1454 if op.version() == 1 => {
            let cost = match op {
                Op::Devnet(v) => crate::beyond::fund::admission_extra(code, v.value()),
                _ => LEAVE,
            };
            (cost, 0)
        }
        0x145b => (3_000 + POT, 0),
        0x1460 => (49_000 + POT, 0),
        0x1461 | 0x1468 => (POT, 0),
        _ => market::trial_extra(op, r),
    }
}

fn counts(o: &crate::nft_ops::NftMint) -> (u64, u64) {
    (o.mints.len() as u64, o.mints.iter().fold(0u64, |q, m| q.saturating_add(m.quantity)).min(16))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        beyond,
        schema::Value::{List, Struct, Uint},
    };

    #[cfg(feature = "test-clock")]
    #[test]
    fn private_clock_keeps_the_catalogue_charges() {
        use crate::actions;
        let first = actions::clock_genesis();
        assert_eq!(first, Rules::v1(actions::NET));
        assert!(!actions::active(&first));
        let s = actions::calendar(&first);
        let cut = s.entries().last().unwrap().activation_slot;
        assert!(!actions::active(s.rules_at(cut - 1).unwrap()));
        assert!(actions::active(s.rules_at(cut).unwrap()));
        assert_eq!(beyond::binding::bounds(0x1446), Some((13_200, 1_024)));
        assert_eq!(beyond::roles::nominal(0x1803), Some(26_200));
        assert_eq!(beyond::fund::bounds(0x188d), Some((22_200, 185)));
        assert_eq!(NftQuotes::W1.release_limit, 14_000);
        assert_eq!(beyond::fund::admission_extra(0x1889, &Struct(vec![])), 8 * 4_200 + 44_700);
        assert_eq!(beyond::fund::admission_extra(0x188c, &Struct(vec![])), 32 * 4_200 + 2 * 44_700);
    }

    #[test]
    fn each_child_and_return_is_counted_once() {
        for c in 0..=16 {
            for returns in [0u64, 1, 17, 611, 612] {
                let mut fields = vec![Uint(0); 9];
                fields[5] = List(vec![Uint(0); c]);
                fields[7] = List(vec![Uint(0); 2]);
                fields[8] = Uint(returns.into());
                let body = Struct(fields);
                let ru = 70_000 * c as u64 + 13_200 * (2 + returns);
                let bytes = 683 * returns;
                assert_eq!(beyond::court::execution_extra(0x1845, &body), (ru, bytes));
                assert_eq!(beyond::court::admission_extra(0x1845, &body), (ru + 3_200, bytes));
                let mut fields = vec![Uint(0); 7];
                fields[2] = List(vec![Uint(0); c]);
                fields[5] = List(vec![Uint(0); 2]);
                fields[6] = Uint(returns.into());
                let body = Struct(fields);
                let ru = 13_200 * (2 + returns);
                assert_eq!(beyond::court::execution_extra(0x1849, &body), (ru, bytes));
                assert_eq!(beyond::court::admission_extra(0x1849, &body), (ru + (35_000 + 3_200) * c as u64, bytes));
            }
        }
    }
}
