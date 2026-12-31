//! The registered NFT bridge charges only the work it reaches. Admission
//! reserves the longest path plus the separate court and dated checks.
use crate::{nft_ops::MAX_SHARES_CE, r19_bridge as op, rules::Rules};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Charges {
    pub(super) export: u64,
    pub(super) take: u64,
    pub(super) reclaim: u64,
    pub append: u64,
    pub sent_count: u64,
    pub split_payment: u64,
    pub settle: u64,
    pub expiry: u64,
}

pub fn charges(rules: &Rules) -> Option<Charges> {
    if !op::registered_mirrors(rules) {
        return None;
    }
    let mut price = rules.joint_quotes()?.mirror;
    price.append += super::bridge::prepay(rules);
    Some(price)
}

pub(super) fn start(code: u16, rules: &Rules) -> Option<u64> {
    match code {
        op::EXPORT if rules.nft_bridge_settings() => Some(charges(rules)?.export),
        op::RETURN => Some(charges(rules)?.take),
        op::RECLAIM => Some(charges(rules)?.reclaim),
        _ => None,
    }
}

pub(super) fn bound(code: u16, rules: &Rules) -> Option<u64> {
    let base = start(code, rules)?;
    let price = charges(rules)?;
    let extra = match code {
        op::EXPORT => price.append,
        op::RETURN => u64::from(MAX_SHARES_CE) * price.split_payment,
        op::RECLAIM => price.settle + price.expiry,
        _ => return None,
    };
    Some(base + price.sent_count + extra)
}
