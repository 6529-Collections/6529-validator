//! Joint NF1 lifecycle prices. The caller selects these only for adopted rows.
use super::{
    asset::{WALLET_ENVELOPE, ZERO_ENVELOPE},
    nft, Prices,
};
use crate::nft_works::{CLASS_CLOSE, CONTROL_ACCEPT, CONTROL_OFFER, RECEIPT_REFUSE};

/// Charge before dispatch. Each requested receipt separately pays the same
/// settlement work as the queue, including skipped and refused entries.
pub fn base(code: u16, p: &Prices) -> Option<u64> {
    match code {
        CLASS_CLOSE => Some(WALLET_ENVELOPE + 4 * p.read() + p.absent() + 15_700),
        RECEIPT_REFUSE => Some(ZERO_ENVELOPE + 10_300),
        CONTROL_OFFER | CONTROL_ACCEPT => Some(WALLET_ENVELOPE + 2 * p.read() + 15_700),
        _ => None,
    }
}

/// Includes all sixteen returns even when the signed set is shorter.
/// D196 keeps both sides in wallets and the returning holder records exist.
pub fn bound(code: u16, p: &Prices) -> Option<u64> {
    base(code, p).map(|start| start + if code == RECEIPT_REFUSE { 16 * nft::receipt_end(p) } else { 0 })
}
