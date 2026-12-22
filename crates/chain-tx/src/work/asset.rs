//! Created assets' prices (rule version 12; the catalogue's F.1 Cost
//! lines), by the method the W1 table re-derived rule version 6's
//! operations and the waves row priced its own (P61 5.4): the envelope's
//! worst reads at 3,700 RU present and 2,400 absent, the operation's own
//! reads at the same prices, and its compute, the catalogue's Cost-line
//! figure on the 9 November basis until a calibrated run measures it. The
//! same in every rule set that runs them, as the waves row's rows are. Each
//! opWork holds every read its handler makes, so a handler adds nothing to
//! the meter but a created asset's transfer extra.
//!
//! - **Envelopes**: a wallet of p reads IdentityImport, WavesImport,
//!   Principal, the signer's AddressBinding and p's Balance present, and
//!   AccountPolicy, the Nonce and the signer's Receivable absent (the waves
//!   row's, 25,700); an address account, principal zero, the figure 5.4
//!   gives the waves row's: WavesImport and the address's Balance present,
//!   and the Nonce and Receivable absent (12,200).
//! - **ASSET_CREATE**: the signing wallet's Balance in the currency,
//!   FEE_POOL's Balance and FeeShares (the create fee), the ASSET
//!   NumberCounter, the wallet's ADDRESS IdToNumber and, with none, the
//!   ADDRESS NumberCounter present; the new asset's IdToNumber and the
//!   wallet's Balance in it absent; compute 20,300. 73,000.
//! - **ASSET_MINT**: Asset, rule X's two IdToNumber records (the asset's
//!   and $6529's, both at the present price whether or not the comparison
//!   is needed), the recipient's Balance, its ADDRESS IdToNumber and the
//!   ADDRESS NumberCounter present; compute 17,200. 65,100.
//! - **ASSET_BURN**: Asset and the signer's Balance present; compute
//!   13,200. 32,800.
//! - **BALANCE_TRANSFER of a created asset**: the transfer's own opWork and
//!   three present reads, Asset and rule X's two, at the rule set's read
//!   price (11,100 at 3,700), metered before the first of them.
//!
//! New state follows 5.4's rule, a record's key and value and 64 bytes: an
//! Asset with an 11-byte symbol 199, an AssetMeta with a 37-byte Cid 215, a
//! Balance 151, a number's NumberToId and IdToNumber 302 together.

use super::Prices;
use crate::ops::{code, Op};
use crate::rules::Rules;

/// A wallet of p's envelope: five present reads and three absent.
pub const WALLET_ENVELOPE: u64 = 25_700;
/// Principal zero's envelope: two present reads and two absent.
pub const ZERO_ENVELOPE: u64 = 12_200;

/// The catalogue's Cost-line figures, each type's compute. ASSET_MINT's
/// is "a transfer's 13,200 plus the Asset write ... and 2,000 for rule X's
/// two number reads", 2,000 each; ASSET_BURN's is a transfer's, so MINT's
/// less those two.
pub const CREATE_COMPUTE: u64 = 20_300;
pub const MINT_COMPUTE: u64 = 17_200;
pub const MINT_OVER_TRANSFER: u64 = 4_000;
pub const BURN_COMPUTE: u64 = MINT_COMPUTE - MINT_OVER_TRANSFER;

/// ASSET_CREATE: the wallet's envelope, six present reads and two absent,
/// and its compute.
pub const CREATE: u64 = 73_000;
/// ASSET_MINT: the wallet's envelope, six present reads and its compute.
pub const MINT: u64 = 65_100;
/// ASSET_BURN: principal zero's envelope, two present reads and its
/// compute.
pub const BURN: u64 = 32_800;
/// What a created asset adds to a BALANCE_TRANSFER: Asset and rule X's two
/// IdToNumber records, three present reads.
pub const TRANSFER_EXTRA_READS: u64 = 3;

/// Records' sizes by 5.4's rule.
pub const ASSET_BYTES: u64 = 199;
pub const ASSET_META_BYTES: u64 = 215;
pub const BALANCE_BYTES: u64 = 151;
pub const NUMBER_BYTES: u64 = 302;

/// ASSET_CREATE's new state at most: the Asset, its AssetMeta, the signing
/// wallet's Balance in it, the asset's number and the wallet's ADDRESS
/// number when it has none.
pub const CREATE_STATE_BYTES: u64 = ASSET_BYTES + ASSET_META_BYTES + BALANCE_BYTES + 2 * NUMBER_BYTES;
/// ASSET_MINT's: the recipient's Balance and its ADDRESS number.
pub const MINT_STATE_BYTES: u64 = BALANCE_BYTES + NUMBER_BYTES;
/// A created asset's transfer: the same, within rule version 1's 564 that
/// every transfer's admission already holds (`TRANSFER_HANDLER_STATE_BYTES`).
pub const TRANSFER_STATE_BYTES: u64 = BALANCE_BYTES + NUMBER_BYTES;

/// The opWork of a created assets' operation, or `None` for another.
pub fn op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::ASSET_CREATE => CREATE,
        code::ASSET_MINT => MINT,
        code::ASSET_BURN => BURN,
        _ => return None,
    })
}

/// A created asset's transfer extra at a table's prices: its three present
/// reads at the read price.
pub fn transfer_extra_at(p: &Prices) -> u64 {
    TRANSFER_EXTRA_READS * p.read()
}

/// Whether `op` is a created asset's transfer under `rules`: a
/// BALANCE_TRANSFER of an asset other than the currency in force where the
/// rule set has created assets. Without them step 6 refuses every other
/// asset. Its credit is never held, under held transfers too (1.18,
/// the reference), so step 9 counts `transfer_extra` over the
/// transfer's opWork and a fresh recipient's 564 bytes, never 1.35's held
/// figures (`held_extra`, `held_transfers::HELD_STATE_BYTES`).
pub fn created_transfer(op: &Op, rules: &Rules) -> bool {
    matches!(op, Op::BalanceTransfer(o) if rules.assets() && o.asset_id != rules.currency_asset)
}

/// What a created asset adds to a BALANCE_TRANSFER's opWork under `rules`:
/// `transfer_extra_at` its prices for a created asset's transfer
/// (`created_transfer`), 0 otherwise, so a transfer of the currency keeps
/// the rule set's own price.
pub fn transfer_extra(op: &Op, rules: &Rules) -> u64 {
    if created_transfer(op, rules) {
        transfer_extra_at(rules.prices())
    } else {
        0
    }
}

// A created asset's transfer writes no more than every transfer's
// admission already holds.
const _: () = assert!(TRANSFER_STATE_BYTES <= super::TRANSFER_HANDLER_STATE_BYTES);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_figures_are_the_reads_and_the_compute() {
        let (read, absent) = (super::super::READ_RU, super::super::ABSENT_RU);
        assert_eq!(WALLET_ENVELOPE, 5 * read + 3 * absent);
        assert_eq!(ZERO_ENVELOPE, 2 * read + 2 * absent);
        assert_eq!(CREATE, WALLET_ENVELOPE + 6 * read + 2 * absent + CREATE_COMPUTE);
        assert_eq!(MINT, WALLET_ENVELOPE + 6 * read + MINT_COMPUTE);
        assert_eq!(BURN, ZERO_ENVELOPE + 2 * read + BURN_COMPUTE);
        assert_eq!(BURN_COMPUTE, 13_200, "a transfer's, the catalogue's");
        let r = Rules::assets_preview([1; 32]);
        assert_eq!(transfer_extra_at(r.prices()), 3 * read);
        assert_eq!(transfer_extra_at(r.prices()), 11_100);
        // The waves row's wallet envelope is the same (5.4).
        assert_eq!(WALLET_ENVELOPE, super::super::ptdh::WALLET_ENVELOPE);
        assert_eq!((CREATE_STATE_BYTES, MINT_STATE_BYTES), (1_169, 453));
        // ASSET_CONFIGURE (0x1404) stays shut, with no price.
        assert_eq!(op_work(0x1404), None);
        assert_eq!(op_work(code::ASSET_BURN), Some(BURN));
    }

    #[test]
    fn the_rule_sets_price_them() {
        let r = Rules::assets_preview([1; 32]);
        for (c, w) in [(code::ASSET_CREATE, CREATE), (code::ASSET_MINT, MINT), (code::ASSET_BURN, BURN)] {
            assert_eq!(super::super::base_op_work_in(c, &r), Some(w), "0x{c:04X}");
        }
        let cur = crate::ops::BalanceTransfer {
            asset_id: r.currency_asset,
            amount: 1,
            recipient_kind: crate::ops::RECIPIENT_ADDRESS,
            recipient: crate::hash::address_word(&[7; 20]),
            memo: [0; 32],
        };
        let other = crate::ops::BalanceTransfer { asset_id: [9; 32], ..cur.clone() };
        let (a, b) = (Op::BalanceTransfer(cur), Op::BalanceTransfer(other));
        assert_eq!((transfer_extra(&a, &r), transfer_extra(&b, &r)), (0, 11_100));
        // Without created assets no extra: step 6 refuses the other asset.
        assert_eq!(transfer_extra(&b, &Rules::ptdh_preview([1; 32])), 0);
        let (wa, wb) =
            (super::super::admission_op_work(&a, &r).unwrap(), super::super::admission_op_work(&b, &r).unwrap());
        assert_eq!(wb, wa + 11_100);
        let create = Op::AssetCreate(crate::asset_ops::AssetCreate::default());
        assert_eq!(super::super::admission_op_work(&create, &r), Some(CREATE));
        assert_eq!(super::super::handler_bound_bytes_under(&create, &r), CREATE_STATE_BYTES);
        assert_eq!(super::super::handler_bound_bytes_under(&b, &r), super::super::TRANSFER_HANDLER_STATE_BYTES);
    }
}
