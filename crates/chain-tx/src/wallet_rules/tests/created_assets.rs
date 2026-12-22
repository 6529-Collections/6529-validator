//! Rule version 12's created assets for a wallet with a policy (P61 1.18):
//! ASSET_BURN, ASSET_CREATE, ASSET_MINT and BALANCE_TRANSFER of a created
//! asset are MONEY. The phone alone is refused, MONEY's signers sign,
//! locked or not, and none of them touches the bucket or the fee
//! allowance.

use super::*;
use crate::asset_ops::{AssetBurn, AssetCreate, AssetMint};
use crate::ops::RECIPIENT_ADDRESS;

/// A created asset's id, not the currency's.
const ASSET: [u8; 32] = [0x5a; 32];

/// The four, each with a body step 4 admits. `adm` heads each with rule
/// version 9 and principal zero, ASSET_CREATE's and ASSET_MINT's too,
/// which take a principal: `judge` reads neither the header's rule
/// version nor its principal, so the verdict is theirs. The principal's
/// path through `wallet::admit` is chain-exec's
/// `a_policy_wallet_creates_an_asset_for_its_identity_under_money`.
fn asset_ops() -> [Op; 4] {
    let create =
        AssetCreate { symbol: "ABC".into(), cap: 100 * ONE, initial_supply: 100 * ONE, ..AssetCreate::default() };
    let mint =
        AssetMint { asset_id: ASSET, amount: ONE, recipient_kind: RECIPIENT_ADDRESS, recipient: address_word(&W) };
    let send = BalanceTransfer {
        asset_id: ASSET,
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0x99; 20]),
        memo: ZERO32,
    };
    [
        Op::AssetBurn(AssetBurn { asset_id: ASSET, amount: ONE }),
        Op::AssetCreate(create),
        Op::AssetMint(mint),
        Op::BalanceTransfer(send),
    ]
}

/// Rule version 12's row names a class for each of its operations, MONEY,
/// and a created asset's transfer is MONEY; the currency's stays a payment.
#[test]
fn the_created_assets_are_money() {
    for c in crate::assets::OPS {
        assert_eq!(fixed_class(c), Some(WalletOp::Money), "0x{c:04X}");
    }
    let cur = rules().currency_asset;
    for op in asset_ops() {
        assert_eq!(wallet_op(&op, 1_000, &cur), Some(WalletOp::Money), "{op:?}");
    }
    assert_eq!(wallet_op(&pay(ONE), 1_000, &cur), Some(WalletOp::Payment { amount: ONE, field: 2 }));
}

/// Step 9 holds the default wallet to MONEY for each: P alone or B alone
/// is refused (0x0212); P and B sign, under MONEY, not POLICY, whose rule
/// they also meet, with the bucket and the fee allowance untouched, and a
/// lock does not hold them; a helper never signs one (0x0205). Beside
/// them, P alone pays the currency within the bucket, and not while the
/// wallet is locked (0x0216).
#[test]
fn a_wallet_with_a_policy_signs_them_under_money() {
    let pol = default_wallet();
    let st = state(&pol);
    let locked = WalletState { locked: true, ..st };
    let threshold = Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    for op in asset_ops() {
        assert_eq!(judged(&st, op.clone(), &[P]), threshold, "{op:?}: P alone");
        assert_eq!(judged(&st, op.clone(), &[B]), threshold, "{op:?}: B alone");
        for s in [&st, &locked] {
            let v = judged(s, op.clone(), &[P, B]).unwrap();
            assert_eq!((v.path, v.everyday_spend, v.counts), (Path::Money, None, false), "{op:?}");
        }
        assert_eq!(judged(&st, op.clone(), &[P, B, R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 3)), "{op:?}");
    }
    let v = judged(&st, pay(ONE), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend), (Path::Everyday, Some(ONE)));
    assert_eq!(judged(&locked, pay(ONE), &[P]), Err(Reject::new(WALLET_LOCKED)));
}
