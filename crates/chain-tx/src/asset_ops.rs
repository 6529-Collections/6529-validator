//! Created assets' operation bodies (rule version 12; the catalogue's F.0
//! and F.1 at the reference draft A, with the money model of rule
//! version 7): ASSET_CREATE, ASSET_MINT and ASSET_BURN, their step-6 rules,
//! and BALANCE_TRANSFER's field-1 rule once created assets exist.
//!
//! A created asset's balances sit at addresses (holder kind 2), never at a
//! principal. ASSET_CREATE and ASSET_MINT are an identity's: a wallet bound
//! to the principal signs, and the principal is the creator and the
//! controller. ASSET_BURN and a transfer of a created asset are the holding
//! wallet's own, signed with principal zero as rule version 7 moves a
//! wallet's own $fake6529.
//!
//! Step 6 reads the body, the header and the rules only. Details follow
//! P40 2.6: a body field's 1-based number.

use crate::codes::{self, Reject};
use crate::hash::{word_address, B32, ZERO32};
use crate::header::TxHeader;
use crate::ids;
use crate::rules::Rules;
use crate::schema::Value;
use crate::wave_ops::{body, BodyField};

/// A symbol's CE maximum: 11 bytes. Longer fails decoding (step 1, 0x0109).
pub const MAX_SYMBOL: u32 = 11;

/// The most decimals a created asset shows: the currency's 18 (D14).
pub const MAX_DECIMALS: u8 = 18;

/// An Asset record's kinds (P31 4.6; catalogue F.0's new state).
pub mod kind {
    /// The currency, $fake6529 or $6529.
    pub const NATIVE: u8 = 1;
    /// A created asset: ASSET_CREATE writes it.
    pub const TEMPLATE: u8 = 2;
    /// A bridged asset (section E).
    pub const WRAPPED: u8 = 3;
    /// A pool's share (catalogue F.4), from the rule version that opens pools.
    pub const LP: u8 = 4;
}

/// ASSET_CREATE's supply modes: FIXED issues the cap at once and has no
/// controller; CAPPED lets its controller mint up to the cap.
pub mod supply {
    pub const FIXED: u8 = 1;
    pub const CAPPED: u8 = 2;
}

/// ASSET_CREATE (0x1401): `AssetCreateBody(string symbol, uint8 decimals,
/// uint128 cap, uint8 supplyMode, uint128 initialSupply, bytes
/// metadataCid)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssetCreate {
    /// 1 to 11 bytes of `[A-Z0-9]`, without "6529", not "LP".
    pub symbol: String,
    /// 0 to 18; display only, no handler reads it.
    pub decimals: u8,
    /// 1 to 2.1e28 base units.
    pub cap: u128,
    pub supply_mode: u8,
    /// FIXED: the cap. CAPPED: 0 to the cap.
    pub initial_supply: u128,
    /// A Cid of the asset's metadata document (docClass 13), or empty.
    pub metadata_cid: Vec<u8>,
}

impl AssetCreate {
    /// The schema's field names, in order.
    pub const FIELDS: &'static [&'static str] =
        &["symbol", "decimals", "cap", "supplyMode", "initialSupply", "metadataCid"];

    /// The body from its decoded fields; `None` when they don't fit.
    pub fn from_fields(f: &[Value]) -> Option<AssetCreate> {
        let [symbol, decimals, cap, supply_mode, initial_supply, metadata_cid] = f else {
            return None;
        };
        Some(AssetCreate {
            symbol: symbol.as_str()?.to_owned(),
            decimals: u8::from_value(decimals)?,
            cap: u128::from_value(cap)?,
            supply_mode: u8::from_value(supply_mode)?,
            initial_supply: u128::from_value(initial_supply)?,
            metadata_cid: Vec::<u8>::from_value(metadata_cid)?,
        })
    }

    /// The fields in schema order.
    pub fn to_fields(&self) -> Vec<Value> {
        vec![
            Value::Str(self.symbol.clone()),
            self.decimals.to_value(),
            self.cap.to_value(),
            self.supply_mode.to_value(),
            self.initial_supply.to_value(),
            self.metadata_cid.to_value(),
        ]
    }
}

body! {
    /// ASSET_MINT (0x1402): the controller issues `amount` more of a CAPPED
    /// asset to an address. `recipientKind` 1 PRINCIPAL is defined and not
    /// enabled: no principal holds a created asset.
    AssetMint {
        asset_id: B32 = "assetId",
        amount: u128 = "amount",
        recipient_kind: u8 = "recipientKind",
        /// An address word.
        recipient: B32 = "recipient",
    }
}

body! {
    /// ASSET_BURN (0x1403): the signing wallet destroys `amount` of a
    /// created asset it holds.
    AssetBurn {
        asset_id: B32 = "assetId",
        amount: u128 = "amount",
    }
}

/// Whether `s` is a created asset's symbol by its alphabet: 1 to 11 bytes,
/// each an upper-case ASCII letter or a digit.
pub fn is_symbol_text(s: &str) -> bool {
    (1..=MAX_SYMBOL as usize).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Whether a symbol of the right alphabet is one no created asset may take,
/// for good: any containing "6529" (DEC 11.6 a), so no asset passes itself
/// off as the network's own, and "LP", a pool share's.
pub fn is_reserved_symbol(s: &str) -> bool {
    s.contains("6529") || s == "LP"
}

/// ASSET_CREATE's step 6, by field: symbol outside the alphabet 0x010B (1);
/// a reserved symbol 0x010D (1); decimals above 18 0x0109 (2); cap 0 or
/// above `maxAmount` 0x0109 (3); supplyMode neither FIXED nor CAPPED
/// 0x010A (4); initialSupply not the cap for FIXED, above it for CAPPED
/// 0x010D (5); metadataCid neither empty nor a Cid 0x0111 (6).
pub fn check_create(o: &AssetCreate, rules: &Rules) -> Result<(), Reject> {
    if !is_symbol_text(&o.symbol) {
        return Err(Reject::field(codes::BAD_TEXT, 1, 0));
    }
    if is_reserved_symbol(&o.symbol) {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.decimals > MAX_DECIMALS {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    if o.cap == 0 || o.cap > rules.max_amount {
        return Err(Reject::field(codes::FIELD_BOUND, 3, 0));
    }
    let initial_ok = match o.supply_mode {
        supply::FIXED => o.initial_supply == o.cap,
        supply::CAPPED => o.initial_supply <= o.cap,
        _ => return Err(Reject::field(codes::BAD_ENUM, 4, 0)),
    };
    if !initial_ok {
        return Err(Reject::field(codes::FIELD_RULE, 5, 0));
    }
    if !(o.metadata_cid.is_empty() || ids::is_cid(&o.metadata_cid)) {
        return Err(Reject::field(codes::BAD_CID, 6, 0));
    }
    Ok(())
}

/// An amount's bound (P40 10.1's `amount`): 1 to `maxAmount`, else 0x0109.
fn check_amount(amount: u128, field: u32, rules: &Rules) -> Result<(), Reject> {
    if amount == 0 || amount > rules.max_amount {
        return Err(Reject::field(codes::FIELD_BOUND, field, 0));
    }
    Ok(())
}

/// ASSET_MINT's step 6: assetId non-zero 0x010D (1); the amount 0x0109
/// (2); recipientKind ADDRESS alone 0x010A (3); the recipient a non-zero
/// address word 0x010D (4).
pub fn check_mint(o: &AssetMint, rules: &Rules) -> Result<(), Reject> {
    if o.asset_id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    check_amount(o.amount, 2, rules)?;
    if o.recipient_kind != crate::ops::RECIPIENT_ADDRESS {
        return Err(Reject::field(codes::BAD_ENUM, 3, 0));
    }
    if o.recipient == ZERO32 || word_address(&o.recipient).is_none() {
        return Err(Reject::field(codes::FIELD_RULE, 4, 0));
    }
    Ok(())
}

/// ASSET_BURN's step 6: assetId non-zero 0x010D (1); the amount 0x0109 (2).
pub fn check_burn(o: &AssetBurn, rules: &Rules) -> Result<(), Reject> {
    if o.asset_id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    check_amount(o.amount, 2, rules)
}

/// BALANCE_TRANSFER's field 1 at step 6 (catalogue F.1, with the money
/// model): the currency in force passes, as before. Any other asset passes
/// only where the rule set has created assets (`Rules::assets`), and then
/// only when it is non-zero, is not $fake6529 (which after the switch is a
/// retired asset no transaction pays out of), and the principal is zero:
/// the holding wallet sends its own balance, since no principal holds an
/// asset other than the currency. Each refusal 0x010D (1). Whether the
/// asset exists, and is no test asset, is the handler's.
pub fn check_transfer_asset(asset_id: &B32, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if *asset_id == rules.currency_asset {
        return Ok(());
    }
    if !rules.assets() || *asset_id == ZERO32 || *asset_id == ids::asset_fake6529() || h.principal != ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    Ok(())
}

/// BALANCE_TRANSFER's field 3 for an asset other than the currency in
/// force: an ADDRESS recipient alone, else 0x010A field 3, since a created
/// asset sits at addresses only. The currency's recipient kinds are the
/// rule set's (`Rules::transfer_recipient_kinds`, checked first).
pub fn check_transfer_recipient_kind(asset_id: &B32, recipient_kind: u8, rules: &Rules) -> Result<(), Reject> {
    if *asset_id != rules.currency_asset && recipient_kind != crate::ops::RECIPIENT_ADDRESS {
        return Err(Reject::field(codes::BAD_ENUM, 3, 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::registry;

    const ONE: u128 = 1_000_000_000_000_000_000;

    fn rules() -> Rules {
        Rules::assets_preview([3; 32])
    }

    fn create() -> AssetCreate {
        AssetCreate {
            symbol: "MEME".into(),
            decimals: 18,
            cap: 1_000 * ONE,
            supply_mode: supply::CAPPED,
            initial_supply: 100 * ONE,
            metadata_cid: vec![],
        }
    }

    fn cid() -> Vec<u8> {
        let mut c = vec![0x01, 0x55, 0x12, 0x20];
        c.extend([7u8; 32]);
        c
    }

    fn word(a: u8) -> B32 {
        crate::hash::address_word(&[a; 20])
    }

    #[test]
    fn the_symbol_rule() {
        let r = rules();
        let with = |s: &str| check_create(&AssetCreate { symbol: s.into(), ..create() }, &r);
        for ok in ["A", "MEME", "Z9", "ABCDEFGHIJK", "LPX", "XLP", "652", "529"] {
            assert_eq!(with(ok), Ok(()), "{ok}");
        }
        // Outside the alphabet: empty, lower case, a space, a sign, a
        // non-ASCII letter, more than 11 bytes (step 1 refuses those first).
        for bad in ["", "meme", "Meme", "ME ME", "$MEME", "MÉME", "ABCDEFGHIJKL"] {
            assert_eq!(with(bad), Err(Reject::field(codes::BAD_TEXT, 1, 0)), "{bad}");
        }
        // Reserved for good: "6529" anywhere, and "LP".
        for bad in ["6529", "X6529", "6529X", "A6529B", "65296529", "LP"] {
            assert_eq!(with(bad), Err(Reject::field(codes::FIELD_RULE, 1, 0)), "{bad}");
        }
        // The currencies' symbols carry a byte outside the alphabet.
        assert!(!is_symbol_text("$6529") && !is_symbol_text("$fake6529"));
    }

    #[test]
    fn create_checks_each_field_in_order() {
        let r = rules();
        let err = |o: AssetCreate| check_create(&o, &r);
        assert_eq!(err(create()), Ok(()));
        assert_eq!(err(AssetCreate { decimals: 19, ..create() }), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
        assert_eq!(err(AssetCreate { decimals: 0, ..create() }), Ok(()));
        assert_eq!(
            err(AssetCreate { cap: 0, initial_supply: 0, ..create() }),
            Err(Reject::field(codes::FIELD_BOUND, 3, 0))
        );
        let max = r.max_amount;
        assert_eq!(err(AssetCreate { cap: max, ..create() }), Ok(()));
        assert_eq!(err(AssetCreate { cap: max + 1, ..create() }), Err(Reject::field(codes::FIELD_BOUND, 3, 0)));
        for mode in [0, 3, 255] {
            assert_eq!(err(AssetCreate { supply_mode: mode, ..create() }), Err(Reject::field(codes::BAD_ENUM, 4, 0)));
        }
        // FIXED issues exactly the cap; CAPPED 0 to the cap.
        let fixed = |initial| AssetCreate { supply_mode: supply::FIXED, initial_supply: initial, ..create() };
        assert_eq!(err(fixed(1_000 * ONE)), Ok(()));
        assert_eq!(err(fixed(1_000 * ONE - 1)), Err(Reject::field(codes::FIELD_RULE, 5, 0)));
        assert_eq!(err(fixed(0)), Err(Reject::field(codes::FIELD_RULE, 5, 0)));
        assert_eq!(err(AssetCreate { initial_supply: 0, ..create() }), Ok(()));
        assert_eq!(err(AssetCreate { initial_supply: 1_000 * ONE, ..create() }), Ok(()));
        assert_eq!(
            err(AssetCreate { initial_supply: 1_000 * ONE + 1, ..create() }),
            Err(Reject::field(codes::FIELD_RULE, 5, 0))
        );
        assert_eq!(err(AssetCreate { metadata_cid: cid(), ..create() }), Ok(()));
        assert_eq!(
            err(AssetCreate { metadata_cid: vec![1, 2, 3], ..create() }),
            Err(Reject::field(codes::BAD_CID, 6, 0))
        );
        // The first failing field is the one named.
        let all_bad = AssetCreate {
            symbol: "LP".into(),
            decimals: 40,
            cap: 0,
            supply_mode: 9,
            initial_supply: 5,
            metadata_cid: vec![9],
        };
        assert_eq!(err(all_bad), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        assert_eq!(err(AssetCreate { decimals: 40, cap: 0, ..create() }), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    }

    #[test]
    fn mint_and_burn_check_their_fields() {
        let r = rules();
        let mint = AssetMint { asset_id: [9; 32], amount: ONE, recipient_kind: 2, recipient: word(0xa7) };
        assert_eq!(check_mint(&mint, &r), Ok(()));
        let bad = |m: AssetMint| check_mint(&m, &r);
        assert_eq!(bad(AssetMint { asset_id: ZERO32, ..mint }), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        assert_eq!(bad(AssetMint { amount: 0, ..mint }), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
        assert_eq!(bad(AssetMint { amount: r.max_amount + 1, ..mint }), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
        assert_eq!(bad(AssetMint { amount: r.max_amount, ..mint }), Ok(()));
        // PRINCIPAL is defined and not enabled; any other kind unknown.
        for k in [0, 1, 3] {
            assert_eq!(bad(AssetMint { recipient_kind: k, ..mint }), Err(Reject::field(codes::BAD_ENUM, 3, 0)), "{k}");
        }
        assert_eq!(bad(AssetMint { recipient: ZERO32, ..mint }), Err(Reject::field(codes::FIELD_RULE, 4, 0)));
        assert_eq!(bad(AssetMint { recipient: [1; 32], ..mint }), Err(Reject::field(codes::FIELD_RULE, 4, 0)));
        let burn = AssetBurn { asset_id: [9; 32], amount: ONE };
        assert_eq!(check_burn(&burn, &r), Ok(()));
        assert_eq!(
            check_burn(&AssetBurn { asset_id: ZERO32, ..burn }, &r),
            Err(Reject::field(codes::FIELD_RULE, 1, 0))
        );
        assert_eq!(check_burn(&AssetBurn { amount: 0, ..burn }, &r), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    }

    #[test]
    fn a_transfers_asset_at_step_6() {
        let r = rules();
        let zero = TxHeader { principal: ZERO32, ..TxHeader::default() };
        let p = TxHeader { principal: [0x51; 32], ..TxHeader::default() };
        let refused = Err(Reject::field(codes::FIELD_RULE, 1, 0));
        let cur = r.currency_asset;
        // The currency, from either.
        assert_eq!(check_transfer_asset(&cur, &zero, &r), Ok(()));
        assert_eq!(check_transfer_asset(&cur, &p, &r), Ok(()));
        // A created asset: principal zero only.
        assert_eq!(check_transfer_asset(&[9; 32], &zero, &r), Ok(()));
        assert_eq!(check_transfer_asset(&[9; 32], &p, &r), refused);
        assert_eq!(check_transfer_asset(&ZERO32, &zero, &r), refused);
        // $fake6529 once it is no longer the currency.
        let after = Rules { currency_asset: ids::asset_6529(), ..r.clone() };
        assert_eq!(check_transfer_asset(&ids::asset_fake6529(), &zero, &after), refused);
        assert_eq!(check_transfer_asset(&ids::asset_6529(), &p, &after), Ok(()));
        // A rule set without created assets keeps the currency alone.
        let before = Rules::ptdh_preview([3; 32]);
        assert!(!before.assets() && r.assets());
        assert_eq!(check_transfer_asset(&[9; 32], &zero, &before), refused);
        // A created asset goes to an address alone, whatever kinds the
        // currency takes; the whole step 6 says so at field 3.
        let to = |asset_id, recipient_kind, recipient| {
            crate::ops::Op::BalanceTransfer(crate::ops::BalanceTransfer {
                asset_id,
                amount: ONE,
                recipient_kind,
                recipient,
                memo: ZERO32,
            })
        };
        let principal_kind = crate::ops::RECIPIENT_PRINCIPAL;
        let r_both = Rules { transfer_recipient_kinds: vec![principal_kind, 2], ..r.clone() };
        let bad_enum = Err(Reject::field(codes::BAD_ENUM, 3, 0));
        assert_eq!(to([9; 32], principal_kind, [0x51; 32]).check(&zero, &r_both), bad_enum);
        assert_eq!(to([9; 32], 2, word(0xb0)).check(&zero, &r_both), Ok(()));
        assert_eq!(to(cur, principal_kind, [0x51; 32]).check(&zero, &r_both), Ok(()));
        assert_eq!(check_transfer_recipient_kind(&[9; 32], principal_kind, &r), bad_enum);
    }

    #[test]
    fn the_bodies_round_trip_and_their_types() {
        let reg = registry();
        let want = [
            (
                crate::ops::code::ASSET_CREATE,
                "AssetCreateBody(string symbol,uint8 decimals,uint128 cap,uint8 supplyMode,uint128 initialSupply,bytes metadataCid)",
            ),
            (
                crate::ops::code::ASSET_MINT,
                "AssetMintBody(bytes32 assetId,uint128 amount,uint8 recipientKind,bytes32 recipient)",
            ),
            (crate::ops::code::ASSET_BURN, "AssetBurnBody(bytes32 assetId,uint128 amount)"),
        ];
        for (c, body) in want {
            let primary = reg.primary_type(c, 1).expect("a primary type");
            let name = format!("{primary}Body");
            assert_eq!(reg.encode_type(&name), body, "0x{c:04X}");
        }
        let c = AssetCreate { metadata_cid: cid(), ..create() };
        assert_eq!(AssetCreate::from_fields(&c.to_fields()), Some(c.clone()));
        assert_eq!(AssetCreate::FIELDS.len(), c.to_fields().len());
        assert_eq!(AssetCreate::from_fields(&c.to_fields()[..5]), None);
        let m = AssetMint { asset_id: [9; 32], amount: ONE, recipient_kind: 2, recipient: word(1) };
        assert_eq!(AssetMint::from_fields(&m.to_fields()), Some(m));
        let b = AssetBurn { asset_id: [9; 32], amount: ONE };
        assert_eq!(AssetBurn::from_fields(&b.to_fields()), Some(b));
    }
}
