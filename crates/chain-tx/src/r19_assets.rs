//! A controller can reduce its cap or offer control. A balance owner
//! can give a spender a limited right to draw the currency.
use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::header::TxHeader;
use crate::rules::Rules;
use crate::schema::{Fields, Ty, Value};
use crate::wave_ops::{body, BodyField};

pub const SET: u16 = 0x0906;
pub const REVOKE: u16 = 0x0907;
pub const TRANSFER: u16 = 0x0908;
pub const CONFIGURE: u16 = 0x1404;
pub const MAX_ALLOWANCE_MS: u64 = 365 * 86_400_000;
pub const END: u16 = 0x0f46;
pub const fn allowance_end() -> u64 {
    crate::work::TrialQuotes::W1.allowance_end
}

body! {
    SpendAllowanceSet {
        asset_id: B32 = "assetId",
        spender: B32 = "spender",
        amount: u128 = "amount",
        ops: Vec<u16> = "ops",
        expires_at: u64 = "expiresAt",
    }
}
body! {
    SpendAllowanceRevoke {
        asset_id: B32 = "assetId",
        spender: B32 = "spender",
    }
}
body! {
    AllowanceTransfer {
        owner: B32 = "owner",
        asset_id: B32 = "assetId",
        amount: u128 = "amount",
    }
}
body! {
    AssetConfigure {
        asset_id: B32 = "assetId",
        new_controller: B32 = "newController",
        new_cap: u128 = "newCap",
    }
}

pub fn fields(code: u16) -> Option<Fields> {
    use Ty::{BytesN, Set, Uint};
    let asset = ("assetId", BytesN(32));
    let spender = ("spender", BytesN(32));
    let amount = ("amount", Uint(128));
    Some(match code {
        SET => vec![asset, spender, amount, ("ops", Set(Box::new(Uint(16)), 32)), ("expiresAt", Uint(64))],
        REVOKE => vec![asset, spender],
        TRANSFER => vec![("owner", BytesN(32)), asset, amount],
        CONFIGURE => vec![asset, ("newController", BytesN(32)), ("newCap", Uint(128))],
        _ => return None,
    })
}

// Cover the two policy records and both sides of the binding check even
// when the owner has added wallet rules since granting an allowance.
pub fn op_work(code: u16) -> Option<u64> {
    op_work_at(code, crate::work::TrialQuotes::W1)
}

pub(crate) fn op_work_at(code: u16, quotes: crate::work::TrialQuotes) -> Option<u64> {
    Some(match code {
        SET => quotes.allowance_set + quotes.owner_policy,
        REVOKE => 10_300,
        TRANSFER => quotes.allowance_transfer + quotes.owner_policy,
        CONFIGURE => 15_700,
        _ => return None,
    })
}

/// New state is the allowance and expiry queue, or one new principal
/// balance. A controller change edits two records of fixed size.
pub fn state_bytes(code: u16) -> Option<u64> {
    Some(match code {
        SET => 591,
        REVOKE | CONFIGURE => 0,
        TRANSFER => 151,
        _ => return None,
    })
}
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Set(SpendAllowanceSet),
    Revoke(SpendAllowanceRevoke),
    Transfer(AllowanceTransfer),
    Configure(AssetConfigure),
}
fn require(valid: bool, field: u32) -> Result<(), Reject> {
    if valid {
        Ok(())
    } else {
        Err(Reject::field(codes::FIELD_RULE, field, 0))
    }
}
fn amount(n: u128, rules: &Rules) -> Result<(), Reject> {
    if n == 0 || n > rules.max_amount {
        return Err(Reject::field(codes::FIELD_BOUND, 3, 0));
    }
    Ok(())
}
pub fn checked(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<Action, Reject> {
    if !matches!(code, SET | REVOKE | TRANSFER | CONFIGURE) {
        return Err(Reject::new(codes::UNKNOWN_OP));
    }
    if !matches!(rules.joint_version(), 19 | 20) || h.rule_version != rules.version {
        return Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED));
    }
    // The private allowance profile selects only these three direct wallet operations.
    // The existing broad rehearsal remains an independent comparison.
    if rules.direct_allowances() {
        if (rules.joint_version() != 19 && !rules.direct_allowances2())
            || (code == CONFIGURE && !rules.joint_19())
            || !rules.accepts_op(code, 1)
        {
            return Err(Reject::new(codes::UNKNOWN_OP));
        }
        if h.principal == ZERO32 {
            return Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
        }
        if h.key_type != 1 || h.auth_ref != ZERO32 {
            return Err(Reject::new(codes::WALLET_ONLY_OP));
        }
        // The normal envelope checks mode and sponsorRef first. A sponsor
        // never changes the operation signer or the recipient.
        if rules.direct_allowances2() {
            if !matches!(h.fee_mode, 1..=3)
                || !rules.fee_modes.contains(&h.fee_mode)
                || crate::sponsor::mode_refused(code, h.fee_mode)
            {
                return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
            }
            if (h.sponsor_ref != ZERO32) != matches!(h.fee_mode, 1 | 2) {
                return Err(Reject::header(codes::HEADER_RULE, 12));
            }
            crate::sponsor::check_ref(h)?;
        } else if h.fee_mode != 3 {
            return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
        }
    }
    if h.principal == ZERO32 {
        return Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    }
    if !crate::devnet::wallet_entry(code, h, rules) {
        return Err(Reject::new(codes::WALLET_ONLY_OP));
    }
    let malformed = Reject::new(codes::MALFORMED);
    Ok(match code {
        SET => {
            let o = SpendAllowanceSet::from_value(body).ok_or(malformed)?;
            require(o.asset_id == rules.currency_asset, 1)?;
            require(o.spender != ZERO32 && o.spender != h.principal, 2)?;
            amount(o.amount, rules)?;
            require(o.ops == [TRANSFER], 4)?;
            let maximum = if rules.direct_allowances() { rules.max_allowance_ms } else { MAX_ALLOWANCE_MS };
            require(
                maximum <= MAX_ALLOWANCE_MS && o.expires_at > h.not_before && o.expires_at - h.not_before <= maximum,
                5,
            )?;
            Action::Set(o)
        }
        REVOKE => {
            let o = SpendAllowanceRevoke::from_value(body).ok_or(malformed)?;
            require(o.asset_id != ZERO32, 1)?;
            require(o.spender != ZERO32, 2)?;
            Action::Revoke(o)
        }
        TRANSFER => {
            let o = AllowanceTransfer::from_value(body).ok_or(malformed)?;
            require(o.owner != ZERO32 && o.owner != h.principal, 1)?;
            require(o.asset_id == rules.currency_asset, 2)?;
            amount(o.amount, rules)?;
            Action::Transfer(o)
        }
        CONFIGURE => {
            let o = AssetConfigure::from_value(body).ok_or(malformed)?;
            require(o.asset_id != ZERO32, 1)?;
            amount(o.new_cap, rules)?;
            Action::Configure(o)
        }
        _ => return Err(Reject::new(codes::UNKNOWN_OP)),
    })
}
pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    checked(code, body, h, rules).map(|_| ())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::keccak256;
    use crate::schema::{registry, Reader};

    // Structural fixture only. Step 8 must still check the approval
    // or the recovered delegate for an otherwise admissible envelope.
    #[test]
    fn allowance_wallet_entries_preserve_header_and_signature_restrictions() {
        use crate::envelope::{check_header, check_signature_list, Admitted, SignedTx};
        use crate::header::SigEntry;
        use crate::ops::Op;
        let mut rules = Rules::rule19_devnet([7; 32]);
        for version in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            rules.version = version;
            if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                rules.currency_asset = crate::ids::asset_6529();
            }
            assert!(rules.private_full_19());
            for key_type in [3, 24] {
                let payload = SpendAllowanceRevoke { asset_id: rules.currency_asset, spender: [2; 32] }.to_value();
                let mut tx = SignedTx {
                    network_id: rules.network_id,
                    op_type: REVOKE,
                    op_version: 1,
                    header: TxHeader {
                        principal: [1; 32],
                        key_id: crate::hash::address_word(&[9; 20]),
                        key_type,
                        rule_version: version,
                        fee_mode: 3,
                        expires_at: 1,
                        ..Default::default()
                    },
                    body: payload.clone(),
                    signatures: vec![SigEntry {
                        role: 0,
                        key_type,
                        sig: vec![0; if key_type == 3 { 0 } else { 65 }],
                        proof: vec![],
                    }],
                };
                rules.approvals_contract = [0; 20];
                assert_eq!(check_header(&tx, &rules), Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)));
                rules.approvals_contract = [8; 20];
                assert_eq!(check_header(&tx, &rules), Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)));
                rules.approvals_contract = crate::approvals::APPROVALS_CONTRACT;
                assert_eq!(check_header(&tx, &rules), Ok(()));
                assert_eq!(check_signature_list(&tx, &rules), Ok(()));
                let a = Admitted {
                    tx: tx.clone(),
                    op: Op::Devnet(crate::devnet::Body::decode(REVOKE, &payload).unwrap()),
                    tx_id: ZERO32,
                    size: 0,
                };
                assert!(a.shared_account_allowed());
                assert_eq!(a.policy_class(), Some(crate::shared::class::MONEY));
                tx.header.auth_ref = [1; 32];
                assert_eq!(check_header(&tx, &rules), Err(Reject::header(codes::HEADER_RULE, 5)));
                tx.header.auth_ref = ZERO32;
                tx.signatures[0].proof.push(1);
                assert_eq!(check_signature_list(&tx, &rules), Err(Reject::signatures(codes::SIGNATURE_LIST, 1)));
                tx.signatures[0].proof.clear();
                tx.signatures.push(SigEntry { role: 8, key_type, sig: vec![], proof: vec![] });
                assert!(check_signature_list(&tx, &rules).is_err());
            }
        }
    }

    #[test]
    fn catalogue_body_hashes_and_canonical_bytes() {
        let owner = [0x11; 32];
        let spender = [0x22; 32];
        let asset = [0x33; 32];
        let rows = [
            (
                SET,
                "SpendAllowanceSet",
                "2ccd504887b695c4f0f332f988a33ea44e7050b4b052202b0196e5b9c1ba37e3",
                SpendAllowanceSet { asset_id: asset, spender, amount: 8, ops: vec![TRANSFER], expires_at: 9 }
                    .to_fields(),
                [&asset[..], &spender, &8u128.to_be_bytes(), &[0, 0, 0, 1, 9, 8], &9u64.to_be_bytes()].concat(),
            ),
            (
                REVOKE,
                "SpendAllowanceRevoke",
                "a3667d4606633a6e05952f79382708a0880b5f9c16a277cd374dd527b16d6a95",
                SpendAllowanceRevoke { asset_id: asset, spender }.to_fields(),
                [asset, spender].concat(),
            ),
            (
                TRANSFER,
                "AllowanceTransfer",
                "06c341168abefc1ffe11dd532629cab656243a79659205900869dbcd01e84e6c",
                AllowanceTransfer { owner, asset_id: asset, amount: 5 }.to_fields(),
                [&owner[..], &asset, &5u128.to_be_bytes()].concat(),
            ),
            (
                CONFIGURE,
                "AssetConfigure",
                "96c6f300274c576b910c69b5544859a27930f9ae1f6e842b7b3353961e36c8e4",
                AssetConfigure { asset_id: asset, new_controller: owner, new_cap: 7 }.to_fields(),
                [&asset[..], &owner, &7u128.to_be_bytes()].concat(),
            ),
        ];
        for (op, name, hash, values, expected) in rows {
            let f = fields(op).unwrap();
            let members = f.iter().map(|(n, t)| format!("{} {}", t.eip712_name(), n)).collect::<Vec<_>>().join(",");
            let text = format!("{name}Body({members})");
            let got = keccak256(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
            assert_eq!(got, hash, "{text}");
            let mut bytes = vec![];
            assert_eq!(f.len(), values.len());
            for ((_, t), v) in f.iter().zip(&values) {
                registry().encode(t, v, &mut bytes).unwrap();
            }
            assert_eq!(bytes, expected);
            let mut r = Reader::new(&bytes);
            for ((_, t), v) in f.iter().zip(&values) {
                assert_eq!(registry().decode(t, &mut r).unwrap(), *v);
            }
            assert_eq!(r.remaining(), 0);
        }
    }
    #[test]
    fn rejects_bad_signers_windows_and_operations_before_any_debit() {
        let rules = Rules::rule19_preview([7; 32]);
        let mut h =
            TxHeader { rule_version: 19, key_type: 1, principal: [1; 32], not_before: 90, ..Default::default() };
        let mut set = SpendAllowanceSet {
            asset_id: rules.currency_asset,
            spender: [2; 32],
            amount: rules.max_amount,
            ops: vec![TRANSFER],
            expires_at: 90 + MAX_ALLOWANCE_MS,
        };
        assert!(check(SET, &set.to_value(), &h, &rules).is_ok());
        let sw = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        // The rule version just before the switch and the switch itself each
        // take a header of their own version.
        let accepted = [(sw - 1, sw - 1, true), (sw, sw, true)];
        let refused = [(18, 18, false), (19, sw, false), (sw, 19, false), (sw + 1, sw + 1, false)];
        for (version, header_version, valid) in refused.into_iter().chain(accepted) {
            let header = TxHeader { rule_version: header_version, ..h.clone() };
            let preview = Rules { version, ..rules.clone() };
            let actual = check(SET, &set.to_value(), &header, &preview);
            if valid {
                assert!(actual.is_ok());
            } else {
                assert_eq!(actual, Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED)));
            }
        }
        set.expires_at += 1;
        assert_eq!(check(SET, &set.to_value(), &h, &rules), Err(Reject::field(codes::FIELD_RULE, 5, 0)));
        set.ops = vec![0x0901];
        assert_eq!(check(SET, &set.to_value(), &h, &rules), Err(Reject::field(codes::FIELD_RULE, 4, 0)));
        set.amount = 0;
        assert_eq!(check(SET, &set.to_value(), &h, &rules), Err(Reject::field(codes::FIELD_BOUND, 3, 0)));
        set.spender = h.principal;
        assert_eq!(check(SET, &set.to_value(), &h, &rules), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
        set.asset_id = [0x34; 32];
        assert_eq!(check(SET, &set.to_value(), &h, &rules), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        h.key_type = 2;
        assert_eq!(check(SET, &set.to_value(), &h, &rules), Err(Reject::new(codes::WALLET_ONLY_OP)));
        h.rule_version = 18;
        assert_eq!(check(SET, &set.to_value(), &h, &rules), Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED)));
        assert_eq!(fields(0x0901), None);
        assert_eq!(op_work(0x0901), None);
        assert_eq!(state_bytes(0x0901), None);
    }
}
