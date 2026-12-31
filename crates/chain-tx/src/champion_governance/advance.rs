//! You sign the exact counting position. A changed position requires a new request.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advance {
    pub vote: B32,
    pub cut: B32,
    pub index: u64,
    pub prior: B32,
}

pub(crate) fn advance_fields() -> Fields {
    vec![("actDigest", Ty::BytesN(32)), ("cut", Ty::BytesN(32)), ("index", Ty::Uint(64)), ("prior", Ty::BytesN(32))]
}

pub fn advance(body: &Value) -> Result<Advance, Reject> {
    let Some([vote, cut, index, prior]) = body.as_struct() else {
        return Err(Reject::field(codes::MALFORMED, 0, 0));
    };
    let digest = |v: &Value, i| v.as_b32().filter(|id| *id != ZERO32).ok_or(Reject::field(codes::FIELD_RULE, i, 0));
    Ok(Advance {
        vote: digest(vote, 1)?,
        cut: digest(cut, 2)?,
        index: index.as_uint().and_then(|n| u64::try_from(n).ok()).ok_or(Reject::field(codes::FIELD_RULE, 3, 0))?,
        prior: digest(prior, 4)?,
    })
}

pub(crate) fn member_check(body: &Value, form: u16, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if !matches!(form, 1 | 2) || !rules.joint_19() || !rules.accepts_op(VOTE, form) || h.rule_version != rules.version {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    if h.key_type != 1
        || h.principal == ZERO32
        || h.key_id == ZERO32
        || crate::hash::word_address(&h.key_id).is_none()
        || h.auth_ref != ZERO32
    {
        return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
    }
    if h.fee_mode != 3 || h.sponsor_ref != ZERO32 {
        return Err(Reject::new(codes::SPONSOR_INVALID));
    }
    if form == 2 {
        advance(body).map(|_| ())
    } else {
        vote(body).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        devnet::Body,
        envelope::SignedTx,
        hash::{address_word, hex, keccak256},
        ops::Op,
        schema::{joint_registry, Reader},
        versions,
    };

    fn page() -> Value {
        Value::Struct(vec![
            Value::b32(&[5; 32]),
            Value::b32(&[6; 32]),
            Value::Uint(0x0102030405060708),
            Value::b32(&[7; 32]),
        ])
    }

    #[test]
    fn canonical_checkpoint_is_a_distinct_signed_form() {
        let registry = joint_registry();
        let name = "ChampionVote2Body";
        assert_eq!(registry.primary_type(VOTE, 1), Some("ChampionVote"));
        assert_eq!(registry.primary_type(VOTE, 2), Some("ChampionVote2"));
        for form in [0, 3, u16::MAX] {
            assert_eq!(registry.primary_type(VOTE, form), None);
        }
        assert_eq!(crate::schema::devnet_registry().primary_type(VOTE, 2), None);
        assert_eq!(
            registry.encode_type(name),
            "ChampionVote2Body(bytes32 actDigest,bytes32 cut,uint64 index,bytes32 prior)"
        );
        let ty = Ty::Struct(name);
        let body = page();
        let raw = registry.encode_vec(&ty, &body).unwrap();
        assert_eq!(raw.len(), 104);
        assert_eq!(hex(&keccak256(&raw)), "0xe0e90d2bc9c4d4b61558b29b886446807a8ac0f8213c6c714f4cb8d53cb13069");
        assert_eq!(
            hex(&registry.hash_struct(name, &body).unwrap()),
            "0x5ac707a872df6931bf3fd58debb82befe8eb4a69b2fe7cb45a35e8f8494dad6e"
        );
        assert_eq!(registry.decode(&ty, &mut Reader::new(&raw)), Ok(body.clone()));
        assert!(registry.decode(&ty, &mut Reader::new(&raw[..103])).is_err());
        assert!(vote(&body).is_err());
        assert!(Op::from_value(VOTE, &body).is_none());
        let typed = Op::Devnet(Body::vote_advance(&body).unwrap());
        assert_eq!(typed.version(), 2);
        assert_eq!(typed.to_value(), body);
        assert_eq!(
            advance(&body).unwrap(),
            Advance { vote: [5; 32], cut: [6; 32], index: 0x0102030405060708, prior: [7; 32] }
        );
    }

    #[test]
    fn the_initial_page_is_zero_but_each_digest_is_required() {
        let mut fields = page().as_struct().unwrap().to_vec();
        fields[2] = Value::Uint(0);
        assert_eq!(advance(&Value::Struct(fields.clone())).unwrap().index, 0);
        for i in [0, 1, 3] {
            let mut wrong = fields.clone();
            wrong[i] = Value::b32(&ZERO32);
            assert!(advance(&Value::Struct(wrong)).is_err());
        }
        fields[2] = Value::Uint(u128::from(u64::MAX) + 1);
        assert!(advance(&Value::Struct(fields.clone())).is_err());
        fields.pop();
        assert!(advance(&Value::Struct(fields)).is_err());
        let cast = Value::Struct(vec![Value::b32(&[5; 32]), Value::Uint(1)]);
        assert!(advance(&cast).is_err() && Body::vote_advance(&cast).is_none());
    }

    #[test]
    fn both_member_forms_require_the_direct_wallet_and_the_current_joint_row() {
        let mut rules = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
        for version in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            rules.version = version;
            rules.define(versions::definition(version).unwrap());
            if let Some(params) = versions::entry_params(version) {
                rules.apply_params(&params).unwrap();
            }
            if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                rules.currency_asset = crate::ids::asset_6529();
                rules.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
                rules.issuance_start_day = 20_810;
            }
            for (op_version, body) in [(1, Value::Struct(vec![Value::b32(&[5; 32]), Value::Uint(1)])), (2, page())] {
                let header = TxHeader {
                    key_type: 1,
                    principal: [4; 32],
                    key_id: address_word(&[8; 20]),
                    fee_mode: 3,
                    rule_version: version,
                    expires_at: 100,
                    max_work: rules.max_tx_work,
                    max_fee: 1_000_000_000_000_000_000,
                    ..Default::default()
                };
                assert_eq!(member_check(&body, op_version, &header, &rules).is_ok(), version >= 19);
                if version < 19 {
                    continue;
                }
                let tx = SignedTx {
                    network_id: rules.network_id,
                    header: header.clone(),
                    op_type: VOTE,
                    op_version,
                    body: body.clone(),
                    signatures: vec![crate::header::SigEntry {
                        role: crate::header::ROLE_SIGNER,
                        key_type: 1,
                        sig: vec![1; 65],
                        proof: vec![],
                    }],
                };
                let bytes = tx.encode().unwrap();
                let op = crate::envelope::admit(&bytes, &rules).unwrap().op;
                assert_eq!(op.version(), op_version);
                let own = if op_version == 1 { (13, 1) } else { (2, 0) };
                let p = rules.prices();
                let fixed = crate::work::v6_op_work(p.read(), p.absent(), &[crate::work::V6Signer::Wallet], own, 32000);
                assert_eq!(crate::work::operation_base(&op, &rules), Some(fixed));
                assert_eq!(crate::work::admission_op_work(&op, &rules), Some(fixed));
                assert_eq!(
                    crate::work::handler_bound_bytes_under(&op, &rules),
                    if op_version == 1 { 143 } else { 151 }
                );
                assert_eq!(SignedTx::decode_admitted(&bytes, &rules).unwrap().body, body);
                let mut longer = bytes.clone();
                longer.push(0);
                assert!(SignedTx::decode_admitted(&longer, &rules).is_err());
                assert!(SignedTx::decode_admitted(&bytes[..bytes.len() - 1], &rules).is_err());
                assert!(member_check(&body, 3 - op_version, &header, &rules).is_err());
                for i in 0..7 {
                    let mut wrong = header.clone();
                    match i {
                        0 => wrong.key_type = 3,
                        1 => wrong.key_id = [1; 32],
                        2 => wrong.principal = ZERO32,
                        3 => wrong.auth_ref = [1; 32],
                        4 => wrong.sponsor_ref = [1; 32],
                        5 => wrong.fee_mode = 0,
                        _ => wrong.rule_version -= 1,
                    }
                    assert!(member_check(&body, op_version, &wrong, &rules).is_err());
                }
            }
        }
    }
}
