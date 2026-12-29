//! Structural inspection for a committee member. This has no admission,
//! signature or execution conversion. The caller still checks the exact
//! committee bitmap against the chosen parent, the slot and the payer.
use super::{check_body_text, check_header, codes, Op, Reject, Rules, SignedTx, Value, B32};
use crate::{
    champion_governance::rotation,
    champion_lifecycle::{voted, ACT, PERSONAL_ACT_VERSION, VOTED_ACT_VERSION},
    devnet::Body,
};

/// An unsigned projection. Its ID describes the supplied bytes only.
/// Inserting an aggregate changes the body and hence the transaction ID.
pub struct MemberDraft {
    tx: SignedTx,
    op: Op,
    id: B32,
    projected_size: usize,
}

impl MemberDraft {
    pub fn signed_tx(&self) -> &SignedTx {
        &self.tx
    }
    pub fn op(&self) -> &Op {
        &self.op
    }
    pub fn tx_id(&self) -> B32 {
        self.id
    }
    pub fn projected_size(&self) -> usize {
        self.projected_size
    }
}

fn malformed() -> Reject {
    Reject::new(codes::MALFORMED)
}

const MAX_BITMAP: usize = crate::champion_keys::JOINT_SEATS.div_ceil(8);
const AGGREGATE: usize = 96;

fn pending(bits: &[u8], aggregate: &[u8]) -> bool {
    bits.len() <= MAX_BITMAP && bits.iter().any(|&b| b != 0) && aggregate == [0; AGGREGATE]
}

fn single(bytes: &[u8]) -> bool {
    bytes.len().checked_sub(AGGREGATE).is_some_and(|n| pending(&bytes[..n], &bytes[n..]))
}

// The two independent bitmaps can differ in width. The statement has
// no length tags. Only the committee-aware decoder can require the
// exact widths and reject bits above each holder count.
fn rotation_shape(body: &Value) -> Result<(), Reject> {
    let term = rotation::shape(body)?.term;
    let raw = body.as_struct().and_then(|r| r.get(7)).and_then(Value::as_bytes).ok_or_else(malformed)?;
    let signatures = raw.get(rotation::STATEMENT..).ok_or_else(malformed)?;
    let valid = if term == 0 {
        single(signatures)
    } else {
        (1..=MAX_BITMAP).any(|width| {
            let split = AGGREGATE + width;
            signatures.len() > split && single(&signatures[..split]) && single(&signatures[split..])
        })
    };
    valid.then_some(()).ok_or_else(malformed)
}

fn inspect(tx: &SignedTx, rules: &Rules) -> Result<Op, Reject> {
    let body = &tx.body;
    let op = match (tx.op_type, tx.op_version) {
        rotation::FORM => {
            rotation_shape(body)?;
            Body::rotation_v3(body)
        }
        (ACT, PERSONAL_ACT_VERSION) => {
            let Some([_, _, Value::Bytes(bits), Value::Bytes(aggregate), _, _]) = body.as_struct() else {
                return Err(malformed());
            };
            if !pending(bits, aggregate) {
                return Err(malformed());
            }
            Body::personal_act_v3(body)
        }
        (ACT, VOTED_ACT_VERSION) => {
            voted::check_draft(body, &tx.header, rules)?;
            let op = Body::voted_act_draft(body).map(Op::Devnet).ok_or_else(malformed)?;
            crate::wallet_rules::check_op(&op, &tx.header, rules)?;
            return Ok(op);
        }
        _ => return Err(Reject::new(codes::UNKNOWN_VERSION)),
    };
    let op = Op::Devnet(op.ok_or_else(malformed)?);
    op.check(&tx.header, rules)?;
    Ok(op)
}

/// Inspect a canonical empty-envelope draft for a single prospective
/// signer. No call to this function admits a transaction for execution.
pub fn admit_member_draft(raw: &[u8], rules: &Rules) -> Result<MemberDraft, Reject> {
    if !matches!(rules.joint_version(), 19 | 20)
        || !rules.joint_19()
        || !rules.network()
        || rules.network_id != crate::ids::NETWORK_ID_CHAIN_1
        || !rules.champion_keys()
    {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    if raw.len() > rules.max_tx_bytes {
        return Err(Reject::new(codes::OVERSIZE));
    }
    let tx = SignedTx::decode_admitted(raw, rules)?;
    if tx.network_id != rules.network_id {
        return Err(Reject::new(codes::WRONG_NETWORK));
    }
    if tx.header.rule_version != rules.version || !rules.accepts_rule_version(tx.header.rule_version) {
        return Err(Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1));
    }
    check_header(&tx, rules)?;
    if !tx.signatures.is_empty() {
        return Err(Reject::signatures(codes::SIGNATURE_LIST, 1));
    }
    check_body_text(&tx.body)?;
    let op = inspect(&tx, rules)?;
    // The count word already exists. One role, one key type, and two
    // length words surround the future signature and its empty proof.
    let signature = match tx.header.key_type {
        1 => 65,
        2 => 64,
        _ => return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED)),
    };
    let projected_size = raw
        .len()
        .checked_add(2 + 4 + signature + 4)
        .filter(|&n| n <= rules.max_tx_bytes)
        .ok_or_else(|| Reject::new(codes::OVERSIZE))?;
    let id = tx.tx_id().map_err(|_| malformed())?;
    Ok(MemberDraft { tx, op, id, projected_size })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        envelope::admit,
        header::{SigEntry, TxHeader},
        ids, versions,
    };

    fn fixture(v: u32, renew: bool) -> (SignedTx, Rules) {
        let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
        for n in 1..=v {
            r.version = n;
            r.define(versions::definition(n).unwrap());
            if let Some(params) = versions::entry_params(n) {
                r.apply_params(&params).unwrap();
            }
        }
        if v == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = ids::asset_6529();
            r.issuance_start_day = 20_810;
            r.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
        let mut approval = vec![1; rotation::STATEMENT];
        approval[0] = rotation::VERSION as u8;
        approval.extend([255; 4]);
        approval.extend([0; 96]);
        if renew {
            approval.extend([3; 2]);
            approval.extend([0; 96]);
        }
        let mut wallet = [0; 32];
        wallet[31] = 1;
        let term = u128::from(renew);
        let tx = SignedTx {
            op_type: rotation::FORM.0,
            op_version: rotation::FORM.1,
            network_id: r.network_id,
            header: TxHeader {
                rule_version: v,
                key_type: 1,
                key_id: wallet,
                principal: [3; 32],
                fee_mode: 3,
                max_work: r.max_tx_work,
                max_fee: 20_000_000_000_000_000_000,
                expires_at: 100,
                ..Default::default()
            },
            body: Value::Struct(vec![
                Value::b32(&[1; 32]),
                Value::Uint(term),
                Value::Uint(term + 1),
                Value::Uint(7),
                Value::b32(&[3; 32]),
                Value::b32(&[4; 32]),
                Value::b32(&[5; 32]),
                Value::Bytes(approval),
            ]),
            signatures: vec![],
        };
        (tx, r)
    }

    // These are structural records only. No principal, committee or runner
    // has granted authority and the ordinary admission path stays closed.
    fn act(v: u32, phase: u8) -> (SignedTx, Rules) {
        use Value::{Bool, Bytes, List, Struct, Uint as U};
        let (mut tx, r) = fixture(v, false);
        let id = |b| Bytes(vec![b; 32]);
        let open = phase == voted::OPEN;
        tx.op_type = ACT;
        tx.op_version = if phase == 0 { PERSONAL_ACT_VERSION } else { VOTED_ACT_VERSION };
        tx.header.expires_at = 350;
        if !open {
            tx.header.key_type = 2;
            tx.header.principal = [1; 32];
            tx.header.key_id = [7; 32];
            tx.header.auth_ref = [8; 32];
        }
        let row = Struct(vec![
            id(1),
            U(3),
            U(4),
            U(0),
            U(1),
            id(2),
            U(7),
            id(3),
            id(4),
            id(0),
            U(350),
            U(0),
            U(0),
            U(0),
            Bytes(vec![11; 64]),
            Bytes(vec![0; 64]),
        ]);
        let terms = Struct(vec![
            Value::b32(&r.currency_asset),
            U(tx.header.max_fee),
            U(tx.header.max_work.into()),
            U(350),
            U(0),
            U(4096),
        ]);
        if phase == 0 {
            tx.body = Struct(vec![
                id(9),
                List(vec![row]),
                Bytes(vec![255; 4]),
                Bytes(vec![0; 96]),
                Bytes(vec![3; 170]),
                terms,
            ]);
        } else {
            let mut bits = vec![0; 16];
            bits[..4].fill(255);
            let mut fields = vec![
                U(phase.into()),
                id(1),
                id(2),
                id(3),
                id(4),
                id(0),
                id(0),
                id(0),
                id(7),
                id(8),
                U(41),
                U(50),
                U(360),
                U(100),
                U(200),
                U(350),
                U(95),
                U(350),
                U(3),
                U(500),
                U(1),
                U(2),
                id(9),
                id(10),
                U(17),
                U(3),
                List(vec![row]),
                terms,
                Bytes(bits),
                Bytes(vec![0; 96]),
                id(12),
                U(6),
                Bool(false),
                Bool(true),
                U(4097),
            ];
            if open {
                let x = voted::parse_draft(&Struct(fields.clone())).unwrap();
                fields[2] = Value::b32(&x.opening_action(&r.network_id).unwrap());
            } else {
                fields[5] = id(13);
                fields[6] = id(14);
                fields[7] = id(15);
                fields[16] = U(205);
            }
            let x = voted::parse_draft(&Struct(fields.clone())).unwrap();
            fields[1] = Value::b32(&x.expect_source(&r.network_id, &tx.header));
            tx.body = Struct(fields);
        }
        (tx, r)
    }

    #[test]
    fn wallet_inspection_requires_complete_evidence_and_no_outer_list() {
        use crate::envelope::inspect_wallet_draft;
        for version in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            for renew in [false, true] {
                let (mut tx, mut rules) = fixture(version, renew);
                let inspect = |t: &SignedTx, r: &Rules| inspect_wallet_draft(&t.unsigned_bytes().unwrap(), r);
                assert!(inspect(&tx, &rules).is_err());
                let Value::Struct(fields) = &mut tx.body else { unreachable!() };
                let Value::Bytes(approval) = &mut fields[7] else { unreachable!() };
                let suffix = &mut approval[rotation::STATEMENT..];
                suffix[4..100].fill(1);
                if renew {
                    suffix[102..].fill(2);
                }
                let d = inspect(&tx, &rules).unwrap();
                assert_eq!(d.tx_id(), tx.tx_id().unwrap());
                assert_eq!(d.signed_tx(), &tx);
                assert_eq!((d.op().code(), d.op().version()), rotation::FORM);
                let full = tx.encode().unwrap();
                assert_eq!(d.projected_size(), full.len() + 75);
                assert!(inspect_wallet_draft(&full, &rules).is_err());
                assert!(admit_member_draft(&full, &rules).is_err());
                assert!(admit(&full, &rules).is_err());
                let mut short = tx.unsigned_bytes().unwrap();
                short.pop();
                assert!(inspect_wallet_draft(&short, &rules).is_err());
                rules.max_tx_bytes = d.projected_size() - 1;
                assert!(inspect(&tx, &rules).is_err());
                rules.max_tx_bytes += 1;
                assert!(inspect(&tx, &rules).is_ok());
                tx.header.sponsor_ref = [9; 32];
                assert!(inspect(&tx, &rules).is_err());
            }
            for phase in [0, voted::OPEN, voted::PAY] {
                let (mut tx, rules) = act(version, phase);
                assert!(inspect_wallet_draft(&tx.unsigned_bytes().unwrap(), &rules).is_err());
                let Value::Struct(fields) = &mut tx.body else { unreachable!() };
                fields[if phase == 0 { 3 } else { 29 }] = Value::Bytes(vec![1; 96]);
                let result = inspect_wallet_draft(&tx.unsigned_bytes().unwrap(), &rules);
                assert_eq!(result.is_ok(), phase == voted::OPEN);
            }
        }
    }

    #[test]
    fn direct_open_and_pay_project_the_correct_signer_without_accepting_it() {
        for version in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            for phase in [0, voted::OPEN, voted::PAY] {
                let (mut tx, r) = act(version, phase);
                let raw = tx.encode().unwrap();
                let d = admit_member_draft(&raw, &r).unwrap();
                assert_eq!(d.signed_tx(), &tx);
                assert!(admit(&raw, &r).is_err());
                let n = if phase == voted::OPEN { 65 } else { 64 };
                tx.signatures.push(SigEntry { role: 0, key_type: tx.header.key_type, sig: vec![0; n], proof: vec![] });
                assert_eq!(d.projected_size(), tx.encode().unwrap().len());
                assert!(admit_member_draft(&tx.encode().unwrap(), &r).is_err());
                tx.signatures.clear();
                let Value::Struct(fields) = &mut tx.body else { unreachable!() };
                fields[if phase == 0 { 3 } else { 29 }] = Value::Bytes(vec![1; 96]);
                assert!(admit_member_draft(&tx.encode().unwrap(), &r).is_err());
            }
        }
    }

    #[test]
    fn projection_has_no_admission_right() {
        for version in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            for renew in [false, true] {
                let (mut tx, mut r) = fixture(version, renew);
                let raw = tx.encode().unwrap();
                assert!(admit(&raw, &r).is_err());
                let d = admit_member_draft(&raw, &r).unwrap();
                assert_eq!(d.signed_tx(), &tx);
                assert_eq!(d.tx_id(), tx.tx_id().unwrap());
                assert_eq!((d.op().code(), d.op().version()), rotation::FORM);
                tx.signatures.push(SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] });
                let filled = tx.encode().unwrap();
                assert_eq!(d.projected_size(), filled.len());
                assert!(admit_member_draft(&filled, &r).is_err());
                r.max_tx_bytes = filled.len() - 1;
                assert!(admit_member_draft(&raw, &r).is_err());
                r.max_tx_bytes += 1;
                assert!(admit_member_draft(&raw, &r).is_ok());
                let mut trailing = raw.clone();
                trailing.push(0);
                assert!(admit_member_draft(&trailing, &r).is_err());
                r.network_id = [7; 32];
                assert!(admit_member_draft(&raw, &r).is_err());
            }
        }
    }
    #[test]
    fn each_role_requires_a_bitmap_and_empty_signature_storage() {
        for i in [4, 100, 102, 197] {
            let (mut tx, r) = fixture(19, true);
            let Value::Struct(body) = &mut tx.body else { unreachable!() };
            let Value::Bytes(bytes) = &mut body[7] else { unreachable!() };
            let s = &mut bytes[rotation::STATEMENT..];
            match i {
                4 => s[..4].fill(0),
                100 => s[100..102].fill(0),
                102 => s[44] = 1,
                _ => s[197] = 1,
            }
            assert!(admit_member_draft(&tx.encode().unwrap(), &r).is_err());
        }
    }
}
