//! Inspection of one direct-wallet proposal with a complete committee
//! statement. This validates wire shape only. The selected frame must
//! independently verify both the actual draw and every endorsement.
use super::{check_body_text, check_header, codes, encode_signatures, Op, Reject, Rules, SignedTx, B32, ZERO32};
use crate::{
    champion_governance::rotation,
    champion_lifecycle::{voted, ACT},
    devnet::Body,
    hash::word_address,
};

/// The unsigned bytes through the body, before the outer signature list.
/// There is no conversion to an admitted transaction or signing permit.
pub struct WalletDraft {
    tx: SignedTx,
    op: Op,
    id: B32,
    projected: usize,
}

impl WalletDraft {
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
        self.projected
    }
}

fn malformed() -> Reject {
    Reject::new(codes::MALFORMED)
}

const WIDTH: usize = crate::champion_keys::JOINT_SEATS.div_ceil(8);
const AGGREGATE: usize = 96;

fn role(data: &[u8]) -> bool {
    let Some(n) = data.len().checked_sub(AGGREGATE) else { return false };
    (1..=WIDTH).contains(&n) && data[..n].iter().any(|&b| b != 0) && data[n..].iter().any(|&b| b != 0)
}

fn installation(tx: &SignedTx) -> Result<Op, Reject> {
    let term = rotation::shape(&tx.body)?.term;
    let raw = tx.body.as_struct().and_then(|v| v.get(7)).and_then(|v| v.as_bytes()).ok_or_else(malformed)?;
    let proofs = raw.get(rotation::STATEMENT..).ok_or_else(malformed)?;
    // The historical holder counts, not a guessed split here, determine
    // the exact two widths when the frame verifies a renewal.
    let present = if term == 0 {
        role(proofs)
    } else {
        (1..=WIDTH).any(|n| {
            let split = AGGREGATE + n;
            proofs.len() > split && role(&proofs[..split]) && role(&proofs[split..])
        })
    };
    if !present {
        return Err(malformed());
    }
    Body::rotation_v3(&tx.body).map(Op::Devnet).ok_or_else(malformed)
}

/// Read exactly SignedTx::unsigned_bytes(). An encoded empty signature
/// list is already too much input. Account for one prospective wallet
/// signature when enforcing the transaction size budget.
pub fn inspect_wallet_draft(raw_unsigned: &[u8], rules: &Rules) -> Result<WalletDraft, Reject> {
    if !matches!(rules.joint_version(), 19 | 20)
        || !rules.joint_19()
        || !rules.champion_keys()
        || !rules.network()
        || rules.network_id != crate::ids::NETWORK_ID_CHAIN_1
    {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    if raw_unsigned.len() > rules.max_tx_bytes {
        return Err(Reject::new(codes::OVERSIZE));
    }
    let mut wire = raw_unsigned.to_vec();
    encode_signatures(&[], &mut wire);
    let projected = wire
        .len()
        .checked_add(2 + 4 + 65 + 4)
        .filter(|&size| size <= rules.max_tx_bytes)
        .ok_or_else(|| Reject::new(codes::OVERSIZE))?;
    let tx = SignedTx::decode_admitted(&wire, rules)?;
    if !tx.signatures.is_empty() || tx.unsigned_bytes().map_err(|_| malformed())? != raw_unsigned {
        return Err(malformed());
    }
    if tx.network_id != rules.network_id {
        return Err(Reject::new(codes::WRONG_NETWORK));
    }
    let h = &tx.header;
    if h.rule_version != rules.version || !rules.accepts_rule_version(h.rule_version) {
        return Err(Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1));
    }
    check_header(&tx, rules)?;
    if h.key_type != 1
        || h.auth_ref != ZERO32
        || h.principal == ZERO32
        || h.key_id == ZERO32
        || word_address(&h.key_id).is_none()
        || h.sponsor_ref != ZERO32
        || h.fee_mode != 3
        || h.tip_per_ru != 0
    {
        return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
    }
    check_body_text(&tx.body)?;
    let op = match (tx.op_type, tx.op_version) {
        rotation::FORM => installation(&tx)?,
        (ACT, voted::VERSION) if voted::parse(&tx.body)?.phase == voted::OPEN => {
            Body::voted_act_v4(&tx.body).map(Op::Devnet).ok_or_else(malformed)?
        }
        _ => return Err(Reject::new(codes::UNKNOWN_VERSION)),
    };
    op.check(h, rules)?;
    let id = tx.tx_id().map_err(|_| malformed())?;
    if id == ZERO32 {
        return Err(malformed());
    }
    Ok(WalletDraft { tx, op, id, projected })
}
