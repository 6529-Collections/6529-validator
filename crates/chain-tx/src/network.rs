//! NETWORK proposal forms. The draft clock adds bridge and freeze actions.
use crate::codes::{self, Reject};
use crate::hash::{keccak256, Abi, B32, ZERO32};
use crate::ops::code;
use crate::params::{self, Param};
use crate::rules::Rules;
use crate::schema::{registry, Fields, Reader, Ty, Value};
use crate::versions::Definition;

pub const OP_VERSION: u16 = 2;
pub const ENTRY_SLOW_NUM: u16 = 1;
pub const ENTRY_SLOW_DEN: u16 = 2;
pub const ENTRY_DELAY_MS: u64 = 604_800_000;
pub const ENTRY_PROPOSE_BPS: u16 = 1;
pub const PAIR: (u16, u16) = (code::MAIN_STAGE_SET, 1);
pub const OPS: [(u16, u16); 3] = [(code::PROPOSAL_CREATE, 2), (code::PROPOSAL_APPROVE, 2), (code::PROPOSAL_EXECUTE, 2)];

pub fn account() -> B32 {
    Abi::tagged("6529.SystemAccount.v1").bytes32(&keccak256(b"NETWORK")).hash()
}

pub fn open(d: &mut Definition) {
    for (c, v) in OPS {
        if !d.ops.contains(&(c, v)) {
            d.ops.push((c, v));
        }
        if !d.wallet_only_ops.contains(&c) {
            d.wallet_only_ops.push(c);
        }
    }
}

pub fn entry_params() -> Vec<Param> {
    vec![
        (params::NETWORK_SLOW_NUM, ENTRY_SLOW_NUM.to_be_bytes().to_vec()),
        (params::NETWORK_SLOW_DEN, ENTRY_SLOW_DEN.to_be_bytes().to_vec()),
        (params::NETWORK_DELAY_MS, ENTRY_DELAY_MS.to_be_bytes().to_vec()),
        (params::NETWORK_PROPOSE_BPS, ENTRY_PROPOSE_BPS.to_be_bytes().to_vec()),
    ]
}

pub fn key_faults(r: &Rules, has: &dyn Fn(u16) -> bool) -> Vec<&'static str> {
    let mut errors = Vec::new();
    if !params::KEYS_NETWORK.iter().any(|&k| has(k)) {
        return errors;
    }
    let (num, den) = (u32::from(r.network_slow_num), u32::from(r.network_slow_den));
    if den == 0 {
        errors.push("networkSlowDen non-zero");
    }
    if den > 2 * num || 3 * num > 2 * den {
        errors.push("slow share from 1/2 to 2/3");
    }
    if !(ENTRY_DELAY_MS..r.max_proposal_ms).contains(&r.network_delay_ms) {
        errors.push("networkDelayMs from 7 days, below maxProposalMs");
    }
    if !(1..=1000).contains(&r.network_propose_bps) {
        errors.push("networkProposeBps from 1 to 1,000");
    }
    errors
}

pub type Pair = (u16, u16);

/// An action for a named receiver. The destination contract interprets
/// the payload. There is no value, general call, fee or return leg.
pub const OUTBOUND: Pair = (0x0D20, 1);

/// Stable across block roots, proof formats and senders.
pub fn outbound_event_id(network_id: &B32, proposal: &B32) -> B32 {
    let mut preimage = b"6529.Outbound.v1".to_vec();
    preimage.extend_from_slice(network_id);
    preimage.extend_from_slice(&account());
    preimage.extend_from_slice(proposal);
    keccak256(&preimage)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Outbound {
    pub destination_chain_id: u64,
    pub receiver: [u8; 20],
    pub action_type: B32,
    pub payload_hash: B32,
    pub valid_from_ms: u64,
    pub valid_until_ms: u64,
}

impl Outbound {
    pub fn parse(body: &Value) -> Option<Self> {
        let [chain, recipient, ty, payload, start, end] = body.as_struct()? else { return None };
        let action = Self {
            destination_chain_id: chain.as_uint()?.try_into().ok()?,
            receiver: recipient.as_bytes()?.try_into().ok()?,
            action_type: ty.as_b32()?,
            payload_hash: payload.as_b32()?,
            valid_from_ms: start.as_uint()?.try_into().ok()?,
            valid_until_ms: end.as_uint()?.try_into().ok()?,
        };
        (action.destination_chain_id != 0
            && action.receiver != [0; 20]
            && action.action_type != ZERO32
            && action.payload_hash != ZERO32
            && action.valid_from_ms < action.valid_until_ms)
            .then_some(action)
    }

    pub fn value(&self) -> Value {
        Value::Struct(vec![
            Value::Uint(self.destination_chain_id.into()),
            Value::Bytes(self.receiver.to_vec()),
            Value::b32(&self.action_type),
            Value::b32(&self.payload_hash),
            Value::Uint(self.valid_from_ms.into()),
            Value::Uint(self.valid_until_ms.into()),
        ])
    }
}

pub const FREEZE_APPLY: Pair = (0x110E, 1);
pub const FREEZE_LIFT: Pair = (0x110F, 1);

/// Only the NETWORK proposal variants use these types. Their actions
/// never enter the table of operations a transaction can run.
#[derive(Clone, Copy, Debug)]
pub struct Names {
    pub pair: Pair,
    pub body: &'static str,
    pub create: &'static str,
    pub create_body: &'static str,
    pub approval: &'static str,
    pub delegated: &'static str,
    pub kind: &'static str,
}
macro_rules! action {
    ($pair:expr,$body:literal,$name:literal,$kind:literal) => {
        Names {
            pair: $pair,
            body: concat!($body, "Body"),
            create: concat!("ProposalCreate2", $name),
            create_body: concat!("ProposalCreate2", $name, "Body"),
            approval: concat!("Approve", $name),
            delegated: concat!("Approve", $name, "ByDelegate"),
            kind: $kind,
        }
    };
}
const ACTIONS: &[Names] = &[
    action!(PAIR, "MainStageSet", "MainStage", "mainStageSet"),
    action!(FREEZE_APPLY, "FreezeApply", "FreezeApply", "freezeApply"),
    action!(FREEZE_LIFT, "FreezeLift", "FreezeLift", "freezeLift"),
    action!((0x0D03, 1), "EthCallApprove", "EthCall", "ethCallApprove"),
    action!((0x0D04, 1), "EthLaneVoid", "EthVoid", "ethLaneVoid"),
    action!((0x0D05, 1), "EthLimitLower", "EthLimit", "ethLimitLower"),
    action!((0x0D07, 1), "EthRegisterEnd", "RegisterEnd", "ethRegisterEnd"),
    action!((0x1305, 1), "BridgeLineSet", "BridgeLine", "bridgeLineSet"),
    action!((0x1306, 1), "BridgeLineMove", "BridgeMove", "bridgeLineMove"),
    action!(OUTBOUND, "OutboundAuthorize", "Outbound", "outboundAuthorize"),
];
pub fn names(pair: Pair) -> Option<&'static Names> {
    ACTIONS.iter().find(|a| a.pair == pair)
}
pub fn primary(s: &str) -> bool {
    ACTIONS.iter().any(|a| a.create == s)
}
/// The rehearsal's currency switch carries the NETWORK definition
/// forward. Use the same predicate for dispatch and ID-only reservations.
fn draft_actions(r: &Rules) -> bool {
    r.network() && (r.private_base_19() || r.private_full_19())
}

// These actions can only be carried by a network proposal.
const BRIDGE_ACTIONS: [Pair; 5] = [
    (crate::r19_bridge::CALL, 1),
    (crate::r19_bridge::VOID, 1),
    (crate::r19_bridge::LIMIT, 1),
    (crate::r19_bridge::SET, 1),
    (crate::r19_bridge::MOVE, 1),
];

// A pause is never a direct transaction. Both commands need the whole
// NETWORK proposal path, including the ability to vote and execute.
fn pause_proposals(r: &Rules) -> bool {
    matches!(r.joint_version(), 19 | 20)
        && r.joint_19()
        && r.network()
        && OPS.iter().all(|&(op, v)| r.runs(op, v))
        && !r.runs(FREEZE_APPLY.0, 1)
        && !r.runs(FREEZE_LIFT.0, 1)
}

// A new period can invalidate existing offers (74,300), read four
// archive rows and commit at most three. Count the two new 16-byte
// records with their key and row overhead on top of the old 705 bytes.
// An earlier lift can also append a held head to the ready list. Allow
// 70,000 extra and the 135-byte index with one 175-byte marker. A
// renewal leaves the timer in place for the next system budget.
pub const PAUSE_ACTION_BOUND: (u64, u64) = (63_400 + crate::work::NetworkQuotes::W1.pause_lift, 1_024 + 310);

fn bridge_proposals(r: &Rules) -> bool {
    r.joint_19()
        && OPS.iter().all(|&(op, version)| r.runs(op, version))
        && BRIDGE_ACTIONS.iter().all(|&(op, _)| crate::r19_bridge::network_work(op).is_some())
}

pub(crate) fn proposal_primary(r: &Rules, primary: &str) -> bool {
    ACTIONS.iter().any(|a| a.create == primary && listed(r, a.pair))
}

pub fn listed(r: &Rules, pair: Pair) -> bool {
    if pair == (crate::actions::REGISTER_END, 1) && crate::actions::active(r) {
        return bridge_proposals(r) && !r.runs(pair.0, pair.1);
    }
    if pair == OUTBOUND {
        r.outbound_authorizations() && bridge_proposals(r) && !r.runs(OUTBOUND.0, OUTBOUND.1)
    } else if pair == PAIR {
        r.network()
    } else {
        (matches!(pair, FREEZE_APPLY | FREEZE_LIFT) && pause_proposals(r))
            || (BRIDGE_ACTIONS.contains(&pair) && bridge_proposals(r))
            || (draft_actions(r) && names(pair).is_some())
    }
}
/// The actions a NETWORK proposal can name under these rules, in schema order.
pub fn listed_pairs(r: &Rules) -> impl Iterator<Item = Pair> + '_ {
    ACTIONS.iter().map(|a| a.pair).filter(move |&pair| listed(r, pair))
}
pub fn decode(pair: Pair, bytes: &[u8]) -> Option<Value> {
    let mut reader = Reader::new(bytes);
    let body = registry().decode(&Ty::Struct(names(pair)?.body), &mut reader).ok()?;
    reader.finish().ok()?;
    Some(body)
}

/// Execution carries only a proposal ID. Reserve the largest enabled
/// action's work and state independently, then charge the one that runs.
pub fn execute_bound(r: &Rules) -> (u64, u64) {
    let base = (crate::work::NetworkQuotes::W1.execute + crate::work::NetworkQuotes::W1.action, 102);
    let base = if pause_proposals(r) {
        let (work, bytes) = PAUSE_ACTION_BOUND;
        (base.0.max(crate::work::NetworkQuotes::W1.execute + work), base.1.max(bytes))
    } else {
        base
    };
    if bridge_proposals(r) {
        let mut bound = base;
        let register = (crate::r19_bridge::REGISTER, 1);
        for (op, _) in BRIDGE_ACTIONS.into_iter().chain(listed(r, register).then_some(register)) {
            if let Some((work, state)) = crate::r19_bridge::network_work_in(op, r) {
                bound.0 = bound.0.max(crate::work::NetworkQuotes::W1.execute + work);
                bound.1 = bound.1.max(state);
            }
        }
        return bound;
    }
    if draft_actions(r) {
        let mut bound = (crate::work::NetworkQuotes::W1.execute + 366800, 705);
        for a in ACTIONS {
            if let Some((work, state)) = crate::r19_bridge::network_work(a.pair.0) {
                bound.0 = bound.0.max(crate::work::NetworkQuotes::W1.execute + work);
                bound.1 = bound.1.max(state);
            }
        }
        return bound;
    }
    base
}

pub fn structs() -> Vec<(&'static str, Fields)> {
    use Ty::{BytesN, Struct, Uint};
    let indices = || Ty::Set(Box::new(Uint(32)), 64);
    let mut out = vec![
        (
            "ApprovalEntry",
            vec![
                ("form", Uint(8)),
                ("account", BytesN(32)),
                ("indices", indices()),
                ("proof", Ty::Bytes(85)),
                ("coProofs", Ty::List(Box::new(Ty::Bytes(85)), 15)),
            ],
        ),
        (
            "ProposalApprove2Body",
            vec![("proposalId", BytesN(32)), ("entries", Ty::List(Box::new(Struct("ApprovalEntry")), 8))],
        ),
        ("ProposalExecute2Body", vec![("proposalId", BytesN(32))]),
    ];
    out.extend(crate::r19_bridge::network_structs());
    let envelope = |name| vec![("header", Struct("TxHeader")), ("body", Struct(name))];
    for a in ACTIONS {
        if a.pair != PAIR {
            let fields = match a.pair {
                OUTBOUND => vec![
                    ("destinationChainId", Uint(64)),
                    ("receiver", Ty::Address),
                    ("actionType", BytesN(32)),
                    ("payloadHash", BytesN(32)),
                    ("validFromMs", Uint(64)),
                    ("validUntilMs", Uint(64)),
                ],
                FREEZE_APPLY | FREEZE_LIFT => vec![("championId", BytesN(32))],
                _ => crate::r19_bridge::network_fields(a.pair.0).expect("registered NETWORK action"),
            };
            out.push((a.body, fields));
        }
        out.push((
            a.create_body,
            vec![
                ("account", BytesN(32)),
                ("expiresAt", Uint(64)),
                ("opType", Uint(16)),
                ("opVersion", Uint(16)),
                ("action", Struct(a.body)),
                ("creatorIndices", indices()),
            ],
        ));
        out.push((a.create, envelope(a.create_body)));
        out.push((
            a.approval,
            vec![
                ("proposalId", BytesN(32)),
                ("account", BytesN(32)),
                ("opType", Uint(16)),
                ("opVersion", Uint(16)),
                ("action", Struct(a.body)),
                ("expiresAt", Uint(64)),
            ],
        ));
        out.push((
            a.delegated,
            vec![("approval", Struct(a.approval)), ("wallet", Ty::Address), ("delegateSeq", Uint(64))],
        ));
    }
    out.push(("ProposalApprove2", envelope("ProposalApprove2Body")));
    out.push(("ProposalExecute2", envelope("ProposalExecute2Body")));
    out
}

fn indices(v: &Value) -> Option<Vec<u32>> {
    v.as_list()?.iter().map(|x| u32::try_from(x.as_uint()?).ok()).collect()
}
fn set(i: &[u32]) -> Value {
    Value::List(i.iter().map(|&n| Value::Uint(n.into())).collect())
}
fn field(n: u32, k: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, n, k)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkCreate {
    pub account: B32,
    pub expires_at: u64,
    pub action: NetworkAction,
    pub creator_indices: Vec<u32>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkAction {
    pub pair: Pair,
    pub body: Value,
}
impl NetworkAction {
    pub fn main_stage(id: B32) -> Self {
        Self { pair: PAIR, body: Value::Struct(vec![Value::b32(&id)]) }
    }
    /// Keep the signed data on the creating transaction. The stored
    /// proposal carries the full action hash and an empty data field (N3).
    pub fn stored_bytes(&self) -> Option<Vec<u8>> {
        if self.pair == (0x0D03, 1) {
            let mut fields = self.body.as_struct()?.to_vec();
            *fields.get_mut(8)? = Value::Bytes(vec![]);
            return Self { pair: self.pair, body: Value::Struct(fields) }.encode();
        }
        self.encode()
    }
    pub fn encode(&self) -> Option<Vec<u8>> {
        registry().encode_vec(&Ty::Struct(names(self.pair)?.body), &self.body).ok()
    }
    pub fn hash(&self) -> Option<B32> {
        registry().hash_struct(names(self.pair)?.body, &self.body).ok()
    }
    /// A register CLEAR checks both the held bit and the original deadline.
    pub fn guard_work_in(&self, r: &Rules) -> u64 {
        if self.pair == (crate::r19_bridge::REGISTER, 1)
            && crate::r19_bridge::registered_ends(r)
            && self.body.as_struct().and_then(|fields| fields.get(2)).and_then(Value::as_uint) == Some(1)
        {
            return 2 * r.prices().read();
        }
        self.guard_work()
    }
    /// Draft charges for carried data, register and move checks at creation.
    pub fn guard_work(&self) -> u64 {
        match self.pair {
            (0x0D03, 1) => {
                return 2 * self
                    .body
                    .as_struct()
                    .and_then(|v| v.get(8))
                    .and_then(Value::as_bytes)
                    .map_or(2500, |v| v.len() as u64)
            }
            (0x0D07, 1) => return 500,
            (0x1306, 1) => return 2000,
            _ => (),
        }
        0
    }
    pub fn extra_bytes(&self) -> u64 {
        if self.pair == PAIR {
            0
        } else {
            self.stored_bytes().map_or(480, |v| v.len().saturating_sub(32) as u64)
        }
    }
}

impl NetworkCreate {
    pub fn from_fields(f: &[Value]) -> Option<Self> {
        let [a, expires, op, ver, body, ix] = f else { return None };
        let pair = (op.as_uint()?.try_into().ok()?, ver.as_uint()?.try_into().ok()?);
        names(pair)?;
        let action = NetworkAction { pair, body: body.clone() };
        action.encode()?;
        Some(Self {
            account: a.as_b32()?,
            expires_at: expires.as_uint()?.try_into().ok()?,
            action,
            creator_indices: indices(ix)?,
        })
    }
    pub fn fields(&self) -> Vec<Value> {
        vec![
            Value::b32(&self.account),
            Value::Uint(self.expires_at.into()),
            Value::Uint(self.action.pair.0.into()),
            Value::Uint(self.action.pair.1.into()),
            self.action.body.clone(),
            set(&self.creator_indices),
        ]
    }
    pub fn check(&self, _rules: &Rules) -> Result<(), Reject> {
        if (_rules.joint_19() || self.action.pair == OUTBOUND) && !listed(_rules, self.action.pair) {
            return Err(Reject::field(codes::BAD_ENUM, 3, 0));
        }
        if self.account == ZERO32 {
            return Err(field(1, 0));
        }
        if self.account != account() {
            return Err(field(3, 0));
        }
        if !matches!(self.action.pair, PAIR | FREEZE_APPLY | FREEZE_LIFT) {
            let code = self.action.pair.0;
            let body = &self.action.body;
            if self.action.pair == OUTBOUND {
                Outbound::parse(body).ok_or(field(5, 0))?;
            } else if matches!(code, 0x0D03 | 0x0D04) {
                let ethereum =
                    crate::r19_bridge::ethereum_body(code, body, _rules).map_err(|e| Reject::field(e.code, 5, 0))?;
                if let crate::r19_bridge::Ethereum::Approve(call) = ethereum {
                    let data = body.as_struct().and_then(|v| v.get(8)).and_then(Value::as_bytes).ok_or(field(5, 0))?;
                    // Draft minimum notice in seconds. Only a complete
                    // on-chain preimage can be proposed by NETWORK.
                    if (data.is_empty() && keccak256(data) != call.data_hash) || call.notice < 604_800 {
                        return Err(field(5, 0));
                    }
                }
            } else {
                crate::r19_bridge::network_check(code, body).map_err(|e| Reject::field(e.code, 5, 0))?;
            }
        }
        if self.creator_indices.is_empty() {
            return Err(field(6, 0));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalEntry {
    pub form: u8,
    pub account: B32,
    pub indices: Vec<u32>,
    pub proof: Vec<u8>,
    pub co_proofs: Vec<Vec<u8>>,
}
impl ApprovalEntry {
    fn parse(v: &Value) -> Option<Self> {
        let [form, a, ix, proof, co] = v.as_struct()? else { return None };
        Some(Self {
            form: form.as_uint()?.try_into().ok()?,
            account: a.as_b32()?,
            indices: indices(ix)?,
            proof: proof.as_bytes()?.to_vec(),
            co_proofs: co.as_list()?.iter().map(|v| Some(v.as_bytes()?.to_vec())).collect::<Option<_>>()?,
        })
    }
    fn value(&self) -> Value {
        Value::Struct(vec![
            Value::Uint(self.form.into()),
            Value::b32(&self.account),
            set(&self.indices),
            Value::Bytes(self.proof.clone()),
            Value::List(self.co_proofs.iter().cloned().map(Value::Bytes).collect()),
        ])
    }
    pub fn proofs(&self) -> impl Iterator<Item = &[u8]> {
        std::iter::once(&self.proof).chain(&self.co_proofs).map(Vec::as_slice)
    }
    pub fn work(&self) -> u64 {
        crate::work::NetworkQuotes::W1.approval_entry
            + 12700 * self.indices.len() as u64
            + self.proofs().map(|p| if p.len() == 85 { 111500 } else { 107800 }).sum::<u64>()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalApprove2 {
    pub proposal_id: B32,
    pub entries: Vec<ApprovalEntry>,
}
impl ProposalApprove2 {
    pub fn from_fields(f: &[Value]) -> Option<Self> {
        let [id, entries] = f else { return None };
        Some(Self {
            proposal_id: id.as_b32()?,
            entries: entries.as_list()?.iter().map(ApprovalEntry::parse).collect::<Option<_>>()?,
        })
    }
    pub fn fields(&self) -> Vec<Value> {
        vec![Value::b32(&self.proposal_id), Value::List(self.entries.iter().map(ApprovalEntry::value).collect())]
    }
    pub fn check(&self) -> Result<(), Reject> {
        if self.proposal_id == ZERO32 {
            return Err(field(1, 0));
        }
        let (mut ix, mut count) = (0, 0);
        for (i, e) in self.entries.iter().enumerate() {
            let k = i as u32 + 1;
            if e.form != 1 {
                return Err(Reject::field(codes::BAD_ENUM, 2, k));
            }
            if e.account == ZERO32
                || e.indices.is_empty()
                || e.proofs().any(|p| p.len() != 65 && (p.len() != 85 || p[65..] == [0; 20]))
            {
                return Err(field(2, k));
            }
            ix += e.indices.len();
            count += e.co_proofs.len() + 1;
        }
        if self.entries.is_empty() || ix > 64 || count > 16 {
            return Err(field(2, 0));
        }
        Ok(())
    }
    pub fn admission(&self, max_keys: u16) -> u64 {
        votes_work(max_keys.into()) + self.entries.iter().map(|e| e.work() + 48264).sum::<u64>()
    }
}
pub fn votes_work(keys: u32) -> u64 {
    crate::work::NetworkQuotes::W1.approve + 12 * (8 + u64::from(keys).div_ceil(8))
}
pub fn create_work(count: usize) -> u64 {
    49600 + 12700 * count as u64
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{envelope::SignedTx, hash::unhex32, header::TxHeader, ops::Op, schema::registry, work};
    fn rules() -> Rules {
        let mut r = Rules::with_later_ops([7; 32]);
        r.ops.extend(OPS);
        r.version = 19;
        r
    }
    fn approve(n: usize) -> ApprovalEntry {
        ApprovalEntry {
            form: 1,
            account: [2; 32],
            indices: (0..8).collect(),
            proof: vec![1; n],
            co_proofs: vec![vec![1; n]],
        }
    }

    /// The largest index and proof counts together. These dummy bytes
    /// measure the envelope and admission bound only, not proof validity.
    #[test]
    fn rule19_network_approval_load() {
        use crate::header::{SigEntry, ROLE_SIGNER};
        let rules = Rules::rule19_preview([7; 32]);
        let entries = (0..8u32)
            .map(|i| ApprovalEntry {
                form: 1,
                account: [i as u8 + 1; 32],
                indices: (8 * i..8 * i + 8).collect(),
                proof: vec![i as u8 + 1; 85],
                co_proofs: vec![vec![i as u8 + 9; 85]],
            })
            .collect();
        let full = ProposalApprove2 { proposal_id: [7; 32], entries };
        full.check().unwrap();
        let mut extra = full.clone();
        extra.entries[7].indices.push(64);
        assert!(extra.check().is_err());
        let mut extra = full.clone();
        extra.entries[7].co_proofs.push(vec![1; 85]);
        assert!(extra.check().is_err());
        let op = Op::ProposalApprove2(full);
        let sig = SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![1; 65], proof: vec![] };
        let tx = SignedTx {
            network_id: rules.network_id,
            header: TxHeader {
                rule_version: rules.version,
                key_type: 1,
                max_work: rules.max_tx_work,
                ..TxHeader::default()
            },
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![sig],
        };
        let bytes = tx.encode().unwrap();
        assert_eq!(SignedTx::decode_admitted(&bytes, &rules).unwrap(), tx);
        let bound = work::admission_bound(&op, &tx.signatures, &rules, false).unwrap();
        assert_eq!((bytes.len(), bound), (2304, 3_173_408));
        assert!(bound <= rules.max_tx_work);
        assert!(bytes.len() <= rules.max_tx_bytes);
    }

    #[test]
    fn network_prices_and_step_one() {
        let selected = Rules::rule19_preview([7; 32]);
        let mut r = rules();
        r.max_roster_keys = 13796;
        let create = NetworkCreate {
            account: account(),
            expires_at: 12345,
            action: NetworkAction::main_stage([3; 32]),
            creator_indices: vec![1],
        };
        let approve = |n| ProposalApprove2 { proposal_id: [3; 32], entries: vec![approve(n); 8] };
        for (op, ru, state) in [
            (Op::NetworkCreate(create), 62300, 2703),
            (Op::ProposalApprove2(approve(65)), 3012408, 0),
            (Op::ProposalApprove2(approve(85)), 3071608, 0),
            (Op::ProposalExecute2([3; 32]), 517400, 4096),
        ] {
            // Hand-added operation pairs do not select the bridge actions.
            if matches!(&op, Op::ProposalExecute2(_)) {
                assert!(!listed(&r, (crate::r19_bridge::LIMIT, 1)));
                assert!(listed(&selected, (crate::r19_bridge::LIMIT, 1)));
                assert_eq!(work::admission_op_work(&op, &r), Some(39_200));
                assert_eq!(work::handler_bound_bytes_under(&op, &r), 102);
                assert_eq!(work::admission_op_work(&op, &selected), Some(ru));
                assert_eq!(work::handler_bound_bytes_under(&op, &selected), state);
            } else {
                assert_eq!(work::admission_op_work(&op, &r), Some(ru));
                assert_eq!(work::handler_bound_bytes_under(&op, &r), state);
            }
            let tx = SignedTx {
                network_id: r.network_id,
                header: TxHeader::default(),
                op_type: op.code(),
                op_version: op.version(),
                body: op.to_value(),
                signatures: vec![],
            };
            let bytes = tx.encode().unwrap();
            // A version number and hand-added pairs cannot authorize NETWORK creation.
            if op.code() == OPS[0].0 {
                assert_eq!(SignedTx::decode_admitted(&bytes, &r).err(), Some(Reject::field(codes::BAD_ENUM, 3, 0)));
            } else {
                assert_eq!(SignedTx::decode_admitted(&bytes, &r).err(), Some(Reject::new(codes::UNKNOWN_VERSION)));
            }
            assert_eq!(SignedTx::decode_admitted(&bytes, &selected).unwrap(), tx);
            assert_eq!(Op::from_value(op.code(), &tx.body).unwrap(), op);
            let mut old = r.clone();
            old.ops.retain(|p| *p != OPS[1] && *p != OPS[2]);
            assert!(SignedTx::decode_admitted(&bytes, &old).is_err());
        }
        assert_eq!(approve(85).admission(32000), 3098908);
    }

    #[test]
    fn network_pairs_and_budget_survive_the_currency_switch() {
        let old = Rules::rule19_devnet([7; 32]);
        let mut next = Rules {
            version: crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
            min_tx_rule_version: crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
            currency_asset: crate::ids::asset_6529(),
            ..old.clone()
        };
        let pairs = [0x0D03, 0x0D04, 0x0D05, 0x0D07, 0x0D08, 0x110E, 0x110F, 0x1305, 0x1306];
        for r in [&old, &next] {
            let exec = Op::ProposalExecute2([1; 32]);
            assert_eq!(work::admission_op_work(&exec, r), Some(517400));
            assert_eq!(work::handler_bound_bytes_under(&exec, r), 4096);
            for code in pairs {
                assert!(listed(r, (code, 1)), "{:04x} under rule {}", code, r.version);
                assert!(!listed(r, (code, 2)));
            }
        }
        next.ops.retain(|p| *p != OPS[2]);
        assert_eq!(execute_bound(&next), (39200, 102));
        assert!(pairs.iter().all(|&code| !listed(&next, (code, 1))));
    }

    #[test]
    fn network_only_actions_require_proposals_and_rule_18_has_no_network() {
        let r = Rules::rule19_preview([7; 32]);
        let mut older = r.clone();
        older.version = 18;
        older.define(crate::versions::definition(18).unwrap());
        assert_eq!(execute_bound(&older), (39200, 102));
        for a in ACTIONS {
            assert_eq!(listed(&r, a.pair), a.pair != OUTBOUND);
            assert!(!listed(&older, a.pair));
            if matches!(a.pair.0, 0x0D03 | 0x0D04) {
                continue;
            }
            assert!(!r.runs(a.pair.0, a.pair.1));
            let mut wire = vec![0x40, 0x01, 0x00, 0x01];
            wire.extend(r.network_id);
            TxHeader { rule_version: 19, ..Default::default() }.encode(&mut wire);
            wire.extend(a.pair.0.to_be_bytes());
            wire.extend(a.pair.1.to_be_bytes());
            assert_eq!(SignedTx::decode_admitted(&wire, &r), Err(Reject::new(codes::UNKNOWN_VERSION)));
        }
        assert!(!listed(&r, (0x110E, 2)));
        assert!(decode(FREEZE_APPLY, &[0; 33]).is_none());
    }

    #[test]
    fn network_types_match_p61() {
        for (name, expected) in [
            ("EthLimitLowerBody", "0xc511a451edfa067eabba36798546061ac62005b2aba26ed70b5b16c7f785a0b2"),
            ("ProposalCreate2EthLimit", "0x9d0c7ff86e3747e826edeaca377d3d22d51b98444ed37512bbb63d01011e84c1"),
            ("ProposalCreate2EthLimitBody", "0x0c9eb1e66790f4911d0ea3d89bb566afed7b802bc9aa119c124625bb3d77dcd4"),
            ("ProposalCreate2BridgeLine", "0xf151b0c81ee4500d2c2ec457a9a275e1230406d0fe418bb7637e14dc33cc06c8"),
            ("ProposalCreate2BridgeLineBody", "0x782b6b49449fd8045c682d5a6765e559e97016027d61e09b8b3ad694fb6c096a"),
            ("ApproveEthLimit", "0x7cf5669b4a1ec147be4d360ea943de479ca4f1b75738510ffc46aa3f1efbaf79"),
            ("EthRegisterEndBody", "0xe8455f95d31337318be74e5ca2d37ec4e2261ef0847fd1fe308e84f700b73e67"),
            ("ProposalCreate2RegisterEnd", "0x7c0bc5116b4f14a936bf6ddddba72213bd2f48b1d3fc17cb5857b6f9056ae93f"),
            ("ProposalCreate2RegisterEndBody", "0xaae89b16b87dc794417b004f7b6b698b9d699d6008f2f1bf76cfdf3476ec6e1c"),
            ("ApproveRegisterEnd", "0x150a7cffb78c6755c3b031840a2b3ceffbdb052dde277a466bde667101d62d9b"),
            ("BridgeLineMoveBody", "0x397f2b1bd8223325a696a43e240532229fca4424ec42b6555a0ef5e285a52af7"),
            ("ProposalCreate2BridgeMove", "0xded5bd2f7d6324ad7d50ff453ddf071475b6809dd5fd93ae3aa74fb6a08326f8"),
            ("ProposalCreate2BridgeMoveBody", "0xca9a3654b29124a11154eb4dd9b6a9ca1b67d36171b6737f5757f25c076eefba"),
            ("ApproveBridgeMove", "0x34cb62c1cb9035b9164b60fc7b2071110da4b4fb8f915a7a46b0623e0f0d55c3"),
            ("FreezeApplyBody", "0xe25b307add677e83dd7a81fc8f49199b51475e491cc3afb78ebc8755a6bac5cf"),
            ("ProposalCreate2FreezeApplyBody", "0xb9bcbdf199ce796c09829573761625b85cc31cfdfe44a0ecedb0ea87adce365a"),
            ("ProposalCreate2FreezeApply", "0x0a70444a4b902358e3588a3e987e2227a36ae46ce5a6834f3d4e94f9d5afc79a"),
            ("ApproveFreezeApply", "0xe7fab40c2993c80002995e1673ad5c8aa408e50247234639f5beba9d4945470a"),
            ("FreezeLiftBody", "0xb6b220433feaacdbe2e34ede0d0cbb38f88859e132bea8844a61cd14266628aa"),
            ("ProposalCreate2FreezeLiftBody", "0x7e74c4f29ca680c6bf858c959333ca9323d5851f8038eb059c0e560844ef869d"),
            ("ProposalCreate2FreezeLift", "0xcd6089ba06426b75965c5e071a960688f5a3e4cb90373b7a745c04cf325bd91a"),
            ("ApproveFreezeLift", "0xa4e6e78fd394585fe4859bf49f24b216bb0ebcf62f10b6073339d37d7afb6c65"),
            ("EthCallApproveBody", "0xb4643c028787d54616755d9addad814b9737a4a2164c3f48bb8e78815d1d7f55"),
            ("EthLaneVoidBody", "0x1446bf4c27b0fe8162ac78e628d9fc9c4e64b3c5e4b104cd4bb85a204db97226"),
            ("ProposalCreate2EthCall", "0x39ed0fdbf6dab3efd57e737b80c89a6d596a561eaa0093d470cc25767e5fe034"),
            ("ProposalCreate2EthCallBody", "0x76020f7734f5afaf131efdbc3faec6db0e10b0e794078bab7015875b798a8e56"),
            ("ProposalCreate2EthVoid", "0x3f474fd7cb2dc3b0cae97f511aba1f4ebc7999ed4c9a58bfc718c19416b9d677"),
            ("ProposalCreate2EthVoidBody", "0x37ea2ddbd8111e53a23f6719b78a1a234f72d476acb9ab662b305d9f6e3431f8"),
            ("ApproveEthCall", "0x4664a3987d0c32ec9b0cccf0ae1fb10438cd4da833f84bd35bef58a2de7b1a33"),
            ("ApproveEthVoid", "0x3be2944a45064e2ebc4fd96df1b960f85105df5a663381d18fbc46cadae2c4f4"),
            ("ApprovalEntry", "0x64a5220606af73347d4c64bd477dcc1a94a9f472fd77aba7c39593574ceb5751"),
            ("ApproveMainStage", "0x301faf5c0c8db2ecd0972bb451b8537d0ea5f9953d7c45be502c6ddfffa96f7d"),
            ("MainStageSetBody", "0x6eb937ba7530a7379810528466b91bdf5d3ba2c1e1baeb30fa69342b2f346d90"),
            ("ProposalApprove2", "0x4e3d03118aa37b5dd408416eb45322fa663df478fe3f3b3688fa87cb8cb3cb63"),
            ("ProposalApprove2Body", "0xbd2bd2520c13f832f338ee13b3c43e206fa5dee3627dc807145946d31995a393"),
            ("ProposalCreate2MainStage", "0x7f3246166796e14c39b95e533c5b3888a4cdd4a3aa29535aa25872fb5d83cb11"),
            ("ProposalCreate2MainStageBody", "0x3da202333116a87c177bafe0840ff3318dbcef074b73e1ce588cb248e07134c7"),
            ("ProposalExecute2", "0x61b3c8cc5199743ea98c94eb29b288ff28b8fc13dbae9d69dcc16fe811cbd653"),
            ("ProposalExecute2Body", "0x72c9bcafd4fb26a4bc9a7e894e3cf3f62d60b9a48163ada5e0306b5ff0ca2ceb"),
        ] {
            assert_eq!(registry().type_hash(name), unhex32(expected).unwrap(), "{name}");
        }
    }
}

// The bridge actions share the proposal format and never get a direct header.
#[cfg(test)]
mod bridge_proposals_tests {
    use super::*;
    use crate::hash::address_word;
    use crate::r19_bridge::{CALL, LIMIT, MOVE, SET, VOID};
    use crate::{envelope::SignedTx, header::TxHeader, ops::Op, work};

    const CANDIDATES: [Pair; 3] = [(LIMIT, 1), (SET, 1), (MOVE, 1)];

    fn joint(version: u32) -> Rules {
        let mut r = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
        for v in 1..=version {
            r.version = v;
            r.define(crate::versions::definition(v).unwrap());
            if let Some(values) = crate::versions::entry_params(v) {
                r.apply_params(&values).unwrap();
            }
        }
        if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = crate::ids::asset_6529();
            r.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            r.issuance_start_day = 20_810;
        }
        assert_eq!(r.joint_19(), version >= 19);
        r
    }

    fn forms() -> [NetworkAction; 3] {
        let setting = Value::Struct(vec![
            Value::Uint(1),
            Value::Uint(1),
            Value::b32(&address_word(&[7; 20])),
            Value::List(vec![Value::b32(&address_word(&[4; 20]))]),
            Value::Uint(18),
            Value::Str("COIN".into()),
            Value::Uint(100_000),
            Value::Uint(5),
            Value::Uint(1),
        ]);
        [
            NetworkAction {
                pair: (LIMIT, 1),
                body: Value::Struct(vec![Value::Bytes(vec![4; 20]), Value::Uint(2), Value::Uint(102)]),
            },
            NetworkAction { pair: (SET, 1), body: Value::Struct(vec![setting, Value::Uint(2)]) },
            NetworkAction {
                pair: (MOVE, 1),
                body: Value::Struct(vec![
                    Value::b32(&[0x44; 32]),
                    Value::b32(&address_word(&[5; 20])),
                    Value::Uint(3),
                    Value::Uint(0),
                    Value::Uint(2),
                ]),
            },
        ]
    }

    fn proposal(action: NetworkAction) -> NetworkCreate {
        NetworkCreate { account: account(), expires_at: 12345, action, creator_indices: vec![1] }
    }

    fn frame(r: &Rules, c: &NetworkCreate) -> SignedTx {
        SignedTx {
            network_id: r.network_id,
            header: TxHeader { rule_version: r.version, ..Default::default() },
            op_type: OPS[0].0,
            op_version: OPS[0].1,
            body: Op::NetworkCreate(c.clone()).to_value(),
            signatures: vec![],
        }
    }

    #[test]
    fn outbound_is_only_a_nested_network_instruction_in_the_bridge_profile() {
        for version in 0..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1 {
            assert_eq!(crate::versions::allows_outbound(version), matches!(version, 20 | 21));
        }
        assert!(!crate::versions::allows_outbound(u32::MAX));
        let material = Outbound {
            destination_chain_id: 31_337,
            receiver: [7; 20],
            action_type: keccak256(b"6529.SetRecord.v1"),
            payload_hash: keccak256(&[1; 32]),
            valid_from_ms: 12_345,
            valid_until_ms: 13_789,
        };
        let action = NetworkAction { pair: OUTBOUND, body: material.value() };
        assert_eq!(Outbound::parse(&action.body), Some(material.clone()));
        let raw = action.encode().unwrap();
        assert_eq!(raw.len(), 108);
        assert_eq!(decode(OUTBOUND, &raw), Some(material.value()));
        assert_eq!(action.stored_bytes(), Some(raw));
        let named = names(OUTBOUND).unwrap();
        let tag = b"OutboundAuthorizeBody(uint64 destinationChainId,address receiver,bytes32 actionType,bytes32 payloadHash,uint64 validFromMs,uint64 validUntilMs)";
        assert_eq!(registry().type_hash(named.body), keccak256(tag));
        let c = proposal(action);
        for rules in [
            joint(18),
            joint(19),
            joint(20),
            joint(21),
            joint(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION),
            Rules::rule19_preview([7; 32]),
            Rules::rule19_devnet([7; 32]),
        ] {
            let allowed = matches!(rules.version, 20 | 21);
            assert!(!rules.runs(OUTBOUND.0, 1));
            assert!(!rules.accepts_op(OUTBOUND.0, 1));
            assert_eq!(c.check(&rules).is_ok(), allowed);
            let tx = frame(&rules, &c);
            let bytes = tx.encode().unwrap();
            let got = SignedTx::decode_admitted(&bytes, &rules);
            if allowed {
                assert_eq!(got.unwrap(), tx);
            } else {
                assert!(got.is_err());
            }
        }
        for invalid in [
            Outbound { destination_chain_id: 0, ..material.clone() },
            Outbound { receiver: [0; 20], ..material.clone() },
            Outbound { action_type: ZERO32, ..material.clone() },
            Outbound { payload_hash: ZERO32, ..material.clone() },
            Outbound { valid_until_ms: material.valid_from_ms, ..material.clone() },
            Outbound { valid_from_ms: material.valid_until_ms + 1, ..material.clone() },
        ] {
            let bad = proposal(NetworkAction { pair: OUTBOUND, body: invalid.value() });
            assert!(bad.check(&joint(20)).is_err());
        }
    }

    #[test]
    fn typed_actions_round_trip_and_invalid_bytes_do_not() {
        for (pair, action) in CANDIDATES.into_iter().zip(forms()) {
            assert_eq!(action.pair, pair);
            let mut bytes = action.encode().unwrap();
            let expected = match pair.0 {
                LIMIT => 37,
                SET => 79 + 32 + 4,
                MOVE => 69,
                _ => unreachable!(),
            };
            assert_eq!(bytes.len(), expected);
            assert_eq!(action.stored_bytes(), Some(bytes.clone()));
            assert_eq!(decode(pair, &bytes).unwrap(), action.body);
            assert!(action.hash().is_some());
            assert_eq!(action.extra_bytes(), bytes.len().saturating_sub(32) as u64);
            assert_eq!(decode((pair.0, 2), &bytes), None);
            assert_eq!(decode(pair, &bytes[..bytes.len() - 1]), None);
            bytes.push(0);
            assert_eq!(decode(pair, &bytes), None);
            let c = proposal(action);
            assert_eq!(NetworkCreate::from_fields(&c.fields()).unwrap(), c);
        }
    }

    #[test]
    fn preview_checks_inner_versus_outer_fields() {
        let preview = Rules::rule19_preview([7; 32]);
        assert!(!preview.joint_19());
        assert!(draft_actions(&preview));
        for action in forms() {
            let c = proposal(action.clone());
            assert_eq!(c.check(&preview), Ok(()));
            let check_outer =
                |c: NetworkCreate, field| assert_eq!(c.check(&preview), Err(Reject::field(0x010D, field, 0)));
            check_outer(NetworkCreate { account: ZERO32, ..c.clone() }, 1);
            check_outer(NetworkCreate { account: [9; 32], ..c.clone() }, 3);
            check_outer(NetworkCreate { creator_indices: vec![], ..c.clone() }, 6);
            let mut body = action.body.as_struct().unwrap().to_vec();
            let (reason, field) = match action.pair.0 {
                LIMIT => {
                    body[1] = Value::Uint(4);
                    (0x010A, 2)
                }
                SET => {
                    let mut setting = body[0].as_struct().unwrap().to_vec();
                    setting[5] = Value::Str("X!".into());
                    body[0] = Value::Struct(setting);
                    (0x010B, 1)
                }
                MOVE => {
                    body[3] = Value::Uint(1);
                    (0x010D, 5)
                }
                _ => unreachable!(),
            };
            let bad = NetworkAction { pair: action.pair, body: Value::Struct(body) };
            assert_eq!(crate::r19_bridge::network_check(bad.pair.0, &bad.body), Err(Reject::field(reason, field, 0)));
            assert_eq!(proposal(bad).check(&preview), Err(Reject::field(reason, 5, 0)));
        }
    }

    #[test]
    fn current_wire_requires_the_selected_proposal_action() {
        let preview = Rules::rule19_preview([7; 32]);
        let older = joint(18);
        assert!(!older.network());
        assert_eq!(listed_pairs(&older).count(), 0);
        for action in forms() {
            let c = proposal(action);
            let p = frame(&preview, &c);
            assert_eq!(SignedTx::decode_admitted(&p.encode().unwrap(), &preview).unwrap(), p);
            assert_eq!(Op::from_value(p.op_type, &p.body).unwrap(), Op::NetworkCreate(c.clone()));
            assert!(listed(&preview, c.action.pair));
            assert!(!listed(&preview, (c.action.pair.0, 2)));
            assert!(!preview.runs(c.action.pair.0, 1));
        }
        for version in [19, 20, 21, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let r = joint(version);
            let mut expected =
                vec![PAIR, FREEZE_APPLY, FREEZE_LIFT, (0x0D03, 1), (0x0D04, 1), (0x0D05, 1), (0x1305, 1), (0x1306, 1)];
            if matches!(version, 20 | 21) {
                expected.insert(6, (0x0D07, 1));
                expected.push(OUTBOUND);
            }
            assert_eq!(listed_pairs(&r).collect::<Vec<_>>(), expected);
            let base = proposal(NetworkAction::main_stage([3; 32]));
            let main = frame(&r, &base);
            assert_eq!(base.check(&r), Ok(()));
            assert_eq!(SignedTx::decode_admitted(&main.encode().unwrap(), &r).unwrap(), main);
            for action in forms() {
                let pair = action.pair;
                let c = proposal(action);
                let tx = frame(&r, &c);
                let bytes = tx.encode().unwrap();
                assert!(!r.runs(pair.0, 1));
                assert!(listed(&r, pair));
                assert!(!listed(&r, (pair.0, 2)));
                assert!(SignedTx::decode_admitted(&bytes, &older).is_err());
                let op = Op::NetworkCreate(c.clone());
                assert_eq!(c.check(&r), Ok(()));
                let got = SignedTx::decode_admitted(&bytes, &r).unwrap();
                assert_eq!(got, tx);
                assert_eq!(got.encode().unwrap(), bytes);
                assert_eq!(got.primary_type(), Some(names(pair).unwrap().create));
                assert_eq!(got.payload_hash().unwrap(), tx.payload_hash().unwrap());
                assert_eq!(got.tx_id().unwrap(), tx.tx_id().unwrap());
                assert_eq!(Op::from_value(got.op_type, &got.body).unwrap(), op);
                let (work, extra) = match pair.0 {
                    LIMIT => (62_300, 5),
                    SET => (62_300, 83),
                    MOVE => (64_300, 37),
                    _ => unreachable!(),
                };
                assert_eq!(work::admission_op_work(&op, &r), Some(work));
                assert_eq!(
                    work::handler_bound_bytes_under(&op, &r),
                    978 + u64::from(r.max_roster_keys).div_ceil(8) + extra
                );
                assert!(SignedTx::decode_admitted(&bytes[..bytes.len() - 1], &r).is_err());
                let mut trailing = bytes.clone();
                trailing.push(0);
                assert!(SignedTx::decode_admitted(&trailing, &r).is_err());
                assert!(!r.accepts_op(pair.0, pair.1));
                let mut direct = vec![0x40, 0x01, 0x00, 0x01];
                direct.extend(r.network_id);
                TxHeader { rule_version: version, ..Default::default() }.encode(&mut direct);
                direct.extend(pair.0.to_be_bytes());
                direct.extend(pair.1.to_be_bytes());
                direct.extend(
                    tx.body
                        .as_struct()
                        .unwrap()
                        .get(4)
                        .and_then(|v| registry().encode_vec(&Ty::Struct(names(pair).unwrap().body), v).ok())
                        .unwrap(),
                );
                direct.extend(tx.signatures_ce());
                let refusal = SignedTx::decode_admitted(&direct, &r).unwrap_err();
                assert_eq!(refusal, Reject::new(codes::UNKNOWN_VERSION));
            }
        }
    }

    // Compute an independent upper envelope from exactly the three typed actions.
    #[test]
    fn proposal_only_work_and_bytes_account_for_each_form() {
        let preview = Rules::rule19_preview([7; 32]);
        let exec = Op::ProposalExecute2([1; 32]);
        let mut measured = (39_200u64, 102u64);
        for (action, (work_cap, size_cap, guard)) in
            forms().into_iter().zip([(500_000, 2048, 0), (500_000, 4096, 0), (350_000, 2048, 2000)])
        {
            let pair = action.pair;
            let (ru, bytes) = crate::r19_bridge::network_work(pair.0).unwrap();
            assert_eq!((ru, bytes), (work_cap, size_cap));
            assert_eq!(action.guard_work(), guard);
            let extra = action.stored_bytes().unwrap().len().saturating_sub(32) as u64;
            let op = Op::NetworkCreate(proposal(action));
            assert_eq!(work::admission_op_work(&op, &preview), Some(62_300 + guard));
            assert_eq!(
                work::handler_bound_bytes_under(&op, &preview),
                978 + u64::from(preview.max_roster_keys).div_ceil(8) + extra
            );
            measured.0 = measured.0.max(17_400 + ru);
            measured.1 = measured.1.max(bytes);
        }
        assert_eq!(measured, (517_400, 4096));
        assert_eq!(execute_bound(&preview), measured);
        for version in [19, 20, 21, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut r = joint(version);
            let expected = measured;
            assert_eq!(execute_bound(&r), expected);
            assert_eq!(work::admission_op_work(&exec, &r), Some(expected.0));
            assert_eq!(work::handler_bound_bytes_under(&exec, &r), expected.1);
            r.ops.retain(|&p| p != OPS[2]);
            assert!(!r.network());
            assert_eq!(listed_pairs(&r).count(), 0);
            assert_eq!(work::admission_op_work(&exec, &r), None);
        }
    }

    #[test]
    fn selected_names_and_versions_never_open_an_unrelated_action() {
        for version in [19, 20, 21, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let r = joint(version);
            let good = frame(&r, &proposal(NetworkAction::main_stage([7; 32])));
            let mut header_bytes = Vec::new();
            good.header.encode(&mut header_bytes);
            // 4 bytes for schema and version, 32 for Network, then header,
            // outer pair, NETWORK account, expiry, action type and version.
            let inner = 4 + 32 + header_bytes.len() + 4 + 32 + 8;
            let bytes = good.encode().unwrap();
            assert_eq!(&bytes[inner..inner + 2], &PAIR.0.to_be_bytes());
            assert_eq!(&bytes[inner + 2..inner + 4], &1u16.to_be_bytes());
            for a in ACTIONS {
                let allowed = (matches!(version, 20 | 21) && matches!(a.pair, OUTBOUND | (0x0D07, 1)))
                    || matches!(a.pair, PAIR | FREEZE_APPLY | FREEZE_LIFT)
                    || CANDIDATES.contains(&a.pair)
                    || matches!(a.pair, (CALL | VOID, 1));
                assert_eq!(proposal_primary(&r, a.create), allowed);
                assert!(!proposal_primary(&r, a.approval));
                assert!(!proposal_primary(&r, a.delegated));
                for v in [0u16, 1, 2, u16::MAX] {
                    let pair = (a.pair.0, v);
                    assert_eq!(listed(&r, pair), allowed && v == 1);
                    if allowed && v == 1 {
                        continue;
                    }
                    // A closed name or version must fail before reading its body.
                    let mut probe = bytes[..inner + 4].to_vec();
                    probe[inner..inner + 2].copy_from_slice(&pair.0.to_be_bytes());
                    probe[inner + 2..inner + 4].copy_from_slice(&v.to_be_bytes());
                    assert_eq!(SignedTx::decode_admitted(&probe, &r), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
                }
            }
        }
    }

    #[test]
    fn typed_actions_keep_their_identity_across_the_currency_switch() {
        let early = joint(19);
        let later = joint(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
        let mut domain_hashes = std::collections::BTreeSet::new();
        let mut payload_hashes = std::collections::BTreeSet::new();
        for a in forms() {
            let pair = a.pair;
            let h = a.hash().unwrap();
            let c = proposal(a);
            let early_tx = frame(&early, &c);
            let later_tx = frame(&later, &c);
            assert!(domain_hashes.insert(h));
            assert!(payload_hashes.insert(early_tx.payload_hash().unwrap()));
            assert_eq!(later_tx.payload_hash().unwrap(), early_tx.payload_hash().unwrap());
            assert_ne!(early_tx.tx_id().unwrap(), later_tx.tx_id().unwrap());
            let mut other = c.clone();
            other.expires_at += 1;
            assert_ne!(early_tx.tx_id().unwrap(), frame(&early, &other).tx_id().unwrap());
            assert_eq!(other.action.hash(), Some(h));
            let expected = names(pair).unwrap();
            assert_eq!(early_tx.primary_type(), Some(expected.create));
            assert_ne!(expected.approval, expected.delegated);
            assert_ne!(expected.create, expected.approval);
            assert_eq!(
                SignedTx::decode_admitted(&early_tx.encode().unwrap(), &later),
                Err(Reject::field(codes::BAD_ENUM, 3, 0))
            );
        }
    }

    fn eth_call(data: &[u8], notice: u32, window: u32, seq: u64) -> NetworkAction {
        NetworkAction {
            pair: (CALL, 1),
            body: Value::Struct(vec![
                Value::Bytes(vec![2; 20]),
                Value::Bytes(vec![3; 20]),
                Value::Bytes(vec![4; 20]),
                Value::b32(&ZERO32),
                Value::Uint(0),
                Value::Uint(0),
                Value::Uint(30_000),
                Value::b32(&keccak256(data)),
                Value::Bytes(data.to_vec()),
                Value::Uint(0),
                Value::Uint(notice.into()),
                Value::Uint(window.into()),
                Value::Uint(seq.into()),
            ]),
        }
    }

    fn eth_void(index: u64, id: B32) -> NetworkAction {
        NetworkAction { pair: (VOID, 1), body: Value::Struct(vec![Value::Uint(index.into()), Value::b32(&id)]) }
    }

    #[test]
    fn network_calls_verify_original_data_before_storing_only_its_hash() {
        for version in [19, 20, 21, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let r = joint(version);
            let too_short = proposal(eth_call(&[1], 604_799, 86_400, 0));
            assert_eq!(too_short.check(&r), Err(field(5, 0)));
            assert!(proposal(eth_call(&[1], 604_800, 86_399, 0)).check(&r).is_err());
            assert!(proposal(eth_call(&[1], 604_800, 7_776_001, 0)).check(&r).is_err());
            assert!(proposal(eth_call(&[1; 2_501], 604_800, 86_400, 0)).check(&r).is_err());
            assert!(proposal(eth_void(0, ZERO32)).check(&r).is_err());

            for data in [vec![], vec![10, 20], vec![42; 2_500]] {
                let action = eth_call(&data, 604_800, 86_400, 0);
                assert_eq!(proposal(action.clone()).check(&r), Ok(()));
                let original = action.encode().unwrap();
                let stored = action.stored_bytes().unwrap();
                assert_eq!(original.len() - stored.len(), data.len());
                assert_eq!(action.guard_work(), data.len() as u64 * 2);
                assert_eq!(action.extra_bytes(), stored.len() as u64 - 32);
                let mut fields = action.body.as_struct().unwrap().to_vec();
                assert_eq!(fields[7], Value::b32(&keccak256(&data)));
                assert_eq!(fields[8], Value::Bytes(data.clone()));
                fields[8] = Value::Bytes(vec![]);
                let reduced = NetworkAction { pair: action.pair, body: Value::Struct(fields.clone()) };
                assert_eq!(decode(action.pair, &stored), Some(reduced.body.clone()));
                assert_eq!(reduced.encode().unwrap(), stored);
                assert_eq!(action.hash() == reduced.hash(), data.is_empty());
                // Stored data is sufficient for dispatch. It is not a replacement
                // for the full input of a new proposal with nonempty calldata.
                assert_eq!(proposal(reduced).check(&r).is_ok(), data.is_empty());
                fields[8] = Value::Bytes(vec![0xff]);
                let wrong = NetworkAction { pair: action.pair, body: Value::Struct(fields) };
                assert!(proposal(wrong).check(&r).is_err());
            }
        }
    }

    #[test]
    fn network_call_and_void_fit_existing_reservation_and_refuse_direct_headers() {
        for version in [19, 20, 21, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let r = joint(version);
            let exec = Op::ProposalExecute2([1; 32]);
            assert_eq!(execute_bound(&r), (517_400, 4096));
            assert_eq!(work::admission_op_work(&exec, &r), Some(517_400));
            assert_eq!(work::handler_bound_bytes_under(&exec, &r), 4096);
            for (action, bound, creation) in [
                (eth_call(&[10, 20], 604_800, 86_400, 0), (102_400, 945), 62_304),
                (eth_call(&[42; 2_500], 604_800, 7_776_000, u64::MAX), (102_400, 945), 67_300),
                (eth_void(1, [42; 32]), (95_500, 805), 62_300),
            ] {
                let pair = action.pair;
                let body = action.encode().unwrap();
                let extra = action.extra_bytes();
                assert_eq!(crate::r19_bridge::network_work(pair.0), Some(bound));
                assert!(listed(&r, pair));
                assert!(!r.runs(pair.0, pair.1));
                let c = proposal(action);
                assert_eq!(c.check(&r), Ok(()));
                let outer = frame(&r, &c);
                let encoded = outer.encode().unwrap();
                assert!(SignedTx::decode(&encoded).is_err());
                let decoded = SignedTx::decode_admitted(&encoded, &r).unwrap();
                assert_eq!(decoded, outer);
                assert_eq!(decoded.primary_type(), Some(names(pair).unwrap().create));
                let op = Op::NetworkCreate(c);
                assert_eq!(Op::from_value(decoded.op_type, &decoded.body).unwrap(), op);
                assert_eq!(work::admission_op_work(&op, &r), Some(creation));
                assert_eq!(
                    work::handler_bound_bytes_under(&op, &r),
                    978 + u64::from(r.max_roster_keys).div_ceil(8) + extra
                );
                let mut direct = vec![0x40, 1, 0, 1];
                direct.extend(r.network_id);
                outer.header.encode(&mut direct);
                direct.extend(pair.0.to_be_bytes());
                direct.extend(pair.1.to_be_bytes());
                direct.extend(body);
                direct.extend(outer.signatures_ce());
                let err = SignedTx::decode_admitted(&direct, &r).unwrap_err();
                assert!(matches!(err.code, codes::UNKNOWN_OP | codes::UNKNOWN_VERSION));
            }
        }
    }

    #[test]
    fn pause_body_needs_a_full_proposal_on_both_sides_of_the_switch() {
        let prior = joint(18);
        for version in [19, 20, 21, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let r = joint(version);
            assert!(pause_proposals(&r));
            // A displaced period on APPLY and a ready-list append on LIFT
            // are mutually exclusive. Both branches must fit the quote.
            let apply = (74_300 + 4 * 3_700 + 3 * 6_900, 1_024u64);
            let lift = (63_400 + 70_000, 1_024 + 135 + 175);
            assert_eq!(apply, (109_800u64, 1_024));
            assert_eq!(lift, (133_400u64, 1_334));
            assert_eq!(PAUSE_ACTION_BOUND, (apply.0.max(lift.0), apply.1.max(lift.1)));
            let bound = execute_bound(&r);
            assert!(bound.0 >= work::NetworkQuotes::W1.execute + PAUSE_ACTION_BOUND.0);
            assert!(bound.1 >= PAUSE_ACTION_BOUND.1);
            for pair in [FREEZE_APPLY, FREEZE_LIFT] {
                let who = [42; 32];
                let action = NetworkAction { pair, body: Value::Struct(vec![Value::b32(&who)]) };
                assert!(listed(&r, pair));
                assert!(!listed(&r, (pair.0, 2)));
                assert!(!r.runs(pair.0, 1));
                assert_eq!(action.stored_bytes().unwrap(), who.to_vec());
                assert_eq!(decode(pair, &who), Some(action.body.clone()));
                assert!(decode(pair, &who[..31]).is_none());
                assert!(decode(pair, &[42; 33]).is_none());
                let c = proposal(action);
                assert_eq!(c.check(&r), Ok(()));
                let tx = frame(&r, &c);
                let bytes = tx.encode().unwrap();
                assert_eq!(SignedTx::decode_admitted(&bytes, &r).unwrap(), tx);
                assert_eq!(tx.primary_type(), Some(names(pair).unwrap().create));
                assert!(SignedTx::decode_admitted(&bytes, &prior).is_err());
                for drop in OPS {
                    let mut incomplete = r.clone();
                    incomplete.ops.retain(|&p| p != drop);
                    assert!(!pause_proposals(&incomplete));
                    assert!(!listed(&incomplete, pair));
                    assert!(!proposal_primary(&incomplete, names(pair).unwrap().create));
                    assert!(SignedTx::decode_admitted(&bytes, &incomplete).is_err());
                }
                let mut direct = vec![0x40, 1, 0, 1];
                direct.extend(r.network_id);
                tx.header.encode(&mut direct);
                direct.extend(pair.0.to_be_bytes());
                direct.extend(pair.1.to_be_bytes());
                direct.extend(who);
                direct.extend(tx.signatures_ce());
                let refused = SignedTx::decode_admitted(&direct, &r).unwrap_err();
                assert!(matches!(refused.code, codes::UNKNOWN_OP | codes::UNKNOWN_VERSION));
            }
        }
    }
}
