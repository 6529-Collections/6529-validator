//! Test-clock bodies for champions whose founders commit to a charter at creation.
use crate::{
    codes::{self, Reject},
    hash::{B32, ZERO32},
    header::TxHeader,
    rules::Rules,
    schema::{Fields, Ty, Value},
};
use sha2::{Digest, Sha256};

/// Hash the signed constitution fields in their original order.
pub fn constitution_text_digest(parts: &[&[u8]]) -> B32 {
    let mut digest = Sha256::new();
    digest.update(b"6529/constitution-text/2");
    for part in parts {
        digest.update(*part);
    }
    digest.finalize().into()
}

#[test]
fn constitution_text_digest_keeps_the_original_bytes() {
    let deadline = 0x0102_0304_0506_0708_u64.to_be_bytes();
    let actual = constitution_text_digest(&[
        &[1; 32],
        &[u8::from(true)],
        &[2; 32],
        &[3; 32],
        &[4; 32],
        &deadline,
        &[5; 32],
        &[6; 32],
        &[7; 32],
    ]);
    assert_eq!(
        actual,
        [
            126, 73, 0, 166, 224, 174, 92, 208, 189, 62, 66, 246, 216, 248, 242, 71, 95, 86, 86, 28, 215, 86, 183, 28,
            187, 28, 108, 94, 153, 73, 153, 233
        ]
    );
}

pub const CONSTITUTION: u16 = 0x1107;
pub const MANDATE: u16 = 0x110d;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mandate {
    pub sequence: u32,
    pub recipient: B32,
    pub per_act: u128,
    pub per_day: u128,
    pub expires: u64,
}
impl Mandate {
    /// A withdrawal carries two zero limits and no expiry.
    pub fn valid(&self) -> bool {
        self.sequence != 0
            && self.recipient != ZERO32
            && self.per_act <= self.per_day
            && (self.per_act == 0) == (self.per_day == 0)
            && (self.expires == 0) == (self.per_day == 0)
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut b = self.sequence.to_be_bytes().to_vec();
        b.extend(self.recipient);
        b.extend(self.per_act.to_be_bytes());
        b.extend(self.per_day.to_be_bytes());
        b.extend(self.expires.to_be_bytes());
        b
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proposal {
    Constitution(B32),
    Mandate(Mandate),
}
impl Proposal {
    pub fn digest(&self, network: &B32, id: &B32, version: u32, round: u64) -> B32 {
        let (op, body) = match self {
            Self::Constitution(c) => (CONSTITUTION, c.to_vec()),
            Self::Mandate(m) => (MANDATE, m.bytes()),
        };
        crate::hash::keccak256_parts(&[
            b"6529/champion/proposal/v1",
            network,
            id,
            &version.to_be_bytes(),
            &op.to_be_bytes(),
            &round.to_be_bytes(),
            &body,
        ])
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    pub wake: u64,
    pub mandate: u32,
    pub index: u16,
    pub kind: u16,
    pub recipient: B32,
    pub amount: u128,
    pub leaf: B32,
    pub runner: B32,
    pub auditor: B32,
    pub expires: u64,
}
impl Act {
    /// Both service verdicts name the payment asset, even when the charter keeps the same numeric limits.
    pub fn digest(&self, network: &B32, asset: &B32, id: &B32, version: u32) -> B32 {
        crate::hash::keccak256_parts(&[
            b"6529/champion/act/v2",
            network,
            asset,
            id,
            &version.to_be_bytes(),
            &self.wake.to_be_bytes(),
            &self.index.to_be_bytes(),
            &self.kind.to_be_bytes(),
            &self.recipient,
            &self.amount.to_be_bytes(),
            &self.leaf,
            &self.runner,
            &self.auditor,
            &self.expires.to_be_bytes(),
            &self.mandate.to_be_bytes(),
        ])
    }
}
pub const ACT: u16 = 0x1103;

pub mod voted;
pub const VOTED_ACT_VERSION: u16 = voted::VERSION;

/// This form authorizes a direct payment without a vote.
pub const PERSONAL_ACT_VERSION: u16 = 3;
pub const FEE_TERMS: &str = "ChampionNetworkFeeTerms";

pub fn network_fee_fields() -> Fields {
    vec![
        ("asset", crate::schema::Ty::BytesN(32)),
        ("maxFee", crate::schema::Ty::Uint(128)),
        ("maxWork", crate::schema::Ty::Uint(64)),
        ("expiresAt", crate::schema::Ty::Uint(64)),
        ("tipPerRu", crate::schema::Ty::Uint(128)),
        ("maxBytes", crate::schema::Ty::Uint(32)),
    ]
}

pub fn personal_act_fields() -> Fields {
    vec![
        ("source", crate::schema::Ty::BytesN(32)),
        ("serviceVerdicts", crate::schema::Ty::List(Box::new(crate::schema::Ty::Struct("ChampionActVerdict")), 1)),
        ("bitmap", crate::schema::Ty::Bytes(16)),
        ("aggregate", crate::schema::Ty::Bytes(96)),
        ("decision", crate::schema::Ty::Bytes(170)),
        ("terms", crate::schema::Ty::Struct(FEE_TERMS)),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub act: Act,
    pub runner_key: u16,
    pub auditor_key: u16,
    pub runner_sig: [u8; 64],
    pub auditor_sig: [u8; 64],
}
pub const CHARTER: u16 = 0x1106;
pub const RESIGN: u16 = 0x1108;
pub const REGISTRATION: [u16; 4] = [RESIGN, RUNNER, WATCHER, EXECUTOR];
pub fn open(d: &mut crate::versions::Definition) {
    for c in REGISTRATION {
        assert!(d.ops.contains(&(c, 1)));
        if !d.wallet_only_ops.contains(&c) {
            d.wallet_only_ops.push(c);
        }
    }
}
pub fn registration(r: &Rules) -> bool {
    r.joint_19() && r.champions() && REGISTRATION.iter().all(|c| r.runs(*c, 1))
}
pub const RUNNER: u16 = 0x110a;
pub const WATCHER: u16 = 0x110b;
pub const EXECUTOR: u16 = 0x110c;
pub const DISSOLVE: u16 = 0x1110;

// Private proposal only. The five-field ballot remains version one.
/// Keep these immutable inputs alongside the original charter. Digest fields
/// are commitments, not text the amendment operation can reinterpret.
#[derive(Clone)]
pub struct TextOpening {
    pub founder_edits: bool,
    pub donation_sale: B32,
    pub dissolution_rule: B32,
    pub sealed_opening: B32,
    pub fixed_terms: B32,
    pub original_text: B32,
}

pub struct UnsignedCharter {
    id: B32,
    opening: TextOpening,
    charter: Charter,
    consent: B32,
}

impl TextOpening {
    /// Only prepare new creation, never replace an existing commitment.
    pub fn prepare(self, network: B32, founder: B32, id: B32, cap: u128, mut c: Charter) -> Option<UnsignedCharter> {
        if founder == id
            || cap == 0
            || c.per_day > cap
            || c.constitution != [0; 32]
            || [
                network,
                founder,
                id,
                self.donation_sale,
                self.dissolution_rule,
                self.sealed_opening,
                self.fixed_terms,
                self.original_text,
            ]
            .contains(&[0; 32])
        {
            return None;
        }
        let mut h = Sha256::new();
        h.update(b"6529/constitution-text/2");
        h.update(id);
        h.update([u8::from(self.founder_edits)]);
        h.update(self.donation_sale);
        h.update(self.dissolution_rule);
        h.update(c.destination);
        h.update(c.dissolve_at.to_be_bytes());
        h.update(self.sealed_opening);
        h.update(self.fixed_terms);
        h.update(self.original_text);
        c.constitution = h.finalize().into();
        let consent = crate::champions::consent_digest(&network, &id, &founder, &c.commitment(), cap)?;
        let ready = UnsignedCharter { id, opening: self, charter: c, consent };
        parse(CHARTER, &ready.reveal()).ok()?;
        Some(ready)
    }
}

impl UnsignedCharter {
    pub fn consent_digest(&self) -> B32 {
        self.consent
    }
    pub fn creation_hash(&self) -> B32 {
        self.charter.commitment()
    }

    pub fn reveal(&self) -> Value {
        use Value::{Bool, Struct, Uint};
        let c = &self.charter;
        let b = Value::b32;
        Struct(vec![
            b(&self.id),
            Uint(0),
            b(&c.document),
            b(&c.constitution),
            Uint(c.kind.into()),
            Bool(c.mutable),
            Uint(c.post_limit.into()),
            Uint(c.per_act),
            Uint(c.per_day),
            b(&c.recipient),
            Uint(c.dissolve_at.into()),
            b(&c.destination),
            b(&c.elector),
        ])
    }

    /// The caller supplies the current life and text versions from one
    /// state. Execution checks them and the current founder independently.
    pub fn text_edit(&self, life: u32, revision: u32, previous: B32, next: B32) -> Option<Value> {
        use Value::{Bool, Struct, Uint};
        let c = &self.charter;
        let o = &self.opening;
        if life == 0
            || revision == u32::MAX
            || !o.founder_edits
            || !c.mutable
            || previous == [0; 32]
            || next == [0; 32]
            || previous == next
            || (revision == 0 && previous != o.original_text)
        {
            return None;
        }
        let b = Value::b32;
        Some(Struct(vec![
            b(&self.id),
            Uint(life.into()),
            Uint(revision.into()),
            Bool(o.founder_edits),
            b(&o.donation_sale),
            b(&o.dissolution_rule),
            b(&c.destination),
            Uint(c.dissolve_at.into()),
            b(&o.sealed_opening),
            b(&o.fixed_terms),
            b(&o.original_text),
            b(&previous),
            b(&next),
            b(&self.creation_hash()),
        ]))
    }
}

pub const TEXT_AMEND_VERSION: u16 = 2;
pub fn text_enabled(rules: &crate::rules::Rules) -> bool {
    rules.joint_19()
        && registration(rules)
        && rules.accepts_op(CHARTER, 1)
        && rules.accepts_op(CONSTITUTION, TEXT_AMEND_VERSION)
        && !rules.runs(CONSTITUTION, 1)
}
pub fn text_v2_shape(body: &Value) -> bool {
    let Some(f) = body.as_struct() else {
        return false;
    };
    f.len() == 14
        && f.iter().enumerate().all(|(i, v)| match i {
            1 | 2 => v.as_uint().is_some_and(|n| n <= u32::MAX as u128),
            3 => v.as_bool().is_some(),
            7 => v.as_uint().is_some_and(|n| n <= u64::MAX as u128),
            _ => v.as_b32().is_some(),
        })
}
pub fn text_v2_fields() -> Fields {
    use Ty::{BytesN as B, Uint as U};
    vec![
        ("champion", B(32)),
        ("version", U(32)),
        ("revision", U(32)),
        ("founderEdits", Ty::Bool),
        ("donationSale", B(32)),
        ("dissolutionRule", B(32)),
        ("destination", B(32)),
        ("dissolveAt", U(64)),
        ("sealedOpening", B(32)),
        ("fixedTerms", B(32)),
        ("originalText", B(32)),
        ("previousText", B(32)),
        ("nextText", B(32)),
        ("creationCharter", B(32)),
    ]
}

pub fn fields(code: u16) -> Option<Fields> {
    use Ty::{BytesN as B, Uint as U};
    let common = vec![("champion", B(32)), ("version", U(32))];
    match code {
        CONSTITUTION => Some([common, vec![("settle", Ty::Bool), ("round", U(64)), ("constitution", B(32))]].concat()),
        MANDATE => Some(
            [
                common,
                vec![
                    ("settle", Ty::Bool),
                    ("round", U(64)),
                    ("sequence", U(32)),
                    ("recipient", B(32)),
                    ("perAct", U(128)),
                    ("perDay", U(128)),
                    ("expires", U(64)),
                ],
            ]
            .concat(),
        ),
        ACT => Some(
            [
                common,
                vec![
                    ("wake", U(64)),
                    ("index", U(16)),
                    ("kind", U(16)),
                    ("recipient", B(32)),
                    ("amount", U(128)),
                    ("leaf", B(32)),
                    ("runner", B(32)),
                    ("auditor", B(32)),
                    ("expires", U(64)),
                    ("mandate", U(32)),
                    ("runnerKey", U(16)),
                    ("auditorKey", U(16)),
                    ("runnerSig", Ty::Bytes(64)),
                    ("auditorSig", Ty::Bytes(64)),
                ],
            ]
            .concat(),
        ),
        CHARTER => Some(
            [
                common,
                vec![
                    ("document", B(32)),
                    ("constitution", B(32)),
                    ("kind", U(8)),
                    ("mutable", Ty::Bool),
                    ("postLimit", U(16)),
                    ("perAct", U(128)),
                    ("perDay", U(128)),
                    ("recipient", B(32)),
                    ("dissolveAt", U(64)),
                    ("destination", B(32)),
                    ("elector", B(32)),
                ],
            ]
            .concat(),
        ),
        RESIGN | DISSOLVE => Some(common),
        RUNNER | WATCHER | EXECUTOR => Some(vec![("champion", B(32)), ("version", U(32)), ("enabled", Ty::Bool)]),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Charter {
    pub document: B32,
    pub constitution: B32,
    pub kind: u8,
    pub mutable: bool,
    pub post_limit: u16,
    pub per_act: u128,
    pub per_day: u128,
    pub recipient: B32,
    pub dissolve_at: u64,
    pub destination: B32,
    pub elector: B32,
}
impl Charter {
    /// The creator signs this commitment through the existing charter hash.
    pub fn bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(self.document);
        v.extend(self.constitution);
        v.extend([self.kind, u8::from(self.mutable)]);
        v.extend(self.post_limit.to_be_bytes());
        v.extend(self.per_act.to_be_bytes());
        v.extend(self.per_day.to_be_bytes());
        v.extend(self.recipient);
        v.extend(self.dissolve_at.to_be_bytes());
        v.extend(self.destination);
        v.extend(self.elector);
        v
    }
    pub fn commitment(&self) -> B32 {
        Sha256::digest(self.bytes()).into()
    }
    pub fn valid(&self) -> bool {
        [self.document, self.constitution, self.recipient, self.destination, self.elector].iter().all(|x| *x != ZERO32)
            && (1..=4).contains(&self.kind)
            && self.post_limit <= 200
            && self.per_act <= self.per_day
            && self.dissolve_at != 0
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Act(Box<Proof>),
    Proposal { round: u64, settle: bool, proposal: Box<Proposal> },
    Charter(Box<Charter>),
    Resign,
    Dissolve,
    Role(bool),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    pub id: B32,
    pub version: u32,
    pub change: Change,
}
pub fn parse(code: u16, body: &Value) -> Result<Body, Reject> {
    let bad = || Reject::new(codes::MALFORMED);
    let Value::Struct(v) = body else { return Err(bad()) };
    let f = fields(code).ok_or_else(|| Reject::new(codes::UNKNOWN_OP))?;
    if v.len() != f.len() {
        return Err(bad());
    }
    for ((_, t), a) in f.iter().zip(v) {
        match (t, a) {
            (Ty::BytesN(32), Value::Bytes(b)) if b.len() == 32 => {}
            (Ty::Uint(bits), Value::Uint(n)) if *bits == 128 || (*n >> *bits) == 0 => {}
            (Ty::Bool, Value::Bool(_)) => {}
            (Ty::Bytes(64), Value::Bytes(b)) if b.len() == 64 => {}
            _ => return Err(bad()),
        }
    }
    let id = |n: usize| -> Result<B32, Reject> { v[n].as_bytes().ok_or_else(bad)?.try_into().map_err(|_| bad()) };
    let num = |n: usize| v[n].as_uint().ok_or_else(bad);
    let id0 = id(0)?;
    if id0 == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    let change = match code {
        CHARTER => {
            let c = Charter {
                document: id(2)?,
                constitution: id(3)?,
                kind: num(4)? as u8,
                mutable: v[5].as_bool().ok_or_else(bad)?,
                post_limit: num(6)? as u16,
                per_act: num(7)?,
                per_day: num(8)?,
                recipient: id(9)?,
                dissolve_at: num(10)? as u64,
                destination: id(11)?,
                elector: id(12)?,
            };
            if !c.valid() || c.recipient == id0 || c.destination == id0 || c.elector == id0 {
                return Err(Reject::new(0x3103));
            }
            Change::Charter(Box::new(c))
        }
        CONSTITUTION | MANDATE => {
            let settle = v[2].as_bool().ok_or_else(bad)?;
            let round = num(3)? as u64;
            let proposal = if code == CONSTITUTION {
                if id(4)? == ZERO32 {
                    return Err(Reject::new(0x3104));
                }
                Proposal::Constitution(id(4)?)
            } else {
                let m = Mandate {
                    sequence: num(4)? as u32,
                    recipient: id(5)?,
                    per_act: num(6)?,
                    per_day: num(7)?,
                    expires: num(8)? as u64,
                };
                if !m.valid() {
                    return Err(Reject::new(0x311d));
                }
                Proposal::Mandate(m)
            };
            Change::Proposal { settle, round, proposal: Box::new(proposal) }
        }
        ACT => {
            let act = Act {
                wake: num(2)? as u64,
                index: num(3)? as u16,
                kind: num(4)? as u16,
                recipient: id(5)?,
                amount: num(6)?,
                leaf: id(7)?,
                runner: id(8)?,
                auditor: id(9)?,
                expires: num(10)? as u64,
                mandate: num(11)? as u32,
            };
            if act.kind != 1
                || act.amount == 0
                || act.runner == act.auditor
                || [act.recipient, act.leaf, act.runner].contains(&ZERO32)
            {
                return Err(Reject::new(0x3114));
            }
            let signature = |i: usize| -> Result<[u8; 64], Reject> {
                v[i].as_bytes().ok_or_else(bad)?.try_into().map_err(|_| bad())
            };
            let auditor_key = num(13)? as u16;
            let auditor_sig = signature(15)?;
            if (act.auditor == ZERO32 && (auditor_key != 0 || auditor_sig != [0; 64]))
                || (act.auditor != ZERO32 && auditor_sig == [0; 64])
            {
                return Err(Reject::field(codes::FIELD_RULE, 10, 0));
            }
            Change::Act(Box::new(Proof {
                act,
                runner_key: num(12)? as u16,
                auditor_key,
                runner_sig: signature(14)?,
                auditor_sig,
            }))
        }
        RESIGN => Change::Resign,
        DISSOLVE => Change::Dissolve,
        RUNNER | WATCHER | EXECUTOR => Change::Role(v[2].as_bool().ok_or_else(bad)?),
        _ => return Err(bad()),
    };
    Ok(Body { id: id0, version: num(1)? as u32, change })
}
pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if !matches!(rules.joint_version(), 19 | 20) || h.rule_version != rules.version || !rules.network() {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    if code == ACT {
        if !rules.champion_keys()
            || h.key_type != 2
            || h.auth_ref == ZERO32
            || h.key_id == ZERO32
            || h.principal == ZERO32
            || h.principal != parse(code, body)?.id
        {
            return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
        }
    } else if h.key_type != 1 || h.auth_ref != ZERO32 || h.principal == ZERO32 {
        return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
    }
    if h.fee_mode != 3 || h.sponsor_ref != ZERO32 {
        return Err(Reject::new(codes::SPONSOR_INVALID));
    }
    parse(code, body).map(|_| ())
}
pub fn op_work(code: u16) -> Option<u64> {
    // 64 committee owners can require nine reads each before the draw,
    // the active-key and bond checks, and the two service verdicts.
    fields(code).map(|_| if code == ACT { 3_000_000 } else { 250_000 })
}
pub fn state_bytes(code: u16) -> Option<u64> {
    fields(code).map(|_| if code == ACT { 2048 } else { 1024 })
}
