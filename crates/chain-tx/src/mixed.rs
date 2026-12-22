//! D272 mixed requests. The inner bytes encode bodies only, never envelopes.
use crate::codes::{self, Reject};
use crate::header::TxHeader;
use crate::ops::{code, Op};
use crate::rules::Rules;
use crate::schema::{registry, Reader, Ty, Value};
use std::collections::BTreeSet;

pub const MIXED_REQUEST: u16 = 0x0702;
pub const VERSION: u16 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MixedRequest {
    pub entries: Vec<Op>,
}

fn body_type(op: u16) -> Option<&'static str> {
    match op {
        code::RATING_SET => Some("RatingSetBody"),
        code::VOTE_SET => Some("VoteSetBody"),
        code::POLL_BALLOT_SET => Some("PollBallotSetBody"),
        _ => None,
    }
}

/// Item numbers in the low half are one-based. Zero is the outer request.
/// No supported child may already address a nested item.
pub fn at_item(error: Reject, index: usize) -> Option<Reject> {
    let i = u16::try_from(index.checked_add(1)?).ok()?;
    if error.detail & 0xffff != 0 {
        return None;
    }
    Some(Reject::field(error.code, error.detail >> 16, u32::from(i)))
}

fn encoded(op: &Op) -> Option<Vec<u8>> {
    let name = body_type(op.code())?;
    let mut bytes = vec![];
    registry().encode(&Ty::Struct(name), &op.to_value(), &mut bytes).ok()?;
    Some(bytes)
}

impl MixedRequest {
    /// A positive scalar allowlist is checked before any child decode.
    pub fn from_fields(fields: &[Value]) -> Option<Self> {
        let [value] = fields else { return None };
        let values = value.as_list()?;
        if values.is_empty() || values.len() > usize::from(u16::MAX) {
            return None;
        }
        let mut entries = Vec::new();
        for item in values {
            let [code, version, body] = item.as_struct()? else { return None };
            let k = u16::try_from(code.as_uint()?).ok()?;
            let name = body_type(k)?;
            if version.as_uint()? != 1 {
                return None;
            }
            let bytes = body.as_bytes()?;
            let mut reader = Reader::new(bytes);
            let value = registry().decode_body(name, &mut reader).ok()?;
            reader.finish().ok()?;
            let op = Op::from_value(k, &value)?;
            if op.code() != k || op.version() != 1 || encoded(&op)?.as_slice() != bytes {
                return None;
            }
            entries.push(op);
        }
        Some(Self { entries })
    }

    pub fn fields(&self) -> Option<Vec<Value>> {
        let items = self
            .entries
            .iter()
            .map(|o| {
                Some(Value::Struct(vec![
                    Value::Uint(o.code().into()),
                    Value::Uint(o.version().into()),
                    Value::Bytes(encoded(o)?),
                ]))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(vec![Value::List(items)])
    }

    /// No child may rely on a broader permission than its scalar operation.
    pub fn ordinary(&self, rules: &Rules) -> bool {
        use crate::wallet_rules::{fixed_class_in, WalletOp};
        rules.joint_19()
            && !self.entries.is_empty()
            && self.entries.len() <= usize::from(u16::MAX)
            && self.entries.iter().all(|o| {
                matches!(o, Op::RatingSet(_) | Op::VoteSet(_) | Op::PollBallotSet(_))
                    && rules.accepts_op(o.code(), 1)
                    && fixed_class_in(o.code(), rules.ptdh_classes()) == Some(WalletOp::Everyday)
            })
    }

    /// Per-item work and positive growth. The outer envelope is priced once.
    /// No credit for overlapping vote lists without a state-selected walk.
    pub fn bounds(&self, rules: &Rules) -> Option<(u64, u64, u64)> {
        if !self.ordinary(rules) {
            return None;
        }
        self.entries.iter().try_fold((0u64, 0u64, 0u64), |(base, admission, bytes), o| {
            Some((
                base.checked_add(crate::work::operation_base(o, rules)?)?,
                admission.checked_add(crate::work::admission_op_work(o, rules)?)?,
                bytes.checked_add(crate::work::handler_bound_bytes_under(o, rules))?,
            ))
        })
    }

    /// Tighter operation bound after the complete ordered list is checked.
    /// The caller reads the same principal and state for every decision.
    /// A missing proof is None. An authenticated absence supplies zero.
    /// This reserves every walk and potential approval separately. No
    /// withdrawal or prior cleanup is assumed to lower a later read count.
    pub fn stored_bounds(
        &self,
        rules: &Rules,
        mut lookup: impl FnMut(&Op) -> Option<crate::work::Stored>,
    ) -> Option<(u64, u64, u64)> {
        use crate::work::{admission_op_work_stored, Stored};
        let (base, maximum, bytes) = self.bounds(rules)?;
        let limit = u32::from(rules.max_votes_per_voter);
        let mut counts = std::collections::BTreeMap::new();
        let mut admission = 0u64;
        for item in &self.entries {
            let mut stored = Stored::default();
            if let Op::VoteSet(vote) = item {
                let n = match counts.entry(vote.decision_id) {
                    std::collections::btree_map::Entry::Occupied(row) => row.into_mut(),
                    std::collections::btree_map::Entry::Vacant(row) => {
                        let start = lookup(item)?.active_votes;
                        if start > limit {
                            return None;
                        }
                        row.insert(start)
                    }
                };
                stored.active_votes = *n;
                if vote.amount != 0 {
                    *n = n.checked_add(1)?.min(limit);
                }
            }
            admission = admission.checked_add(admission_op_work_stored(item, rules, &stored)?)?;
        }
        (admission <= maximum).then_some((base, admission, bytes))
    }

    /// Only the framing bound is checked here. The Network's byte check also
    /// counts the outer header, signatures and any other envelope data.
    pub fn check(&self, h: &TxHeader, r: &Rules) -> Result<(), Reject> {
        if self.entries.is_empty() || self.entries.len() > usize::from(u16::MAX) {
            return Err(Reject::field(codes::FIELD_BOUND, 1, 0));
        }
        let mut n = 4usize;
        let mut ratings = BTreeSet::new();
        let mut votes = BTreeSet::new();
        let mut ballots = BTreeSet::new();
        for (i, o) in self.entries.iter().enumerate() {
            let fail = |code| Reject::field(code, 0, (i + 1) as u32);
            if body_type(o.code()).is_none() || o.version() != 1 || !r.accepts_op(o.code(), 1) {
                return Err(fail(codes::UNKNOWN_OP));
            }
            o.check(h, r).map_err(|e| at_item(e, i).unwrap_or_else(|| fail(codes::MALFORMED)))?;
            let fresh = match o {
                Op::RatingSet(a) => ratings.insert((a.matter, a.target_kind, a.target, a.category)),
                Op::VoteSet(a) => votes.insert((a.decision_id, a.entry_id)),
                // Two wallets can share a ballot. Execution checks the snapshot cluster too.
                Op::PollBallotSet(a) => ballots.insert((a.poll_id, a.wallet)),
                _ => false,
            };
            if !fresh {
                return Err(fail(codes::FIELD_RULE));
            }
            let len = encoded(o).ok_or_else(|| fail(codes::MALFORMED))?.len();
            n = n
                .checked_add(8)
                .and_then(|v| v.checked_add(len))
                .filter(|&v| v <= r.max_tx_bytes)
                .ok_or_else(|| fail(codes::FIELD_BOUND))?;
        }
        if !self.ordinary(r)
            || h.rule_version != r.version
            || h.key_type != 1
            || h.principal == crate::hash::ZERO32
            || h.auth_ref != crate::hash::ZERO32
        {
            return Err(Reject::new(codes::FIELD_RULE));
        }
        Ok(())
    }
}
