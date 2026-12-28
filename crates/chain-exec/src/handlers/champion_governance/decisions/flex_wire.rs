//! Version three carries the authorized resource limits, never a quote.
//! This module only projects admitted bytes. A projection is not a vote.
use super::super::p61_flex::{self as profile, Terms};
use super::*;
use crate::fees::AcceptedPosition;
#[cfg(test)]
use chain_tx::schema::Fields;
#[cfg(test)]
use chain_tx::schema::Ty;

const V3: u16 = 3;
const BILLING: usize = 84;
const DECISION: usize = 170;
const MAX_KEY: usize = wire::rotation::MAX_APPROVAL;

#[cfg(test)]
pub(crate) const FEE_TERMS: &str = lifecycle::FEE_TERMS;

#[cfg(test)]
pub(crate) fn fee_fields() -> Fields {
    lifecycle::network_fee_fields()
}

// These six native scalars have exactly the fixed 84-byte canonical
// representation used by the independent approval reader. The typed
// registry encodes each scalar in its own ordinary ABI word.
fn fee_terms(value: &Value) -> Result<Terms, Fail> {
    let Some([asset, maximum, work, expiry, tip, size]) = value.as_struct() else {
        return Err(malformed());
    };
    let terms = Terms {
        asset: asset.as_b32().ok_or_else(malformed)?,
        max_fee: maximum.as_uint().ok_or_else(malformed)?,
        max_work: work.as_uint().and_then(|v| v.try_into().ok()).ok_or_else(malformed)?,
        expires_at: expiry.as_uint().and_then(|v| v.try_into().ok()).ok_or_else(malformed)?,
        tip_per_ru: tip.as_uint().ok_or_else(malformed)?,
        max_bytes: size.as_uint().and_then(|v| v.try_into().ok()).ok_or_else(malformed)?,
    };
    Terms::parse(&terms.encode()).map_err(|code| Fail::field(code, 6))
}

#[cfg(test)]
pub(crate) fn fields(op: u16) -> Option<Fields> {
    match op {
        wire::RESHARE => Some(wire::rotation::fields()),
        lifecycle::ACT => Some(lifecycle::personal_act_fields()),
        _ => None,
    }
}

fn malformed() -> Fail {
    Fail::field(codes::MALFORMED, 0)
}

fn routed(p: &AcceptedPosition<'_>, op: u16) -> Result<(), Fail> {
    require(p.op == op && p.op_version() == V3 && p.ordinal == 0, codes::UNKNOWN_VERSION)
}

fn source_id(body: &Value, op: u16) -> Result<B32, Fail> {
    let id = match (op, body.as_struct()) {
        (wire::RESHARE, Some([_, _, _, _, _, _, id, _])) => id,
        (lifecycle::ACT, Some([id, _, _, _, _, _])) => id,
        _ => return Err(malformed()),
    };
    id.as_b32().filter(|id| *id != ZERO32).ok_or_else(malformed)
}

fn appointment<'a>(body: &'a Value, source: &B32) -> Result<(profile::Statement, &'a [u8]), Fail> {
    let Some([id, term, revision, day, key, commitments, _, approval]) = body.as_struct() else {
        return Err(malformed());
    };
    require(source_id(body, wire::RESHARE)? == *source, codes::FIELD_RULE)?;
    let raw = approval.as_bytes().filter(|v| v.len() <= MAX_KEY).ok_or_else(malformed)?;
    let s = profile::prefix(raw).map_err(|code| Fail::field(code, 8))?;
    require(
        id.as_b32() == Some(s.champion)
            && term.as_uint() == Some(s.term.into())
            && revision.as_uint() == Some(s.revision.into())
            && day.as_uint() == Some(s.draw_day.into())
            && key.as_b32() == Some(s.key_id)
            && commitments.as_b32() == Some(s.round1s)
            && s.source() == Ok(*source),
        codes::FIELD_RULE,
    )?;
    Ok((s, raw))
}

/// Wallet projection of the payer and limits committed by a rotation source.
/// The engine must still verify the endorsements against the selected history.
pub struct RotationQuote {
    champion: B32,
    terms: Terms,
    valid_from: u64,
    expires: u64,
}

impl RotationQuote {
    pub fn read(body: &Value, rules: &chain_tx::Rules) -> Option<Self> {
        let source = source_id(body, wire::RESHARE).ok()?;
        let (s, _) = appointment(body, &source).ok()?;
        (rules.accepts_op(wire::RESHARE, V3)
            && s.network == rules.network_id
            && s.rule == rules.version
            && s.terms.asset == rules.currency_asset
            && s.terms.max_bytes as usize <= rules.max_tx_bytes
            && s.terms.max_work <= rules.max_tx_work)
            .then_some(Self {
                champion: s.champion,
                terms: s.terms,
                valid_from: s.valid_from_ms,
                expires: s.expires_ms,
            })
    }

    pub fn max_fee(&self) -> u128 {
        self.terms.max_fee
    }

    pub fn max_work(&self) -> u64 {
        self.terms.max_work
    }

    pub fn expires_at(&self) -> u64 {
        self.terms.expires_at
    }

    pub fn valid_from(&self) -> u64 {
        self.valid_from
    }

    pub fn payer(&self, h: &chain_tx::TxHeader, size: usize) -> Option<B32> {
        (h.fee_mode == 3 && h.sponsor_ref == ZERO32 && h.not_before < self.expires && self.terms.matches(h, size))
            .then_some(self.champion)
    }
}

pub(crate) fn flex_appointment_wire(body: &Value, source: &B32) -> Result<Vec<u8>, Fail> {
    Ok(appointment(body, source)?.1.to_vec())
}

pub(crate) fn flex_key_wire(p: &AcceptedPosition<'_>, source: &B32) -> Result<Vec<u8>, Fail> {
    routed(p, wire::RESHARE)?;
    flex_appointment_wire(p.admitted_body(), source)
}

pub(super) fn statement(p: &AcceptedPosition<'_>, source: &B32) -> Result<profile::Statement, Fail> {
    routed(p, wire::RESHARE)?;
    let s = appointment(p.admitted_body(), source)?.0;
    require(s.network == p.network, codes::FIELD_RULE)?;
    Ok(s)
}

struct Input<'a> {
    rows: &'a [Value],
    bits: &'a [u8],
    aggregate: &'a [u8; 96],
    decision: &'a [u8],
    terms: Terms,
}

#[cfg(test)]
fn input<'a>(body: &'a Value, source: &B32) -> Result<Input<'a>, Fail> {
    project(body, source, false)
}

fn project<'a>(body: &'a Value, source: &B32, draft: bool) -> Result<Input<'a>, Fail> {
    let Some([_, rows, bits, signature, decision, terms]) = body.as_struct() else {
        return Err(malformed());
    };
    require(source_id(body, lifecycle::ACT)? == *source, codes::FIELD_RULE)?;
    let rows = rows.as_list().filter(|v| v.len() == 1).ok_or_else(malformed)?;
    let bits = bits.as_bytes().filter(|v| (1..=16).contains(&v.len())).ok_or_else(malformed)?;
    let aggregate: &[u8; 96] = signature.as_bytes().and_then(|v| v.try_into().ok()).ok_or_else(malformed)?;
    let decision = decision
        .as_bytes()
        .filter(|v| v.len() == DECISION && v[0] == 2 && v[DECISION - 1] == 0)
        .ok_or_else(malformed)?;
    let terms = fee_terms(terms)?;
    require(bits.iter().any(|&b| b != 0) && (*aggregate == [0; 96]) == draft, codes::FIELD_RULE)?;
    // Explicit zero IDs in this new profile. The decision repeats the
    // authorized maximum. It carries neither a reserve nor a service fee.
    require(
        decision[9..73].iter().all(|&b| b == 0)
            && decision[73..89] == terms.max_fee.to_be_bytes()
            && decision[89..169].iter().all(|&b| b == 0),
        codes::FIELD_RULE,
    )?;
    Ok(Input { rows, bits, aggregate, decision, terms })
}

fn projection<'a>(p: &'a AcceptedPosition<'_>, source: &B32) -> Result<Input<'a>, Fail> {
    routed(p, lifecycle::ACT)?;
    project(p.admitted_body(), source, p.is_member_draft())
}

pub(crate) fn flex_decision_bytes<'p>(p: &'p AcceptedPosition<'_>, source: &B32) -> Result<&'p [u8], Fail> {
    Ok(projection(p, source)?.decision)
}

pub(crate) fn flex_rows(p: &AcceptedPosition<'_>, source: &B32) -> Result<(B32, u32, Vec<lifecycle::Proof>), Fail> {
    // The older multi-verdict codec requires an auditor. Direct ACT/3
    // instead has exactly one runner proof and the empty reviewer tuple.
    let [row] = projection(p, source)?.rows else { return Err(malformed()) };
    let parsed = lifecycle::parse(lifecycle::ACT, row).map_err(Fail::Rule)?;
    let lifecycle::Change::Act(proof) = parsed.change else { return Err(malformed()) };
    require(
        parsed.id != ZERO32
            && parsed.version > 0
            && proof.runner_sig != [0; 64]
            && proof.act.auditor == ZERO32
            && proof.auditor_key == 0
            && proof.auditor_sig == [0; 64],
        codes::FIELD_RULE,
    )?;
    Ok((parsed.id, parsed.version, vec![*proof]))
}

pub(crate) fn flex_act_proof(p: &AcceptedPosition<'_>, source: &B32) -> Result<profile::Proof, Fail> {
    let raw = projection(p, source)?;
    Ok(profile::Proof { bits: raw.bits.to_vec(), aggregate: *raw.aggregate })
}

pub(crate) fn flex_terms(p: &AcceptedPosition<'_>, source: &B32) -> Result<Terms, Fail> {
    match p.op {
        wire::RESHARE => Ok(statement(p, source)?.terms),
        lifecycle::ACT => Ok(projection(p, source)?.terms),
        _ => Err(malformed()),
    }
}

#[cfg(test)]
fn size(body: &Value, op: u16, source: &B32) -> Result<(usize, Terms), Fail> {
    projected_size(body, op, source, false)
}

fn projected_size(body: &Value, op: u16, source: &B32, draft: bool) -> Result<(usize, Terms), Fail> {
    match op {
        wire::RESHARE => {
            let (s, raw) = appointment(body, source)?;
            Ok((144 + raw.len(), s.terms))
        }
        lifecycle::ACT => {
            let a = project(body, source, draft)?;
            Ok((144 + a.bits.len() + 344 + DECISION + BILLING, a.terms))
        }
        _ => Err(malformed()),
    }
}

pub(crate) fn flex_position<'a, 'r>(cx: &'a Cx<'r>) -> Result<(&'a AcceptedPosition<'r>, B32), Fail> {
    joint(cx)?;
    let p = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
    require(
        p.matches(cx) && p.parent_root != ZERO32 && p.network != ZERO32 && p.tx_id != ZERO32 && p.height > 0,
        codes::NOT_RELEASED,
    )?;
    routed(p, p.op)?;
    let body = p.admitted_body();
    let source = source_id(body, p.op)?;
    let (bytes, terms) = projected_size(body, p.op, &source, p.is_member_draft())?;
    let n = p.wire_size();
    require(
        n > bytes && n <= terms.max_bytes as usize && terms.max_bytes as usize <= cx.params.rules.max_tx_bytes,
        codes::LIMIT,
    )?;
    let h = cx.header;
    require(
        terms.asset == cx.params.rules.currency_asset
            && terms.max_fee > 0
            && terms.max_fee == h.max_fee
            && terms.max_work > 0
            && terms.max_work == h.max_work
            && terms.tip_per_ru == 0
            && h.tip_per_ru == 0
            && terms.expires_at == h.expires_at
            && h.not_before <= p.time_ms
            && p.time_ms < terms.expires_at
            && h.fee_mode == 3
            && h.sponsor_ref == ZERO32,
        codes::FIELD_RULE,
    )?;
    Ok((p, source))
}

// Canonical shape and exact-size checks only. Neither a signature nor a
// decision is manufactured by this registry.
#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::schema::{Reader, Registry};
    const SOURCE: B32 = [31; 32];

    fn act_row(amount: u128) -> Value {
        Value::Struct(vec![
            Value::b32(&[2; 32]),
            Value::Uint(1),
            Value::Uint(45),
            Value::Uint(3),
            Value::Uint(1),
            Value::b32(&[17; 32]),
            Value::Uint(amount),
            Value::b32(&[29; 32]),
            Value::b32(&[21; 32]),
            Value::b32(&[22; 32]),
            Value::Uint(1000),
            Value::Uint(0),
            Value::Uint(1),
            Value::Uint(2),
            Value::Bytes(vec![8; 64]),
            Value::Bytes(vec![9; 64]),
        ])
    }

    fn direct(n: usize) -> Value {
        let limits = Terms {
            asset: [11; 32],
            max_fee: 10_000_000_000_000_000_000,
            max_work: 1_000_000,
            expires_at: 1_000,
            tip_per_ru: 0,
            max_bytes: 4_096,
        };
        let mut decision = vec![0u8; DECISION];
        decision[0] = 2;
        decision[8] = 1;
        decision[73..89].copy_from_slice(&limits.max_fee.to_be_bytes());
        Value::Struct(vec![
            Value::b32(&SOURCE),
            Value::List(vec![act_row(7)]),
            Value::Bytes(vec![1; n]),
            Value::Bytes(vec![2; 96]),
            Value::Bytes(decision),
            Value::Struct(vec![
                Value::b32(&limits.asset),
                Value::Uint(limits.max_fee),
                Value::Uint(limits.max_work.into()),
                Value::Uint(limits.expires_at.into()),
                Value::Uint(limits.tip_per_ru),
                Value::Uint(limits.max_bytes.into()),
            ]),
        ])
    }

    #[test]
    fn fixed_terms_are_included_in_every_direct_action_length() {
        let r = Registry::with_structs(vec![
            ("ChampionActVerdict", ingress::verdict_fields().unwrap()),
            (FEE_TERMS, fee_fields()),
            ("DirectAct", fields(lifecycle::ACT).unwrap()),
            ("LegacyAct", ingress::fields(lifecycle::ACT).unwrap()),
        ]);
        assert!(r.ops().is_empty());
        let ty = Ty::Struct("DirectAct");
        for n in 1..=16 {
            let v = direct(n);
            let raw = r.encode_vec(&ty, &v).unwrap();
            assert_eq!(raw.len() + 291, 1_033 + n);
            assert_eq!(size(&v, lifecycle::ACT, &SOURCE).unwrap().0, raw.len());
            let mut reader = Reader::new(&raw);
            let next = r.decode(&ty, &mut reader).unwrap();
            assert_eq!(next, v);
            assert_eq!(reader.remaining(), 0);
            let mut shortened = Reader::new(&raw[..raw.len() - 1]);
            assert!(r.decode(&ty, &mut shortened).is_err());
            let mut old = Reader::new(&raw);
            if r.decode(&Ty::Struct("LegacyAct"), &mut old).is_ok() {
                assert_ne!(old.remaining(), 0);
            }
        }
    }

    #[test]
    fn typed_terms_match_the_fixed_canonical_bytes_and_expected_words() {
        use chain_tx::hash::{keccak256, keccak256_parts};

        // This literal does not come from Terms::encode or a schema table.
        const EXPECTED: [u8; 84] = [
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x8a, 0xc7, 0x23, 0x04, 0x89, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f,
            0x42, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00,
        ];
        const T: &str = "ChampionNetworkFeeTerms(bytes32 asset,uint128 maxFee,uint64 maxWork,uint64 expiresAt,uint128 tipPerRu,uint32 maxBytes)";
        let schema = Registry::with_structs(vec![
            (FEE_TERMS, fee_fields()),
            ("ChampionActVerdict", ingress::verdict_fields().unwrap()),
            ("DirectAct", fields(lifecycle::ACT).unwrap()),
        ]);
        let body = direct(16);
        let value = &body.as_struct().unwrap()[5];
        let ty = Ty::Struct(FEE_TERMS);
        let encoded = schema.encode_vec(&ty, value).unwrap();
        assert_eq!(encoded.as_slice(), &EXPECTED);
        assert_eq!(schema.encode_type(FEE_TERMS), T);
        assert_eq!(fee_terms(value).unwrap(), Terms::parse(&EXPECTED).unwrap());
        let mut words = [[0u8; 32]; 6];
        words[0].fill(11);
        words[1][24..].copy_from_slice(&[0x8a, 0xc7, 0x23, 0x04, 0x89, 0xe8, 0x00, 0x00]);
        words[2][29..].copy_from_slice(&[0x0f, 0x42, 0x40]);
        words[3][30..].copy_from_slice(&[0x03, 0xe8]);
        words[5][30..].copy_from_slice(&[0x10, 0x00]);
        let expected = keccak256_parts(&[
            &keccak256(T.as_bytes()),
            &words[0],
            &words[1],
            &words[2],
            &words[3],
            &words[4],
            &words[5],
        ]);
        assert_eq!(schema.hash_struct(FEE_TERMS, value).unwrap(), expected);
        let raw = schema.encode_vec(&Ty::Struct("DirectAct"), &body).unwrap();
        assert!(raw.ends_with(&EXPECTED));
        assert_eq!(raw.len(), 758);
        let mut reader = Reader::new(&raw);
        let decoded = schema.decode(&Ty::Struct("DirectAct"), &mut reader).unwrap();
        assert_eq!(reader.remaining(), 0);
        assert_eq!(schema.hash_struct("DirectAct", &body).unwrap(), schema.hash_struct("DirectAct", &decoded).unwrap());
    }

    #[test]
    fn only_the_six_typed_values_can_supply_fee_terms() {
        let body = direct(1);
        let row = body.as_struct().unwrap();
        let six = row[5].as_struct().unwrap();
        let mut raw = row.to_vec();
        raw[5] = Value::Bytes(fee_terms(&row[5]).unwrap().encode());
        assert!(input(&Value::Struct(raw), &SOURCE).is_err());
        for n in 0..6 {
            assert!(fee_terms(&Value::Struct(six[..n].to_vec())).is_err());
        }
        let mut longer = six.to_vec();
        longer.push(Value::Uint(0));
        assert!(fee_terms(&Value::Struct(longer)).is_err());
        for (i, bad) in [
            (0, Value::Bytes(vec![1; 31])),
            (1, Value::Uint(0)),
            (2, Value::Uint(1u128 << 64)),
            (3, Value::Uint(1u128 << 64)),
            (4, Value::Uint(1)),
            (5, Value::Uint(1u128 << 32)),
            (5, Value::Uint(4_097)),
        ] {
            let mut altered = six.to_vec();
            altered[i] = bad;
            assert!(fee_terms(&Value::Struct(altered)).is_err(), "column {i}");
        }
    }

    #[test]
    fn no_implicit_quote_hold_vote_or_second_payment() {
        assert!(input(&direct(0), &SOURCE).is_err());
        assert!(input(&direct(17), &SOURCE).is_err());
        assert!(input(&direct(2), &[14; 32]).is_err());
        for offset in (9..170).chain([0]) {
            let Value::Struct(mut fields) = direct(1) else { unreachable!() };
            let Value::Bytes(bytes) = &mut fields[4] else { unreachable!() };
            bytes[offset] ^= 1;
            assert!(input(&Value::Struct(fields), &SOURCE).is_err(), "offset {offset}");
        }
        let Value::Struct(mut fields) = direct(1) else { unreachable!() };
        fields[1] = Value::List(vec![act_row(7), act_row(8)]);
        assert!(input(&Value::Struct(fields), &SOURCE).is_err());
    }

    // Encoding controls only. The byte placeholders below are never
    // used as an approval or sent to an endorsement verifier.
    fn appointment_body(incoming: usize, previous: Option<usize>) -> (Value, profile::Statement, B32) {
        let mut statement = profile::vectors::sample(previous.is_some());
        statement.seats = 128;
        statement.threshold = 86;
        statement.floor = 87;
        statement.draw_day = 20_800;
        let source = statement.source().unwrap();
        let mut bytes = statement.encode();
        assert_eq!(bytes.len(), 911);
        for holders in std::iter::once(incoming).chain(previous) {
            let mut bitmap = vec![0; holders.div_ceil(8)];
            bitmap[0] = 1;
            bytes.extend(bitmap);
            bytes.extend([3; 96]);
        }
        let value = Value::Struct(vec![
            Value::b32(&statement.champion),
            Value::Uint(statement.term.into()),
            Value::Uint(statement.revision.into()),
            Value::Uint(statement.draw_day.into()),
            Value::b32(&statement.key_id),
            Value::b32(&statement.round1s),
            Value::b32(&source),
            Value::Bytes(bytes),
        ]);
        (value, statement, source)
    }

    #[test]
    fn member_draft_act_keeps_signed_fields_and_cannot_execute() {
        let signed = direct(4);
        assert!(input(&signed, &SOURCE).is_ok());
        assert!(project(&signed, &SOURCE, true).is_err());
        let Value::Struct(mut fields) = signed else { unreachable!() };
        fields[3] = Value::Bytes(vec![0; 96]);
        let draft = Value::Struct(fields.clone());
        assert!(project(&draft, &SOURCE, true).is_ok());
        assert!(input(&draft, &SOURCE).is_err());
        assert!(project(&draft, &[0; 32], true).is_err());
        for (i, bad) in [
            (2, Value::Bytes(vec![0; 4])),
            (2, Value::Bytes(vec![1; 17])),
            (3, Value::Bytes(vec![0; 95])),
            (3, Value::Bytes(vec![0; 97])),
            (4, Value::Bytes(vec![0; DECISION])),
        ] {
            let mut altered = fields.clone();
            altered[i] = bad;
            assert!(project(&Value::Struct(altered), &SOURCE, true).is_err());
        }
    }

    #[test]
    fn member_draft_renewal_demands_both_missing_aggregates_and_independent_bitmaps() {
        for prior in [None, Some(9)] {
            let mut s = profile::vectors::sample(prior.is_some());
            s.seats = 32;
            s.threshold = 22;
            s.floor = 23;
            let mut wire = s.encode();
            let end = wire.len();
            wire.extend([255; 4]);
            wire.extend([0; 96]);
            if prior.is_some() {
                wire.extend([255, 1]);
                wire.extend([0; 96]);
            }
            let (statement, current, old) = profile::decode_draft(&wire, 32, prior).unwrap();
            assert_eq!(statement, s);
            assert_eq!(current.bits, [255; 4]);
            assert_eq!(old.as_ref().map(|x| x.bits.len()), prior.map(|_| 2));
            assert!(profile::decode(&wire, 32, prior).is_err());
            assert!(profile::decode_draft(&wire[..wire.len() - 1], 32, prior).is_err());
            let mut trailing = wire.clone();
            trailing.push(0);
            assert!(profile::decode_draft(&trailing, 32, prior).is_err());
            let mut empty = wire.clone();
            empty[end..end + 4].fill(0);
            assert!(profile::decode_draft(&empty, 32, prior).is_err());
            if prior.is_some() {
                let mut padded = wire.clone();
                padded[end + 101] = 2;
                assert!(profile::decode_draft(&padded, 32, prior).is_err());
                for offset in [end + 4, end + 102] {
                    let mut mixed = wire.clone();
                    mixed[offset] = 1;
                    assert!(profile::decode_draft(&mixed, 32, prior).is_err());
                    assert!(profile::decode(&mixed, 32, prior).is_err());
                }
                wire[end + 102..].fill(1);
            }
            wire[end + 4..end + 100].fill(1);
            assert!(profile::decode_draft(&wire, 32, prior).is_err());
            assert!(profile::decode(&wire, 32, prior).is_ok());
        }
    }

    #[test]
    fn appointment_lengths_match_the_two_independent_historical_draws() {
        let schema = Registry::with_structs(vec![("FlexTerm", fields(wire::RESHARE).unwrap())]);
        let ty = Ty::Struct("FlexTerm");
        for (incoming, previous) in [(1, None), (128, None), (1, Some(128)), (128, Some(1)), (128, Some(128))] {
            let (body, statement, source) = appointment_body(incoming, previous);
            let encoded = schema.encode_vec(&ty, &body).unwrap();
            let mut reader = Reader::new(&encoded);
            let decoded = schema.decode(&ty, &mut reader).unwrap();
            assert_eq!(reader.remaining(), 0);
            assert_eq!(decoded, body);
            let raw = flex_appointment_wire(&decoded, &source).unwrap();
            let (found, fresh, old) = profile::decode(&raw, incoming, previous).unwrap();
            assert_eq!(found, statement);
            assert_eq!(fresh.bits.len(), incoming.div_ceil(8));
            assert_eq!(old.map(|v| v.bits.len()), previous.map(|n| n.div_ceil(8)));
            let first = 96 + incoming.div_ceil(8);
            let prior = previous.map_or(0, |n| 96 + n.div_ceil(8));
            assert_eq!(raw.len(), 911 + first + prior);
            assert_eq!(encoded.len(), 144 + raw.len());
            assert_eq!(size(&decoded, wire::RESHARE, &source).unwrap(), (encoded.len(), statement.terms));
            assert!(ingress::appointment_wire(&decoded, &source).is_err());
            if previous.is_some() {
                assert!(profile::decode(&raw, incoming, None).is_err());
            }
        }
    }

    #[test]
    fn appointment_requires_the_historical_day_and_each_original_column() {
        for previous in [None, Some(128)] {
            let (body, _, source) = appointment_body(128, previous);
            let values = body.as_struct().unwrap();
            assert!(flex_appointment_wire(&body, &source).is_ok());
            assert!(flex_appointment_wire(&body, &ZERO32).is_err());
            for i in 0..values.len() {
                let mut altered = values.to_vec();
                match &mut altered[i] {
                    Value::Bytes(data) => data[0] ^= 1,
                    Value::Uint(value) => *value += 1,
                    _ => unreachable!(),
                }
                assert!(flex_appointment_wire(&Value::Struct(altered), &source).is_err(), "column {i}");
                let short = Value::Struct(values[..i].to_vec());
                assert!(flex_appointment_wire(&short, &source).is_err());
            }
            let mut over = values.to_vec();
            let Value::Bytes(raw) = &mut over[7] else { unreachable!() };
            raw.push(0);
            assert!(flex_appointment_wire(&Value::Struct(over), &source).is_err());
        }
    }
}
