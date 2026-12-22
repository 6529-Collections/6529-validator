//! Test the detached proposal with the normal canonical encoder. The
//! registry here contains no executable operations or live signatures.
use super::*;
use chain_tx::{
    envelope::{SCHEMA_SIGNED_TX, SCHEMA_VERSION},
    header::{encode_signatures, SigEntry, ROLE_SIGNER},
    schema::{Reader, Registry},
    TxHeader,
};

fn registry() -> Registry {
    Registry::with_structs(vec![
        ("ChampionActVerdict", verdict_fields().unwrap()),
        ("ChampionActCandidate", fields(lifecycle::ACT).unwrap()),
        ("ChampionKeyCandidate", fields(wire::RESHARE).unwrap()),
    ])
}

fn decode(reg: &Registry, ty: &Ty, raw: &[u8]) -> Result<Value, u16> {
    let mut r = Reader::new(raw);
    let body = reg.decode(ty, &mut r)?;
    if r.remaining() != 0 {
        return Err(codes::MALFORMED);
    }
    Ok(body)
}

fn session_overhead(eth_ref: bool) -> usize {
    let h = TxHeader {
        rule_version: 19,
        principal: [2; 32],
        key_type: 2,
        key_id: [3; 32],
        auth_ref: [4; 32],
        fee_mode: 3,
        eth_ref_number: u64::from(eth_ref),
        eth_ref_hash: if eth_ref { [7; 32] } else { ZERO32 },
        ..Default::default()
    };
    let mut bytes = Vec::new();
    bytes.extend(SCHEMA_SIGNED_TX.to_be_bytes());
    bytes.extend(SCHEMA_VERSION.to_be_bytes());
    bytes.extend([1u8; 32]);
    h.encode(&mut bytes);
    bytes.extend(lifecycle::ACT.to_be_bytes());
    bytes.extend(VERSION.to_be_bytes());
    let shape = SigEntry { role: ROLE_SIGNER, key_type: 2, sig: vec![0; 64], proof: Vec::new() };
    encode_signatures(&[shape], &mut bytes);
    bytes.len()
}

#[test]
fn actual_schema_round_trips_both_terms_and_rejects_truncation_and_trailing_data() {
    let reg = registry();
    assert!(reg.ops().is_empty());
    for (op, name, body) in [
        (wire::RESHARE, "ChampionKeyCandidate", key(false).0),
        (wire::RESHARE, "ChampionKeyCandidate", key(true).0),
        (lifecycle::ACT, "ChampionActCandidate", packet(1, 170)),
        (lifecycle::ACT, "ChampionActCandidate", packet(8, 246)),
    ] {
        let ty = Ty::Struct(name);
        let mut raw = reg.encode_vec(&ty, &body).unwrap();
        assert_eq!(raw.len(), body_size(&body, op).unwrap());
        assert_eq!(decode(&reg, &ty, &raw).unwrap(), body);
        for n in [0, 1, 31, 32, 35, 36, raw.len() / 2, raw.len() - 1] {
            assert!(decode(&reg, &ty, &raw[..n]).is_err(), "{name} accepted {n} bytes");
        }
        raw.push(0);
        assert!(decode(&reg, &ty, &raw).is_err());
    }
}

#[test]
fn combined_limit_uses_the_whole_envelope_and_the_original_wire_ceiling() {
    let reg = registry();
    let ty = Ty::Struct("ChampionActCandidate");
    let overhead = session_overhead(false);
    assert_eq!(overhead, 291);
    assert_eq!(session_overhead(true), overhead + 40);
    let assumed_cap = 4_096;
    let direct = reg.encode_vec(&ty, &packet(1, 170)).unwrap();
    assert_eq!(direct.len() + overhead, 957);
    for n in 1..=8 {
        for voters in 1..=64 {
            let body = packet(n, 197 + 49 * voters);
            let encoded = reg.encode_vec(&ty, &body).unwrap();
            let size = body_size(&body, lifecycle::ACT).unwrap();
            assert_eq!(size, encoded.len());
            let bytes = size + overhead;
            for extra in [0, 40] {
                let fits = check_size(size, bytes + extra, assumed_cap).is_ok();
                assert_eq!(fits, encoded.len() + overhead + extra <= assumed_cap);
            }
            match (n, voters) {
                (8, 14) => {
                    assert_eq!(bytes, 4_078);
                    assert!(check_size(size, bytes, assumed_cap).is_ok());
                    assert!(check_size(size, bytes + 40, assumed_cap).is_err());
                }
                (1, 64) => assert_eq!(bytes, 4_120),
                (8, 64) => assert_eq!(bytes, 6_528),
                _ => {}
            }
        }
    }
}

#[test]
fn canonical_decoder_caps_lists_before_constructing_the_proposal() {
    let reg = registry();
    let ty = Ty::Struct("ChampionActCandidate");
    let mut bytes = reg.encode_vec(&ty, &packet(1, 170)).unwrap();
    for n in [9u32, u32::MAX] {
        bytes[32..36].copy_from_slice(&n.to_be_bytes());
        assert!(decode(&reg, &ty, &bytes).is_err());
    }
    let mut bytes = reg.encode_vec(&ty, &packet(1, 170)).unwrap();
    let index = bytes.len() - 170 - 4;
    bytes[index..index + 4].copy_from_slice(&((MAX_ACTION + 1) as u32).to_be_bytes());
    assert!(decode(&reg, &ty, &bytes).is_err());
}

#[test]
fn historical_bitmap_may_grow_independently_of_the_live_roster() {
    let reg = registry();
    let ty = Ty::Struct("ChampionActCandidate");
    let overhead = session_overhead(false);
    for (n, len, expected) in [(1, 170, 965), (8, 197 + 14 * 49, 4_086)] {
        let Value::Struct(mut fields) = packet(n, len) else { unreachable!() };
        for size in 1..=MAX_BITMAP {
            fields[2] = Value::Bytes(vec![1; size]);
            let body = Value::Struct(fields.clone());
            let raw = reg.encode_vec(&ty, &body).unwrap();
            assert_eq!(raw.len(), body_size(&body, lifecycle::ACT).unwrap());
            assert_eq!(decode(&reg, &ty, &raw).unwrap(), body);
            assert_eq!(raw.len() + overhead, expected - (MAX_BITMAP - size));
        }
        fields[2] = Value::Bytes(vec![1; MAX_BITMAP + 1]);
        assert!(input(&Value::Struct(fields), &SOURCE).is_err());
    }
}
