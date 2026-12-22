//! Fuzz-style decoding: random and mutated bytes never panic, and anything
//! a decoder accepts re-encodes to exactly the same bytes (one encoding per
//! value, P28 §2.6). Deterministic, so a failure reproduces.

mod common;

use common::{samples, Rng};
use protocol::ce::TopLevel;
use protocol::messages::*;

/// Decode with every decoder; whatever is accepted must re-encode to the
/// input. Returns how many decoders accepted.
fn probe(bytes: &[u8]) -> usize {
    let mut ok = 0;
    if let Ok(m) = Message::decode(bytes) {
        assert_eq!(m.encode().unwrap(), bytes, "accepted input does not re-encode to itself");
        ok += 1;
    }
    macro_rules! each {
        ($($t:ty),*) => {$(
            if let Ok(v) = <$t>::decode(bytes) {
                assert_eq!(v.encode().unwrap(), bytes);
                ok += 1;
            }
        )*};
    }
    each!(Vote, Grant, DelegateGrant, Certificate, CycleReport, CompareReport, Evidence, Roster, TProof);
    ok
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x6529_5301);
    let ids: [u16; 10] = [0x5301, 0x5302, 0x5303, 0x5304, 0x5305, 0x5306, 0x5307, 0x5308, 0x5309, 0x0000];
    for i in 0..20_000u64 {
        let len = match i % 4 {
            0 => rng.below(8) as usize,
            1 => rng.below(300) as usize,
            2 => 200 + rng.below(400) as usize,
            _ => rng.below(3_000) as usize,
        };
        let mut b = rng.bytes(len);
        // Most inputs get a real header, so the bodies are exercised.
        if len >= 4 && i % 8 != 0 {
            let id = ids[rng.below(ids.len() as u64) as usize];
            b[..2].copy_from_slice(&id.to_be_bytes());
            b[2..4].copy_from_slice(&[0, (i % 16 != 1) as u8]);
        }
        probe(&b);
    }
}

#[test]
fn mutated_valid_encodings_never_panic() {
    let corpus: Vec<Vec<u8>> = samples().iter().map(|m| m.encode().unwrap()).collect();
    for c in &corpus {
        assert_eq!(probe(c), 2, "each sample decodes with Message and its own type");
    }
    let mut rng = Rng(0xdec0de);
    let mut accepted = 0usize;
    for i in 0..12_000u64 {
        let mut b = corpus[(i as usize) % corpus.len()].clone();
        match rng.below(7) {
            0 => {
                // Flip one to four bits.
                for _ in 0..1 + rng.below(4) {
                    let p = rng.below(b.len() as u64) as usize;
                    b[p] ^= 1 << rng.below(8);
                }
            }
            1 => {
                // Overwrite a byte.
                let p = rng.below(b.len() as u64) as usize;
                b[p] = rng.next() as u8;
            }
            2 => {
                // Truncate.
                let n = rng.below(b.len() as u64) as usize;
                b.truncate(n);
            }
            3 => {
                // Extend with random bytes.
                let n = 1 + rng.below(64) as usize;
                let extra = rng.bytes(n);
                b.extend_from_slice(&extra);
            }
            4 => {
                // Insert a byte in the middle.
                let p = rng.below(b.len() as u64) as usize;
                b.insert(p, rng.next() as u8);
            }
            5 => {
                // Remove a byte.
                let p = rng.below(b.len() as u64) as usize;
                b.remove(p);
            }
            _ => {
                // Corrupt a length or count field: a big-endian u32 of
                // random size at a random offset.
                if b.len() > 8 {
                    let p = 4 + rng.below(b.len() as u64 - 8) as usize;
                    let v = match rng.below(3) {
                        0 => u32::MAX,
                        1 => rng.below(64) as u32,
                        _ => rng.next() as u32,
                    };
                    b[p..p + 4].copy_from_slice(&v.to_be_bytes());
                }
            }
        }
        if probe(&b) > 0 {
            accepted += 1;
        }
    }
    // Some mutations land in free fields (hashes, weights) and stay valid;
    // the round-trip assertion in `probe` covers those.
    assert!(accepted > 0);
}
