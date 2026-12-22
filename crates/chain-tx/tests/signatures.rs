//! Signature rules: RFC 8032's Ed25519 tests, ZIP-215's 196 small-order
//! cases, batch against single verification, and keyType 1's encodings.

use chain_tx::hash::{keccak256, unhex};
use chain_tx::sig::{self, Ed25519Batch, SigError};
use chain_tx::testing::{SessionKey, Wallet};
use curve25519_dalek::edwards::CompressedEdwardsY;
use proptest::prelude::*;

fn h32(s: &str) -> [u8; 32] {
    unhex(s).unwrap().try_into().unwrap()
}

fn h64(s: &str) -> [u8; 64] {
    unhex(s).unwrap().try_into().unwrap()
}

/// RFC 8032 §7.1: TEST 1, 2, 3 and SHA(abc). (secret, public, message,
/// signature)
const RFC8032: &[(&str, &str, &str, &str)] = &[
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
    (
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
    ),
];

#[test]
fn rfc8032_known_answers() {
    let mut batch = Ed25519Batch::new();
    for (secret, public, msg, signature) in RFC8032 {
        let key = SessionKey::from_secret(h32(secret));
        let msg = unhex(msg).unwrap();
        assert_eq!(key.public_key(), h32(public));
        assert_eq!(key.sign(&msg), h64(signature));
        assert_eq!(sig::verify_ed25519(&h32(public), &msg, &h64(signature)), Ok(()));
        let mut wrong = msg.clone();
        wrong.push(0);
        assert_eq!(sig::verify_ed25519(&h32(public), &wrong, &h64(signature)), Err(SigError::Invalid));
        batch.push(h32(public), &msg, h64(signature));
    }
    assert!(batch.verify());
}

/// The eight points of order dividing 8, canonically encoded, then the six
/// non-canonical encodings that decode to them: ZIP-215's 14 encodings.
const SMALL_ORDER: [&str; 14] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];

#[test]
fn small_order_encodings_are_what_they_claim() {
    // Each decodes to a point of order dividing 8; the first eight re-encode
    // to themselves, the last six don't; all 14 differ.
    let mut seen = std::collections::BTreeSet::new();
    for (i, e) in SMALL_ORDER.iter().enumerate() {
        let b = h32(e);
        assert!(seen.insert(b));
        let p = CompressedEdwardsY(b).decompress().unwrap_or_else(|| panic!("{e} does not decode"));
        assert!(p.is_small_order(), "{e}");
        assert_eq!(p.compress().0 == b, i < 8, "{e}");
    }
}

#[test]
fn zip215_196_cases_all_verify_single_and_batched() {
    // ZIP-215: with S = 0, A and R of small order, the cofactored equation
    // holds for every encoding, canonical or not, of A and R.
    let msg = b"Zcash";
    let mut batch = Ed25519Batch::new();
    let mut n = 0;
    for a in SMALL_ORDER {
        for r in SMALL_ORDER {
            let mut s = [0u8; 64];
            s[..32].copy_from_slice(&h32(r));
            assert_eq!(sig::verify_ed25519(&h32(a), msg, &s), Ok(()), "A {a} R {r}");
            let mut one = Ed25519Batch::new();
            one.push(h32(a), msg, s);
            assert!(one.verify(), "batch of one: A {a} R {r}");
            batch.push(h32(a), msg, s);
            n += 1;
        }
    }
    assert_eq!(n, 196);
    assert!(batch.verify());
}

#[test]
fn s_at_or_above_the_order_is_refused_both_ways() {
    let key = SessionKey::from_seed(b"s bound");
    let msg = b"message";
    let good = key.sign(msg);
    // S + L is the same scalar mod L: a second encoding, refused.
    let l: [u8; 32] = h32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut high = good;
    let mut carry = 0u16;
    for i in 0..32 {
        let v = high[32 + i] as u16 + l[i] as u16 + carry;
        high[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(sig::verify_ed25519(&key.public_key(), msg, &good), Ok(()));
    assert_eq!(sig::verify_ed25519(&key.public_key(), msg, &high), Err(SigError::NonCanonicalS));
    let mut b = Ed25519Batch::new();
    b.push(key.public_key(), msg, high);
    assert!(!b.verify());
}

#[test]
fn a_key_that_does_not_decode() {
    // y = 2 is not on the curve.
    let mut pk = [0u8; 32];
    pk[0] = 2;
    assert!(CompressedEdwardsY(pk).decompress().is_none());
    let s = [0u8; 64];
    assert_eq!(sig::verify_ed25519(&pk, b"m", &s), Err(SigError::Invalid));
    let mut b = Ed25519Batch::new();
    b.push(pk, b"m", s);
    assert!(!b.verify());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// A batch passes exactly when every item passes alone, whatever mix of
    /// good signatures, corrupted ones, wrong keys and small-order cases.
    #[test]
    fn batch_agrees_with_single(items in proptest::collection::vec((0u8..6, any::<u8>(), 0usize..14, 0usize..14), 0..12)) {
        let mut batch = Ed25519Batch::new();
        let mut all = true;
        for (i, (mode, byte, a, r)) in items.iter().enumerate() {
            let key = SessionKey::from_seed(&[i as u8, *byte]);
            let msg = keccak256(&[*byte, i as u8]);
            let (pk, s) = match mode {
                0 | 1 => (key.public_key(), key.sign(&msg)),
                2 => {
                    let mut s = key.sign(&msg);
                    s[(*byte as usize) % 64] ^= 1;
                    (key.public_key(), s)
                }
                3 => (SessionKey::from_seed(b"other").public_key(), key.sign(&msg)),
                4 => {
                    let mut s = [0u8; 64];
                    s[..32].copy_from_slice(&h32(SMALL_ORDER[*r]));
                    (h32(SMALL_ORDER[*a]), s)
                }
                _ => {
                    let mut s = [0u8; 64];
                    s[..32].copy_from_slice(&h32(SMALL_ORDER[*r]));
                    s[32] = 1;
                    (h32(SMALL_ORDER[*a]), s)
                }
            };
            let single = sig::verify_ed25519(&pk, &msg, &s).is_ok();
            all &= single;
            batch.push(pk, &msg, s);
        }
        prop_assert_eq!(batch.verify(), all);
    }
}

// ----------------------------------------------------------- secp256k1

const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// `n - s`, the other `s` of the same signature.
fn flip_s(sig: &[u8; 65]) -> [u8; 65] {
    let mut out = *sig;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let v = N[i] as i16 - sig[32 + i] as i16 - borrow;
        out[32 + i] = v.rem_euclid(256) as u8;
        borrow = (v < 0) as i16;
    }
    out[64] = if sig[64] == 27 { 28 } else { 27 };
    out
}

#[test]
fn secp256k1_rules() {
    let w = Wallet::from_seed(b"wallet");
    let d = keccak256(b"message");
    let s = w.sign(&d);
    assert_eq!(sig::recover_secp256k1(&d, &s), Ok(w.address()));
    // The high-s twin recovers the same key in Ethereum, and is refused here.
    assert_eq!(sig::recover_secp256k1(&d, &flip_s(&s)), Err(SigError::HighS));
    for v in [0u8, 1, 26, 29, 35, 36] {
        let mut x = s;
        x[64] = v;
        assert_eq!(sig::recover_secp256k1(&d, &x), Err(SigError::BadV), "v {v}");
    }
    // r = 0, s = 0, r = n: canonical encodings of invalid signatures, so
    // 0x0201 at CHAIN-SPEC §1.5's step 8 (P40's step 9), not 0x0202.
    let mut r0 = s;
    r0[..32].fill(0);
    assert_eq!(sig::recover_secp256k1(&d, &r0), Err(SigError::Invalid));
    let mut s0 = s;
    s0[32..64].fill(0);
    assert_eq!(sig::recover_secp256k1(&d, &s0), Err(SigError::Invalid));
    let mut rn = s;
    rn[..32].copy_from_slice(&N);
    assert_eq!(sig::recover_secp256k1(&d, &rn), Err(SigError::Invalid));
    // The other parity recovers someone else, or nobody.
    let mut other = s;
    other[64] ^= 27 ^ 28;
    assert_ne!(sig::recover_secp256k1(&d, &other), Ok(w.address()));
    // A different digest recovers someone else.
    assert_ne!(sig::recover_secp256k1(&keccak256(b"other"), &s), Ok(w.address()));
}

#[test]
fn secp256k1_known_answers_from_outside() {
    // Private keys 1 and 2: their addresses, as every Ethereum tool gives
    // them.
    for (secret, address) in
        [(1u8, "7e5f4552091a69125d5dfcb7b8c2659029395bdf"), (2, "2b5ad5c4795c026514f8317c7a215e218dccd6cf")]
    {
        let mut k = [0u8; 32];
        k[31] = secret;
        let sk = k256::ecdsa::SigningKey::from_slice(&k).unwrap();
        let point = sk.verifying_key().to_encoded_point(false);
        assert_eq!(&keccak256(&point.as_bytes()[1..])[12..], unhex(address).unwrap().as_slice());
    }
    // go-ethereum's ecrecover precompile test ("ValidKey"): hash, v, r, s
    // and the address it recovers.
    let digest = h32("456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3");
    let mut s = [0u8; 65];
    s[..32].copy_from_slice(&h32("9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608"));
    s[32..64].copy_from_slice(&h32("4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada"));
    s[64] = 28;
    let want: [u8; 20] = unhex("7156526fbd7a3c72969b54f64e42c10fbb768c8a").unwrap().try_into().unwrap();
    assert_eq!(sig::recover_secp256k1(&digest, &s), Ok(want));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// This crate's ZIP-215 check against ed25519-zebra's, an independent
    /// implementation of the same rule, on good, corrupted and small-order
    /// signatures.
    #[test]
    fn single_check_agrees_with_ed25519_zebra(mode in 0u8..5, byte in any::<u8>(), at in 0usize..64, a in 0usize..14, r in 0usize..14) {
        let key = SessionKey::from_seed(&[byte]);
        let msg = keccak256(&[byte, 1]);
        let (pk, s) = match mode {
            0 => (key.public_key(), key.sign(&msg)),
            1 => {
                let mut s = key.sign(&msg);
                s[at] ^= 1 << (byte % 8);
                (key.public_key(), s)
            }
            2 => {
                let mut pk = key.public_key();
                pk[at % 32] ^= 1 << (byte % 8);
                (pk, key.sign(&msg))
            }
            3 => {
                let mut s = [0u8; 64];
                s[..32].copy_from_slice(&h32(SMALL_ORDER[r]));
                s[32] = byte % 2;
                (h32(SMALL_ORDER[a]), s)
            }
            _ => {
                let mut s = [byte; 64];
                s[63] &= 0x0f;
                (h32(SMALL_ORDER[a]), s)
            }
        };
        let mine = sig::verify_ed25519(&pk, &msg, &s).is_ok();
        let zebra = ed25519_zebra::VerificationKey::try_from(pk)
            .and_then(|vk| vk.verify(&ed25519_zebra::Signature::from(s), &msg))
            .is_ok();
        prop_assert_eq!(mine, zebra);
    }
}

#[test]
fn torsion_in_r_is_accepted_single_and_batched() {
    // A signature whose R carries an added point of order 8: R = [r]B + T,
    // S = r + k a with k over R's encoding. [S]B - [k]A - R = -T, which the
    // cofactor removes, so ZIP-215 accepts it (a cofactorless check would
    // not). Single, batch and ed25519-zebra must all accept it.
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT as B, EIGHT_TORSION};
    use curve25519_dalek::scalar::Scalar;
    use sha2::{Digest, Sha512};
    let a = Scalar::from_bytes_mod_order(keccak256(b"torsion secret"));
    let r = Scalar::from_bytes_mod_order(keccak256(b"torsion nonce"));
    let big_a = (a * B).compress().0;
    let msg = b"torsion";
    let mut batch = Ed25519Batch::new();
    for t in EIGHT_TORSION.iter() {
        let big_r = (r * B + t).compress().0;
        let mut h = Sha512::new();
        h.update(big_r);
        h.update(big_a);
        h.update(msg);
        let wide: [u8; 64] = h.finalize().as_slice().try_into().unwrap();
        let k = Scalar::from_bytes_mod_order_wide(&wide);
        let s = r + k * a;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&big_r);
        sig[32..].copy_from_slice(s.as_bytes());
        assert_eq!(sig::verify_ed25519(&big_a, msg, &sig), Ok(()));
        let zebra = ed25519_zebra::VerificationKey::try_from(big_a)
            .and_then(|vk| vk.verify(&ed25519_zebra::Signature::from(sig), msg));
        assert!(zebra.is_ok());
        batch.push(big_a, msg, sig);
    }
    assert!(batch.verify());
    // The same with one wrong S fails both ways.
    let mut bad = Ed25519Batch::new();
    let big_r = (r * B + EIGHT_TORSION[1]).compress().0;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&big_r);
    sig[32..].copy_from_slice(r.as_bytes());
    assert!(sig::verify_ed25519(&big_a, msg, &sig).is_err());
    bad.push(big_a, msg, sig);
    assert!(!bad.verify());
}

#[test]
fn enrollable_keys() {
    // Small-order points and non-canonical encodings can't be enrolled;
    // ordinary keys can.
    for e in SMALL_ORDER {
        assert!(!sig::is_enrollable_ed25519_key(&h32(e)), "{e}");
    }
    for (_, public, _, _) in RFC8032 {
        assert!(sig::is_enrollable_ed25519_key(&h32(public)));
    }
    assert!(sig::is_enrollable_ed25519_key(&SessionKey::from_seed(b"k").public_key()));
}
