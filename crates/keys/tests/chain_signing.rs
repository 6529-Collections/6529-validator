//! The chain's proposal, RANDAO and vote digests (P61 §2.3, §8.3) against
//! P61's vectors, and the signatures `keys::chain_signer::ChainSigner`
//! makes over them, byte for byte.
//!
//! The test reads `tests/vectors/chain-signing.json`. Each case's `from`
//! field names the corresponding reference example.

use keys::bls::{aggregate, PublicKey, SecretKey, Signature};
use keys::chain_signer::ChainSigner;
use keys::digests::{chain_proposal_digest, chain_randao_digest, chain_vote_digest, ChainCheckpoint, ChainVote};
use keys::hex::decode_fixed;
use keys::{keccak256, tags, B32};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static N: AtomicU64 = AtomicU64::new(0);

/// A fresh, empty signer directory under the system temp directory.
fn temp_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "keys-chain-signing-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Test key `i` (P61 appendix A).
fn key(i: u64) -> SecretKey {
    SecretKey::from_ikm(&keccak256(format!("P61 test validator key {i}").as_bytes())).unwrap()
}

/// A chain signer of test key `i` on the network `nid`, on an empty folder
/// of its own under `base`.
fn chain_signer(base: &Path, i: u64, nid: B32) -> ChainSigner {
    let dir = base.join(N.fetch_add(1, Ordering::SeqCst).to_string());
    std::fs::create_dir_all(&dir).unwrap();
    ChainSigner::open(dir, key(i), nid).unwrap()
}

fn sig(c: &Value, name: &str) -> Signature {
    Signature::from_bytes(&field::<96>(c, name)).unwrap()
}

const FILE: &str = include_str!("vectors/chain-signing.json");

fn vectors() -> Value {
    serde_json::from_str(FILE).unwrap()
}

fn field<const N: usize>(c: &Value, name: &str) -> [u8; N] {
    decode_fixed::<N>(c[name].as_str().unwrap_or_else(|| panic!("no {name}"))).unwrap()
}

fn num(c: &Value, name: &str) -> u64 {
    c[name].as_u64().unwrap_or_else(|| panic!("no {name}"))
}

/// Test key `i` (P61 appendix A), checked against the case's key fields.
fn test_key(c: &Value) -> SecretKey {
    let i = num(c, "key");
    let ikm = keccak256(format!("P61 test validator key {i}").as_bytes());
    assert_eq!(c["ikmLabel"].as_str().unwrap(), format!("P61 test validator key {i}"));
    assert_eq!(ikm, field::<32>(c, "ikm"), "{}", c["from"]);
    let sk = key(i);
    assert_eq!(sk.public_key().to_bytes(), field::<48>(c, "pubkey"), "{}", c["from"]);
    assert_eq!(sk.public_key().key_id(), field::<32>(c, "keyId"), "{}", c["from"]);
    sk
}

fn checkpoint(c: &Value) -> ChainCheckpoint {
    ChainCheckpoint { epoch: num(c, "epoch"), root: field(c, "root") }
}

/// A `ChainVote` from its JSON form.
fn chain_vote(c: &Value) -> ChainVote {
    ChainVote {
        slot: num(c, "slot"),
        head: field(c, "head"),
        source: checkpoint(&c["source"]),
        target: checkpoint(&c["target"]),
        roster_root: field(c, "rosterRoot"),
    }
}

/// The tags are P61's, with P61's hashes, and the network is chain 2's.
#[test]
fn tags_and_network() {
    let v = vectors();
    for (name, ours) in [
        ("6529.ChainProposal.v1", tags::CHAIN_PROPOSAL),
        ("6529.ChainRandao.v1", tags::CHAIN_RANDAO),
        ("6529.ChainVote.v1", tags::CHAIN_VOTE),
    ] {
        assert_eq!(name, ours);
        assert_eq!(commit::abi::tag(ours), field::<32>(&v["tags"], name), "{name}");
    }
    assert_eq!(field::<32>(&v, "networkId"), keys::provisional::network_id_2());
}

/// P61 §2.3: `proposalDigest` and `randaoDigest` of blocks 1 to 3 (section
/// 2's vectors), each from its block's slot, root and epoch.
#[test]
fn section_2_proposal_and_randao_digests() {
    let v = vectors();
    let nid: B32 = field(&v, "networkId");
    let blocks = v["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 3);
    for b in blocks {
        test_key(b);
        let (slot, epoch) = (num(b, "slot"), num(b, "epoch"));
        assert_eq!(
            chain_proposal_digest(&nid, slot, &field(b, "blockRoot")),
            field(b, "proposalDigest"),
            "{}",
            b["from"]
        );
        assert_eq!(chain_randao_digest(&nid, epoch), field(b, "randaoDigest"), "{}", b["from"]);
    }
}

/// P61 §8.3: the vote's digest (section 8's `votes`).
#[test]
fn section_8_vote_digest() {
    let v = vectors();
    let nid: B32 = field(&v, "networkId");
    let c = &v["vote"];
    let vote = chain_vote(&c["vote"]);
    assert_eq!(chain_vote_digest(&nid, &vote), field(c, "digest"), "{}", c["from"]);
}

/// P61 §2.3 through the chain signer: each block's proposer signs its
/// `proposalDigest` and its reveal, and the signatures are the header's,
/// byte for byte (BLS signing is deterministic).
#[test]
fn section_2_signatures_through_the_chain_signer() {
    let v = vectors();
    let nid: B32 = field(&v, "networkId");
    let base = temp_dir();
    for b in v["blocks"].as_array().unwrap() {
        let pk = test_key(b).public_key();
        let s = chain_signer(&base, num(b, "key"), nid);
        let proposal = s.sign_proposal(num(b, "slot"), &field(b, "blockRoot")).unwrap();
        assert_eq!(proposal, sig(b, "signature"), "{}", b["from"]);
        assert!(pk.verify(&field(b, "proposalDigest"), &proposal), "{}", b["from"]);
        let reveal = s.sign_randao(num(b, "epoch")).unwrap();
        assert_eq!(reveal, sig(b, "randaoReveal"), "{}", b["from"]);
        assert!(pk.verify(&field(b, "randaoDigest"), &reveal), "{}", b["from"]);
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// Section 2's four BLS verdicts, made through the chain signer: block 2's
/// signature and reveal by its proposer, test key 1; block 2's digest
/// signed by test key 0, which does not verify under key 1; and key 1's
/// reveal for the next epoch, which does not verify over epoch 15's digest.
#[test]
fn section_2_bls_checks_through_the_chain_signer() {
    let v = vectors();
    let nid: B32 = field(&v, "networkId");
    let checks = v["blsChecks"].as_array().unwrap();
    assert_eq!(checks.len(), 4);
    let block2 = &v["blocks"][1];
    assert_eq!(num(block2, "key"), 1);
    let (slot, epoch, root) = (num(block2, "slot"), num(block2, "epoch"), field::<32>(block2, "blockRoot"));
    let base = temp_dir();
    let made = [
        chain_signer(&base, 1, nid).sign_proposal(slot, &root).unwrap(),
        chain_signer(&base, 0, nid).sign_proposal(slot, &root).unwrap(),
        chain_signer(&base, 1, nid).sign_randao(epoch).unwrap(),
        chain_signer(&base, 1, nid).sign_randao(epoch + 1).unwrap(),
    ];
    let _ = std::fs::remove_dir_all(&base);
    for (c, s) in checks.iter().zip(made) {
        assert_eq!(num(c, "key"), 1, "{}", c["from"]);
        let pk = PublicKey::from_bytes(&field::<48>(c, "publicKey")).unwrap();
        assert_eq!(pk, key(1).public_key());
        assert_eq!(s, sig(c, "signature"), "{} {}", c["from"], c["name"]);
        assert_eq!(pk.verify(&field(c, "digest"), &s), c["valid"].as_bool().unwrap(), "{}", c["from"]);
    }
}

/// P61 §8.3 through the chain signer: the committee's piece is the sum of
/// its three members' signatures of the vote, and the block item the sum
/// of each signer's signature taken `count` times, both byte for byte.
#[test]
fn section_8_vote_signatures_through_the_chain_signer() {
    let v = vectors();
    let nid: B32 = field(&v, "networkId");
    let c = &v["vote"];
    let vote = chain_vote(&c["vote"]);
    let digest: B32 = field(c, "digest");
    let base = temp_dir();
    for part in ["piece", "item"] {
        let p = &c[part];
        let mut sigs = Vec::new();
        let mut pks = Vec::new();
        for signer in p["signers"].as_array().unwrap() {
            let (i, count) = (signer[0].as_u64().unwrap(), signer[1].as_u64().unwrap());
            let s = chain_signer(&base, i, nid);
            let one = s.sign_vote(&vote).unwrap();
            assert!(key(i).public_key().verify(&digest, &one));
            // A resend is the same signature.
            assert_eq!(s.sign_vote(&vote).unwrap(), one);
            for _ in 0..count {
                sigs.push(one);
                pks.push(key(i).public_key());
            }
        }
        let refs: Vec<&Signature> = sigs.iter().collect();
        assert_eq!(aggregate(&refs).unwrap(), sig(p, "signature"), "{}", p["from"]);
        let pk_refs: Vec<&PublicKey> = pks.iter().collect();
        assert!(keys::bls::fast_aggregate_verify(&pk_refs, &digest, &sig(p, "signature")), "{}", p["from"]);
    }
    let _ = std::fs::remove_dir_all(&base);
}
