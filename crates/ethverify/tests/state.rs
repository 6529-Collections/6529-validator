//! EIP-1186 proofs against a stateRoot (P27 §5), on a local devnet's
//! block: DEEP, a made-up account whose storage holds words at slots 1 to
//! 256 (tests/fixtures/README.md).

mod common;

use common::{block, devnet_schedule, fixture, PROOF_FIXTURE};
use ethverify::json::{account_proof_from_json, header_from_json_scheduled};
use ethverify::{verify_account_proof, AccountProof, Address, Error, Header, Outcome, B256, U256};
use serde_json::Value;

/// DEEP, the devnet genesis's made-up account.
const DEEP: &str = "0xdededededededededededededededededededee9";
/// The code hash an adapter for it would expect (P27 §5 rule 1): its code
/// is one STOP, 0x00.
const DEEP_CODE_HASH: &str = "0xbc36789e7a1e281436464229828f817d6612f7b477d66591ff96a9e064bcc98a";

fn deep() -> Address {
    DEEP.parse().unwrap()
}

fn code_hash() -> B256 {
    DEEP_CODE_HASH.parse().unwrap()
}

fn load() -> (Header, AccountProof, Value) {
    let doc = fixture(PROOF_FIXTURE);
    let header = header_from_json_scheduled(&doc["header"], &devnet_schedule()).unwrap();
    assert_eq!(doc["request"]["block"], doc["header"]["number"], "proof taken at the fixture's block");
    let proof = account_proof_from_json(&doc["proof"]).unwrap();
    (header, proof, doc)
}

#[test]
fn devnet_proof_verifies() {
    let (header, proof, doc) = load();
    assert_eq!(proof.address, deep());
    let account = verify_account_proof(header.state_root(), deep(), code_hash(), &proof).unwrap();
    assert_eq!(account.outcome, Outcome::Verified);
    assert_eq!(account.account.nonce, proof.nonce);
    assert_eq!(account.account.balance, proof.balance);
    assert_eq!(account.account.storage_root, proof.storage_hash);
    assert_eq!(account.account.code_hash, code_hash());
    assert_eq!(doc["proof"]["codeHash"], DEEP_CODE_HASH);

    assert_eq!(account.storage.len(), proof.storage_proof.len());
    assert!(account.storage.len() >= 2);
    for (slot, claimed) in account.storage.iter().zip(&proof.storage_proof) {
        assert_eq!((slot.key, slot.value), (claimed.key, claimed.value));
        let expected = if claimed.value.is_zero() { Outcome::ProvenAbsent } else { Outcome::Verified };
        assert_eq!(slot.outcome, expected);
    }
    assert!(account.storage.iter().any(|s| s.outcome == Outcome::Verified));
    assert!(account.storage.iter().any(|s| s.outcome == Outcome::ProvenAbsent));
    // Paths past a single leaf: the account trie's and the set slot's.
    assert!(proof.account_proof.len() >= 3, "account path of {} nodes", proof.account_proof.len());
    assert!(proof.storage_proof.iter().all(|s| s.proof.len() >= 2), "storage paths past the root");
}

/// The proven slots hold what eth_getStorageAt answered at the same block:
/// slot 7 the made-up word the genesis gave it, slot 0 nothing. The
/// answer is not evidence (P27 §5 rule 2); the proof is.
#[test]
fn proven_slots_match_the_storage_reference() {
    let (header, proof, doc) = load();
    let account = verify_account_proof(header.state_root(), deep(), code_hash(), &proof).unwrap();
    let (set, empty) = (B256::from(U256::from(7)), B256::ZERO);
    let reference = |k: B256| doc["storageAt"][format!("{k:#x}")].as_str().unwrap().parse::<U256>().unwrap();
    let word = account.slot(set).expect("slot 7").value;
    assert_eq!(word, reference(set));
    // SHA-256 of "f10 deep word 7", the harness's word for slot 7.
    let want: B256 = "0x00ed4599cb2df92812babc6c3a8a533d3814c3d87a402f311029849c2b3c8ea3".parse().unwrap();
    assert_eq!(B256::from(word), want);
    let none = account.slot(empty).expect("slot 0");
    assert_eq!((none.value, none.outcome, reference(empty)), (U256::ZERO, Outcome::ProvenAbsent, U256::ZERO));
}

/// Verifies `proof` as a proof of the account it names, with the adapter's code hash.
fn expect_invalid(state_root: B256, proof: &AccountProof, slot: Option<B256>, what: &str) {
    match verify_account_proof(state_root, proof.address, code_hash(), proof) {
        Err(Error::ProofInvalid { slot: s, .. }) if s == slot => {}
        other => panic!("{what}: expected an invalid proof of {slot:?}, got {other:?}"),
    }
}

#[test]
fn forged_storage_value_fails() {
    let (header, proof, _) = load();
    let root = header.state_root();
    for (i, slot) in proof.storage_proof.iter().enumerate() {
        let mut forged = proof.clone();
        forged.storage_proof[i].value = slot.value + U256::from(1);
        expect_invalid(root, &forged, Some(slot.key), "value plus one");
        if !slot.value.is_zero() {
            // Claiming a set slot is empty does not pass as PROVEN_ABSENT.
            let mut zeroed = proof.clone();
            zeroed.storage_proof[i].value = U256::ZERO;
            expect_invalid(root, &zeroed, Some(slot.key), "value zeroed");
        }
    }
    // A slot's proof does not prove another slot.
    let mut moved = proof.clone();
    moved.storage_proof[0].key = moved.storage_proof[1].key;
    expect_invalid(root, &moved, Some(moved.storage_proof[0].key), "key moved");
    // A truncated storage proof proves nothing.
    let mut truncated = proof.clone();
    let i = truncated.storage_proof.iter().position(|s| !s.value.is_zero()).unwrap();
    truncated.storage_proof[i].proof.pop();
    expect_invalid(root, &truncated, Some(truncated.storage_proof[i].key), "storage proof truncated");
}

#[test]
fn forged_account_fails() {
    let (header, proof, _) = load();
    let root = header.state_root();
    let mut balance = proof.clone();
    balance.balance += U256::from(1);
    expect_invalid(root, &balance, None, "balance");
    let mut nonce = proof.clone();
    nonce.nonce += 1;
    expect_invalid(root, &nonce, None, "nonce");
    let mut code = proof.clone();
    code.code_hash.0[0] ^= 1;
    expect_invalid(root, &code, None, "code hash");
    let mut storage = proof.clone();
    storage.storage_hash.0[0] ^= 1;
    expect_invalid(root, &storage, None, "storage root");
    let mut truncated = proof.clone();
    truncated.account_proof.pop();
    expect_invalid(root, &truncated, None, "account proof truncated");
    let mut other = proof.clone();
    other.address.0[19] ^= 1;
    expect_invalid(root, &other, None, "another address");
    // A source cannot pass the contract off as an account that does not exist.
    let mut empty = proof.clone();
    empty.balance = U256::ZERO;
    empty.nonce = 0;
    empty.code_hash = ethverify::alloy_primitives::utils::KECCAK256_EMPTY;
    empty.storage_hash = ethverify::alloy_consensus::constants::EMPTY_ROOT_HASH;
    expect_invalid(root, &empty, None, "claimed absent");
}

#[test]
fn proof_is_bound_to_its_block() {
    let (_, proof, _) = load();
    let other_root = block(common::B_N).header.state_root();
    expect_invalid(other_root, &proof, None, "another block's stateRoot");
}

/// P27 §5 rule 3 is part of the verification, not a step the caller may
/// forget: a valid proof of an account whose code is not the adapter's is
/// refused.
#[test]
fn code_hash_is_checked() {
    let (header, proof, _) = load();
    let wrong = B256::repeat_byte(0xcc);
    let err = verify_account_proof(header.state_root(), deep(), wrong, &proof).unwrap_err();
    assert_eq!(err, Error::CodeHashMismatch { address: deep(), expected: wrong, proven: code_hash() });
}

/// The account is the caller's, not the source's: a valid proof of another
/// account is refused, and so is a valid proof that an account is absent
/// when the adapter expects code there.
#[test]
fn the_proof_must_be_of_the_expected_account() {
    let (header, proof, _) = load();
    let root = header.state_root();
    let mut asked = deep();
    asked.0[19] ^= 1;
    let err = verify_account_proof(root, asked, code_hash(), &proof).unwrap_err();
    assert!(matches!(err, Error::ProofInvalid { address, slot: None, .. } if address == asked), "{err}");
}

/// A proof that an account is absent proves an account without code: it
/// is refused where the adapter expects code (P27 §5 rule 3), on a
/// one-account state trie built here.
#[test]
fn an_absent_account_has_no_code() {
    use alloy_trie::{proof::ProofRetainer, HashBuilder, Nibbles, TrieAccount, EMPTY_ROOT_HASH, KECCAK_EMPTY};
    use ethverify::alloy_primitives::keccak256;
    let present = Address::repeat_byte(0x11);
    let absent = Address::repeat_byte(0x22);
    let account =
        TrieAccount { nonce: 1, balance: U256::from(5), storage_root: EMPTY_ROOT_HASH, code_hash: code_hash() };
    let targets = [present, absent].map(|a| Nibbles::unpack(keccak256(a)));
    let mut hb = HashBuilder::default().with_proof_retainer(ProofRetainer::from_iter(targets));
    hb.add_leaf(targets[0], &ethverify::alloy_rlp::encode(account));
    let root = hb.root();
    let nodes: Vec<ethverify::Bytes> = hb.take_proof_nodes().into_nodes_sorted().into_iter().map(|(_, n)| n).collect();
    let proof = |address: Address, account: TrieAccount| AccountProof {
        address,
        balance: account.balance,
        nonce: account.nonce,
        code_hash: account.code_hash,
        storage_hash: account.storage_root,
        account_proof: nodes.clone(),
        storage_proof: vec![],
    };
    let empty = TrieAccount { nonce: 0, balance: U256::ZERO, storage_root: EMPTY_ROOT_HASH, code_hash: KECCAK_EMPTY };

    let verified = verify_account_proof(root, present, code_hash(), &proof(present, account)).unwrap();
    assert_eq!(verified.outcome, Outcome::Verified);
    let gone = verify_account_proof(root, absent, KECCAK_EMPTY, &proof(absent, empty)).unwrap();
    assert_eq!(gone.outcome, Outcome::ProvenAbsent);
    let err = verify_account_proof(root, absent, code_hash(), &proof(absent, empty)).unwrap_err();
    assert_eq!(err, Error::CodeHashMismatch { address: absent, expected: code_hash(), proven: KECCAK_EMPTY });
    // The present account's proof, offered for the absent one, is refused.
    let err = verify_account_proof(root, absent, code_hash(), &proof(present, account)).unwrap_err();
    assert!(matches!(err, Error::ProofInvalid { address, .. } if address == absent), "{err}");
}
