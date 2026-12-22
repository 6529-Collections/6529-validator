//! P61 "6529 Approvals v2 on Ethereum: rule version 18" (proposed): the
//! spec's vectors, `vectors-approvals.json` (written by the reference's
//! vectors_approvals.py over approvals.py), copied byte for byte from the
//! pin, to vectors/spec/ and held to its sha256 here
//! and in the fixture manifest, against chain-tx:
//! - the parties from their labels; the contract, prices and sizes
//!   sections and the code facts' classes against the code's constants;
//! - PROPOSAL_APPROVE's floor from rule version 18, each entry with its
//!   approver's mark: its figures, and each entryFloors row's faults
//!   against the rule set's own;
//! - keyType3Transfer and sharedTransaction from their bytes: the header
//!   hash, the type hashes, the payload hash, the txId, the signer list,
//!   its encoding and signersHash, the approval id and changeId, and the
//!   transfer's slot, word, topics, data and calldata; the signed sizes
//!   (277, 342 with a key's entry 0, 562); each keyType-1 signature
//!   recovering to its signer, a role-8 key's over its wallet's message;
//!   and sigWork 10,700 beside a key's 90,000;
//! - approvalProve at principal zero and with a principal: its CE body,
//!   txId, signer, least maxWork (198,400, the wallet's Receivable read
//!   and its mark among it) and fee at the floors;
//! - each step5 and approvalProveStep6 case, built as the reference builds
//!   it and run through `envelope::admit`: the same code and detail word.
//!   Where the reference's model checks a case's form alone and passes it,
//!   the case's body here is one step 6 passes too, so the case runs to
//!   the end of admission.
//!
//! Each group's count is the file's, and a case the test doesn't know
//! fails, so the file and the test change together. chain-exec's
//! approvals_spec_vectors runs the file's other groups through admission
//! and execution.
//!
//! Where this code and the reference's model, which checks forms alone,
//! differ:
//! - BATCH_TRANSFER (0x0909) is no operation of this code, so `admit`
//!   refuses it at step 1: its case runs through `check_header` and
//!   `check_signature_list`, step 5's rules, which refuse it at header row
//!   3 before anything reads the operation;
//! - the model's wallet-only list holds its own operations alone, without
//!   BALANCE_TRANSFER, which 1.3 makes wallet-only: a session key's
//!   transfer fails 0x020D at header field 3, before the list. "A session
//!   key's transaction carries no keyType-3 co-signer" runs on NONCE_SKIP,
//!   which a session key signs, so the list's rule is what refuses it;
//! - with principal zero, POLICY_SET and RECOVERY_START are opVersion 2's
//!   (1.29), whose body is a wallet's policy;
//! - "where no co-signer is admitted" is a rule set without wallet policies
//!   (no POLICY_SET at opVersion 2), where principal zero takes none.

use std::collections::BTreeSet;

use chain_tx::approvals::{self as ap, ApprovalProve, Facts, ListEntry, APPROVALS_CONTRACT, KEY_TYPE_CONTRACT};
use chain_tx::codes::Reject;
use chain_tx::cosign;
use chain_tx::envelope::{admit, check_header, check_signature_list, SignedTx};
use chain_tx::eth_ops::{ExternalCheckpointSubmit, ExternalInputSubmit};
use chain_tx::eth_proof::{list_header, trie};
use chain_tx::hash::{address_word, keccak256, keccak256_parts, uint_word, unhex, unhex32, word_address, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::identity_extras::IdentityExit;
use chain_tx::ids::{asset_fake6529, network_id_p28_devnet, NETWORK_ID_CHAIN_1};
use chain_tx::ops::{
    code, use_case, BalanceTransfer, DelegationRevoke, NonceSkip, Op, PendingClaim, PolicyCancel, CANCEL_WEAKENING,
    SCOPE_ADDRESS,
};
use chain_tx::proposals;
use chain_tx::rules::{Rules, RULE_V5_FEE_RESOURCES};
use chain_tx::schema::{registry, Ty, Value};
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::recover_secp256k1;
use chain_tx::testing::Wallet;
use chain_tx::versions;
use chain_tx::wallet_rules::{RecoveryStart2, WalletPolicy, OP_VERSION_2};
use chain_tx::work;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const FILE: &[u8] = include_bytes!("../vectors/spec/vectors-approvals.json");
const FILE_SHA256: &str = "85c2e1a3904c5a369b3ee4d03a5ee59dc9c2b107ba8fbacc2b4d0adfd36c3ddb";
/// The approvals contract's own vectors, which the file names by their
/// sha256 (approvals_v2_vectors.rs replays them).
const FIXTURE: &[u8] = include_bytes!("../vectors/spec/fixtures/approvals-v2-vectors.json");

/// BATCH_TRANSFER, which the registry assigns and this code doesn't
/// define.
const BATCH_TRANSFER: u16 = 0x0909;
const CHECKPOINT: u16 = code::EXTERNAL_CHECKPOINT_SUBMIT;
const INPUT: u16 = code::EXTERNAL_INPUT_SUBMIT;

/// A read present (5.4): APPROVAL_PROVE's seven, the wallet's Receivable
/// among them.
const READ_PRESENT: u64 = 3_700;

fn file() -> Json {
    serde_json::from_slice(FILE).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn b(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn a20(j: &Json) -> [u8; 20] {
    b(j).try_into().unwrap_or_else(|_| panic!("not 20 bytes: {j}"))
}

fn n(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"))
}

/// A number of the file in a narrower or a wider type.
fn small<T: TryFrom<u64>>(j: &Json) -> T
where
    T::Error: std::fmt::Debug,
{
    T::try_from(n(j)).unwrap()
}

fn list(j: &Json) -> &Vec<Json> {
    j.as_array().unwrap_or_else(|| panic!("not a list: {j}"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|x| format!("{x:02x}")).collect()
}

/// A result as the file writes it: its code and detail word in hex, both
/// zero for a case that passes.
fn outcome(r: &Result<(), Reject>) -> (String, String) {
    match r {
        Ok(()) => ("0x0000".to_string(), "0x00000000".to_string()),
        Err(e) => (format!("0x{:04x}", e.code), format!("0x{:08x}", e.detail)),
    }
}

fn want(c: &Json) -> (String, String) {
    (s(&c["code"]).to_lowercase(), s(&c["detail"]).to_lowercase())
}

fn header(j: &Json) -> TxHeader {
    TxHeader {
        rule_version: small(&j["ruleVersion"]),
        principal: b32(&j["principal"]),
        key_type: small(&j["keyType"]),
        key_id: b32(&j["keyId"]),
        auth_ref: b32(&j["authRef"]),
        nonce_lane: small(&j["nonceLane"]),
        nonce: n(&j["nonce"]),
        not_before: n(&j["notBefore"]),
        expires_at: n(&j["expiresAt"]),
        eth_ref_number: n(&j["ethRefNumber"]),
        eth_ref_hash: b32(&j["ethRefHash"]),
        fee_mode: small(&j["feeMode"]),
        sponsor_ref: b32(&j["sponsorRef"]),
        max_fee: small(&j["maxFee"]),
        max_work: n(&j["maxWork"]),
        tip_per_ru: small(&j["tipPerRU"]),
    }
}

fn sig_entry(e: &Json) -> SigEntry {
    SigEntry { role: small(&e["role"]), key_type: small(&e["keyType"]), sig: b(&e["sig"]), proof: b(&e["proof"]) }
}

fn sigs(j: &Json) -> Vec<SigEntry> {
    list(j).iter().map(sig_entry).collect()
}

/// A signer list's entry as the file writes it: its role, key type and
/// address, and a role-8 entry's wallet.
fn list_entry(e: &Json) -> ListEntry {
    let (role, key_type, address) = (small(&e["role"]), small(&e["keyType"]), a20(&e["address"]));
    ListEntry { role, key_type, address, wallet: e.get("wallet").map(a20), key: None }
}

fn entries(j: &Json) -> Vec<ListEntry> {
    list(j).iter().map(list_entry).collect()
}

/// signersHash's preimage: each entry's role, key type and address word,
/// and after them a role-8 entry's wallet word.
fn encoded(list: &[ListEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in list {
        out.push(e.role);
        out.push(e.key_type);
        out.extend_from_slice(&address_word(&e.address));
        if let Some(w) = &e.wallet {
            out.extend_from_slice(&address_word(w));
        }
    }
    out
}

fn transfer(j: &Json) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: b32(&j["assetId"]),
        amount: small(&j["amount"]),
        recipient_kind: small(&j["recipientKind"]),
        recipient: b32(&j["recipient"]),
        memo: b32(&j["memo"]),
    })
}

fn prove_body(j: &Json) -> ApprovalProve {
    ApprovalProve {
        wallet: a20(&j["wallet"]),
        kind: small(&j["kind"]),
        id: b32(&j["id"]),
        number: n(&j["number"]),
        code_at: n(&j["codeAt"]),
    }
}

/// The address a 65-byte keyType-1 signature recovers to over `digest`.
fn recovered(digest: &B32, sig: &[u8]) -> [u8; 20] {
    let sig: [u8; 65] = sig.try_into().unwrap();
    recover_secp256k1(digest, &sig).unwrap()
}

fn key_wallet() -> Wallet {
    Wallet::from_seed(b"P61 approvals v2 key wallet K")
}

/// M's two keys, ordered by address: M1, then M2.
fn m_keys() -> (Wallet, Wallet) {
    let one = Wallet::from_seed(b"P61 approvals v2 M's key 1");
    let two = Wallet::from_seed(b"P61 approvals v2 M's key 2");
    if one.address() < two.address() {
        (one, two)
    } else {
        (two, one)
    }
}

/// The rule set every case runs under unless it says otherwise: the
/// champions' preview with co-signing opened at rule version 17 and the
/// section at rule version 18 (`approvals::opened`, as row 18's entry
/// leaves the gate shut), the gate the contract's address, on the first chain's
/// network, the file's.
fn rules() -> Rules {
    let r = Rules::champions_preview(NETWORK_ID_CHAIN_1);
    let r = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..r }, cosign::FROM_RULE_VERSION);
    let r = ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT);
    assert!(r.wallet_cosign_open() && r.wallet_policies() && ap::contract_wallets(&r) && ap::prove_open(&r));
    r
}

/// The gate closed: approvalsContract zero.
fn closed() -> Rules {
    Rules { approvals_contract: [0; 20], ..rules() }
}

/// The same definition at the rule version before the section's.
fn before() -> Rules {
    Rules { version: ap::RULE_VERSION - 1, ..rules() }
}

/// No wallet policies (no POLICY_SET at opVersion 2): principal zero takes
/// no co-signer.
fn no_wallet_policies() -> Rules {
    let mut r = rules();
    r.ops.retain(|o| *o != (code::POLICY_SET, OP_VERSION_2));
    assert!(!r.wallet_policies());
    r
}

/// Rule version 13, the first that runs 0x0D01 and 0x0D02, as the first
/// chain's rows build it.
fn at_13() -> Rules {
    let mut r = Rules::v1(NETWORK_ID_CHAIN_1);
    for v in 1..=13 {
        r.version = v;
        if let Some(d) = versions::definition(v) {
            r.define(d);
        }
        if let Some(p) = versions::entry_params(v) {
            assert!(r.apply_params(&p).is_ok(), "rule version {v}'s entry");
        }
    }
    assert!(r.runs(INPUT, 1) && r.key_types.contains(&5) && r.key_types.contains(&6) && r.wallet_policies());
    r
}

#[test]
fn the_file_is_the_pinned_copy() {
    assert_eq!(sha256_hex(FILE), FILE_SHA256);
    let f = file();
    assert_eq!(s(&f["fixture"]["sha256"]), sha256_hex(FIXTURE), "the contract's own vectors");
}

#[test]
fn the_parties_from_their_labels() {
    let f = file();
    let pt = &f["parties"];
    assert_eq!(b32(&f["networkId"]), NETWORK_ID_CHAIN_1);
    assert_eq!(b32(&f["devnetNetworkId"]), network_id_p28_devnet());
    assert_eq!(key_wallet().address(), a20(&pt["K"]));
    assert_eq!(Wallet::from_seed(b"P61 approvals v2 member wallet M").address(), a20(&pt["M"]));
    assert_eq!(Wallet::from_seed(b"P61 approvals v2 other wallet N").address(), a20(&pt["N"]));
    let (m1, m2) = m_keys();
    assert_eq!((m1.address(), m2.address()), (a20(&pt["M1"]), a20(&pt["M2"])));
    assert_eq!(b32(&pt["p"]), keccak256(b"P61 approvals v2 identity p"));
    assert_eq!(b32(&pt["S"]), keccak256(b"P61 approvals v2 shared account S"));
    // C, the contract's test Safe, and A7, an EIP-7702 account, are the
    // contract's vectors' wallets; D, F and R fixed patterns.
    let fx: Json = serde_json::from_slice(FIXTURE).unwrap();
    assert_eq!(a20(&fx["cases"][3]["inputs"]["wallet"]), a20(&pt["C"]));
    assert_eq!(a20(&fx["cases"][2]["inputs"]["wallet"]), a20(&pt["A7"]));
    let d: Vec<u8> = (0xd0..=0xe3).collect();
    let fs: Vec<u8> = (0xf0..=0xff).chain(0xf0..=0xf3).collect();
    assert_eq!((a20(&pt["D"]).to_vec(), a20(&pt["F"]).to_vec(), a20(&pt["R"])), (d, fs, [0xe1; 20]));
    // G0 below B, the approval's block, at or below H, whose time is
    // before approvalFactsUntil and ten minutes before the block's.
    let (g0, block, h) = (n(&pt["gettingReadyHead"]), n(&pt["approvalBlock"]), n(&pt["header"]));
    assert!(g0 < block && block <= h);
    assert_eq!(n(&pt["headerTime"]), n(&pt["blockTime"]) / 1_000 - 600);
    assert!(n(&pt["headerTime"]) < ap::APPROVAL_FACTS_UNTIL);
}

#[test]
fn the_contract_section() {
    let f = file();
    let c = &f["contract"];
    assert_eq!(n(&c["approvalFactsUntil"]), ap::APPROVAL_FACTS_UNTIL);
    assert_eq!(a20(&c["approvalsContract"]), APPROVALS_CONTRACT);
    let cr = &c["create2"];
    assert_eq!(b32(&cr["salt"]), keccak256(s(&cr["saltPreimage"]).as_bytes()));
    let at = keccak256_parts(&[&[0xff], &b(&cr["deployer"]), &b(&cr["salt"]), &b(&cr["initCodeHash"])]);
    assert_eq!(at[12..], APPROVALS_CONTRACT[..], "CREATE2 gives the contract's address");
    assert_eq!(n(&c["designatorFacts"]), ap::DELEGATION_FACTS);
    assert_eq!(b32(&c["emptyCodeHash"]), ap::EMPTY_CODE_HASH);
    assert_eq!(ap::EMPTY_CODE_HASH, keccak256(&[]));
    assert_eq!(n(&c["ethApprovalLifetimeMs"]), ap::ETH_APPROVAL_LIFETIME_MS);
    assert_eq!(s(&c["eventSignature"]), ap::APPROVED_SIGNATURE);
    assert_eq!(b32(&c["topic0"]), ap::APPROVED_TOPIC0);
    assert_eq!(ap::APPROVED_TOPIC0, keccak256(ap::APPROVED_SIGNATURE.as_bytes()));
    assert_ne!(b32(&c["firstVersionTopic0"]), ap::APPROVED_TOPIC0, "the first version's event is another");
    assert_eq!(b32(&c["runtimeCodeHash"]), ap::RUNTIME_CODE_HASH);
    let range = list(&c["ruleSetLifetimeRange"]);
    assert_eq!((n(&range[0]), n(&range[1])), (ap::LIFETIME_LEAST, ap::LIFETIME_MOST));
    let selectors = c["selectors"].as_object().unwrap();
    assert_eq!(selectors.len(), 3);
    for (sig, sel) in selectors {
        let kind = match sig.split('(').next().unwrap() {
            "approveTransaction" => ap::kind::TRANSACTION,
            "approveValidatorKeys" => ap::kind::VALIDATOR_KEYS,
            "approveProposal" => ap::kind::PROPOSAL,
            other => panic!("a function this test doesn't know: {other}"),
        };
        let want = ap::selector(kind).unwrap();
        assert_eq!(b(sel), want, "{sig}");
        assert_eq!(keccak256(sig.as_bytes())[..4], want[..], "{sig}");
    }
    // 3.2's rules for the row's keys, each check with the three keys
    // registered and APPROVAL_PROVE run.
    let checks = list(&c["ruleSetChecks"]);
    assert_eq!(checks.len(), 7);
    for k in checks {
        let (lifetime, contract) = (n(&k["ethApprovalLifetimeMs"]), a20(&k["approvalsContract"]));
        let r = Rules { eth_approval_lifetime_ms: lifetime, approvals_contract: contract, ..rules() };
        let faults = ap::key_faults(&r, &|key: u16| ap::KEYS.contains(&key));
        assert_eq!(faults.is_empty(), k["valid"].as_bool().unwrap(), "{}: {faults:?}", s(&k["case"]));
    }
}

#[test]
fn the_code_facts_classes() {
    let f = file();
    let facts = list(&f["facts"]);
    assert_eq!(facts.len(), 16);
    for x in facts {
        let class = match ap::classify_facts(n(&x["facts"])) {
            Facts::NoCode => "noCode",
            Facts::Delegation => "delegation",
            Facts::Contract => "contract",
            Facts::Impossible => "impossible",
        };
        assert_eq!(class, s(&x["class"]), "{}", s(&x["name"]));
    }
}

/// The type hashes, the header and payload hashes, the txId, the CE body,
/// the signatures' hash, the bytes and the size a transaction of the file
/// gives, from its decoded bytes `t`.
fn the_hashes(v: &Json, t: &SignedTx, primary: &str) {
    let body = format!("{primary}Body");
    assert_eq!(registry().encode_type(primary), s(&v["encodeType"]));
    assert_eq!(registry().type_hash(primary), b32(&v["typeHash"]));
    assert_eq!(registry().encode_type(&body), s(&v["bodyEncodeType"]));
    assert_eq!(registry().type_hash(&body), b32(&v["bodyTypeHash"]));
    assert_eq!(t.header.hash_struct(), b32(&v["headerHash"]));
    assert_eq!(t.payload_hash().unwrap(), b32(&v["payloadHash"]));
    assert_eq!(t.tx_id().unwrap(), b32(&v["txId"]));
    assert_eq!(t.body_bytes().unwrap(), b(&v["ceBody"]));
    assert_eq!(keccak256(&t.signatures_ce()), b32(&v["sigsHash"]));
    let bytes = b(&v["signedTx"]);
    assert_eq!(t.encode().unwrap(), bytes, "the bytes are canonical");
    assert_eq!(bytes.len() as u64, n(&v["size"]));
}

/// The signer list's encoding and signersHash, and the approval id and
/// changeId over them, of transaction `t`.
fn the_approval(v: &Json, t: &SignedTx) -> (Vec<ListEntry>, B32) {
    let signers = entries(&v["signers"]);
    assert_eq!(encoded(&signers), b(&v["signersEncoded"]));
    let sh = ap::signers_hash(&signers);
    assert_eq!(sh, b32(&v["signersHash"]));
    assert_eq!(keccak256(&encoded(&signers)), sh);
    let id = ap::approval_id(&t.tx_id().unwrap(), &sh);
    assert_eq!(id, b32(&v["approvalId"]));
    let change = ap::change_id(ap::kind::TRANSACTION, &id);
    assert_eq!(change, b32(&v["changeId"]));
    (signers, change)
}

#[test]
fn a_contract_wallets_own_transfer_from_its_bytes() {
    let f = file();
    let v = &f["keyType3Transfer"];
    let pt = &f["parties"];
    let (c, nid) = (a20(&pt["C"]), b32(&f["networkId"]));
    let t = SignedTx::decode(&b(&v["signedTx"])).unwrap();
    assert_eq!(t.network_id, nid);
    assert_eq!(t.header, header(&v["header"]));
    let h = &t.header;
    assert_eq!((h.key_type, h.key_id, h.principal), (KEY_TYPE_CONTRACT, address_word(&c), ZERO32));
    assert_eq!((t.op_type, t.op_version), (code::BALANCE_TRANSFER, 1));
    assert!(s(&v["op"]).starts_with("0x0901 "));
    assert_eq!(Op::from_value(t.op_type, &t.body), Some(transfer(&v["body"])));
    assert_eq!(b32(&v["body"]["assetId"]), asset_fake6529());
    assert_eq!(t.signatures, sigs(&v["signatures"]));
    assert_eq!(t.signatures, vec![SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] }]);
    the_hashes(v, &t, "BalanceTransfer");
    let (signers, change) = the_approval(v, &t);
    assert_eq!(signers, vec![ListEntry::new(0, KEY_TYPE_CONTRACT, c)]);
    // Where the approval sits, and what the contract stores and emits: the
    // withCode root on this network, a Safe's call in B.
    let slot = ap::prove_slot(&c, &nid, &change);
    assert_eq!(slot, b32(&v["slot"]));
    assert_eq!(slot, ap::slot(&c, &nid, &change, ap::ROOT_WITH_CODE));
    let data = b32(&v["data"]);
    let facts = u64::from_be_bytes(data[24..].try_into().unwrap());
    assert_eq!(uint_word(u128::from(facts)), data);
    assert_eq!(ap::classify_facts(facts), Facts::Contract);
    assert_eq!(ap::word(n(&pt["approvalBlock"]), facts), b32(&v["word"]));
    let topics: Vec<B32> = list(&v["topics"]).iter().map(b32).collect();
    assert_eq!(topics, vec![ap::APPROVED_TOPIC0, address_word(&c), nid, change]);
    let (tx_id, sh) = (t.tx_id().unwrap(), ap::signers_hash(&signers));
    let call = [&ap::SELECTOR_APPROVE_TRANSACTION[..], &nid[..], &tx_id[..], &sh[..]].concat();
    assert_eq!(call, b(&v["calldata"]));
    // sigWork: the record's read and the compute, beside a recovery's.
    assert_eq!(work::sig_work(KEY_TYPE_CONTRACT), Some(n(&v["sigWork"])));
    assert_eq!(ap::SIG_WORK, n(&v["sigWork"]));
    assert_eq!(work::sig_work(1), Some(n(&v["sigWorkOfAKey"])));
    // The same transfer with a secp256k1 entry 0: 65 bytes more.
    let k1 = SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let keyed = SignedTx { header: TxHeader { key_type: 1, ..t.header.clone() }, signatures: vec![k1], ..t.clone() };
    let with_key = keyed.encode().unwrap().len() as u64;
    assert_eq!(with_key, n(&v["sizeWithKeyEntry"]));
    assert_eq!(with_key - n(&v["size"]), n(&f["sizes"]["keyType3Entry0Saves"]));
}

#[test]
fn a_shared_accounts_transfer_from_its_bytes() {
    let f = file();
    let v = &f["sharedTransaction"];
    let pt = &f["parties"];
    let (c, m, nid) = (a20(&pt["C"]), a20(&pt["M"]), b32(&f["networkId"]));
    let (k, (m1, m2)) = (key_wallet(), m_keys());
    let bytes = b(&v["signedTx"]);
    let t = SignedTx::decode(&bytes).unwrap();
    assert_eq!(t.header, header(&v["header"]));
    assert_eq!((t.header.principal, t.header.key_id), (b32(&pt["S"]), k.key_id()));
    assert_eq!((t.op_type, t.op_version), (code::BALANCE_TRANSFER, 1));
    assert_eq!(Op::from_value(t.op_type, &t.body), Some(transfer(&v["body"])));
    assert_eq!(t.signatures, sigs(&v["signatures"]));
    the_hashes(v, &t, "BalanceTransfer");
    assert_eq!(b32(&v["typeHash"]), b32(&f["keyType3Transfer"]["typeHash"]));
    let (signers, _) = the_approval(v, &t);
    let role8 = |key: &Wallet, w| ListEntry { wallet: Some(w), ..ListEntry::new(8, 1, key.address()) };
    let (e0, e1) = (ListEntry::new(0, 1, k.address()), ListEntry::new(2, KEY_TYPE_CONTRACT, c));
    let want_list = vec![e0, e1, role8(&m1, m), role8(&m2, m)];
    assert_eq!(signers, want_list);
    // Entry 0 signs the txId; C carries its address; each role-8 key signs
    // M's WalletCosign message, the same for both.
    let tx_id = t.tx_id().unwrap();
    let messages = list(&v["messages"]);
    assert_eq!(b32(&messages[0]), tx_id);
    assert!(messages[1].is_null());
    let for_m = cosign::message(&tx_id, &m, &nid);
    assert_eq!((b32(&messages[2]), b32(&messages[3])), (for_m, for_m));
    assert_eq!(recovered(&tx_id, &t.signatures[0].sig), k.address());
    assert_eq!((t.signatures[1].proof.as_slice(), t.signatures[1].sig.len()), (&c[..], 0));
    assert_eq!(recovered(&for_m, &t.signatures[2].sig), m1.address());
    assert_eq!(recovered(&for_m, &t.signatures[3].sig), m2.address());
    assert_eq!((t.signatures[2].proof.as_slice(), t.signatures[3].proof.as_slice()), (&m[..], &m[..]));
    // Step 5 takes the list.
    assert_eq!(admit(&bytes, &rules()).map(|_| ()), Ok(()));
    // M's first key signing for N instead: the same txId, another list.
    let w = &v["withFirstKeyForN"];
    let swapped = sigs(&w["signatures"]);
    let other = a20(&pt["N"]);
    assert_eq!(swapped[2].proof, other);
    assert_eq!(recovered(&cosign::message(&tx_id, &other, &nid), &swapped[2].sig), m1.address());
    assert_eq!((&swapped[..2], &swapped[3]), (&t.signatures[..2], &t.signatures[3]));
    let mut for_n = want_list.clone();
    for_n[2] = role8(&m1, other);
    assert_eq!(ap::signers_hash(&for_n), b32(&w["signersHash"]));
    assert_ne!(b32(&w["signersHash"]), b32(&v["signersHash"]));
    // A keyType-3 co-signer in place of a keyType-1 one: its empty sig and
    // its 20-byte proof save 45 bytes.
    let k1 = SigEntry { role: 2, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let size_of = |list: Vec<SigEntry>| SignedTx { signatures: list, ..t.clone() }.encode().unwrap().len() as u64;
    let with3 = size_of(t.signatures[..2].to_vec());
    let with1 = size_of(vec![t.signatures[0].clone(), k1]);
    assert_eq!(with1 - with3, n(&f["sizes"]["keyType3CosignerSaves"]));
}

#[test]
fn approval_prove_at_principal_zero_and_with_a_principal() {
    let f = file();
    let pt = &f["parties"];
    let k = key_wallet();
    let r = rules();
    assert_eq!(r.state_ru_per_byte, 50);
    let floor = |id: u8| r.fee_resources.iter().find(|(i, _)| *i == id).unwrap().1.min_base_fee;
    let (per_byte, per_ru) = (floor(1), floor(2));
    // C's approval of its own transfer, proven at H, its code at G0.
    let want_body = ApprovalProve {
        wallet: a20(&pt["C"]),
        kind: ap::kind::TRANSACTION,
        id: b32(&f["keyType3Transfer"]["approvalId"]),
        number: n(&pt["header"]),
        code_at: n(&pt["gettingReadyHead"]),
    };
    for (form, principal) in [("principalZero", ZERO32), ("principalP", b32(&pt["p"]))] {
        let v = &f["approvalProve"][form];
        let bytes = b(&v["signedTx"]);
        let t = SignedTx::decode(&bytes).unwrap();
        let h = &t.header;
        assert_eq!(*h, header(&v["header"]), "{form}");
        assert_eq!((h.principal, h.key_type, h.key_id), (principal, 1, k.key_id()), "{form}");
        assert_eq!((t.op_type, t.op_version), (ap::APPROVAL_PROVE, 1), "{form}");
        assert!(s(&v["op"]).starts_with("0x0128 "));
        let o = prove_body(&v["body"]);
        assert_eq!(o, want_body, "{form}");
        assert_eq!(Op::from_value(t.op_type, &t.body), Some(Op::ApprovalProve(o.clone())), "{form}");
        assert_eq!(ap::encode_body(&o), b(&v["ceBody"]), "{form}");
        assert_eq!(ap::decode_body(&b(&v["ceBody"])), Ok(o), "{form}");
        the_hashes(v, &t, "ApprovalProve");
        assert_eq!(entries(&v["signers"]), vec![ListEntry::new(0, 1, k.address())], "{form}");
        assert_eq!(recovered(&t.tx_id().unwrap(), &t.signatures[0].sig), k.address(), "{form}");
        assert_eq!(bytes.len() as u64, n(&f["sizes"]["approvalProveWithOneSignature"]), "{form}");
        // Its least maxWork, the header's: opWork, a recovery's sigWork, and
        // the envelope's and the handler's worst new state, the wallet's
        // Receivable read and its mark among them.
        assert_eq!(ap::least_max_work(r.state_ru_per_byte), n(&v["leastMaxWork"]), "{form}");
        assert_eq!(h.max_work, n(&v["leastMaxWork"]), "{form}: the header's");
        assert_eq!(ap::PROVE_OP_WORK, n(&v["opWork"]), "{form}");
        // Its fee at the floors: the sender's next Nonce new (the
        // envelope's worst state but a new Receivable), and the record, its
        // item's three queue records and the wallet's mark new.
        let fee = &v["feeAtFloors"];
        let nonce = work::ENVELOPE_STATE_BYTES - work::sponsor::RECEIVABLE;
        assert_eq!(nonce, 146);
        let state = (nonce + ap::PROVE_STATE_BYTES) * u64::from(r.state_ru_per_byte);
        let ru = ap::PROVE_OP_WORK + work::SECP256K1_SIG_WORK + state;
        assert_eq!(ru, n(&fee["ruUsed"]), "{form}");
        let base = u128::from(bytes.len() as u64) * per_byte + u128::from(ru) * per_ru;
        assert_eq!(base, u128::from(n(&fee["base"])), "{form}");
        assert_eq!(fee, &f["prices"]["approvalProveFeeAtFloors"]);
        assert_eq!(admit(&bytes, &r).map(|_| ()), Ok(()), "{form}");
    }
}

#[test]
fn the_prices_and_sizes() {
    let f = file();
    let p = &f["prices"];
    let r = rules();
    assert_eq!(n(&p["approvalProveEnvelope"]), ap::PROVE_ENVELOPE);
    assert_eq!(n(&p["approvalProveHandlerState"]), ap::PROVE_STATE_BYTES);
    assert_eq!(n(&p["approvalProveLeastMaxWork"]), ap::least_max_work(r.state_ru_per_byte));
    assert_eq!(n(&p["approvalProveOpWork"]), ap::PROVE_OP_WORK);
    // opWork: the envelope's, seven reads present, the wallet's Receivable
    // the seventh, and the compute.
    let reads = n(&p["approvalProveReads"]);
    assert_eq!(reads, 7);
    assert_eq!(ap::PROVE_OP_WORK, ap::PROVE_ENVELOPE + reads * READ_PRESENT + ap::PROVE_COMPUTE);
    // The handler's worst state: the record, its item's three queue
    // records and the wallet's mark, an approval signer's Receivable.
    let records = &p["recordBytes"];
    let marked = n(&p["receivableBytes"]["approvalSigner"]);
    let parts = ["EthApprovalProven", "QueueItem32", "QueueBucket", "Queue"];
    let handler: u64 = parts.iter().map(|k| n(&records[*k])).sum();
    assert_eq!(handler + marked, n(&p["approvalProveHandlerState"]));
    assert_eq!(marked, ap::RECEIVABLE_BYTES);
    assert_eq!(n(&p["approvalProvenEnd"]), ap::PROVEN_END_RU);
    let e0 = SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] };
    let state = &p["envelopeState"];
    assert_eq!(n(&state["keyType3Entry0"]), work::CONTRACT_ENVELOPE_STATE_BYTES);
    assert_eq!(n(&state["keyType3Entry0"]), work::envelope_state_bytes(&[e0]));
    assert_eq!(n(&state["otherwise"]), work::ENVELOPE_STATE_BYTES);
    assert_eq!(n(&state["otherwise"]), ap::ENVELOPE_STATE_BYTES);
    // The floors: rule version 5's, the rule set's in force.
    for (id, key) in [(1u8, "perByte"), (2, "perRu")] {
        let want = u128::from(n(&p["floors"][key]));
        let v5 = RULE_V5_FEE_RESOURCES.iter().find(|(i, _)| *i == id).unwrap().1.min_base_fee;
        let now = r.fee_resources.iter().find(|(i, _)| *i == id).unwrap().1.min_base_fee;
        assert_eq!((v5, now), (want, want), "{key}");
    }
    // 0x0D02 from rule version 17: its least maxWork is its admission, a
    // recovery, and the envelope's and its handler's worst new state. No
    // constant of this code holds the admission figure, so the file's two
    // figures are held to each other.
    let steps = &p["proofSteps"];
    let input_state = (work::ENVELOPE_STATE_BYTES + work::eth::INPUT_STATE_BYTES) * u64::from(r.state_ru_per_byte);
    assert_eq!(n(&steps["inputLeastMaxWork"]), n(&steps["inputAdmission"]) + work::SECP256K1_SIG_WORK + input_state);
    assert_eq!(n(&p["receivableBytes"]["approvalSigner"]), work::champions::RECEIVABLE_V2_BYTES);
    assert_eq!(n(&p["receivableBytes"]["schemaVersion1"]), work::sponsor::RECEIVABLE);
    assert_eq!(n(&records["EthApprovalProven"]), ap::RECORD_BYTES);
    assert_eq!(n(&records["QueueItem32"]), ap::ITEM_BYTES);
    assert_eq!(n(&records["QueueBucket"]), ap::BUCKET_BYTES);
    assert_eq!(n(&records["Queue"]), ap::QUEUE_BYTES);
    assert_eq!(Some(n(&p["sigWorkKeyType1"])), work::sig_work(1));
    assert_eq!(Some(n(&p["sigWorkKeyType3"])), work::sig_work(KEY_TYPE_CONTRACT));
    let sizes = &f["sizes"];
    assert_eq!(n(&sizes["keyType3Entry0Saves"]), 65, "a keyType-1 entry 0's signature");
    assert_eq!(n(&sizes["keyType3CosignerSaves"]), 65 - 20, "a signature, less the 20-byte proof");
    assert_eq!(n(&sizes["approvalProveWithOneSignature"]), n(&f["approvalProve"]["principalZero"]["size"]));
}

/// The file's transactions are signed at the section's rule version, 18,
/// as its title gives it: `approvals::RULE_VERSION` moved to 17 or to 19
/// fails here, as it fails every case signed at 18.
#[test]
fn the_files_rule_version_is_the_sections() {
    let f = file();
    let (v1, pz) = (&f["keyType3Transfer"]["header"], &f["approvalProve"]["principalZero"]["header"]);
    for h in [v1, pz, &f["approvalProve"]["principalP"]["header"], &f["sharedTransaction"]["header"]] {
        assert_eq!(small::<u32>(&h["ruleVersion"]), ap::RULE_VERSION, "{h}");
    }
    assert_eq!(ap::RULE_VERSION, 18);
}

/// prices.proposalApprove: from rule version 18 each PROPOSAL_APPROVE entry
/// writes its approver's mark where it has none, a version 1 Receivable of
/// 90 bytes, so 3.2's floor under maxTxWork counts one for each of the
/// cap's 43 entries under the wallet rules, and the row that opens rule
/// version 18 raises maxTxWork to 6,150,000. Each entryFloors row runs on
/// the champions' preview at its rule version, stateRuPerByte and
/// maxTxWork: the floor's faults, in rules.rs's words, are the row's
/// failures, whatever else 3.2 refuses there. At the rule version before,
/// the flag set, the floor has no marks and its fault keeps the words
/// without them.
#[test]
fn the_proposal_approve_floor() {
    let f = file();
    let pa = &f["prices"]["proposalApprove"];
    let below = Rules::champions_preview(NETWORK_ID_CHAIN_1);
    assert!(below.version < ap::RULE_VERSION);
    // The section's flag on every row: a row below its rule version counts
    // no mark all the same (`Rules::eth_approvals`).
    let flagged = Rules { eth_approvals: true, ..below.clone() };
    let at = |version: u32, per_byte: u32| Rules { version, state_ru_per_byte: per_byte, ..flagged.clone() };
    let (mark, cap) = (n(&pa["approverMarkBytes"]), n(&pa["entriesAtTheCap"]));
    assert_eq!(mark, proposals::APPROVER_MARK_BYTES);
    assert_eq!(mark, n(&f["prices"]["receivableBytes"]["schemaVersion1"]));
    assert_eq!(cap, proposals::max_approvals(&at(ap::RULE_VERSION, 50)) as u64);
    assert_eq!(n(&pa["entryMaxTxWork"]), ap::MAX_TX_WORK_ENTRY);
    // The floor, the worst PROPOSAL_APPROVE: a fixed part and a part per
    // byte of state.
    let floor = |per_byte: u32| at(ap::RULE_VERSION, per_byte).proposals_min_max_tx_work();
    assert_eq!((floor(50), floor(51)), (n(&pa["floorAt50"]), n(&pa["floorAt51"])));
    for per_byte in [0, 50, 51, 52] {
        let want = n(&pa["floorFixed"]) + n(&pa["floorPerByte"]) * u64::from(per_byte);
        assert_eq!(floor(per_byte), want, "stateRuPerByte {per_byte}");
    }
    // The marks: the cap's entries, 90 bytes each, at 50 RU a byte.
    let marks = floor(50) - at(ap::RULE_VERSION - 1, 50).proposals_min_max_tx_work();
    assert_eq!(marks, n(&pa["marksAt50"]));
    assert_eq!(marks, cap * mark * 50);
    let rows = list(&pa["entryFloors"]);
    assert_eq!(rows.len(), 7);
    for row in rows {
        let name = s(&row["case"]);
        let base = at(small(&row["ruleVersion"]), small(&row["stateRuPerByte"]));
        let r = Rules { max_tx_work: n(&row["maxTxWork"]), ..base };
        let mut got = r.faults_test_only();
        got.retain(|fault| fault.starts_with("maxTxWork at least 4,968,728"));
        let want: Vec<String> = list(&row["failures"]).iter().map(|fault| s(fault).to_string()).collect();
        assert_eq!(got, want, "{name}");
    }
    // Below rule version 18 the flag counts no mark: one below that floor,
    // the fault keeps its words without the marks.
    let short = Rules { max_tx_work: floor(50) - marks - 1, ..at(ap::RULE_VERSION - 1, 50) };
    let mut got = short.faults_test_only();
    got.retain(|fault| fault.starts_with("maxTxWork at least 4,968,728"));
    let words =
        "maxTxWork at least 4,968,728 + 19,156 x stateRuPerByte, so the worst PROPOSAL_APPROVE fits (3.2, 1.36)";
    assert_eq!(got, [words]);
}

/// How a case runs.
enum Run {
    /// Signed bytes, through `admit`.
    Bytes(Rules, Vec<u8>),
    /// A transaction, encoded, through `admit`.
    Tx(Rules, SignedTx),
    /// A transaction of an operation this code doesn't define: step 5's
    /// header and list rules alone.
    Rows(Rules, SignedTx),
}

fn run(r: Run) -> Result<(), Reject> {
    match r {
        Run::Bytes(rules, bytes) => admit(&bytes, &rules).map(|_| ()),
        Run::Tx(rules, t) => admit(&t.encode().unwrap(), &rules).map(|_| ()),
        Run::Rows(rules, t) => check_header(&t, &rules).and_then(|()| check_signature_list(&t, &rules)),
    }
}

fn op_code(name: &str) -> u16 {
    match name {
        "BALANCE_TRANSFER" => code::BALANCE_TRANSFER,
        "PENDING_CLAIM" => code::PENDING_CLAIM,
        "IDENTITY_EXIT" => code::IDENTITY_EXIT,
        "DELEGATION_REVOKE" => code::DELEGATION_REVOKE,
        "DELEGATION_RENOUNCE" => code::DELEGATION_RENOUNCE,
        "NONCE_SKIP" => code::NONCE_SKIP,
        "POLICY_SET" => code::POLICY_SET,
        "RECOVERY_START" => code::RECOVERY_START,
        "POLICY_CANCEL" => code::POLICY_CANCEL,
        "IDENTITY_CREATE" => code::IDENTITY_CREATE,
        "CAPABILITY_GRANT" => code::CAPABILITY_GRANT,
        "DELEGATION_SET" => code::DELEGATION_SET,
        "PROVIDER_REGISTER" => code::PROVIDER_REGISTER,
        "PROFILE_STATEMENT_SET" => code::PROFILE_STATEMENT_SET,
        "PROFILE_REPLACE" => code::PROFILE_REPLACE,
        "BATCH_TRANSFER" => BATCH_TRANSFER,
        "SHARED_CREATE" => code::SHARED_CREATE,
        "EXTERNAL_CHECKPOINT_SUBMIT" => CHECKPOINT,
        "EXTERNAL_INPUT_SUBMIT" => INPUT,
        "APPROVAL_PROVE" => ap::APPROVAL_PROVE,
        other => panic!("an operation this test doesn't know: {other}"),
    }
}

/// The struct of zeros of `op`'s body at opVersion 1: the body of a case
/// refused before anything reads it.
fn zero_body(op: u16) -> Value {
    let p = registry().primary_type(op, 1).unwrap_or_else(|| panic!("0x{op:04X}: no primary type"));
    let body = format!("{p}Body");
    let name = registry().struct_names().find(|x| *x == body).unwrap();
    registry().zero(&Ty::Struct(name))
}

/// A header of 21 items (Prague's layout), its numbers small, as
/// eth_admission.rs builds one.
fn header_rlp(number: u8) -> Vec<u8> {
    let mut items: Vec<u8> = Vec::new();
    for i in 0..21u8 {
        match i {
            0 | 3 | 5 => {
                items.push(0xA0);
                items.extend([i + 1; 32]);
            }
            8 => items.push(number),
            11 => items.push(0x05),
            _ => items.push(0x80),
        }
    }
    let mut out = list_header(items.len());
    out.extend(items);
    out
}

/// A body of EXTERNAL_CHECKPOINT_SUBMIT that step 6 passes, as
/// eth_admission.rs's.
fn checkpoint_body() -> ExternalCheckpointSubmit {
    ExternalCheckpointSubmit { header: header_rlp(9), via: 1, child: header_rlp(10), anchor: 0 }
}

/// A body of EXTERNAL_INPUT_SUBMIT that step 6 passes, as
/// eth_admission.rs's.
fn input_body() -> ExternalInputSubmit {
    ExternalInputSubmit {
        trie: trie::STATE,
        number: 9,
        account: [7; 20],
        nodes: vec![vec![0xC0; 40]],
        ..ExternalInputSubmit::default()
    }
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// ALL [member 0, member 1].
fn both() -> Vec<PolicyNode> {
    vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])]
}

/// What the step 5 cases are built from: the file's headers, lists and
/// bytes, and the parties.
struct Ctx {
    hdr1: TxHeader,
    sigs1: Vec<SigEntry>,
    transfer1: Vec<u8>,
    body1: Op,
    kh: TxHeader,
    ph: TxHeader,
    ph_p: TxHeader,
    prove_zero: Vec<u8>,
    prove_p: Vec<u8>,
    pb: ApprovalProve,
    c: [u8; 20],
    k: [u8; 20],
    m: [u8; 20],
    p: B32,
    s: B32,
}

impl Ctx {
    fn new(f: &Json) -> Ctx {
        let v1 = &f["keyType3Transfer"];
        let (pz, pp, pt) = (&f["approvalProve"]["principalZero"], &f["approvalProve"]["principalP"], &f["parties"]);
        Ctx {
            hdr1: header(&v1["header"]),
            sigs1: sigs(&v1["signatures"]),
            transfer1: b(&v1["signedTx"]),
            body1: transfer(&v1["body"]),
            kh: header(&f["sharedTransaction"]["header"]),
            ph: header(&pz["header"]),
            ph_p: header(&pp["header"]),
            prove_zero: b(&pz["signedTx"]),
            prove_p: b(&pp["signedTx"]),
            pb: prove_body(&pz["body"]),
            c: a20(&pt["C"]),
            k: a20(&pt["K"]),
            m: a20(&pt["M"]),
            p: b32(&pt["p"]),
            s: b32(&pt["S"]),
        }
    }

    /// C's own entry 0, keyType 3, the transfer's.
    fn e0(&self) -> SigEntry {
        self.sigs1[0].clone()
    }

    /// C's header for S: a keyType-3 entry 0 with a principal.
    fn shc(&self) -> TxHeader {
        TxHeader { principal: self.s, ..self.hdr1.clone() }
    }

    /// K's header for S with principal zero: a key wallet's own rules.
    fn kz(&self) -> TxHeader {
        TxHeader { principal: ZERO32, ..self.kh.clone() }
    }

    /// C as a keyType-3 co-signer.
    fn cs(&self) -> SigEntry {
        SigEntry { role: 2, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: self.c.to_vec() }
    }

    /// A role-8 entry of a key of M.
    fn r8(&self) -> SigEntry {
        SigEntry { role: 8, key_type: 1, sig: vec![0; 65], proof: self.m.to_vec() }
    }

    fn policy_members(&self) -> Vec<PolicyMember> {
        [self.k, self.c].iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }).collect()
    }

    /// A body of `op` that step 6 passes under `h`, or the struct of zeros
    /// of one no case of the file passes, with its opVersion.
    fn body(&self, op: u16, h: &TxHeader) -> (u16, Value) {
        let zero = h.principal == ZERO32;
        let classes = || vec![(class::MONEY, both()), (class::POLICY, both())];
        let policy = || Policy::from_rules(self.policy_members(), classes());
        let wallet_policy = || WalletPolicy::from_rules(self.policy_members(), classes(), 0, 7);
        let start = || RecoveryStart2 { policy: wallet_policy(), starters: 1 };
        let record = |holder: B32, delegate: [u8; 20]| DelegationRevoke {
            scope: SCOPE_ADDRESS,
            holder,
            collection: [0x6d; 20],
            delegate,
            use_case: use_case::ALL,
            all_tokens: 1,
            token_id: ZERO32,
        };
        let typed = match op {
            code::BALANCE_TRANSFER => self.body1.clone(),
            code::PENDING_CLAIM => Op::PendingClaim(PendingClaim { pending_ids: vec![[1; 32]] }),
            code::IDENTITY_EXIT => Op::IdentityExit(IdentityExit { from: self.p }),
            // A wallet revokes a record it holds; a delegate renounces one
            // naming it.
            code::DELEGATION_REVOKE => Op::DelegationRevoke(record(h.key_id, self.k)),
            code::DELEGATION_RENOUNCE => Op::DelegationRenounce(record(address_word(&self.k), self.signer(h))),
            code::NONCE_SKIP => Op::NonceSkip(NonceSkip { key_id: h.key_id, lane: 0, new_next: 5 }),
            code::POLICY_SET if zero => Op::PolicySet2(wallet_policy()),
            code::POLICY_SET => Op::PolicySet(policy()),
            code::RECOVERY_START if zero => Op::RecoveryStart2(start()),
            code::RECOVERY_START => Op::RecoveryStart(policy()),
            code::POLICY_CANCEL => Op::PolicyCancel(PolicyCancel { kind: CANCEL_WEAKENING, proposal_id: ZERO32 }),
            ap::APPROVAL_PROVE => Op::ApprovalProve(self.pb.clone()),
            CHECKPOINT => Op::ExternalCheckpointSubmit(checkpoint_body()),
            INPUT => Op::ExternalInputSubmit(input_body()),
            _ => return (1, zero_body(op)),
        };
        (typed.version(), typed.to_value())
    }

    /// The address keyId names.
    fn signer(&self, h: &TxHeader) -> [u8; 20] {
        word_address(&h.key_id).unwrap()
    }

    fn tx(&self, op: u16, h: TxHeader, signatures: Vec<SigEntry>) -> SignedTx {
        let (op_version, body) = self.body(op, &h);
        SignedTx { network_id: NETWORK_ID_CHAIN_1, header: h, op_type: op, op_version, body, signatures }
    }

    /// A transaction under `rules()`, through `admit`.
    fn admit(&self, op: u16, h: TxHeader, signatures: Vec<SigEntry>) -> Run {
        Run::Tx(rules(), self.tx(op, h, signatures))
    }
}

/// A key wallet's keyType-1 entry 0, its signature's bytes zero: step 5
/// reads its form alone.
fn k0() -> SigEntry {
    SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }
}

/// A passkey's keyType-5 co-signer.
fn pk5() -> SigEntry {
    SigEntry { role: 2, key_type: 5, sig: vec![0; 64], proof: vec![5; 33] }
}

/// A passkey wallet's entry 0 of keyType 5 or 6.
fn passkey(key_type: u8) -> SigEntry {
    SigEntry { role: 0, key_type, sig: vec![0; 64], proof: vec![5; 33] }
}

/// A session key's entry 0, keyType 2.
fn session() -> SigEntry {
    SigEntry { role: 0, key_type: 2, sig: vec![0; 64], proof: vec![] }
}

/// The operation a case names after its family's words, before any ':'.
fn named_op(rest: &str) -> u16 {
    op_code(rest.split(':').next().unwrap())
}

/// The step 5 case `name`, built as the reference builds it.
fn step5(x: &Ctx, name: &str) -> Run {
    let bt = code::BALANCE_TRANSFER;
    let prove = ap::APPROVAL_PROVE;
    let (hdr1, kh, ph, ph_p) = (x.hdr1.clone(), x.kh.clone(), x.ph.clone(), x.ph_p.clone());
    let (e0, cs, r8) = (x.e0(), x.cs(), x.r8());
    let pk5_bare = SigEntry { proof: vec![], ..pk5() };
    match name {
        "APPROVAL_PROVE while approvalsContract is zero: step 1" => Run::Bytes(closed(), x.prove_zero.clone()),
        "APPROVAL_PROVE under the rule version before: step 1" => Run::Bytes(before(), x.prove_zero.clone()),
        "APPROVAL_PROVE with approvalsContract set" => Run::Bytes(rules(), x.prove_zero.clone()),
        "keyType 3 under the rule version before" => {
            Run::Tx(before(), x.tx(bt, TxHeader { rule_version: ap::RULE_VERSION - 1, ..hdr1 }, vec![e0]))
        }
        "keyType 3 while approvalsContract is zero" => Run::Bytes(closed(), x.transfer1.clone()),
        "keyType 3 with a keyId that is not an address word" => {
            let mut key_id = hdr1.key_id;
            key_id[0] = 1;
            x.admit(bt, TxHeader { key_id, ..hdr1 }, vec![e0])
        }
        "keyType 3 with an authRef" => x.admit(bt, TxHeader { auth_ref: [1; 32], ..hdr1 }, vec![e0]),
        // Header row 6: lane 15 of a contract wallet's own address account
        // is kept (`approvals::KEPT_LANE`); a shared account's is not, and
        // the row reads entry 0's key type alone.
        "entry 0 of keyType 3, principal zero, in lane 15" => {
            x.admit(bt, TxHeader { nonce_lane: 15, ..hdr1 }, vec![e0])
        }
        "entry 0 of keyType 3, principal zero, in lane 14" => {
            x.admit(bt, TxHeader { nonce_lane: 14, ..hdr1 }, vec![e0])
        }
        "entry 0 of keyType 3 for a shared account, in lane 15" => {
            x.admit(bt, TxHeader { nonce_lane: 15, ..x.shc() }, vec![e0])
        }
        "a keyType-3 co-signer of a key wallet's own rules, principal zero, in lane 15" => {
            x.admit(bt, TxHeader { nonce_lane: 15, ..x.kz() }, vec![k0(), cs])
        }
        "entry 0 of keyType 3 with a sig" => x.admit(bt, hdr1, vec![SigEntry { sig: vec![0; 65], ..e0 }]),
        "entry 0 of keyType 3 with a proof, its address" => {
            x.admit(bt, hdr1, vec![SigEntry { proof: x.c.to_vec(), ..e0 }])
        }
        "the transfer as signed" => Run::Bytes(rules(), x.transfer1.clone()),
        "a keyType-3 co-signer with a 19-byte proof" => {
            x.admit(bt, kh, vec![k0(), SigEntry { proof: x.c[..19].to_vec(), ..cs }])
        }
        "a keyType-3 co-signer with the zero address" => {
            x.admit(bt, kh, vec![k0(), SigEntry { proof: vec![0; 20], ..cs }])
        }
        "a keyType-3 co-signer with a sig" => x.admit(bt, kh, vec![k0(), SigEntry { sig: vec![0; 65], ..cs }]),
        "a keyType-3 co-signer while approvalsContract is zero" => Run::Tx(closed(), x.tx(bt, kh, vec![k0(), cs])),
        "a keyType-3 co-signer where no co-signer is admitted" => {
            Run::Tx(no_wallet_policies(), x.tx(bt, x.kz(), vec![k0(), cs]))
        }
        "a role-8 entry after a keyType-3 entry 0: role 8 is not open" => x.admit(bt, x.shc(), vec![e0, r8]),
        "a role-8 entry after a keyType-1 entry 0 and a keyType-3 co-signer" => x.admit(bt, kh, vec![k0(), cs, r8]),
        "a keyType-3 co-signer after a role-8 entry" => x.admit(bt, kh, vec![k0(), r8, cs]),
        // On NONCE_SKIP, which a session key signs, where the reference's
        // model, whose wallet-only list leaves BALANCE_TRANSFER out, builds
        // it on BALANCE_TRANSFER (the module's doc).
        "a session key's transaction carries no keyType-3 co-signer" => {
            let h = TxHeader { key_type: 2, auth_ref: [2; 32], principal: x.p, key_id: [3; 32], ..kh };
            x.admit(code::NONCE_SKIP, h, vec![session(), cs])
        }
        "APPROVAL_PROVE as signed, principal zero" => Run::Bytes(rules(), x.prove_zero.clone()),
        "APPROVAL_PROVE as signed, principal p" => Run::Bytes(rules(), x.prove_p.clone()),
        "APPROVAL_PROVE by a passkey wallet, keyType 5, principal zero: keyType 1 alone" => {
            x.admit(prove, TxHeader { key_type: 5, ..ph }, vec![passkey(5)])
        }
        "APPROVAL_PROVE by a passkey wallet, keyType 6, principal p: keyType 1 alone" => {
            x.admit(prove, TxHeader { key_type: 6, ..ph_p }, vec![passkey(6)])
        }
        "APPROVAL_PROVE with a keyType-5 co-signer, a key wallet's own rules: 0x010F, its item" => {
            x.admit(prove, ph, vec![k0(), pk5()])
        }
        "APPROVAL_PROVE with p and a role-8 entry of keyType 5: 0x010F, its item" => {
            x.admit(prove, ph_p, vec![k0(), SigEntry { key_type: 5, sig: vec![0; 64], ..r8 }])
        }
        "APPROVAL_PROVE with p and a role-8 entry of keyType 1" => x.admit(prove, ph_p, vec![k0(), r8]),
        "EXTERNAL_CHECKPOINT_SUBMIT by a passkey wallet, keyType 5, principal zero: admitted" => {
            x.admit(CHECKPOINT, TxHeader { key_type: 5, ..ph }, vec![passkey(5)])
        }
        "EXTERNAL_INPUT_SUBMIT by a passkey wallet, keyType 6, principal p: admitted" => {
            x.admit(INPUT, TxHeader { key_type: 6, ..ph_p }, vec![passkey(6)])
        }
        "EXTERNAL_INPUT_SUBMIT with a keyType-5 co-signer, a key wallet's own rules: admitted" => {
            x.admit(INPUT, ph, vec![k0(), pk5()])
        }
        "EXTERNAL_CHECKPOINT_SUBMIT by a passkey wallet, keyType 5, principal zero, rule version 13: admitted" => {
            Run::Tx(at_13(), x.tx(CHECKPOINT, TxHeader { key_type: 5, rule_version: 13, ..ph }, vec![passkey(5)]))
        }
        "EXTERNAL_INPUT_SUBMIT by a passkey wallet, keyType 6, principal p, rule version 13: admitted" => {
            Run::Tx(at_13(), x.tx(INPUT, TxHeader { key_type: 6, rule_version: 13, ..ph_p }, vec![passkey(6)]))
        }
        "EXTERNAL_INPUT_SUBMIT with a keyType-5 co-signer, a key wallet's own rules, rule version 13: admitted" => {
            Run::Tx(at_13(), x.tx(INPUT, TxHeader { rule_version: 13, ..ph }, vec![k0(), pk5()]))
        }
        "a keyType-5 co-signer with an empty proof: step 5 takes it" => x.admit(INPUT, ph, vec![k0(), pk5_bare]),
        "APPROVAL_PROVE by a session key with principal zero: its authRef" => {
            x.admit(prove, TxHeader { key_type: 2, auth_ref: [4; 32], ..ph }, vec![session()])
        }
        "APPROVAL_PROVE by a session key with principal p: wallet-only" => {
            x.admit(prove, TxHeader { key_type: 2, auth_ref: [4; 32], ..ph_p }, vec![session()])
        }
        _ => step5_family(x, name),
    }
}

/// The cases the reference builds in a loop over operations, each named
/// after its family's words.
fn step5_family(x: &Ctx, name: &str) -> Run {
    let (hdr1, kh, shc, kz) = (x.hdr1.clone(), x.kh.clone(), x.shc(), x.kz());
    let (e0, cs) = (x.e0(), x.cs());
    if let Some(rest) = name.strip_prefix("entry 0 of keyType 3, principal zero, on the list: ") {
        return x.admit(named_op(rest), hdr1, vec![e0]);
    }
    if let Some(rest) = name.strip_prefix("entry 0 of keyType 3, principal zero, not on the list: ") {
        let op = named_op(rest);
        if op == BATCH_TRANSFER {
            let t = SignedTx {
                network_id: NETWORK_ID_CHAIN_1,
                header: hdr1,
                op_type: op,
                op_version: 1,
                body: Value::Struct(vec![]),
                signatures: vec![e0],
            };
            return Run::Rows(rules(), t);
        }
        return x.admit(op, hdr1, vec![e0]);
    }
    // A shared account's operation on the list, and PENDING_CLAIM, which
    // row 3 refuses before row 2.
    for family in ["entry 0 of keyType 3 for a shared account: ", "entry 0 of keyType 3 for a shared account's "] {
        if let Some(rest) = name.strip_prefix(family) {
            return x.admit(named_op(rest), shc, vec![e0]);
        }
    }
    if let Some(rest) = name.strip_prefix("entry 0 of keyType 3 with a principal, not on the list: ") {
        return x.admit(named_op(rest), shc, vec![e0]);
    }
    if let Some(rest) = name.strip_prefix("a keyType-3 co-signer of a shared account's ") {
        return x.admit(named_op(rest), kh, vec![k0(), cs]);
    }
    if let Some(rest) = name.strip_prefix("a keyType-3 co-signer of a key wallet's own rules, principal zero: ") {
        return x.admit(named_op(rest), kz, vec![k0(), cs]);
    }
    if let Some(rest) = name.strip_prefix("a keyType-3 co-signer, not on the list: ") {
        let op = named_op(rest);
        let h = if op == code::CAPABILITY_GRANT { kh } else { kz };
        return x.admit(op, h, vec![k0(), cs]);
    }
    if let Some(rest) = name.strip_prefix("keyType 3 as ") {
        let role = rest.rsplit_once("(role ").and_then(|(_, r)| r.strip_suffix(')')).and_then(|r| r.parse().ok());
        let role: u8 = role.unwrap_or_else(|| panic!("{name}: no role"));
        return x.admit(code::BALANCE_TRANSFER, kh, vec![k0(), SigEntry { role, ..cs }]);
    }
    panic!("a step5 case this test doesn't know: {name}");
}

/// Every step5 case, in the file's order: step 1's test of APPROVAL_PROVE,
/// header rows 3, 2, 4, 5 and 6, the wallet-only rule and the signature
/// list's rule, each through admission: 86 cases, header row 6's four
/// lane cases among them.
#[test]
fn step_5_every_case() {
    let f = file();
    let x = Ctx::new(&f);
    let cases = list(&f["refusals"]["step5"]);
    assert_eq!(cases.len(), 86);
    let mut seen = BTreeSet::new();
    for c in cases {
        let name = s(&c["case"]);
        assert!(seen.insert(name), "{name}: twice");
        assert_eq!(outcome(&run(step5(&x, name))), want(c), "{name}");
    }
}

/// APPROVAL_PROVE's step 6, in field order, through admission: the file's
/// principal-zero transaction with each body.
#[test]
fn approval_prove_step_6() {
    let f = file();
    let x = Ctx::new(&f);
    let signed = SignedTx::decode(&x.prove_zero).unwrap();
    let cases = list(&f["refusals"]["approvalProveStep6"]);
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = s(&c["case"]);
        let pb = x.pb.clone();
        let o = match name {
            "wallet zero" => ApprovalProve { wallet: [0; 20], ..pb },
            "kind 2" => ApprovalProve { kind: 2, ..pb },
            "kind 3" => ApprovalProve { kind: 3, ..pb },
            "id zero" => ApprovalProve { id: ZERO32, ..pb },
            "number zero" => ApprovalProve { number: 0, ..pb },
            "codeAt zero" => ApprovalProve { code_at: 0, ..pb },
            "the body as signed" => pb,
            other => panic!("an approvalProveStep6 case this test doesn't know: {other}"),
        };
        let bytes = SignedTx { body: Op::ApprovalProve(o).to_value(), ..signed.clone() }.encode().unwrap();
        if name == "the body as signed" {
            assert_eq!(bytes, x.prove_zero);
        }
        assert_eq!(outcome(&admit(&bytes, &rules()).map(|_| ())), want(c), "{name}");
    }
}
