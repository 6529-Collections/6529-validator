//! The approval helper against the approvals contract's own vectors (its
//! repository's vectors file, as chain-tx's fixture holds it) and the Safe's
//! approval made on Sepolia against the deployed contract; the two prove
//! requests and the body as the routes take them; and `counts` in the
//! handler's order.

use serde_json::json;

use super::*;

fn w32(s: &str) -> B32 {
    parse32(s).unwrap()
}

fn a20(s: &str) -> [u8; 20] {
    keys::hex::decode_fixed::<20>(s).unwrap()
}

/// The approvals contract, CREATE2's address on every chain.
const CONTRACT: &str = "0x9636a7bd8fa653d9cb1a718b7ccceeb97215603e";
/// The devnet's network ID, which the Sepolia approvals were made for.
const DEVNET: &str = "0x53929f81f84ac199d1155e0cff0ae25cc43ca45d7434abdabf675c583f1c02b5";
/// The Safe that approved on Sepolia.
const SAFE: &str = "0x2ac836ee061fadf0d94f9a3c3c9f5a021229b80b";

/// A test address as the contract's vectors make one (`label_address` in
/// its tools/make_vectors.py): the last 20 bytes of keccak256 of the label.
fn label_address(label: &str) -> String {
    keys::hex::encode0x(&tdh_core::keccak::keccak256(label.as_bytes())[12..])
}

// The vectors' signer lists: a key wallet's one entry, and a contract
// wallet's entry 0 with a contract wallet and a key wallet co-signing.
fn key_a() -> String {
    label_address("approvals vectors: key wallet A")
}

fn key_b() -> String {
    label_address("approvals vectors: key wallet B")
}

fn contract_a() -> String {
    label_address("approvals vectors: a test Safe")
}

fn contract_b() -> String {
    label_address("approvals vectors: a second test Safe")
}

fn entry(role: u8, key_type: u8, address: &str) -> ListEntry {
    ListEntry { role, key_type, address: a20(address), wallet: None }
}

fn contracts_list() -> [ListEntry; 3] {
    [entry(0, 3, &contract_a()), entry(2, 3, &contract_b()), entry(2, 1, &key_b())]
}

/// The two lists' hashes are the contract's vectors' (signersHashCases),
/// so they pin the four label addresses as well.
#[test]
fn signers_hash_as_the_contracts_vectors_have_it() {
    let one = [entry(0, 1, &key_a())];
    assert_eq!(h32(&signers_hash(&one)), "0xef3eeeb2b1de684c260a1d4d21b10a9f186231911381eba57cdc953442f32ddf");
    let three = contracts_list();
    assert_eq!(h32(&signers_hash(&three)), "0xa22ac3adb50c4a484566f8e2b9b10f14cdb3346381554bb112fc707c70ae10dd");
    // A role-8 entry adds its wallet's word: 34 bytes, then 66.
    let e0 = ListEntry { role: 0, key_type: 1, address: [1; 20], wallet: None };
    let r8 = ListEntry { role: ROLE_WALLET_COSIGNER, key_type: 1, address: [2; 20], wallet: Some([3; 20]) };
    let mut b = vec![0, 1];
    b.extend_from_slice(&address_word(&[1; 20]));
    b.extend_from_slice(&[8, 1]);
    b.extend_from_slice(&address_word(&[2; 20]));
    b.extend_from_slice(&address_word(&[3; 20]));
    assert_eq!(b.len(), 34 + 66);
    assert_eq!(signers_hash(&[e0, r8]), tdh_core::keccak::keccak256(&b));
    assert_ne!(signers_hash(&[e0, r8]), signers_hash(&[e0, ListEntry { wallet: None, ..r8 }]));
    assert_eq!(EMPTY_CODE_HASH, tdh_core::keccak::keccak256(&[]));
}

/// The Safe's kind-1 approval on Sepolia: id, changeId, slot, and its word
/// as the contract stored it, B 12,310,550 and the Safe proxy's facts.
#[test]
fn the_safes_approval_on_sepolia() {
    let tx_id = w32("0xc65aa08743e4415eb6ebe4a4636a28886acbfcfaa31e3b297249a6cd080dd50f");
    let hash = w32("0x19ca272f0764f429727ec142a41802718cda7f4f9f974c5aac819d3c84a0126a");
    let id = approval_id(&tx_id, &hash);
    assert_eq!(h32(&id), "0xab74f17a952ca3e413d56f19822c4d5fd1181fc964a6eb22aacfa07399c5065f");
    let change = change_id(KIND_TRANSACTION, &id);
    assert_eq!(h32(&change), "0xbac0ef1616f8b55aac91a9a3e6fa14e887de3537db30477be308acea5006b186");
    let at = slot(&a20(SAFE), &w32(DEVNET), &change);
    assert_eq!(h32(&at), "0x46a5cf65cae21f711f57cff440305fd200398ce5edaef350c45899dcf693e722");
    let word = w32("0x0000000000000000000000000000000000000000ab6080600000000000bbd816");
    let a = read_word(&word).unwrap().unwrap();
    assert_eq!(a, Approval { block: 12_310_550, facts: 2_875_228_256 });
    assert!(contract_facts(a.facts));
}

#[test]
fn a_plan_for_each_contract_wallet_of_the_list() {
    let (net, contract, tx_id) = (w32(DEVNET), a20(CONTRACT), [0x7d; 32]);
    let list = contracts_list();
    for wallet in [contract_a(), contract_b()] {
        let p = ApprovalPlan::new(&net, &contract, &a20(&wallet), &tx_id, &list).unwrap();
        assert_eq!(p.signers_hash, signers_hash(&list));
        assert_eq!(p.id, approval_id(&tx_id, &p.signers_hash));
        assert_eq!(p.change_id, change_id(1, &p.id));
        assert_eq!(p.slot, slot(&a20(&wallet), &net, &p.change_id));
    }
    // Both wallets approve one id; each has its own slot.
    let a = ApprovalPlan::new(&net, &contract, &a20(&contract_a()), &tx_id, &list).unwrap();
    let b = ApprovalPlan::new(&net, &contract, &a20(&contract_b()), &tx_id, &list).unwrap();
    assert_eq!((a.id, a.change_id), (b.id, b.change_id));
    assert_ne!(a.slot, b.slot);
    // A key wallet of the list, or a wallet not in it, approves nothing.
    assert_eq!(ApprovalPlan::new(&net, &contract, &a20(&key_b()), &tx_id, &list), None);
    assert_eq!(ApprovalPlan::new(&net, &contract, &a20(SAFE), &tx_id, &list), None);
}

/// The two prove requests and the body, as the prove route and
/// `/v1/draft` take them.
#[test]
fn the_requests_and_the_body() {
    let list = contracts_list();
    let (key_a, contract_a) = (key_a(), contract_a());
    let p = ApprovalPlan::new(&w32(DEVNET), &a20(CONTRACT), &a20(&contract_a), &[0x7d; 32], &list).unwrap();
    // The signer in capitals, which the requests give in lowercase.
    let signer = format!("0x{}", key_a[2..].to_uppercase());
    let ready = p.ready(&signer, None, EthBlockRef::Head);
    assert_eq!(
        serde_json::to_value(ready).unwrap(),
        json!({ "signer": &key_a, "principal": null, "nonce": null, "nonce_lane": 0, "block": "head",
                "prove": { "account": &contract_a } })
    );
    let principal = [0x0c; 32];
    let after = p.after(&key_a, Some(&principal), EthBlockRef::Number(12_310_560));
    let j = serde_json::to_value(&after).unwrap();
    assert_eq!(
        j,
        json!({ "signer": &key_a, "principal": h32(&principal), "nonce": null, "nonce_lane": 0,
                "block": 12_310_560, "prove": { "account": CONTRACT, "slots": [h32(&p.slot)] } })
    );
    // The route reads them back as sent.
    assert_eq!(serde_json::from_value::<EthProveRequest>(j).unwrap(), after);
    assert_eq!(
        p.body(12_310_560, 12_310_549),
        json!({ "wallet": &contract_a, "kind": 1, "id": h32(&p.id), "number": 12_310_560, "codeAt": 12_310_549 })
    );
}

fn account(exists: bool, code_hash: &B32) -> EthProveAccount {
    EthProveAccount {
        address: SAFE.into(),
        exists,
        nonce: 1,
        balance: "0".into(),
        code_hash: h32(code_hash),
        code: None,
    }
}

/// `counts` in the handler's order: the bound, the word (none, not one the
/// contract writes, B above H, a caller with no contract code), then G
/// below B and the wallet's code at G.
#[test]
fn counts_in_the_handlers_order() {
    let (h, b, g, until) = (12_310_560, 12_310_550, 12_310_549, 1_799_971_200);
    let safe = 2_875_228_256;
    let word = |block: u64, facts: u64| {
        let mut w = [0u8; 32];
        w[16..24].copy_from_slice(&facts.to_be_bytes());
        w[24..].copy_from_slice(&block.to_be_bytes());
        w
    };
    let code = account(true, &[0xab; 32]);
    let ok = counts(&word(b, safe), h, until - 1, until, g, &code);
    assert_eq!(ok, Ok(Approval { block: b, facts: safe }));
    assert_eq!(counts(&word(h, safe), h, until - 1, until, g, &code), Ok(Approval { block: h, facts: safe }));
    // Each fault, with every earlier check passing.
    let past = counts(&[0; 32], h, until, until, g, &account(false, &EMPTY_CODE_HASH));
    assert_eq!(past, Err(NotCounted::PastTheBound));
    assert_eq!(counts(&[0; 32], h, 0, until, g, &code), Err(NotCounted::NoApproval));
    let mut high = word(b, safe);
    high[16] = 1;
    assert_eq!(counts(&high, h, 0, until, g, &code), Err(NotCounted::BadWord));
    assert_eq!(counts(&word(0, safe), h, 0, until, g, &code), Err(NotCounted::BadWord));
    assert_eq!(counts(&word(h + 1, safe), h, 0, until, g, &code), Err(NotCounted::BadWord));
    for facts in [0, DELEGATION_FACTS, (1 << 24) | 0x60_0100, (2 << 24) | 0x60_8001, (3 << 24) | 0xef_0000] {
        assert_eq!(counts(&word(b, facts), h, 0, until, g, &code), Err(NotCounted::NotAContract), "{facts:#x}");
    }
    for g in [b, b + 1] {
        assert_eq!(counts(&word(b, safe), h, 0, until, g, &code), Err(NotCounted::CodeTooLate));
    }
    for at_g in [account(false, &[0; 32]), account(true, &EMPTY_CODE_HASH), account(false, &[0xab; 32])] {
        assert_eq!(counts(&word(b, safe), h, 0, until, g, &at_g), Err(NotCounted::NoCodeAtG));
    }
    // The shapes a contract's call records: a length of 1 or 2 with zeros
    // past it, and a first byte other than 0xEF.
    for facts in [(1 << 24) | 0x60_0000, (2 << 24) | 0x60_8000, (3 << 24) | 0x60_8060] {
        assert!(contract_facts(facts), "{facts:#x}");
    }
    assert!(!contract_facts(1 << 56), "past the word's 56 bits");
    assert!(!NotCounted::NoCodeAtG.words().is_empty());
}
