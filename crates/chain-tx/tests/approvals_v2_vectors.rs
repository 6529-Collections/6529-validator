//! Version 2 of the approvals contract (rule version 18, proposed): its
//! vectors file, copied byte for byte from the approvals repository at
//! draft A to vectors/spec/fixtures/approvals-v2-vectors.json and held to
//! its sha256 here, against chain-tx's `approvals`: the contract's
//! constants, the 9 signer lists' signersHash, the 8 code-facts examples
//! and their classes, the word-level shapes the handler must skip, and the
//! 12 cases' ids, changeIds (and the other kinds' changeIds, which must not
//! count), slots, words and topics. Then the four approvals made on
//! Sepolia against the deployed contract, recomputed from their inputs,
//! and the spec vectors' record of them (vectors-approvals.json's
//! `sepolia` section).

use chain_tx::approvals::{self as ap, kind, Approval, Facts, WordFault};
use chain_tx::hash::{address_word, hex, keccak256, uint_word, unhex, unhex32, B32, ZERO32};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURE: &[u8] = include_bytes!("../vectors/spec/fixtures/approvals-v2-vectors.json");
const FIXTURE_SHA256: &str = "36b32bad2e1a08b93704cad8512497ec6360a198b517a816115d523c45eb916a";

fn vectors() -> Value {
    serde_json::from_slice(FIXTURE).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v}"))
}

fn b32(v: &Value) -> B32 {
    unhex32(s(v)).unwrap()
}

fn addr(v: &Value) -> [u8; 20] {
    unhex(s(v)).unwrap().try_into().unwrap()
}

/// A stored word whose facts are the 32-byte big-endian `facts_word` (an
/// event's data), made in block `block`: `(facts << 64) | block`, the bits
/// shifted past 255 lost.
fn word_of(facts_word: &B32, block: u64) -> B32 {
    let mut w = ZERO32;
    w[..24].copy_from_slice(&facts_word[8..]);
    w[24..].copy_from_slice(&block.to_be_bytes());
    w
}

#[test]
fn the_fixture_is_the_approvals_repositorys_file() {
    let sha: String = Sha256::digest(FIXTURE).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, FIXTURE_SHA256);
}

#[test]
fn the_contracts_constants() {
    let v = vectors();
    assert_eq!(hex(&ap::APPROVALS_CONTRACT), s(&v["emitter"]["address"]));
    assert_eq!(s(&v["event"]["signature"]), ap::APPROVED_SIGNATURE);
    assert_eq!(hex(&ap::APPROVED_TOPIC0), s(&v["event"]["topic0"]));
    assert_eq!(keccak256(ap::APPROVED_SIGNATURE.as_bytes()), ap::APPROVED_TOPIC0);
    for (sig, k) in [
        ("approveTransaction(bytes32,bytes32,bytes32)", kind::TRANSACTION),
        ("approveValidatorKeys(bytes32,bytes32)", kind::VALIDATOR_KEYS),
        ("approveProposal(bytes32,bytes32)", kind::PROPOSAL),
    ] {
        let sel = ap::selector(k).unwrap();
        assert_eq!(hex(&sel), s(&v["selectors"][sig]), "{sig}");
        assert_eq!(sel[..], keccak256(sig.as_bytes())[..4], "{sig}");
    }
    // CREATE2 through the deterministic deployment proxy: keccak256(0xff
    // || deployer || salt || initCodeHash), its last 20 bytes.
    let deployer: [u8; 20] = unhex("0x4e59b44847b379578588920ca78fbf26c0b4956c").unwrap().try_into().unwrap();
    let salt = b32(&v["emitter"]["salt"]);
    assert_eq!(salt, keccak256(b"6529chain.approvals.v2"));
    let h = keccak256(&[&[0xff][..], &deployer, &salt, &b32(&v["emitter"]["initCodeHash"])].concat());
    assert_eq!(h[12..], ap::APPROVALS_CONTRACT);
    // The deployed runtime's code hash, as the Sepolia deployment record
    // read it at its block.
    assert_eq!(hex(&ap::RUNTIME_CODE_HASH), "0xe0bc0d94e4ca9c5759bde20769e2f010fdf3577258b778dd1d5c69d89657dcff");
    let ids: Vec<&str> = v["networks"].as_array().unwrap().iter().map(|x| s(&x["networkId"])).collect();
    assert_eq!(ids.len(), 2);
}

/// The 9 signer lists: each entry's encoding (role, keyType, address word)
/// and the list's hash. Order B, the same co-signers out of order, is a
/// list the chain refuses (co-signers ascend), and its hash differs from
/// order A's; so does a co-signer's key type.
#[test]
fn signers_hash_cases() {
    let v = vectors();
    let cases = v["signersHashCases"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    let mut by_name = std::collections::BTreeMap::new();
    for c in cases {
        let name = s(&c["name"]);
        let entries: Vec<(u8, u8, [u8; 20])> = c["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (n(&e["role"]) as u8, n(&e["keyType"]) as u8, addr(&e["address"])))
            .collect();
        let mut encoded = Vec::new();
        for (role, key_type, a) in &entries {
            encoded.push(*role);
            encoded.push(*key_type);
            encoded.extend_from_slice(&address_word(a));
        }
        assert_eq!(hex(&encoded), s(&c["encoded"]), "{name}");
        // No list here holds a role-8 entry: every item is 34 bytes.
        let listed: Vec<ap::ListEntry> = entries.iter().map(|e| ap::ListEntry::new(e.0, e.1, e.2)).collect();
        assert_eq!(keccak256(&encoded), ap::signers_hash(&listed), "{name}");
        assert_eq!(hex(&ap::signers_hash(&listed)), s(&c["signersHash"]), "{name}");
        let cosigners: Vec<[u8; 20]> = entries.iter().filter(|e| e.0 == 2).map(|e| e.2).collect();
        let ascend = ap::cosigners_ascend(&entries[0].2, &cosigners);
        assert_eq!(ascend, !name.starts_with("order B"), "{name}");
        by_name.insert(name.split(':').next().unwrap().to_string(), ap::signers_hash(&listed));
    }
    assert_ne!(by_name["order A"], by_name["order B"]);
    assert_ne!(by_name["key type A"], by_name["key type B"]);
    // A co-signer that is entry 0's wallet is out of order too.
    assert!(!ap::cosigners_ascend(&[1; 20], &[[1; 20]]));
    assert!(!ap::cosigners_ascend(&[1; 20], &[[3; 20], [3; 20]]));
}

/// The 8 code-facts examples: facts from the code, the event's data, the
/// mapping the call writes, and each one's class.
#[test]
fn code_facts_examples() {
    let v = vectors();
    let examples = v["codeFactsExamples"].as_array().unwrap();
    let want = [
        ("no code", Facts::NoCode),
        ("an EIP-7702 account", Facts::Delegation),
        ("a Safe v1.4.1 proxy", Facts::Contract),
        ("code of one byte", Facts::Contract),
        ("code of two bytes", Facts::Contract),
        ("code of three bytes that begin as a delegation does", Facts::Impossible),
        ("code of 24 bytes that begins as a delegation does", Facts::Impossible),
        ("code of 23 bytes that does not begin as a delegation does", Facts::Impossible),
    ];
    assert_eq!(examples.len(), want.len());
    for (x, (prefix, class)) in examples.iter().zip(want) {
        let name = s(&x["name"]);
        assert!(name.starts_with(prefix), "{name}");
        let code = unhex(s(&x["code"])).unwrap();
        let facts = ap::code_facts(&code);
        assert_eq!(facts, n(&x["callerCodeFacts"]), "{name}");
        assert_eq!(code.len() as u64, n(&x["codeLength"]), "{name}");
        assert_eq!(hex(&facts.to_be_bytes()[5..]), s(&x["firstThreeBytes"]), "{name}");
        assert_eq!(hex(&uint_word(facts.into())), s(&x["data"]), "{name}");
        assert_eq!(u64::from(ap::root_of(facts)), n(&x["mappingRoot"]), "{name}");
        assert_eq!(ap::classify_facts(facts), class, "{name}");
    }
    assert_eq!(ap::DELEGATION_FACTS, n(&examples[1]["callerCodeFacts"]));
}

/// The handler's word-level skips: facts with a bit above 55, which put a
/// bit at 120 or above into the word, and a length of 0 with a non-zero
/// prefix. Then the other shapes the contract can't write: a length of 1
/// or 2 with a byte past it, other 0xEF-first values, a zero block, and
/// high bits anywhere.
#[test]
fn shapes_the_handler_must_skip() {
    let v = vectors();
    let skips = v["handlerMustSkip"].as_array().unwrap();
    assert_eq!(skips.len(), 13);
    let data = |why: &str| -> B32 {
        let x = skips.iter().find(|x| s(&x["why"]) == why).unwrap_or_else(|| panic!("{why}"));
        b32(&x["data"])
    };
    let block = 21_000_000;
    let high = word_of(&data("code facts with a bit set above bit 55"), block);
    assert_eq!(high[16], 0x01, "bit 120");
    assert_eq!(ap::decode_word(&high), Err(WordFault::HighBits));
    let no_len = word_of(&data("code facts with a length of zero and a non-zero prefix"), block);
    let got = ap::decode_word(&no_len).unwrap().unwrap();
    assert_eq!(got, Approval { block, facts: 0x0060_8060 });
    assert_eq!(ap::classify_facts(got.facts), Facts::Impossible);
    // Lengths 1 and 2 with a non-zero byte past the length.
    for facts in [0x01fe_0100, 0x01fe_0001, 0x0100_0001, 0x0260_8001] {
        assert_eq!(ap::classify_facts(facts), Facts::Impossible, "0x{facts:x}");
    }
    // And with every byte past the length zero, contracts.
    for facts in [0x0100_0000, 0x01fe_0000, 0x0260_8000, 0x0360_0100] {
        assert_eq!(ap::classify_facts(facts), Facts::Contract, "0x{facts:x}");
    }
    // 0xEF first: only the delegation's 23 bytes classify.
    for facts in [0x01ef_0000, 0x02ef_0100, 0x16ef_0100, 0x17ef_0101, 0x17ef_0000, 0x18ef_0100] {
        assert_eq!(ap::classify_facts(facts), Facts::Impossible, "0x{facts:x}");
    }
    assert_eq!(ap::classify_facts(0x17ef_0100), Facts::Delegation);
    // Facts past 56 bits, which no word decodes to.
    assert_eq!(ap::classify_facts((1 << 56) | 0x0100_0000), Facts::Impossible);
    // B = 0, with or without facts; the zero word is no approval.
    assert_eq!(ap::decode_word(&ap::word(0, 0x01fe_0000)), Err(WordFault::ZeroBlock));
    assert_eq!(ap::decode_word(&ap::word(0, 0)), Ok(None));
    assert_eq!(ap::decode_word(&ZERO32), Ok(None));
    // A bit at 120 or above, each byte of it.
    for at in 0..17 {
        let mut w = ap::word(block, 0x01fe_0000);
        w[at] = 0x80;
        assert_eq!(ap::decode_word(&w), Err(WordFault::HighBits), "byte {at}");
    }
    let mut w = ap::word(0, 0);
    w[0] = 1;
    assert_eq!(ap::decode_word(&w), Err(WordFault::HighBits), "high bits and no block");
    // The highest facts a word holds, bit 119, decode.
    let top = ap::word(1, (1 << 56) - 1);
    assert_eq!(ap::decode_word(&top), Ok(Some(Approval { block: 1, facts: (1 << 56) - 1 })));
}

/// The 12 cases: the id (kind 1's from the transaction and its signer
/// list, kinds 2 and 3 the digest), the changeId and the other two kinds',
/// the topics and data, the mapping, the slot and the other mapping's, the
/// word and what it decodes to, and the calldata's selector.
#[test]
fn the_twelve_cases() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!((cases.len() as u64, n(&v["caseCount"])), (12, 12));
    let mut kinds = [0; 4];
    for c in cases {
        let name = s(&c["name"]);
        let k = n(&c["kind"]) as u8;
        kinds[usize::from(k)] += 1;
        let i = &c["inputs"];
        let (wallet, network_id) = (addr(&i["wallet"]), b32(&i["networkId"]));
        let id = match k {
            kind::TRANSACTION => ap::approval_id(&b32(&i["txId"]), &b32(&i["signersHash"])),
            _ => b32(&i["digest"]),
        };
        assert_eq!(hex(&id), s(&c["id"]), "{name}");
        let change = ap::change_id(k, &id);
        assert_eq!(hex(&change), s(&c["changeId"]), "{name}");
        let negatives = c["negatives"].as_object().unwrap();
        assert_eq!(negatives.len(), 2, "{name}");
        for other in [kind::TRANSACTION, kind::VALIDATOR_KEYS, kind::PROPOSAL].into_iter().filter(|o| *o != k) {
            let theirs = ap::change_id(other, &id);
            assert_eq!(hex(&theirs), s(&negatives[&other.to_string()]), "{name}: kind {other}");
            assert_ne!(theirs, change, "{name}: kind {other}");
        }
        let facts = n(&c["callerCodeFacts"]);
        assert_eq!(facts, ap::code_facts(&unhex(s(&c["callerCode"])).unwrap()), "{name}");
        let four = [ap::APPROVED_TOPIC0, address_word(&wallet), network_id, change];
        let topics: Vec<String> = four.iter().map(|t| hex(&t[..])).collect();
        let theirs: Vec<&str> = c["topics"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(topics, theirs, "{name}");
        assert_eq!(hex(&uint_word(facts.into())), s(&c["data"]), "{name}");
        assert_eq!(hex(&ap::APPROVALS_CONTRACT), s(&c["emitter"]), "{name}");
        let root = ap::root_of(facts);
        assert_eq!(u64::from(root), n(&c["mappingRoot"]), "{name}");
        assert_eq!(hex(&ap::slot(&wallet, &network_id, &change, root)), s(&c["slot"]), "{name}");
        assert_eq!(hex(&ap::slot(&wallet, &network_id, &change, 1 - root)), s(&c["emptySlot"]), "{name}");
        let block = n(&c["blockNumber"]);
        let w = ap::word(block, facts);
        assert_eq!(hex(&w), s(&c["word"]), "{name}");
        assert_eq!(ap::decode_word(&w), Ok(Some(Approval { block, facts })), "{name}");
        let calldata = unhex(s(&c["calldata"])).unwrap();
        assert_eq!(calldata[..4], ap::selector(k).unwrap(), "{name}");
        assert_eq!(calldata[4..36], network_id, "{name}");
    }
    assert_eq!(kinds, [0, 4, 4, 4]);
}

/// One of the four approvals made on Sepolia against the deployed contract,
/// on the devnet's network id, as the deployment record reads them back.
struct Sepolia {
    wallet: &'static str,
    kind: u8,
    /// Kind 1: txId and signersHash; kinds 2 and 3: the digest twice.
    inputs: (&'static str, &'static str),
    id: &'static str,
    change_id: &'static str,
    block: u64,
    facts: u64,
    root: u8,
    slot: &'static str,
    word: &'static str,
}

const DEVNET: &str = "0x53929f81f84ac199d1155e0cff0ae25cc43ca45d7434abdabf675c583f1c02b5";
const KEY_WALLET: &str = "0x26A3f4505145b5E6164260cc868e50ddd9863697";
const SAFE: &str = "0x2Ac836ee061Fadf0d94F9A3C3C9f5A021229B80b";

const SEPOLIA: [Sepolia; 4] = [
    Sepolia {
        wallet: KEY_WALLET,
        kind: 3,
        inputs: (
            "0x92ab0adb48a75695ee0caa8f96f6219995a758e76963a4f7492541dbd86635de",
            "0x92ab0adb48a75695ee0caa8f96f6219995a758e76963a4f7492541dbd86635de",
        ),
        id: "0x92ab0adb48a75695ee0caa8f96f6219995a758e76963a4f7492541dbd86635de",
        change_id: "0xb1009e9d8c2f7e39e43f2da943f788554a9c3a937488170be06f099645fadfeb",
        block: 12_310_548,
        facts: 0,
        root: 1,
        slot: "0xfa851e2da77ff02131b25277d6f535900506466e07948df6f2129821fbb10429",
        word: "0x0000000000000000000000000000000000000000000000000000000000bbd814",
    },
    Sepolia {
        wallet: SAFE,
        kind: 1,
        inputs: (
            "0xc65aa08743e4415eb6ebe4a4636a28886acbfcfaa31e3b297249a6cd080dd50f",
            "0x19ca272f0764f429727ec142a41802718cda7f4f9f974c5aac819d3c84a0126a",
        ),
        id: "0xab74f17a952ca3e413d56f19822c4d5fd1181fc964a6eb22aacfa07399c5065f",
        change_id: "0xbac0ef1616f8b55aac91a9a3e6fa14e887de3537db30477be308acea5006b186",
        block: 12_310_550,
        facts: 2_875_228_256,
        root: 0,
        slot: "0x46a5cf65cae21f711f57cff440305fd200398ce5edaef350c45899dcf693e722",
        word: "0x0000000000000000000000000000000000000000ab6080600000000000bbd816",
    },
    Sepolia {
        wallet: SAFE,
        kind: 2,
        inputs: (
            "0x43f7546abc3b66e3882c96238e57ae975be62ff30e9681d1005961311d118635",
            "0x43f7546abc3b66e3882c96238e57ae975be62ff30e9681d1005961311d118635",
        ),
        id: "0x43f7546abc3b66e3882c96238e57ae975be62ff30e9681d1005961311d118635",
        change_id: "0x736692fa8d526016b72f00c2d76058e6bd162e18f27f4fdc36b040f6587dd670",
        block: 12_310_551,
        facts: 2_875_228_256,
        root: 0,
        slot: "0xd5e40858461ab4e62afa6fbab0676911a85798fa82651a3c07e76d73ca845e83",
        word: "0x0000000000000000000000000000000000000000ab6080600000000000bbd817",
    },
    Sepolia {
        wallet: SAFE,
        kind: 3,
        inputs: (
            "0xf2fd36ece11f19af42fedf9bd58fe5c9c24825bb9300dd87add28d67d360f994",
            "0xf2fd36ece11f19af42fedf9bd58fe5c9c24825bb9300dd87add28d67d360f994",
        ),
        id: "0xf2fd36ece11f19af42fedf9bd58fe5c9c24825bb9300dd87add28d67d360f994",
        change_id: "0x0ebf0944878459e13ce50ae019cd77a0a472c7a30d55e2b3c67ad9275a73a989",
        block: 12_310_552,
        facts: 2_875_228_256,
        root: 0,
        slot: "0x6001d117209c56063836df68c2c9ac56455f91428d0771c8da2f57733aed56cc",
        word: "0x0000000000000000000000000000000000000000ab6080600000000000bbd818",
    },
];

/// The spec's vectors for rule version 18, whose `sepolia` section records
/// the same four calls (approvals_spec_vectors.rs holds the file to its
/// sha256).
const SPEC: &[u8] = include_bytes!("../vectors/spec/vectors-approvals.json");

/// The four Sepolia approvals recomputed: id, changeId, mapping, slot and
/// word. The key wallet's lands in root 1 and classifies as no code, so it
/// never counts; the Safe's three land in root 0 as a contract's, with the
/// Safe proxy example's facts. The spec's record of each, its `sepolia`
/// section in the same order, is checked field by field against them:
/// also its topics, data, the other root's slot, and whether rule version
/// 18 reads it, which takes a kind 1 approval of a contract's alone.
#[test]
fn the_four_sepolia_approvals() {
    let network_id = unhex32(DEVNET).unwrap();
    let safe_facts = n(&vectors()["codeFactsExamples"][2]["callerCodeFacts"]);
    let spec: Value = serde_json::from_slice(SPEC).unwrap();
    let section = spec["sepolia"].as_array().unwrap();
    assert_eq!(section.len(), SEPOLIA.len());
    assert_eq!(b32(&spec["devnetNetworkId"]), network_id);
    for (i, r) in SEPOLIA.iter().enumerate() {
        let wallet: [u8; 20] = unhex(r.wallet).unwrap().try_into().unwrap();
        let (a, b) = (unhex32(r.inputs.0).unwrap(), unhex32(r.inputs.1).unwrap());
        let id = if r.kind == kind::TRANSACTION { ap::approval_id(&a, &b) } else { a };
        assert_eq!(hex(&id), r.id, "{i}");
        let change = ap::change_id(r.kind, &id);
        assert_eq!(hex(&change), r.change_id, "{i}");
        assert_eq!(ap::root_of(r.facts), r.root, "{i}");
        assert_eq!(hex(&ap::slot(&wallet, &network_id, &change, r.root)), r.slot, "{i}");
        let w = ap::word(r.block, r.facts);
        assert_eq!(hex(&w), r.word, "{i}");
        assert_eq!(ap::decode_word(&w), Ok(Some(Approval { block: r.block, facts: r.facts })), "{i}");
        let class = ap::classify_facts(r.facts);
        if r.wallet == KEY_WALLET {
            assert_eq!((r.root, class), (ap::ROOT_WITHOUT_CODE, Facts::NoCode), "{i}");
        } else {
            assert_eq!((r.root, class, r.facts), (ap::ROOT_WITH_CODE, Facts::Contract, safe_facts), "{i}");
        }
        let c = &section[i];
        assert_eq!((addr(&c["wallet"]), n(&c["kind"]), n(&c["block"])), (wallet, u64::from(r.kind), r.block), "{i}");
        assert_eq!((s(&c["id"]), s(&c["changeId"]), n(&c["facts"])), (r.id, r.change_id, r.facts), "{i}");
        assert_eq!((n(&c["mappingRoot"]), s(&c["slot"]), s(&c["word"])), (u64::from(r.root), r.slot, r.word), "{i}");
        let named = match class {
            Facts::NoCode => "noCode",
            Facts::Contract => "contract",
            _ => "another class",
        };
        assert_eq!(s(&c["class"]), named, "{i}");
        let four = [ap::APPROVED_TOPIC0, address_word(&wallet), network_id, change];
        let topics: Vec<String> = four.iter().map(|t| hex(&t[..])).collect();
        let theirs: Vec<&str> = c["topics"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(topics, theirs, "{i}");
        assert_eq!(hex(&uint_word(r.facts.into())), s(&c["data"]), "{i}");
        assert_eq!(hex(&ap::slot(&wallet, &network_id, &change, 1 - r.root)), s(&c["otherRootSlot"]), "{i}");
        let read = r.kind == kind::TRANSACTION && class == Facts::Contract;
        assert_eq!(c["readOnChain"].as_bool(), Some(read), "{i}");
    }
    assert_eq!(SEPOLIA.iter().filter(|r| r.wallet == KEY_WALLET).count(), 1);
}

/// Sepolia block 12,435,791. Two RPC providers returned the same finalized
/// block hash and state root. The fixture contains its RLP header and the
/// nodes from eth_getProof for the v2 address and SEPOLIA's slots in order.
/// This checks the storage side of the proof at H. An approval also needs
/// proof of the wallet's code at G before the call and a valid transaction.
#[test]
fn the_sepolia_header_commits_to_all_four_words() {
    use chain_tx::eth_proof::{self as ep, Walk};

    fn nodes(proof: &Value) -> Vec<Vec<u8>> {
        proof.as_array().unwrap().iter().map(|node| unhex(s(node)).unwrap()).collect()
    }

    fn present(root: &B32, path: &[u8], proof: &[Vec<u8>]) -> Vec<u8> {
        let Walk::Present(value) = ep::verify(root, path, 0, proof, true).unwrap() else {
            panic!("expected a complete proof of inclusion");
        };
        value
    }

    let capture: Value = serde_json::from_slice(include_bytes!("fixtures/approvals-sepolia.json")).unwrap();
    let raw = unhex(s(&capture["header"])).unwrap();
    assert_eq!(hex(&keccak256(&raw)), "0x7b9e722c5a8dea92872a9f8d868845fb9834e6cc59d681aa05a25e29f2c450fa");
    // Sepolia already uses Amsterdam's 23 items. Rule 20 still takes 21.
    assert!(!chain_tx::versions::definition(20).unwrap().amsterdam_headers);
    assert!(ep::header_fields(&raw, &ep::HEADER_ITEMS).is_err());
    let h = ep::header_fields(&raw, &ep::AMSTERDAM_HEADER_ITEMS).unwrap();
    assert_eq!(h.number, 12_435_791);
    let path = ep::path_state(&ap::APPROVALS_CONTRACT);
    let account = ep::value_state(&present(&h.state_root, &path, &nodes(&capture["accountProof"]))).unwrap();
    assert_eq!(account.code_hash, ap::RUNTIME_CODE_HASH);

    let devnet = unhex32(DEVNET).unwrap();
    let launch = chain_tx::ids::NETWORK_ID_CHAIN_1;
    let proofs = capture["storageProofs"].as_array().unwrap();
    assert_eq!(proofs.len(), SEPOLIA.len());
    for (r, proof) in SEPOLIA.iter().zip(proofs) {
        let wallet = unhex(r.wallet).unwrap().try_into().unwrap();
        let change = unhex32(r.change_id).unwrap();
        let path = |net| ep::path_storage(&ap::slot(&wallet, net, &change, r.root));
        let proof = nodes(proof);
        let word = ep::value_storage(&present(&account.storage_root, &path(&devnet), &proof)).unwrap();
        assert_eq!(hex(&word), r.word);
        // A contract's word has the expected shape even for kinds 2 and 3.
        // The separate body check still admits only kind 1.
        if r.root == ap::ROOT_WITH_CODE {
            assert_eq!(ap::check_word(&word, h.number), Ok(Approval { block: r.block, facts: r.facts }));
        } else {
            assert!(ap::check_word(&word, h.number).is_err());
        }
        // The same evidence cannot establish a launch-network approval.
        let other = ep::verify(&account.storage_root, &path(&launch), 0, &proof, true);
        assert!(!matches!(other, Ok(Walk::Present(_))));
    }
}
