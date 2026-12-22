//! CHAIN-SPEC section 8's vectors, the parts that are
//! chain-tx's: section 8's result codes and names, the one
//! authorization's possession-proof digests and keyIds (8.1), its
//! `authVersion` rule, the Participation bits a block's votes set (8.3),
//! the ChainKeyPoP tag, the log rule set 7.7 and 8.8 run under passing
//! 3.2's section 8 bounds, and the items' codecs and digests: the AUTH
//! items and the authorization's EIP-712 digest, the vote and its digest,
//! a VOTES item and a piece, the FAULTS items of kinds 1 to 4 with 8.5's
//! staged evidence, its sizes and work, the evidence bundle's codec and
//! its chunks, id and largest size, and the genesis roster file. The
//! roster, committees, the votes' and faults' checks, the staged records'
//! life and finality read state and are chain-exec's; the records' bytes
//! are chain-state's.

use chain_tx::codes;
use chain_tx::consensus::{
    self, ChainCheckpoint, ChainVote, CommitteeAggregate, Evidence, ParticipationError, VoteItem,
};
use chain_tx::hash::{keccak256, tag, unhex, Abi, B32};
use chain_tx::ids;
use chain_tx::ops;
use chain_tx::rules::{RuleSetKind, Rules};
use chain_tx::schema::Ty;
use chain_tx::work::Prices;
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

fn b32(v: &Value) -> B32 {
    bytes(v).try_into().unwrap()
}

#[test]
fn the_codes() {
    // Every code section 8 uses, under its name in `codes`' registry: its
    // 21 and, from draft A, 7.3's 0x0413 and 0x0414, which 8.3's checks 1
    // and 2 give; from draft B 0x2C0C RANDAO_REVEAL (2.8 step 2).
    let v = vectors();
    let x = v["8"]["codes"].as_object().unwrap();
    // draft C: 0x2C1B AUTH_LIST_FULL, 8.1's check 12; draft D: 8.5's staged
    // evidence, 0x2C23 to 0x2C26; draft E: the eight between them, rule
    // version 2's join rules' four, 0x2C1C to 0x2C1F, with 0x2C19 and FAULTS'
    // 0x2C20 to 0x2C22, which these crates had; draft F: 0x2C27 GENESIS_FILES
    // and 0x2C28 AUTH_REF_BLOCK.
    assert_eq!(x.len(), 39);
    assert_eq!((s(&x["0x2C27"]), s(&x["0x2C28"])), ("GENESIS_FILES", "AUTH_REF_BLOCK"));
    assert_eq!((codes::GENESIS_FILES, codes::AUTH_REF_BLOCK), (0x2C27, 0x2C28));
    assert_eq!(s(&x["0x2C1B"]), "AUTH_LIST_FULL");
    assert_eq!(
        (s(&x["0x2C1C"]), s(&x["0x2C1D"]), s(&x["0x2C1E"]), s(&x["0x2C1F"])),
        ("AUTH_GRANT_CLOSED", "REJOIN_DAY", "REJOIN_KEY", "REJOIN_NOT_DUE")
    );
    assert_eq!(
        (codes::AUTH_GRANT_CLOSED, codes::REJOIN_DAY, codes::REJOIN_KEY, codes::REJOIN_NOT_DUE),
        (0x2C1C, 0x2C1D, 0x2C1E, 0x2C1F)
    );
    assert_eq!(
        (s(&x["0x2C23"]), s(&x["0x2C24"]), s(&x["0x2C25"]), s(&x["0x2C26"])),
        ("STAGED_FORM", "STAGED_HELD", "DESC_INCOMPLETE", "STAGED_LIMIT")
    );
    assert_eq!(s(&x["0x2C0C"]), "RANDAO_REVEAL");
    assert_eq!((s(&x["0x0413"]), s(&x["0x0414"])), ("VOTE_DAY_CLOSED", "VOTE_SLOT_ZERO"));
    for (code, name) in x {
        let c = u16::from_str_radix(code.trim_start_matches("0x"), 16).unwrap();
        assert_eq!(codes::name(c), s(name), "{code}");
    }
}

#[test]
fn the_possession_proofs() {
    // Each key's keyId from its 48-byte public key, and the digest its
    // proof signs: NETWORK_ID, the keyId and the signing wallet, under
    // ChainKeyPoP's tag, not P53's popDigest under registryDomain.
    let v = vectors();
    let a = &v["8"]["authorization"];
    let auth = &a["authorization"];
    let wallet: [u8; 20] = bytes(&auth["wallet"]).try_into().unwrap();
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let keys = auth["keys"].as_array().unwrap();
    let pops = a["pops"].as_array().unwrap();
    assert_eq!((keys.len(), pops.len()), (2, 2));
    for (k, p) in keys.iter().zip(pops) {
        let pubkey: [u8; 48] = bytes(&k["pubkey"]).try_into().unwrap();
        let key_id = consensus::validator_key_id(&pubkey);
        assert_eq!(key_id, b32(&p["keyId"]));
        assert_eq!(key_id, ids::key_id(4, &pubkey));
        assert_eq!(consensus::pop_digest(&nid, &key_id, &wallet), b32(&p["digest"]));
        assert_eq!(s(&k["pop"]), s(&p["pop"]));
        // Bound to this chain: another NETWORK_ID, or registryDomain in
        // its place, gives another digest.
        let other = b32(&v["1"]["network"]["devnet"]["networkId"]);
        assert_ne!(consensus::pop_digest(&other, &key_id, &wallet), b32(&p["digest"]));
        assert_ne!(consensus::pop_digest(&b32(&a["registryDomain"]), &key_id, &wallet), b32(&p["digest"]));
    }
    assert_eq!(tag("6529.ChainKeyPoP.v1"), b32(&v["tags"]["6529.ChainKeyPoP.v1"]));
    // The twin in crates/keys (`digests::chain_pop_digest`, branch
    // the reference, tests/vectors/chain-pop.json)
    // takes the same five cases from this section: the two above, the
    // limitedKey and keyMove authorizations' keys, and the AUTH_POP
    // refusal's proof, made for another wallet. Its digests for the last
    // three, which vectors.json does not state, are these.
    let one = |auth: &Value| -> (B32, [u8; 20]) {
        let pubkey: [u8; 48] = bytes(&auth["keys"][0]["pubkey"]).try_into().unwrap();
        (consensus::validator_key_id(&pubkey), bytes(&auth["wallet"]).try_into().unwrap())
    };
    for (auth, key_id, digest) in [
        (
            &a["limitedKey"]["authorization"],
            "0x4727ab5f7e600fd98a7fd1a0483ffbf49a6ccc9ed4e9224d74a845955f09c039",
            "0x00fa77d01e802bb6c5b08d81312e01c83238604042ea4883b0516bd9e5c850c0",
        ),
        (
            &v["8"]["keyMove"]["authorization"],
            "0xb3c0f41b7e96fd602148795a4459ff28fee671c504ea261f1c256768111a070c",
            "0x0204d11d5a9f5dd3e31c7accd9de13f78bf0ba993f9936201117cd65558dcfa0",
        ),
    ] {
        let (id, w) = one(auth);
        assert_eq!(id, unhex(key_id).unwrap().as_slice());
        assert_eq!(consensus::pop_digest(&nid, &id, &w), b32(&Value::String(digest.into())));
    }
    // The refusal: the item's first key's proof signs its digest for
    // another wallet, so it does not verify over the authorization's
    // (0x2C12 AUTH_POP, field 7, the first key).
    let refused = a["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "a possession proof for another wallet")
        .unwrap();
    assert_eq!(refused["refusal"]["code"].as_u64(), Some(u64::from(codes::AUTH_POP)));
    assert_eq!(
        refused["refusal"]["detail"].as_u64(),
        Some(u64::from(codes::Reject::field(codes::AUTH_POP, 7, 1).detail))
    );
    let first = b32(&a["pops"][0]["keyId"]);
    // The reference's test wallet "another wallet": its secp256k1 key is
    // keccak256("P61 consensus wallet another wallet") (vectors_consensus.py).
    let sk = k256::ecdsa::SigningKey::from_slice(&keccak256(b"P61 consensus wallet another wallet")).unwrap();
    let point = sk.verifying_key().to_encoded_point(false);
    let another: [u8; 20] = keccak256(&point.as_bytes()[1..])[12..].try_into().unwrap();
    let signed = consensus::pop_digest(&nid, &first, &another);
    assert_eq!(
        signed,
        b32(&Value::String("0x1f98668b432dc87c9b845060b2a7cd8c6d90c4a3226b7a06d915f008ae755c57".into()))
    );
    assert_ne!(signed, b32(&a["pops"][0]["digest"]));
    // authVersion above the account's last, 0 when it has none (check 7).
    let version = auth["authVersion"].as_u64().unwrap();
    assert_eq!(consensus::check_auth_version(version, 0), Ok(()));
    assert_eq!(consensus::check_auth_version(version, version).map_err(|r| r.code), Err(codes::AUTH_VERSION));
}

#[test]
fn the_participation_bits() {
    // A block whose signers have roster indices 1, 5 and 6 of twelve
    // writes two bytes, the second 0 (8.3, `lowBits`).
    let v = vectors();
    let x = &v["8"]["votes"]["lowBits"];
    let n = x["rosterEntries"].as_u64().unwrap() as u32;
    let signers: Vec<u32> = x["signers"].as_array().unwrap().iter().map(|i| i.as_u64().unwrap() as u32).collect();
    let bits = consensus::participation_bits(n, signers.iter().copied()).unwrap();
    assert_eq!(bits, bytes(&x["bits"]));
    assert_eq!(consensus::check_participation(&bits, n), Ok(()));
    for i in 0..n {
        assert_eq!(consensus::participates(&bits, i), signers.contains(&i), "index {i}");
    }
    // The record's value is the bits, as chain-state stores a `bytes`
    // field: its length, then the bits.
    let value = bytes(&x["valueBytes"]);
    assert_eq!(&value[4..8], &(bits.len() as u32).to_be_bytes());
    assert_eq!(&value[8..], &bits[..]);
    assert_eq!(consensus::check_participation(&[0x62, 0x10], n), Err(ParticipationError::PastTheRoster));
}

#[test]
fn the_log_rules_pass_section_8s_bounds() {
    // 7.7's and 8.8's logs run four 6-hour slots a day, two an epoch, so
    // their rule set sets the roster and the committees to fit (3.2).
    let v = vectors();
    let x = &v["8"]["logRules"];
    let n = |k: &str| x[k].as_u64().unwrap();
    let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    r.slot_ms = n("slotMs") as u32;
    r.slots_per_epoch = n("slotsPerEpoch") as u16;
    // Rule version 1's own roster and fix time do not fit that clock.
    assert!(r.faults().iter().any(|f| f.starts_with("maxRosterKeys")), "{:?}", r.faults());
    r.committee_cap = n("committeeCap") as u16;
    r.max_committees_per_slot = n("maxCommitteesPerSlot") as u16;
    r.max_roster_keys = n("maxRosterKeys") as u16;
    r.roster_fix_ms = n("rosterFixMs") as u32;
    // The clock's own rules (the vote deadline inside the slot) are 7.7's
    // stand-ins; section 8's bounds all hold.
    let section_8 = ["maxRosterKeys", "rosterFixMs", "a slot's whole vote", "committeeCap x", "maxCommitteesPerSlot"];
    let left: Vec<String> = r.faults().into_iter().filter(|f| section_8.iter().any(|p| f.starts_with(p))).collect();
    assert_eq!(left, Vec::<String>::new());
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn vote_of(j: &Value) -> ChainVote {
    let cp = |c: &Value| ChainCheckpoint { epoch: n(&c["epoch"]), root: b32(&c["root"]) };
    ChainVote {
        slot: n(&j["slot"]),
        head: b32(&j["head"]),
        source: cp(&j["source"]),
        target: cp(&j["target"]),
        roster_root: b32(&j["rosterRoot"]),
    }
}

fn nid(v: &Value) -> B32 {
    b32(&v["1"]["network"]["validator2"]["networkId"])
}

fn code_of(r: Result<impl std::fmt::Debug, codes::Reject>) -> u16 {
    r.expect_err("a refusal").code
}

#[test]
fn the_votes() {
    // The signed vote's 152 CE bytes and its digest, a VOTES item of six
    // counts, and the network's piece of one committee (8.3).
    let v = vectors();
    let x = &v["8"]["votes"];
    let vote = vote_of(&x["vote"]);
    assert_eq!(vote.encode(), bytes(&x["voteBytes"]));
    assert_eq!(vote.encode().len(), 152);
    assert_eq!(vote.digest(&nid(&v)), b32(&x["digest"]));
    let it = &x["item"];
    let item = VoteItem {
        vote: vote_of(&it["vote"]),
        committees: n(&it["committees"]) as u16,
        counts: it["counts"].as_array().unwrap().iter().map(|c| n(c) as u16).collect(),
        signature: bytes(&it["signature"]).try_into().unwrap(),
    };
    let raw = bytes(&x["itemBytes"]);
    assert_eq!(item.encode(), Ok(raw.clone()));
    assert_eq!(VoteItem::decode(&raw), Ok(item.clone()));
    assert_eq!(raw.len() as u64, consensus::VOTE_ITEM_FIXED + 2 * item.counts.len() as u64);
    let p = &x["piece"];
    let piece = CommitteeAggregate {
        vote: vote_of(&p["vote"]),
        committee: n(&p["committee"]) as u16,
        counts: bytes(&p["counts"]),
        signature: bytes(&p["signature"]).try_into().unwrap(),
    };
    let raw = bytes(&x["pieceBytes"]);
    assert_eq!(piece.encode(), Ok(raw.clone()));
    assert_eq!(CommitteeAggregate::decode(&raw), Ok(piece.clone()));
    // A piece and a byte more, and one of 4,097 counts, one past its
    // maximum: refused in CE both ways (0x0109, field 3).
    let mut long = raw.clone();
    long.push(0);
    assert_eq!(code_of(CommitteeAggregate::decode(&long)), codes::TRAILING_BYTES);
    let counts_at = 152 + 2;
    assert_eq!(raw[counts_at..counts_at + 4], (piece.counts.len() as u32).to_be_bytes());
    let mut over = raw[..counts_at].to_vec();
    over.extend(4_097u32.to_be_bytes());
    over.extend(vec![1u8; 4_097]);
    over.extend(&piece.signature);
    assert_eq!(CommitteeAggregate::decode(&over), Err(codes::Reject::field(codes::FIELD_BOUND, 3, 0)));
    let crowded = CommitteeAggregate { counts: vec![1; 4_097], ..piece };
    assert_eq!(crowded.encode(), Err(codes::Reject::field(codes::FIELD_BOUND, 3, 0)));
    // Each refusal's items decode: its rules read more than the bytes.
    for r in x["refusals"].as_array().unwrap() {
        for i in r["items"].as_array().unwrap() {
            assert!(VoteItem::decode(&bytes(i)).is_ok(), "{}", s(&r["name"]));
        }
    }
    // Bytes that hold an item and more, or less, do not decode.
    let mut long = bytes(&x["itemBytes"]);
    long.push(0);
    assert_eq!(code_of(VoteItem::decode(&long)), codes::TRAILING_BYTES);
    assert!(VoteItem::decode(&long[..long.len() - 2]).is_err());
    let too_many = VoteItem { counts: vec![1; 4_097], ..item };
    assert_eq!(code_of(too_many.encode()), codes::FIELD_BOUND);
}

/// The fields of an authorization the vectors give as JSON, its limited
/// key aside.
fn check_auth(a: &consensus::Authorization, j: &Value) {
    assert_eq!(a.wallet.to_vec(), bytes(&j["wallet"]));
    assert_eq!((a.principal, a.auth_version), (b32(&j["principal"]), n(&j["authVersion"])));
    assert_eq!((a.ref_block_number, a.ref_block_hash), (n(&j["refBlockNumber"]), b32(&j["refBlockHash"])));
    assert_eq!(a.machine_group, b32(&j["machineGroup"]));
    assert_eq!(a.wallet_signature.to_vec(), bytes(&j["walletSignature"]));
    let keys = j["keys"].as_array().unwrap();
    assert_eq!(a.keys.len(), keys.len());
    for (k, jk) in a.keys.iter().zip(keys) {
        assert_eq!(k.pubkey.to_vec(), bytes(&jk["pubkey"]));
        assert_eq!(k.share, n(&jk["share"]) as u16);
        assert_eq!(k.pop.to_vec(), bytes(&jk["pop"]));
    }
}

#[test]
fn the_authorization_items() {
    // The AUTH item of two keys, 496 bytes: 204 and 146 a key (8.1). Its
    // EIP-712 type, domain and digest, which the wallet signed; the item
    // with a limited key, whose grantId is H("6529.AuthGrant.v1",
    // digest); keyMove's item; and an item of kind 2 (0x2C10).
    let v = vectors();
    let x = &v["8"]["authorization"];
    let raw = bytes(&x["itemBytes"]);
    let a = consensus::decode_auth_item(&raw).unwrap();
    check_auth(&a, &x["authorization"]);
    assert!(a.limited_key.is_none());
    assert_eq!(consensus::encode_auth_item(&a), Ok(raw.clone()));
    assert_eq!(raw.len() as u64, n(&x["itemLength"]));
    // Without a limited key, the item's own 204 bytes and 146 a key.
    assert_eq!(raw.len() as u64, 204 + consensus::AUTH_ITEM_PER_KEY * 2);
    assert_eq!(n(&x["sizes"]["fixed"]), consensus::AUTH_ITEM_FIXED);
    assert_eq!(n(&x["sizes"]["perKey"]), consensus::AUTH_ITEM_PER_KEY);
    let r = consensus::registry();
    assert_eq!(r.encode_type("ValidatorAuthorization"), s(&x["typeString"]));
    assert_eq!(r.type_hash("ValidatorAuthorization"), b32(&x["typeHash"]));
    assert_eq!(consensus::registry_domain(), b32(&x["registryDomain"]));
    assert_eq!(consensus::auth_domain_separator(&consensus::registry_domain()), b32(&x["domainSeparator"]));
    // The separator takes its salt (rc.16): another family's is another
    // separator. The chain's own digest takes the configured family's
    // (8.1, rc.17's item 11): the vector's is the
    // main family's, and a devnet's salt gives another.
    let devnet = chain_tx::hash::Abi::tagged("6529.RegistryDomain.v1")
        .bytes32(&chain_tx::hash::keccak256(b"6529-validator-devnet"))
        .hash();
    assert_ne!(consensus::auth_domain_separator(&devnet), b32(&x["domainSeparator"]));
    assert_eq!(consensus::PURPOSE, s(&x["purpose"]));
    let digest = a.digest(&nid(&v), &consensus::registry_domain());
    assert_ne!(a.digest(&nid(&v), &devnet), digest, "a devnet family's salt");
    assert_eq!(digest, b32(&x["digest"]));
    assert_eq!(chain_tx::sig::recover_secp256k1(&digest, &a.wallet_signature), Ok(a.wallet));
    // With a limited key.
    let lk = &x["limitedKey"];
    let raw = bytes(&lk["itemBytes"]);
    let l = consensus::decode_auth_item(&raw).unwrap();
    check_auth(&l, &lk["authorization"]);
    let g = l.limited_key.as_ref().expect("a limited key");
    let jg = &lk["authorization"]["limitedKey"];
    assert_eq!(u64::from(g.grantee_kind), n(&jg["granteeKind"]));
    assert_eq!(g.grantee, b32(&jg["grantee"]));
    assert_eq!(u64::from(g.grantee_key_type), n(&jg["granteeKeyType"]));
    assert_eq!(g.ops, jg["ops"].as_array().unwrap().iter().map(|o| n(o) as u16).collect::<Vec<_>>());
    assert_eq!(g.budgets.len(), jg["budgets"].as_array().unwrap().len());
    assert_eq!(consensus::encode_auth_item(&l), Ok(raw));
    let grant_id = Abi::tagged("6529.AuthGrant.v1").bytes32(&l.digest(&nid(&v), &consensus::registry_domain())).hash();
    assert_eq!(grant_id, b32(&lk["grantId"]));
    // keyMove's item.
    let km = &v["8"]["keyMove"];
    let raw = bytes(&km["itemBytes"]);
    let k = consensus::decode_auth_item(&raw).unwrap();
    check_auth(&k, &km["authorization"]);
    assert_eq!(consensus::encode_auth_item(&k), Ok(raw));
    // Kind 2, which rule version 1 does not define; an item too short to
    // hold a kind; bytes past the item.
    let refusals = x["refusals"].as_array().unwrap();
    let kind2 = refusals.iter().find(|r| s(&r["name"]).starts_with("kind 2")).unwrap();
    assert_eq!(n(&kind2["refusal"]["code"]), u64::from(codes::AUTH_KIND));
    assert_eq!(code_of(consensus::decode_auth_item(&bytes(&kind2["item"]))), codes::AUTH_KIND);
    assert_eq!(code_of(consensus::decode_auth_item(&[0x01])), codes::AUTH_KIND);
    let mut long = bytes(&x["itemBytes"]);
    long.push(0);
    assert_eq!(code_of(consensus::decode_auth_item(&long)), codes::TRAILING_BYTES);
    // Every other refusal's item decodes: its checks read more.
    for r in refusals.iter().filter(|r| !s(&r["name"]).starts_with("kind 2")) {
        assert!(consensus::decode_auth_item(&bytes(&r["item"])).is_ok(), "{}", s(&r["name"]));
    }
    // 65 keys, one past the list's maximum: refused in CE both ways, and
    // by try_digest, as encode refuses it (0x0109, field 7).
    let raw = bytes(&x["itemBytes"]);
    let keys_at = 2 + 20 + 32 + 8 + 8 + 32 + 32;
    assert_eq!(raw[keys_at..keys_at + 4], 2u32.to_be_bytes());
    let key = &raw[keys_at + 4..keys_at + 4 + consensus::AUTH_ITEM_PER_KEY as usize];
    let mut many = raw[..keys_at].to_vec();
    many.extend(65u32.to_be_bytes());
    for _ in 0..65 {
        many.extend(key);
    }
    many.extend(&raw[keys_at + 4 + 2 * consensus::AUTH_ITEM_PER_KEY as usize..]);
    assert_eq!(consensus::decode_auth_item(&many), Err(codes::Reject::field(codes::FIELD_BOUND, 7, 0)));
    let mut big = a.clone();
    big.keys = vec![a.keys[0]; 65];
    assert_eq!(consensus::encode_auth_item(&big), Err(codes::Reject::field(codes::FIELD_BOUND, 7, 0)));
    assert_eq!(
        big.try_digest(&nid(&v), &consensus::registry_domain()),
        Err(codes::Reject::field(codes::FIELD_BOUND, 7, 0))
    );
    let main = consensus::registry_domain();
    assert_eq!(a.try_digest(&nid(&v), &main), Ok(a.digest(&nid(&v), &main)));
    // A limited key whose ops are not ascending, a set CE refuses: encode
    // and try_digest refuse it alike.
    let mut unsorted = l.clone();
    let g = unsorted.limited_key.as_mut().unwrap();
    g.ops = vec![0x0902, 0x0901];
    assert!(unsorted.encode().is_err());
    assert_eq!(
        unsorted.try_digest(&nid(&v), &consensus::registry_domain()).map_err(|r| r.code),
        unsorted.encode().map(|_| [0; 32]).map_err(|r| r.code)
    );
    // A present limited key that is its struct's zero value: P28's
    // optional holds no zero, 0x0101. The reference reads a zero grant as
    // absent (has_limited), so a value holding one is the authorization
    // without it: the same bytes, the same digest, and decoded, none.
    let tag_at = raw.len() - 66;
    assert_eq!(raw[tag_at], 0, "absent: the option's tag");
    let r = consensus::registry();
    let zero = r.zero(&Ty::Struct("CapabilityGrantBody"));
    let zero_ce = r.encode_vec(&Ty::Struct("CapabilityGrantBody"), &zero).unwrap();
    let present = [&raw[..tag_at], &[1], &zero_ce[..], &raw[tag_at + 1..]].concat();
    assert_eq!(code_of(consensus::decode_auth_item(&present)), codes::MALFORMED);
    let zero_grant = ops::CapabilityGrant {
        grantee_kind: 0,
        grantee: [0; 32],
        grantee_key_type: 0,
        grantee_public_key: Vec::new(),
        ops: Vec::new(),
        flags: 0,
        scopes: Vec::new(),
        budgets: Vec::new(),
        not_before: 0,
        expires_at: 0,
        accept_mode: 0,
    };
    let with_zero = consensus::Authorization { limited_key: Some(zero_grant), ..a.clone() };
    assert_eq!(with_zero.limited(), None);
    assert_eq!(consensus::encode_auth_item(&with_zero), Ok(raw.clone()));
    let main = consensus::registry_domain();
    assert_eq!(
        with_zero.digest(&nid(&v), &main),
        a.digest(&nid(&v), &main),
        "a zero grant is no limited key in the digest"
    );
    assert_eq!(consensus::decode_auth_item(&raw).map(|d| d.limited_key), Ok(None));
    assert!(l.limited().is_some());
}

/// 8.5's FAULTS items (vector `faults`): every
/// evidence a refusal or a fault carries decodes and comes back byte for
/// byte, the double vote and the 20 kind-1 refusals among them (F3's and
/// F2's with their kind-3 registrations, draft H), whose
/// EvidenceVote now holds a description inline (move 2: they were held
/// until this codec landed); an evidence kind of 5 (0x2C20); the kind's
/// bytes; a vote's and a header's bounds.
#[test]
fn the_fault_items() {
    let v = vectors();
    let x = &v["8"]["faults"];
    let refusals = x["refusals"].as_array().unwrap();
    let kind = |r: &Value| u16::from_be_bytes(bytes(&r["evidence"])[..2].try_into().unwrap());
    let of_kind = |k: u16| refusals.iter().filter(|&r| kind(r) == k).count();
    assert_eq!((of_kind(1), of_kind(2), of_kind(5), refusals.len()), (20, 8, 1, 29));
    // F3's and F2's registrations: one key each, kind 3, back byte for byte.
    let regs: Vec<&str> = refusals.iter().filter(|r| r.get("registration").is_some()).map(|r| s(&r["name"])).collect();
    assert_eq!(regs, ["a roster key named as foreign", "one roster key described twice, by its bit and as foreign"]);
    for r in refusals.iter().filter(|r| r.get("registration").is_some()) {
        let raw = bytes(&r["registration"]);
        let e = consensus::decode_fault_item(&raw).unwrap();
        assert!(matches!(&e, Evidence::Keys(k) if k.len() == 1), "{}", s(&r["name"]));
        assert_eq!(consensus::encode_fault_item(&e).as_deref(), Ok(&raw[..]), "{}", s(&r["name"]));
    }
    // The double vote and every refusal of kinds 1 and 2: its bytes back.
    let cases = std::iter::once(("doubleVote", &x["doubleVote"]))
        .chain(std::iter::once(("doubleProposal", &x["doubleProposal"])))
        .chain(refusals.iter().filter(|&r| kind(r) != 5).map(|r| (s(&r["name"]), r)));
    // Each one this codec refuses is named, so the cases held until move
    // 2 show by name if its EvidenceVote goes back.
    let (mut votes, mut refused) = (0, Vec::new());
    for (name, r) in cases {
        let raw = bytes(&r["evidence"]);
        match consensus::decode_fault_item(&raw) {
            Ok(e) => {
                votes += usize::from(matches!(e, Evidence::Votes { .. }));
                assert_eq!(consensus::encode_fault_item(&e).as_deref(), Ok(&raw[..]), "{name}");
            }
            Err(e) => refused.push(format!("{name}: {e:?}")),
        }
    }
    assert!(
        refused.is_empty(),
        "{} refused:
{}",
        refused.len(),
        refused.join(
            "
"
        )
    );
    assert_eq!(votes, 21, "the double vote and the 20 kind-1 refusals");
    // Inline descriptions, no staged one among them.
    let Evidence::Votes { key_id, a, b } = consensus::decode_fault_item(&bytes(&x["doubleVote"]["evidence"])).unwrap()
    else {
        panic!("a double vote")
    };
    assert_eq!(key_id, b32(&x["keyId"]));
    assert!(!a.is_staged() && !b.is_staged() && a.desc.foreign.is_empty());
    assert_eq!((a.check_staged_form(2), b.check_staged_form(3)), (Ok(()), Ok(())));
    let raw = bytes(&x["doubleVote"]["evidence"]);
    assert_eq!(raw.len() as u64, 2 + 32 + a.encoded_len() + b.encoded_len());
    let long = [raw.clone(), vec![0]].concat();
    assert_eq!(code_of(consensus::decode_fault_item(&long)), codes::TRAILING_BYTES);
    // A vote past a bound, named by its field: the first when both are.
    let (a, b) = (*a, *b);
    let pair = |a: &consensus::EvidenceVote, b: &consensus::EvidenceVote| {
        consensus::encode_fault_item(&Evidence::Votes { key_id, a: Box::new(a.clone()), b: Box::new(b.clone()) })
    };
    let mut many = a.clone();
    many.parts = vec![[0; 32]; 17];
    assert_eq!(pair(&many, &b), Err(codes::Reject::field(codes::FIELD_BOUND, 2, 0)));
    assert_eq!(pair(&a, &many), Err(codes::Reject::field(codes::FIELD_BOUND, 3, 0)));
    assert_eq!(pair(&many, &many), Err(codes::Reject::field(codes::FIELD_BOUND, 2, 0)));
    let mut wide = a.clone();
    wide.desc.bits = vec![0; 4_001];
    assert_eq!(pair(&a, &wide), Err(codes::Reject::field(codes::FIELD_BOUND, 3, 0)));
    wide.desc.bits = vec![0; 4_000];
    assert!(pair(&a, &wide).is_ok());
    let mut counted = a.clone();
    counted.desc.above = vec![consensus::RosterCount { index: 0, count: 2 }; 4_097];
    assert_eq!(pair(&counted, &b), Err(codes::Reject::field(codes::FIELD_BOUND, 2, 0)));
    let mut foreign = a.clone();
    foreign.desc.foreign = vec![consensus::ForeignCount { key_id: [1; 32], count: 1 }; 4_097];
    assert_eq!(pair(&b, &foreign), Err(codes::Reject::field(codes::FIELD_BOUND, 3, 0)));
    foreign.desc.foreign.pop();
    assert!(pair(&b, &foreign).is_ok());
    // A staged vote with an inline description too fails its form (8.5's
    // check 2, 0x2C23 with its field).
    let mut both = a.clone();
    both.parts = vec![[1; 32]];
    assert_eq!(both.check_staged_form(3), Err(codes::Reject::field(codes::STAGED_FORM, 3, 0)));
    both.desc = consensus::Description::default();
    assert_eq!(both.check_staged_form(3), Ok(()));
    // Any one of a description's three lists inline is one too many.
    let inline = [
        consensus::Description { bits: vec![1], ..Default::default() },
        consensus::Description { above: vec![consensus::RosterCount { index: 0, count: 2 }], ..Default::default() },
        consensus::Description {
            foreign: vec![consensus::ForeignCount { key_id: [2; 32], count: 1 }],
            ..Default::default()
        },
    ];
    for desc in inline {
        both.desc = desc;
        assert_eq!(both.check_staged_form(2), Err(codes::Reject::field(codes::STAGED_FORM, 2, 0)), "{:?}", both.desc);
    }
    // Kind 2: each a whole SignedBlockHeader v1, its schema ID first.
    let Evidence::Proposals { a, b } = consensus::decode_fault_item(&bytes(&x["doubleProposal"]["evidence"])).unwrap()
    else {
        panic!("a double proposal")
    };
    assert_ne!(a, b);
    assert_eq!((&a[..2], &b[..2]), (&[0x41, 0x01][..], &[0x41, 0x01][..]));
    let kind5 = refusals.iter().find(|r| s(&r["name"]) == "evidence kind 5").unwrap();
    assert_eq!(n(&kind5["refusal"]["code"]), u64::from(codes::FAULT_KIND));
    assert_eq!(code_of(consensus::decode_fault_item(&bytes(&kind5["evidence"]))), codes::FAULT_KIND);
    // The kind is as many of the first two bytes as there are: one byte
    // 0x01 is kind 1, whose body is missing, and none is kind 0.
    assert_ne!(code_of(consensus::decode_fault_item(&[0x01])), codes::FAULT_KIND);
    assert_eq!(code_of(consensus::decode_fault_item(&[])), codes::FAULT_KIND);
    let long = [bytes(&x["doubleProposal"]["evidence"]), vec![0]].concat();
    assert_eq!(code_of(consensus::decode_fault_item(&long)), codes::TRAILING_BYTES);
    // A header past 1,024 bytes, named by its field: the first when both
    // are.
    for (a, b, field) in [(1_025, 2, 1), (2, 1_025, 2), (1_025, 1_025, 1), (1_026, 1_025, 1)] {
        let big = Evidence::Proposals { a: vec![0; a], b: vec![0; b] };
        assert_eq!(consensus::encode_fault_item(&big), Err(codes::Reject::field(codes::FIELD_BOUND, field, 0)));
    }
    // Kinds 3 and 4 at their CE bounds: 24 keys and 4,080 bytes.
    let reg = consensus::ForeignKeyReg { pubkey: [1; 48], wallet: [2; 20], pop: [3; 96] };
    let k24 = consensus::encode_fault_item(&Evidence::Keys(vec![reg.clone(); 24])).unwrap();
    assert_eq!(k24.len(), 3_942, "8.5's kind-3 item of 24 keys");
    assert_eq!(consensus::decode_fault_item(&k24), Ok(Evidence::Keys(vec![reg.clone(); 24])));
    assert_eq!(
        consensus::encode_fault_item(&Evidence::Keys(vec![reg; 25])),
        Err(codes::Reject::field(codes::FIELD_BOUND, 1, 0))
    );
    let part = consensus::encode_fault_item(&Evidence::Part(vec![7; 4_080])).unwrap();
    assert_eq!(part.len(), 4_080 + 6);
    assert_eq!(
        consensus::encode_fault_item(&Evidence::Part(vec![7; 4_081])),
        Err(codes::Reject::field(codes::FIELD_BOUND, 1, 0))
    );
}

/// 8.5's staged evidence (vector `staged`): its rules, FAULTS at 700 bytes
/// under a vector's own rule set, give 4 keys a kind-3 item, 694 bytes a
/// part and 12 signers a description (the logs' 24 keys, two slots an
/// epoch). Every item its log and its refusals carry decodes and comes
/// back byte for byte; each part's hash is the one the log applied; the
/// kind-3 and kind-4 items cost what the log applied, at rule set L's
/// prices; and the two form refusals that read no state, 5 keys and a part
/// of 695 bytes, fail with 0x2C23 STAGED_FORM, field 1.
#[test]
fn the_staged_items() {
    let v = vectors();
    let x = &v["8"]["staged"];
    let mut r = Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2);
    r.section_caps[usize::from(chain_tx::rules::SECTION_FAULTS) - 1].max_bytes =
        n(&x["rules"]["faultsMaxBytes"]) as u32;
    r.max_roster_keys = n(&v["8"]["logRules"]["maxRosterKeys"]) as u16;
    r.slots_per_epoch = n(&v["8"]["logRules"]["slotsPerEpoch"]) as u16;
    let rr = &x["rules"];
    assert_eq!(
        (r.max_registrations(), r.part_bytes(), r.seats()),
        (n(&rr["registrationsPerItem"]), n(&rr["partBytes"]), n(&rr["maxSigners"]))
    );
    assert_eq!(consensus::STAGED_LIFE_SLOTS, n(&rr["lifeSlots"]));
    // 3.2 refuses that FAULTS cap in any release's schedule, and the
    // vector's own, built test-only, holds it.
    let cap = "sectionCap.5 at 4 items and 4,096 bytes (8.5)";
    assert!(r.faults().contains(&cap.to_string()));
    assert!(!r.faults_test_only().contains(&cap.to_string()));
    let fp = r.prices().faults();
    let mut seen = [0usize; 5];
    for e in x["log"].as_array().unwrap() {
        let applied = e["applied"].as_array().unwrap();
        for (raw, done) in e["items"].as_array().unwrap().iter().map(bytes).zip(applied) {
            let item = consensus::decode_fault_item(&raw).unwrap();
            assert_eq!(consensus::encode_fault_item(&item).as_deref(), Ok(&raw[..]));
            match &item {
                Evidence::Part(data) => {
                    seen[4] += 1;
                    assert_eq!(consensus::check_part_form(data, &r), Ok(()));
                    assert_eq!(consensus::part_hash(data), b32(&done["partHash"]));
                    assert_eq!(chain_tx::work::faults_part_work_at(fp), n(&done["work"]));
                }
                Evidence::Keys(keys) => {
                    seen[3] += 1;
                    assert_eq!(consensus::check_keys_form(keys, &r), Ok(()));
                    let ids: Vec<B32> = done["keyIds"].as_array().unwrap().iter().map(b32).collect();
                    assert_eq!(keys.iter().map(|k| k.key_id()).collect::<Vec<_>>(), ids);
                    assert_eq!(chain_tx::work::faults_keys_work_at(fp, keys.len() as u64), n(&done["work"]));
                }
                Evidence::Votes { a, b, .. } => {
                    seen[1] += 1;
                    // The proof's two votes: one staged, cited by its parts.
                    assert!(a.is_staged() || b.is_staged());
                    assert_eq!((a.check_staged_form(2), b.check_staged_form(3)), (Ok(()), Ok(())));
                }
                Evidence::Proposals { .. } => panic!("no proposal is staged"),
            }
        }
    }
    assert_eq!((seen[1], seen[3], seen[4]), (1, 3, 3), "the log's items by kind");
    let mut form = 0;
    for f in x["refusals"].as_array().unwrap() {
        let name = s(&f["name"]);
        for raw in f["items"].as_array().unwrap().iter().map(bytes) {
            let item = consensus::decode_fault_item(&raw).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(consensus::encode_fault_item(&item).as_deref(), Ok(&raw[..]), "{name}");
        }
        let last = consensus::decode_fault_item(&bytes(f["items"].as_array().unwrap().last().unwrap())).unwrap();
        let got = match (&last, name) {
            (Evidence::Keys(keys), "5 keys in a kind-3 item") => Some(consensus::check_keys_form(keys, &r)),
            (Evidence::Part(data), "a part of 695 bytes") => Some(consensus::check_part_form(data, &r)),
            _ => None,
        };
        if let Some(got) = got {
            form += 1;
            let want =
                codes::Reject { code: n(&f["refusal"]["code"]) as u16, detail: n(&f["refusal"]["detail"]) as u32 };
            assert_eq!(got, Err(want), "{name}");
            assert_eq!(want, codes::Reject::field(codes::STAGED_FORM, 1, 0));
        }
    }
    assert_eq!(form, 2);
    // An item with nothing to stage fails its form too: no keys, no bytes.
    assert_eq!(consensus::check_keys_form(&[], &r), Err(codes::Reject::field(codes::STAGED_FORM, 1, 0)));
    assert_eq!(consensus::check_part_form(&[], &r), Err(codes::Reject::field(codes::STAGED_FORM, 1, 0)));
    // The upper edge: a part of exactly `part_bytes` passes and a byte
    // more fails, at the vector's 700 bytes (694) and the launch 4,096
    // (4,080, an EvidencePart value's room).
    for (max_bytes, edge) in [(700u32, 694usize), (4_096, 4_080)] {
        let mut r = r.clone();
        r.section_caps[usize::from(chain_tx::rules::SECTION_FAULTS) - 1].max_bytes = max_bytes;
        assert_eq!(r.part_bytes(), edge as u64);
        assert_eq!(consensus::check_part_form(&vec![7; edge], &r), Ok(()), "{max_bytes}");
        let over = consensus::check_part_form(&vec![7; edge + 1], &r);
        assert_eq!(over, Err(codes::Reject::field(codes::STAGED_FORM, 1, 0)), "{max_bytes}");
    }
    // The proof's evidence and the 694-byte part at its edge.
    let proof = consensus::decode_fault_item(&bytes(&x["proof"]["evidence"])).unwrap();
    assert_eq!(consensus::encode_fault_item(&proof), Ok(bytes(&x["proof"]["evidence"])));
    let edge = &x["proof"]["edges"]["694 bytes"];
    assert_eq!(chain_tx::work::faults_part_work_at(fp), n(&edge["work"]));
    // The part tag (appendix B).
    assert_eq!(tag("6529.EvidencePart.v1"), b32(&v["tags"]["6529.EvidencePart.v1"]));
}

/// 6.5's evidence bundle (vector `staged`, `bundle`): its bytes decode, the
/// schema ID and version first, and come back byte for byte; another
/// version or schema fails 0x2C23 STAGED_FORM (8.5's bundle check 1). Its
/// checks are the node's.
#[test]
fn the_evidence_bundle() {
    let v = vectors();
    let raw = bytes(&v["8"]["staged"]["bundle"]["bundle"]);
    assert_eq!(&raw[..4], &[0x41, 0x19, 0x00, 0x01]);
    let b = consensus::EvidenceBundle::decode(&raw).unwrap();
    assert_eq!(b.key_id, b32(&v["8"]["staged"]["keyId"]));
    assert!(!b.a.is_staged() && !b.b.is_staged(), "both votes inline");
    assert_eq!(b.encode(), Ok(raw.clone()));
    // Another version or schema is no EvidenceBundle v1: 0x2C23, as 8.5's
    // bundle check 1 has it.
    let mut other = raw.clone();
    other[3] = 2;
    assert_eq!(consensus::EvidenceBundle::decode(&other), Err(codes::Reject::new(codes::STAGED_FORM)));
    let mut other = raw.clone();
    other[1] = 0x18;
    assert_eq!(consensus::EvidenceBundle::decode(&other), Err(codes::Reject::new(codes::STAGED_FORM)));
    let long = [raw, vec![0]].concat();
    assert_eq!(code_of(consensus::EvidenceBundle::decode(&long)), codes::TRAILING_BYTES);
    // Its encoder's bounds, named by field: a vote past its own (2 for a,
    // 3 for b) and 4,096 registrations.
    let reg = consensus::ForeignKeyReg { pubkey: [3; 48], wallet: [4; 20], pop: [5; 96] };
    let mut over = b.clone();
    over.foreign = vec![reg; 4_097];
    assert_eq!(over.encode(), Err(codes::Reject::field(codes::FIELD_BOUND, 4, 0)));
    over.foreign.pop();
    assert!(over.encode().is_ok());
    let mut over = b.clone();
    over.a.parts = vec![[0; 32]; 17];
    assert_eq!(over.encode(), Err(codes::Reject::field(codes::FIELD_BOUND, 2, 0)));
    let mut over = b;
    over.b.desc.bits = vec![0; 4_001];
    assert_eq!(over.encode(), Err(codes::Reject::field(codes::FIELD_BOUND, 3, 0)));
}

/// 6.5's transport, chain-tx's part (vector `staged`, `bundle`,
/// `transport`): a bundle's chunks, their hashes, part 0 and its root, the
/// bundle's id, for an inline bundle of one chunk, an announced one of two
/// and the largest valid bundle at the launch values, rebuilt from its
/// recipe; a list root over chunks not of the fixed split; and the largest
/// bundle at the launch values and at 3.2's seats edge. The messages, the
/// announcement and the fetch are the node's.
#[test]
fn the_bundle_transport() {
    let v = vectors();
    let t = &v["8"]["staged"]["bundle"]["transport"];
    assert_eq!((s(&t["chunkTag"]), s(&t["listTag"])), ("6529.EvidenceFetchChunk.v1", "6529.EvidenceFetchList.v1"));
    // Inline: the message is kind byte 1 and the bundle, one chunk.
    let msg = bytes(&t["inline"]["message"]);
    assert_eq!(msg[0], 1);
    let one = &msg[1..];
    let c = consensus::bundle_chunks(one).unwrap();
    assert_eq!(c.chunks, [one]);
    assert_eq!(c.hashes, [b32(&t["inline"]["chunkHash"])]);
    assert_eq!(consensus::chunk_hash(one), b32(&t["inline"]["chunkHash"]));
    assert_eq!(c.part0, [&[0, 1][..], &c.hashes[0]].concat());
    assert_eq!(consensus::chunk_list_root(&c.part0), c.root);
    assert_eq!(consensus::bundle_id(one), Some(b32(&t["inline"]["bundleId"])));
    // Announced: 18,986 bytes, two chunks, the first of 16,384.
    let big = bytes(&t["announce"]["bundle"]);
    let c = consensus::bundle_chunks(&big).unwrap();
    assert_eq!((big.len(), c.chunks.len(), c.chunks[0].len()), (18_986, 2, 16_384));
    assert_eq!(c.chunks.concat(), big);
    assert_eq!(c.part0, bytes(&t["announce"]["part0"]));
    assert_eq!(c.root, b32(&t["announce"]["chunkRoot"]));
    assert_eq!(consensus::bundle_id(&big), Some(c.root));
    for (i, chunk) in c.chunks.iter().enumerate() {
        assert_eq!(c.part0[2 + 32 * i..34 + 32 * i], consensus::chunk_hash(chunk), "chunk {i}");
    }
    // A list with a bit changed has another root; a list over another
    // split has its own, which no fixed split gives.
    assert_ne!(consensus::chunk_list_root(&bytes(&t["fetch"]["listRefused"])), c.root);
    let short = &t["fetch"]["shortChunk"];
    let p0 = bytes(&short["part0"]);
    assert_eq!(consensus::chunk_list_root(&p0), b32(&short["chunkRoot"]));
    assert_eq!(p0[2..34], consensus::chunk_hash(&bytes(&short["chunk"])));
    // The largest, by its recipe: zero keyId, signatures, pubkeys, wallets
    // and proofs; vote a at slot 1, b at slot 2, else zero; a's bit 0 of
    // 13,796 with count 2 and 1,724 foreign keys keccak256("6529 foreign
    // <i>"), count 2; b's bits 0 to 1,724 each count 2; 1,724
    // registrations.
    let x = &t["largest"];
    let r = Rules::v1(ids::NETWORK_ID_VALIDATOR_2);
    let (keys, seats) = (u32::from(r.max_roster_keys), r.seats() as u32);
    assert_eq!((keys, seats), (13_796, 1_725));
    let fk: Vec<(B32, u16)> = (0..seats - 1).map(|i| (keccak256(format!("6529 foreign {i}").as_bytes()), 2)).collect();
    let zv = ChainVote { slot: 1, ..ChainVote::default() };
    let a = consensus::EvidenceVote {
        vote: zv,
        signature: [0; 96],
        parts: vec![],
        desc: consensus::Description::of(keys, &[(0, 2)], &fk).unwrap(),
    };
    let every: Vec<(u32, u16)> = (0..seats).map(|i| (i, 2)).collect();
    let b = consensus::EvidenceVote {
        vote: ChainVote { slot: 2, ..zv },
        signature: [0; 96],
        parts: vec![],
        desc: consensus::Description::of(keys, &every, &[]).unwrap(),
    };
    let reg = consensus::ForeignKeyReg { pubkey: [0; 48], wallet: [0; 20], pop: [0; 96] };
    let largest =
        consensus::EvidenceBundle { key_id: [0; 32], a, b, foreign: vec![reg; seats as usize - 1] }.encode().unwrap();
    assert_eq!(largest.len() as u64, n(&x["bytes"]));
    assert_eq!(consensus::bundle_max_bytes(&r), n(&x["bytes"]));
    assert_eq!(keccak256(&largest), b32(&x["bundleKeccak"]));
    let c = consensus::bundle_chunks(&largest).unwrap();
    assert_eq!(c.chunks.len() as u64, n(&x["chunks"]));
    assert_eq!(c.part0, bytes(&x["part0"]));
    assert_eq!(c.root, b32(&x["chunkRoot"]));
    // At 3.2's seats edge, 14,920 keys: 24 chunks, part 0 of 770 bytes.
    let mut edge = r.clone();
    edge.max_roster_keys = 14_920;
    let top = consensus::bundle_max_bytes(&edge);
    assert_eq!(top, n(&x["edgeBytes"]));
    assert_eq!(top.div_ceil(consensus::CHUNK_BYTES), n(&x["edgeChunks"]));
    assert_eq!(2 + 32 * top.div_ceil(consensus::CHUNK_BYTES), n(&x["edgePart0"]));
    assert!(top <= consensus::MAX_CHUNKS * consensus::CHUNK_BYTES);
    // An empty input is no chunk, part 0 its count alone.
    let c = consensus::bundle_chunks(&[]).unwrap();
    assert_eq!((c.chunks.len(), c.part0), (0, vec![0, 0]));
}

/// 8.5's sizes and work at the launch values (vector `faultWork`), from the
/// encoders and the price functions: an inline kind-1 item over 13,796
/// keys, every count 1; one citing 16 parts a vote; the worst evidence's
/// two descriptions (one vote of key K and 1,724 foreign keys, the other a
/// native slot of 1,725, every count 2), their parts, its 72 kind-3 items
/// and 91 items in all; and each item kind's RU at rule version 1's prices
/// and rule set L's, item by item.
#[test]
fn the_fault_work() {
    use chain_tx::work::{faults_expiry_work_at, faults_keys_work_at, faults_part_work_at, faults_vote_work_at};
    let v = vectors();
    let x = &v["8"]["faultWork"];
    let r = Rules::v1(ids::NETWORK_ID_VALIDATOR_2);
    let (keys, members) = (u32::from(r.max_roster_keys), r.seats());
    assert_eq!(
        (keys, members, members - 1),
        (n(&x["launch"]["maxRosterKeys"]) as u32, n(&x["launch"]["slotMembers"]), n(&x["launch"]["foreignKeys"]))
    );
    assert_eq!(u64::from(keys.div_ceil(8)), n(&x["launch"]["bitmapBytes"]));
    let vote = |desc: consensus::Description, parts: Vec<B32>| consensus::EvidenceVote {
        vote: ChainVote::default(),
        signature: [0; 96],
        parts,
        desc,
    };
    let item = |a: consensus::EvidenceVote, b: consensus::EvidenceVote| {
        consensus::encode_fault_item(&Evidence::Votes { key_id: [0; 32], a: Box::new(a), b: Box::new(b) })
            .unwrap()
            .len() as u64
    };
    let ones = consensus::Description::of(keys, &[(0, 1)], &[]).unwrap();
    let sizes = &x["sizes"];
    assert_eq!(item(vote(ones.clone(), vec![]), vote(ones.clone(), vec![])), n(&sizes["inlineItem"]));
    let empty = consensus::Description::default;
    assert_eq!(item(vote(empty(), vec![[0; 32]; 16]), vote(empty(), vec![[0; 32]; 16])), n(&sizes["stagedItem"]));
    let honest = consensus::EvidenceBundle {
        key_id: [0; 32],
        a: vote(ones.clone(), vec![]),
        b: vote(ones, vec![]),
        foreign: vec![],
    };
    assert_eq!(honest.encode().unwrap().len() as u64, n(&sizes["honestInlineBundle"]));
    let foreign: Vec<(B32, u16)> =
        (0..members - 1).map(|i| (keccak256(format!("foreign {i}").as_bytes()), 2)).collect();
    let worst_b = consensus::Description::of(keys, &[(0, 2)], &foreign).unwrap();
    let native: Vec<(u32, u16)> = (0..members as u32).map(|i| (i, 2)).collect();
    let worst_a = consensus::Description::of(keys, &native, &[]).unwrap();
    let (db, da) = (worst_b.encode().len() as u64, worst_a.encode().len() as u64);
    assert_eq!((db, da), (n(&sizes["descriptionB"]), n(&sizes["descriptionA"])));
    assert_eq!((db, da), (worst_b.encoded_len(), worst_a.encoded_len()));
    assert_eq!((r.part_bytes(), r.max_registrations()), (n(&sizes["partData"]), n(&sizes["registrationsPerItem"])));
    let (pa, pb) = (da.div_ceil(r.part_bytes()), db.div_ceil(r.part_bytes()));
    assert_eq!((pa, pb), (n(&x["parts"]["a"]), n(&x["parts"]["b"])));
    let reg_items = (members - 1).div_ceil(r.max_registrations());
    assert_eq!((reg_items, reg_items + pa + pb + 1), (n(&x["registrationItems"]), n(&x["items"])));
    assert_eq!(consensus::STAGED_LIFE_SLOTS, n(&x["life"]["slots"]));
    assert!(n(&x["items"]) * n(&x["life"]["oneSlotIn"]) <= consensus::STAGED_LIFE_SLOTS);
    // The RU, at each rule set's prices.
    let staged = n(&sizes["stagedItem"]);
    let rest = r.faults_bytes() - staged - 2 - 4;
    let keys_left = (rest / consensus::REGISTRATION_BYTES).min(r.max_registrations());
    let parts_left = 2.min((rest - consensus::REGISTRATION_BYTES * keys_left) / (consensus::PART_FIXED + 1));
    for (prices, ru) in [(*Prices::table(RuleSetKind::V1), &x["ru"]), (*Prices::table(RuleSetKind::L), &x["ruL"])] {
        let p = prices.faults();
        let k1 =
            faults_vote_work_at(p, pa, members, members, 0) + faults_vote_work_at(p, pb, members, members, members - 1);
        let k1_max = 2 * faults_vote_work_at(p, u64::from(consensus::MAX_PARTS), members, members, members);
        let key = faults_keys_work_at(p, 1) - faults_keys_work_at(p, 0);
        let got = [
            ("read", p.read()),
            ("write", p.write()),
            ("kind3Key", key),
            ("kind3Item", faults_keys_work_at(p, 0)),
            ("kind3", faults_keys_work_at(p, r.max_registrations())),
            ("kind4", faults_part_work_at(p)),
            ("kind1Staged", k1),
            ("kind1Bound", k1_max),
            ("faultsWorstBlock", k1_max + faults_keys_work_at(p, keys_left) + parts_left * faults_part_work_at(p)),
            ("expiry", faults_expiry_work_at(p, u64::from(consensus::STAGED_DELETE))),
        ];
        for (k, mine) in got {
            assert_eq!(mine, n(&ru[k]), "{k}");
        }
    }
    assert_eq!((keys_left, parts_left), (n(&x["ru"]["keysLeft"]), n(&x["ru"]["partsLeft"])));
    let launch = Rules::v1(ids::NETWORK_ID_VALIDATOR_2).prices().faults();
    assert_eq!((launch.read(), launch.write()), (3_700, 6_900));
}

#[test]
fn the_roster_file() {
    // The genesis roster file of seven accounts and 12 keys (8.1, 4.7):
    // each account's wallet, key shares and weight, the bytes back, its
    // hash, and the file's own rules.
    let v = vectors();
    let g = &v["8"]["genesis"];
    let raw = bytes(&g["rosterFile"]);
    let f = consensus::RosterFile::decode(&raw).unwrap();
    let accounts = g["accounts"].as_array().unwrap();
    // The vectors list them in their own order; the file, ascending.
    assert_eq!(f.accounts.len(), accounts.len());
    for j in accounts {
        let a = f.accounts.iter().find(|a| a.auth.wallet.to_vec() == bytes(&j["wallet"])).expect("in the file");
        assert_eq!(a.weight, n(&j["weight"]));
        let shares: Vec<u16> = j["keys"].as_array().unwrap().iter().map(|k| n(&k[1]) as u16).collect();
        assert_eq!(a.auth.keys.iter().map(|k| k.share).collect::<Vec<_>>(), shares);
    }
    assert_eq!(f.accounts.iter().map(|a| a.auth.keys.len()).sum::<usize>(), 12);
    assert_eq!(f.encode(), Ok(raw.clone()));
    assert_eq!(keccak256(&raw), b32(&g["rosterFileHash"]));
    assert_eq!(f.check(), Ok(()));
    // Each rule broken: accounts out of order, a zero weight, no keys, a
    // principal, a limited key.
    let mut swapped = f.clone();
    swapped.accounts.swap(0, 1);
    assert_eq!(swapped.check(), Err(1));
    let mut twice = f.clone();
    twice.accounts[1] = twice.accounts[0].clone();
    assert_eq!(twice.check(), Err(1));
    let mut zero = f.clone();
    zero.accounts[2].weight = 0;
    assert_eq!(zero.check(), Err(2));
    let mut keyless = f.clone();
    keyless.accounts[3].auth.keys.clear();
    assert_eq!(keyless.check(), Err(3));
    let mut held = f.clone();
    held.accounts[4].auth.principal = [1; 32];
    assert_eq!(held.check(), Err(4));
    let lk = consensus::decode_auth_item(&bytes(&v["8"]["authorization"]["limitedKey"]["itemBytes"])).unwrap();
    let mut limited = f.clone();
    limited.accounts[5].auth.limited_key = lk.limited_key;
    assert_eq!(limited.check(), Err(5));
    // A limited key that is its struct's zero value is none (`limited`):
    // the file passes, and encodes as the file without it.
    let zero_grant = ops::CapabilityGrant {
        grantee_kind: 0,
        grantee: [0; 32],
        grantee_key_type: 0,
        grantee_public_key: Vec::new(),
        ops: Vec::new(),
        flags: 0,
        scopes: Vec::new(),
        budgets: Vec::new(),
        not_before: 0,
        expires_at: 0,
        accept_mode: 0,
    };
    let mut zero_key = f.clone();
    zero_key.accounts[5].auth.limited_key = Some(zero_grant);
    assert_eq!(zero_key.check(), Ok(()));
    assert_eq!(zero_key.encode(), Ok(raw.clone()));
    assert_eq!(consensus::RosterFile::decode(&raw).map(|d| d.accounts[5].auth.limited_key.clone()), Ok(None));
    // RosterFile v2, the first chain's (8.1): the same body under version
    // 2, back byte for byte, its accounts seated by their daily grants.
    assert_eq!((f.version, f.by_grants()), (consensus::ROSTER_AUTHORIZATIONS, false));
    let v2 = consensus::RosterFile { version: consensus::ROSTER_GRANTS, ..f.clone() };
    let raw2 = v2.encode().unwrap();
    assert_eq!((&raw2[..4], &raw2[4..]), (&[0x41, 0x16, 0x00, 0x02][..], &raw[4..]));
    assert_eq!(consensus::RosterFile::decode(&raw2), Ok(v2.clone()));
    assert!(v2.by_grants() && v2.check().is_ok());
    let v3 = consensus::RosterFile { version: 3, ..f.clone() };
    assert_eq!(v3.encode(), Err(codes::Reject::new(codes::UNKNOWN_SCHEMA)));
    // Another schema or version.
    for i in [1, 3] {
        let mut other = raw.clone();
        other[i] ^= 0x02;
        assert_eq!(code_of(consensus::RosterFile::decode(&other)), codes::UNKNOWN_SCHEMA);
    }
    // A byte past the file, and 13,797 accounts, one past the roster
    // limit: in CE both ways (0x0109, field 2).
    let mut long = raw.clone();
    long.push(0);
    assert_eq!(code_of(consensus::RosterFile::decode(&long)), codes::TRAILING_BYTES);
    let count_at = 4 + 4;
    assert_eq!(raw[count_at..count_at + 4], (accounts.len() as u32).to_be_bytes());
    let mut over = raw.clone();
    over[count_at..count_at + 4].copy_from_slice(&(consensus::MAX_GENESIS_ACCOUNTS + 1).to_be_bytes());
    assert_eq!(consensus::RosterFile::decode(&over), Err(codes::Reject::field(codes::FIELD_BOUND, 2, 0)));
    let mut crowded = f.clone();
    crowded.accounts = vec![f.accounts[0].clone(); consensus::MAX_GENESIS_ACCOUNTS as usize + 1];
    assert_eq!(crowded.encode(), Err(codes::Reject::field(codes::FIELD_BOUND, 2, 0)));
}

#[test]
fn an_auth_items_work() {
    // 8.1 under rule set L, whose 9 November prices the reference writes
    // section 8's vectors at (prices.use("L"), draft C): 500 RU a record
    // read, 6,400 a record written, 1,000 a wallet the cap reads, 18,200
    // for a limited key; and the bound by what the item does, the walk
    // passing the account's dropped and deleted entries, the item's and a
    // taken key's rows with move 3's AccountKeys hooks (37,000 and 52,000).
    let v = vectors();
    let l = Rules::with_later_ops(ids::NETWORK_ID_VALIDATOR_2);
    assert_eq!((l.prices().auth().bound_item(), l.prices().auth().bound_taken()), (37_000, 52_000));
    let cases = v["8"]["authorization"]["work"].as_array().unwrap();
    assert!(cases.len() >= 8);
    for c in cases {
        let w = &c["work"];
        let limited = c["limitedKey"].as_bool().unwrap();
        let got = chain_tx::work::auth_work_in(n(&w["reads"]), n(&w["writes"]), n(&w["capWallets"]), limited, &l);
        assert_eq!(got, n(&w["ru"]), "{c}");
        let walked = n(&c["dropped"]) + n(&c["deleted"]);
        let bound =
            chain_tx::work::auth_work_bound_in(n(&w["capWallets"]), n(&c["keys"]), n(&c["taken"]), walked, limited, &l);
        assert_eq!(bound, n(&w["bound"]), "{c}");
        assert!(got <= bound);
    }
}

/// 8.1's maxCandidates from the rule set (`Rules::max_candidates`): AUTH's
/// maxItems a block over the slots of leaseMs and a day, and a roster of
/// maxRosterKeys a day that window spans, and one more. 308,484 at launch
/// (`fixWork.launch`, and the sweep's `catchUp`): 8 x 23,040 + 9 x 13,796.
/// Under the lapse sweep vector's rules, the logs' 6-hour slots with
/// AUTH's maxItems 2, maxRosterKeys 1 and leaseMs 30 hours: 2 x 9 slots +
/// 4 days x 1 = 22, with its 10 LapseBits chunks at launch.
#[test]
fn the_candidate_lists_bound() {
    let v = vectors();
    let r = Rules::v1(ids::NETWORK_ID_VALIDATOR_2);
    assert_eq!(r.max_candidates(), n(&v["8"]["fixWork"]["launch"]["candidatesBound"]));
    assert_eq!(r.max_candidates(), n(&v["8"]["lapseSweep"]["catchUp"]["maxCandidates"]));
    assert_eq!(r.max_candidates(), 8 * 23_040 + 9 * 13_796);
    assert_eq!(r.lapse_chunks(), n(&v["8"]["fixWork"]["launch"]["ruleVersion1"]["lapseChunks"]));
    let sweep = &v["8"]["lapseSweep"];
    let x = &sweep["rules"];
    let mut s = r.clone();
    s.slot_ms = n(&v["8"]["logRules"]["slotMs"]) as u32;
    s.max_roster_keys = n(&x["maxRosterKeys"]) as u16;
    s.lease_ms = n(&x["leaseMs"]);
    s.section_caps[usize::from(chain_tx::rules::SECTION_AUTH) - 1].max_items = n(&x["authMaxItems"]) as u16;
    assert_eq!(s.max_candidates(), n(&sweep["maxCandidates"]));
    assert_eq!(s.max_candidates(), 2 * 9 + 4);
}

#[test]
fn the_window_and_the_lease_at_their_edges() {
    // 8.1's steps 1 and 5 at the fix of N0 + 1 (vector `boundaries`): a
    // lastVoteMs exactly at the window's start is active, one ms before is
    // not; a lease ending exactly at the lease time leaves, one ms after
    // stays. The lease time is the last block's slot time, slot 1's
    // (`leaseAtMs`, draft I), not the fix's: against the fix's time g5's
    // lease would have ended too. Then step 5's table.
    let v = vectors();
    let x = &v["8"]["boundaries"];
    let (t, window, lease) = (n(&x["fixMs"]), n(&x["activeWindowMs"]), n(&x["leaseMs"]));
    let lease_at = n(&x["leaseAtMs"]);
    assert!(lease_at < t);
    let va = &x["validatorAuth"];
    let active = |g: &str| consensus::x_active(n(&va[g]["lastVoteMs"]), t, window);
    let ended_at =
        |g: &str, at: u64| consensus::lease_ended(n(&va[g]["authorizedMs"]), n(&va[g]["lastVoteMs"]), at, lease);
    let ended = |g: &str| ended_at(g, lease_at);
    assert_eq!((active("g1"), active("g2")), (true, false));
    assert_eq!((ended("g4"), ended("g5")), (true, false));
    assert!(ended_at("g5", t), "against the fix's own time");
    assert_eq!((ended("g1"), ended("g2")), (false, false));
    for c in x["xTest"].as_array().unwrap() {
        let got = consensus::x_active(n(&c["lastVoteMs"]), n(&c["fixMs"]), window);
        assert_eq!(got, c["active"].as_bool().unwrap(), "{c}");
    }
}

#[test]
fn a_nodes_checkpoint_age() {
    // 2.7 on the logs' clock (vector `checkpointAge`): a node starting
    // from the anchor's checkpoint takes it only while its clock is less
    // than leaseMs - activeWindowMs, 6 days, after T0.
    let v = vectors();
    let x = &v["8"]["checkpointAge"];
    let b = &v["8"]["boundaries"];
    let (window, lease) = (n(&b["activeWindowMs"]), n(&b["leaseMs"]));
    assert_eq!(n(&x["boundMs"]), lease - window);
    let t0 = 1_794_441_600_000;
    let fixes = x["fixes"].as_array().unwrap();
    for f in fixes {
        let takes = consensus::takes_checkpoint(t0, n(&f["fixMs"]), lease, window);
        assert_eq!(takes, f["nodeTakesAnchor"].as_bool().unwrap(), "{f}");
    }
    assert!(fixes.iter().any(|f| !f["nodeTakesAnchor"].as_bool().unwrap()));
    assert!(consensus::takes_checkpoint(t0, t0 + lease - window - 1, lease, window));
    assert!(!consensus::takes_checkpoint(t0, t0 + lease - window, lease, window));
    // After a gap the checkpoint's block is before its epoch's first slot,
    // and the age runs from the block (2.7, `afterGap`): at
    // `nowMs` block slot 15 is the bound old and refused, where the
    // epoch's first slot, 20, would be taken.
    let g = &x["afterGap"];
    let r = &v["8"]["logRules"];
    let slot_ms = |s: u64| t0 + s * n(&r["slotMs"]);
    assert_eq!(n(&g["epochFirstSlot"]), n(&g["epoch"]) * n(&r["slotsPerEpoch"]));
    assert!(n(&g["blockSlot"]) < n(&g["epochFirstSlot"]));
    let now = n(&g["nowMs"]);
    let takes = consensus::takes_checkpoint(slot_ms(n(&g["blockSlot"])), now, lease, window);
    assert_eq!(takes, g["takes"].as_bool().unwrap());
    assert!(!takes && consensus::takes_checkpoint(slot_ms(n(&g["epochFirstSlot"])), now, lease, window));
}
