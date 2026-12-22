//! Each line of the P40 and P28 vector scripts has a test or a reason
//! for its omission. The fixture manifest pins the scripts and outputs
//! in `vectors/p40`. Run each script with Python 3 and no arguments to
//! reproduce its output.

mod common;

use std::collections::BTreeMap;

use chain_tx::envelope::{domain_separator, SignedTx};
use chain_tx::hash::{address_word, hex, keccak256, tag, Abi};
use chain_tx::header::SigEntry;
use chain_tx::ids;
use chain_tx::schema::{
    registry, Form, APPROVAL_OPS, ASSET_OPS, BRIDGE_OPS, CHAMPION_KEY_OPS, CHAMPION_OPS, CONTENT_OPS, CURATION_OPS,
    DELIVERY_OPS, DEVICE_OPS, ETH_INPUT_OPS, EXPORT_OPS, MARKET_OPS, MERGE_OPS, NETWORK_OPS, NFT_OPS, P61_BATCH_OPS,
    P61_ESCROW_OPS, P61_OPS, P61_V17_OPS, P61_V6_OPS, P61_V7_OPS, P61_V9_OPS, P65_OPS, POOL_OPS, P_AI_CHANNELS_OPS,
    P_AI_MODELS_OPS, P_AI_OPS, RV12_SEAT_OPS, RV17_EDIT_OPS, RV17_HOLD_OPS, RV9_WALLET_OPS, STATEMENT_OPS,
};

/// What this crate computes for each vector name it covers.
fn p40_expected() -> BTreeMap<String, String> {
    let r = registry();
    let net = ids::network_id_p28_devnet();
    let mut m = BTreeMap::new();
    let mut put = |k: String, v: String| assert!(m.insert(k.clone(), v).is_none(), "{k} twice");

    put("network.NETWORK_ID".into(), hex(&net));
    put("eip712.domainSeparator".into(), hex(&domain_separator(&net)));
    put("eip712.encodeType(SponsorApproval)".into(), r.encode_type("SponsorApproval").into());
    put("tag.6529.RepCategory.v1".into(), hex(&tag("6529.RepCategory.v1")));
    // CHAIN-SPEC's operations, P65's, the identity extras', the profile
    // statements', the identity merges', escrow's and the AI row's are not
    // P40's:
    // chain_spec_vectors.rs checks the first against the spec's own
    // vectors, and the pTDH row's, the identity extras', the statements'
    // and the merges' type hashes are pinned in chain_tx::ptdh's,
    // chain_tx::identity_extras', chain_tx::statements' and
    // chain_tx::merges' tests, and the AI row's in tests/ai_vectors.rs
    // against 6529 AI's vectors, and the model list's in
    // tests/ai_models_vectors.rs against its part A vectors. Nor are the
    // created assets': their body types are pinned in chain_tx::asset_ops's
    // tests, nor messaging devices', pinned in chain_tx::mls_devices' tests,
    // nor private groups', pinned in private_groups' tests and
    // private_groups_vectors.rs. P40 reserves 0x0D01 and 0x0D02 with no
    // body; rule version 13's bodies are P61's, pinned in eth_vectors.rs.
    // The bridge's are P61 1.26's, the catalogue's module 0x13, pinned in
    // bridge_vectors.rs, and the decision export's and the delivery jobs'
    // P61 1.31's, in module 0x0D after rule version 13's two, pinned in
    // delivery_vectors.rs. The content changes' body types are pinned in
    // chain_tx::content_ops's tests.
    // Batch payments' body is P61's, its typeHash
    // pinned in chain_tx::batch's tests.
    // pools_vectors.rs covers pool bodies.
    // MAIN_STAGE_SET is the network account action.
    let not_p40 = |c: u16| {
        [
            &P61_OPS[..],
            &P61_V6_OPS,
            &P61_V7_OPS,
            &RV17_EDIT_OPS,
            &P65_OPS,
            &P61_ESCROW_OPS,
            &RV9_WALLET_OPS,
            &RV17_HOLD_OPS,
            &P61_BATCH_OPS,
            &P61_V9_OPS,
            &STATEMENT_OPS,
            &MERGE_OPS,
            &P_AI_OPS,
            &ASSET_OPS,
            &NFT_OPS,
            &MARKET_OPS,
            &CONTENT_OPS,
            &P_AI_MODELS_OPS,
            &P_AI_CHANNELS_OPS,
            &CHAMPION_OPS,
            &CHAMPION_KEY_OPS,
            &DEVICE_OPS,
            &EXPORT_OPS,
            &APPROVAL_OPS,
            &CURATION_OPS,
            &chain_tx::wallet_delegates::OPS,
            &RV12_SEAT_OPS,
            &ETH_INPUT_OPS,
            &P61_V17_OPS,
            &BRIDGE_OPS,
            &DELIVERY_OPS,
            &POOL_OPS,
            &NETWORK_OPS,
        ]
        .iter()
        .any(|l| l.contains(&c))
    };
    for o in r.ops().iter().filter(|o| !not_p40(o.code)) {
        let p = format!("op.0x{:04X}.{}", o.code, o.name);
        let form = match o.form {
            Form::Envelope => "envelope",
            Form::ValidatorMessage => "validator message",
            Form::None => "no native transaction",
        };
        put(format!("{p}.form"), form.into());
        if let Some(primary) = o.primary {
            put(format!("{p}.primaryType"), primary.into());
            put(format!("{p}.bodyType"), r.encode_type(&format!("{primary}Body")).into());
            put(format!("{p}.typeHash"), hex(&r.type_hash(primary)));
        }
    }
    for s in ["GroupRef", "Scope", "BudgetLimit", "Member", "Clause", "SubjectRef", "DecisionConfig"] {
        put(format!("struct.{s}"), r.encode_type(s).into());
    }
    let legacy = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    put("holder.principalId(legacyId 0x0123..cdef)".into(), hex(&ids::holder_id(&legacy)));
    put("result.resultId(D 1743436800000)".into(), hex(&ids::result_id(&common::decision_id(), 1_743_436_800_000)));

    for e in common::examples() {
        let p = format!("example.{}.{}", e.label, e.name);
        let primary = e.tx.primary_type().unwrap();
        let mut ce_header = Vec::new();
        e.tx.header.encode(&mut ce_header);
        let unsigned = e.tx.unsigned_bytes().unwrap();
        let ce_body = &unsigned[4 + 32 + ce_header.len() + 4..];
        put(format!("{p}.typeHash"), hex(&r.type_hash(primary)));
        put(format!("{p}.hashStruct(TxHeader)"), hex(&e.tx.header.hash_struct()));
        put(format!("{p}.payloadHash"), hex(&e.tx.payload_hash().unwrap()));
        put(format!("{p}.txId"), hex(&e.tx.tx_id().unwrap()));
        put(format!("{p}.ceHeader.length"), ce_header.len().to_string());
        put(format!("{p}.ceBody.length"), ce_body.len().to_string());
        put(format!("{p}.ceBody"), hex(ce_body));
        put(format!("{p}.unsigned.length"), unsigned.len().to_string());
        put(format!("{p}.unsigned"), hex(&unsigned));
        for (k, v) in &e.ids {
            put(format!("{p}.{k}"), hex(v));
        }
    }

    // E7: a validator message, which rule version 1 does not carry; its
    // digest and bytes are plain H() and CE, reproduced here.
    let key_id = address_word(&[0xaa; 20]);
    let block_hash = keccak256(b"example block");
    let digest =
        Abi::tagged("6529.ValidatorReadiness.v1").bytes32(&net).bytes32(&key_id).uint(42).bytes32(&block_hash).hash();
    let mut unsigned = Vec::new();
    unsigned.extend_from_slice(&0x4002u16.to_be_bytes());
    unsigned.extend_from_slice(&1u16.to_be_bytes());
    unsigned.extend_from_slice(&net);
    unsigned.extend_from_slice(&0x0C01u16.to_be_bytes());
    unsigned.push(1);
    unsigned.extend_from_slice(&key_id);
    unsigned.extend_from_slice(&42u64.to_be_bytes());
    unsigned.extend_from_slice(&block_hash);
    unsigned.extend_from_slice(&1_000_000u64.to_be_bytes());
    let p = "example.E7.VALIDATOR_ENROLL";
    put(format!("{p}.keyId"), hex(&key_id));
    put(format!("{p}.blockHash"), hex(&block_hash));
    put(format!("{p}.digest"), hex(&digest));
    put(format!("{p}.signedHash"), hex(&keccak256(&digest)));
    put(format!("{p}.unsigned"), hex(&unsigned));
    put(format!("{p}.unsigned.length"), unsigned.len().to_string());

    // P41's proposed IDENTITY_CREATE opVersion 2: registered, never enabled.
    put("p41.IdentityCreate2.bodyType".into(), r.encode_type("IdentityCreate2Body").into());
    put("p41.IdentityCreate2.typeHash".into(), hex(&r.type_hash("IdentityCreate2")));
    m
}

/// Lines this crate does not reproduce, and why.
const P40_SKIPPED: &[(&str, &str)] = &[
    (".S_MAX", "worst-case new state bytes per operation: fee classes, chain-econ's"),
    ("S_ENV.", "envelope state bytes: fee classes, chain-econ's"),
    ("size.", "record and validator-message sizes: state layout, not the envelope"),
    // P61 1.16 (rule version 7) adds DecisionConfig's fields 22 to 25, so its
    // type and the two bodies that carry it differ from P40's script;
    // P61's reference pins them (`wave_ops`' tests read the 25 fields).
    ("struct.DecisionConfig", "P61 1.16's DecisionConfig, 25 fields"),
    ("op.0x0502.WAVE_POLICY_REPLACE.bodyType", "P61 1.16's DecisionConfig, 25 fields"),
    ("op.0x0502.WAVE_POLICY_REPLACE.typeHash", "P61 1.16's DecisionConfig, 25 fields"),
    ("op.0x0610.DECISION_CREATE.bodyType", "P61 1.16's DecisionConfig, 25 fields"),
    ("op.0x0610.DECISION_CREATE.typeHash", "P61 1.16's DecisionConfig, 25 fields"),
    // P61 "Fee sponsors: rule version 11" replaces FEE_SPONSOR_SET's and
    // FEE_SPONSOR_REVOKE's bodies, which no rule version accepted before;
    // chain_tx::sponsor's tests pin P61's.
    ("op.0x0A01.FEE_SPONSOR_SET.bodyType", "P61's fee sponsors: P40's fixed fields dropped"),
    ("op.0x0A01.FEE_SPONSOR_SET.typeHash", "P61's fee sponsors: P40's fixed fields dropped"),
    ("op.0x0A02.FEE_SPONSOR_REVOKE.bodyType", "P61's fee sponsors: no expectedVersion"),
    ("op.0x0A02.FEE_SPONSOR_REVOKE.typeHash", "P61's fee sponsors: no expectedVersion"),
];

fn skipped(name: &str) -> bool {
    P40_SKIPPED.iter().any(|(pat, _)| name.contains(pat))
}

#[test]
fn every_p40_vector_line() {
    let expected = p40_expected();
    let lines = common::read_vectors("operation-vectors.out.txt");
    assert_eq!(lines.len(), 264, "the pinned output has 264 lines");
    let (mut checked, mut skip) = (0, 0);
    for (k, v) in &lines {
        match expected.get(k) {
            _ if skipped(k) => skip += 1,
            Some(mine) => {
                assert_eq!(mine, v, "{k}");
                checked += 1;
            }
            None => panic!("vector line not covered: {k}"),
        }
    }
    // Every value this crate computes is in the file, so nothing is checked
    // against itself.
    let names: std::collections::BTreeSet<_> = lines.iter().map(|(k, _)| k.as_str()).collect();
    for k in expected.keys() {
        assert!(names.contains(k.as_str()), "{k} is not a P40 vector");
    }
    assert_eq!(checked + skip, 264);
    // Every line but the state sizes, P61 1.16's DecisionConfig lines and
    // the fee sponsors' two bodies, P40's Member and the group operations'
    // types included (CHAIN-SPEC 1.9 names its own member PolicyMember).
    assert_eq!(checked, 200, "lines reproduced");
}

#[test]
fn p28_envelope_vector() {
    // P28 §7.10 and its script's network and tag lines. The TDH export,
    // roster, list-tree and outbox lines are the commit crate's.
    let net = ids::network_id_p28_devnet();
    let header = chain_tx::TxHeader {
        rule_version: 1,
        principal: keccak256(b"example principal"),
        key_type: 1,
        key_id: address_word(&[0x88; 20]),
        nonce: 7,
        not_before: common::NOT_BEFORE_MS,
        expires_at: common::EXPIRES_AT_MS,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
        max_work: 100_000,
        tip_per_ru: 10u128.pow(12),
        ..Default::default()
    };
    // P28's illustrative VoteSet body is not P40's VOTE_SET: hash it with
    // the shape P28 used.
    let body_type = "VoteSetBody(bytes32 decisionId,bytes32 subjectId,int64 amount,uint64 priorBallotVersion)";
    let body_hash = keccak256(
        &[
            keccak256(body_type.as_bytes()).to_vec(),
            keccak256(b"example decision").to_vec(),
            keccak256(b"example submission").to_vec(),
            chain_tx::hash::int_word(-1234).to_vec(),
            chain_tx::hash::uint_word(3).to_vec(),
        ]
        .concat(),
    );
    let header_type = registry().encode_type("TxHeader");
    let primary_type = format!("VoteSet(TxHeader header,VoteSetBody body){header_type}{body_type}");
    let msg = keccak256(
        &[keccak256(primary_type.as_bytes()).to_vec(), header.hash_struct().to_vec(), body_hash.to_vec()].concat(),
    );
    let tx_id = keccak256(&[b"\x19\x01".to_vec(), domain_separator(&net).to_vec(), msg.to_vec()].concat());
    let mut ce = Vec::new();
    header.encode(&mut ce);

    let mut want: BTreeMap<String, String> = BTreeMap::new();
    want.insert("network.NETWORK_ID".into(), hex(&net));
    want.insert("network.genesisCommitment".into(), hex(&keccak256(b"example genesis commitment")));
    want.insert("network.chainId".into(), "6529-devnet-1".into());
    want.insert("eip712.encodeType(VoteSet)".into(), primary_type.clone());
    want.insert("eip712.domainSeparator".into(), hex(&domain_separator(&net)));
    want.insert("eip712.hashStruct(TxHeader)".into(), hex(&header.hash_struct()));
    want.insert("eip712.payloadHash = hashStruct(VoteSetBody)".into(), hex(&body_hash));
    want.insert("eip712.txId (digest)".into(), hex(&tx_id));
    want.insert("ce.TxHeader.length".into(), ce.len().to_string());
    want.insert("ce.TxHeader".into(), hex(&ce));
    let lines = common::read_vectors("encoding-vectors.out.txt");
    let mut checked = 0;
    for (k, v) in &lines {
        if let Some(name) = k.strip_prefix("tag.") {
            assert_eq!(hex(&tag(name)), *v, "{k}");
            checked += 1;
        } else if let Some(mine) = want.get(k) {
            assert_eq!(mine, v, "{k}");
            checked += 1;
        } else {
            assert!(
                ["lt.", "tdh.", "roster.", "outbox."].iter().any(|p| k.starts_with(p)),
                "vector line not covered: {k}"
            );
        }
    }
    assert_eq!(checked, want.len() + 10);
}

#[test]
fn examples_decode_to_themselves() {
    // The unsigned bytes plus a signature list decode back to the same
    // transaction, and re-encode to the same bytes.
    for e in common::examples() {
        let mut tx = e.tx.clone();
        let sig = if tx.header.key_type == 1 { vec![1u8; 65] } else { vec![1u8; 64] };
        tx.signatures = vec![SigEntry { role: 0, key_type: tx.header.key_type, sig, proof: vec![] }];
        let bytes = tx.encode().unwrap();
        let back = SignedTx::decode(&bytes).unwrap_or_else(|r| panic!("{}: {r}", e.label));
        assert_eq!(back, tx, "{}", e.label);
        assert_eq!(back.encode().unwrap(), bytes, "{}", e.label);
        assert_eq!(back.tx_id().unwrap(), e.tx.tx_id().unwrap(), "{}: signatures are outside txId", e.label);
    }
}

#[test]
fn extra_p40_vectors() {
    // vectors/p40/extra-vectors.py: P40's own sign_vector() on fields its
    // worked examples never use.
    use chain_tx::ops::{self, Op};
    use chain_tx::TxHeader;
    let net = ids::network_id_p28_devnet();
    let w = common::wallet();
    let principal = keccak256(b"extra principal");
    let grant = keccak256(b"extra grant");
    let base = |nonce, max_fee, max_work, tip| TxHeader {
        principal,
        key_type: 1,
        key_id: w,
        nonce,
        fee_mode: 3,
        max_fee,
        max_work,
        tip_per_ru: tip,
        ..common::header()
    };
    let legacy = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let cases: Vec<(&str, TxHeader, Op)> = vec![
        (
            "extra.X1.IDENTITY_CREATE",
            TxHeader { key_type: 1, key_id: w, max_work: 60_000, ..common::header() },
            Op::IdentityCreate(ops::IdentityCreate {
                legacy_id: legacy,
                handle: String::new(),
                profile_doc_cid: vec![],
            }),
        ),
        (
            "extra.X2.ACCOUNT_CONTROL_CHANGE",
            base(3, 10u128.pow(15), 40_000, 0),
            Op::AccountControlChange(ops::AccountControlChange {
                expected_anchor: [0x11; 20],
                new_anchor: [0x33; 20],
                expected_funds_policy: 1,
                new_funds_policy: 2,
            }),
        ),
        (
            "extra.X3.CAPABILITY_ACCEPT",
            base(4, 0, 40_000, 0),
            Op::CapabilityAccept(ops::CapabilityAccept { grant_id: grant, expected_version: 1, accept: true }),
        ),
        (
            "extra.X4.CAPABILITY_REVOKE",
            base(5, 0, 40_000, 0),
            Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id: grant, expected_version: 2, p2p_seq_cutoff: 77 }),
        ),
        (
            "extra.X5.BALANCE_TRANSFER",
            base(6, 10u128.pow(18), 40_000, 7),
            Op::BalanceTransfer(ops::BalanceTransfer {
                asset_id: ids::asset_6529(),
                amount: 1,
                recipient_kind: 1,
                recipient: keccak256(b"extra recipient"),
                memo: keccak256(b"extra memo"),
            }),
        ),
    ];
    let want: BTreeMap<String, String> = common::read_vectors("extra-vectors.out.txt").into_iter().collect();
    assert_eq!(want.len(), 15);
    for (p, h, op) in cases {
        let tx = common::tx(net, h, op.code(), op.to_value());
        assert_eq!(want[&format!("{p}.payloadHash")], hex(&tx.payload_hash().unwrap()), "{p}");
        assert_eq!(want[&format!("{p}.txId")], hex(&tx.tx_id().unwrap()), "{p}");
        let unsigned = tx.unsigned_bytes().unwrap();
        assert_eq!(want[&format!("{p}.unsigned")], hex(&unsigned), "{p}");
        // And the bytes decode back to the same operation.
        let mut full = unsigned;
        chain_tx::header::encode_signatures(
            &[SigEntry { role: 0, key_type: 1, sig: vec![1; 65], proof: vec![] }],
            &mut full,
        );
        let back = SignedTx::decode(&full).unwrap();
        assert_eq!(Op::from_value(back.op_type, &back.body).unwrap(), op, "{p}");
    }
}
