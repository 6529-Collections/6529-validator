//! The row's own parts: the flag, the operation, the gate and the
//! composition over rule version 17's rule set; CHAMPION_RELEASE's schema
//! row, body, bytes, step 6 and price, and what steps 1, 5 and 9 make of
//! it; CHAMPION_LIST's schema row, body, bytes, bounds, step 6 and digest,
//! against the section's vectors, step 1's run of it from rule version 18
//! and refusal below, its classes and its handler's rules that read no
//! state (the terms it can name, its window and the bitmap of keys that
//! sent one); and the term clock.

use super::*;
use crate::envelope::{admit, decode_body_bytes, SignedTx};
use crate::hash::{hex, tag, unhex, unhex32};
use crate::header::TxHeader;
use crate::ops::Op;
use crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
use crate::schema::{registry, Form, Reader, Ty};
use crate::testing::Wallet;
use crate::versions;

/// Rule version 17's rule set as a test composes it: founder-run
/// champions' preview, then co-signing opened at rule version 17.
fn rv17() -> Rules {
    let r = Rules::champions_preview([3; 32]);
    crate::cosign::opened(Rules { version: crate::cosign::FROM_RULE_VERSION, ..r }, 17)
}

/// Rule version 18's rule set as a test composes it: `rv17`, then key
/// creation opened at 18.
fn rv18() -> Rules {
    opened(Rules { version: RULE_VERSION, ..rv17() })
}

#[test]
fn rule_version_18_follows_the_champions_and_co_signing() {
    assert_eq!(RULE_VERSION, 18);
    assert_eq!(RULE_VERSION, crate::cosign::FROM_RULE_VERSION + 1);
    assert_eq!(RULE_VERSION, crate::champions::RULE_VERSION + 1);
    let r = rv18();
    assert_eq!(r.version, RULE_VERSION);
    assert!(r.champions() && r.wallet_cosign_open() && r.champion_keys());
}

/// `open` puts CHAMPION_LIST and CHAMPION_RELEASE in at opVersion 1, and
/// the flag. The release goes in as a wallet's alone. The list goes in
/// at principal zero or not, never at zero alone, and on the grantable
/// list, outside the address accounts' operations (no 0x2101 at step 9).
/// Nothing else moves, and twice is once.
#[test]
fn open_puts_each_in_as_its_signers_sign_and_twice_is_once() {
    assert_eq!(OPS[..], [code::CHAMPION_LIST, code::CHAMPION_RELEASE]);
    let before = Definition::of(&rv17());
    assert!(before.champions && !before.champion_keys);
    assert!(!before.ops.iter().any(|(c, _)| OPS.contains(c)));
    let mut d = before.clone();
    open(&mut d);
    assert!(d.champion_keys);
    let mut ops = before.ops.clone();
    ops.extend([(code::CHAMPION_LIST, 1), (code::CHAMPION_RELEASE, 1)]);
    let mut wallet_only = before.wallet_only_ops.clone();
    wallet_only.push(code::CHAMPION_RELEASE);
    let mut zero = before.principal_zero_ops.clone();
    zero.push(code::CHAMPION_LIST);
    let mut grants = before.grant_ops.clone();
    grants.push(code::CHAMPION_LIST);
    assert_eq!((&d.ops, &d.wallet_only_ops), (&ops, &wallet_only));
    assert_eq!((&d.principal_zero_ops, &d.grant_ops), (&zero, &grants));
    let back = Definition {
        ops: before.ops.clone(),
        wallet_only_ops: before.wallet_only_ops.clone(),
        principal_zero_ops: before.principal_zero_ops.clone(),
        grant_ops: before.grant_ops.clone(),
        champion_keys: false,
        ..d.clone()
    };
    assert_eq!(back, before, "nothing else moves");
    assert!(!d.principal_zero_ops.contains(&code::CHAMPION_RELEASE) && !d.grant_ops.contains(&code::CHAMPION_RELEASE));
    assert!(!d.wallet_only_ops.contains(&code::CHAMPION_LIST));
    assert!(!d.principal_zero_only_ops.contains(&code::CHAMPION_LIST), "never at zero alone");
    assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&code::CHAMPION_LIST), "no 0x2101 at step 9");
    let mut again = d.clone();
    open(&mut again);
    assert_eq!(again, d, "once each");
    assert_ne!(d.digest(), before.digest(), "a row that opens it hashes otherwise");
}

#[test]
fn champion_gate_refuses_both_operations_before_reading_the_body() {
    use crate::envelope::{SCHEMA_SIGNED_TX, SCHEMA_VERSION};

    for version in [16, 17, 18] {
        let mut rules = Rules::champions_preview([3; 32]);
        rules.version = version;
        rules.define(versions::definition(version).unwrap());
        for op in [code::CHAMPION_LIST, code::CHAMPION_RELEASE] {
            // Stop before the body. An open operation would need more bytes.
            let mut raw = SCHEMA_SIGNED_TX.to_be_bytes().to_vec();
            raw.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
            raw.extend_from_slice(&rules.network_id);
            TxHeader { rule_version: version, ..TxHeader::default() }.encode(&mut raw);
            raw.extend_from_slice(&op.to_be_bytes());
            raw.extend_from_slice(&1u16.to_be_bytes());
            assert_eq!(SignedTx::decode(&raw).map(|_| ()), Err(Reject::new(codes::MALFORMED)));
            let refused = Err(Reject::new(codes::UNKNOWN_VERSION));
            assert_eq!(SignedTx::decode_admitted(&raw, &rules).map(|_| ()), refused, "{version} {op}");
            assert_eq!(admit(&raw, &rules).map(|_| ()), refused, "{version} {op}");
        }
    }
}

#[test]
fn only_the_dormant_row_opens_keys_and_it_registers_no_parameter() {
    // The flag is written only when set, so every row's digest is its own.
    for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = versions::definition(v).expect("a row");
        assert_eq!(d.champion_keys, v >= 19, "rule version {v}");
        assert_eq!(d.digest() == Definition { champion_keys: false, ..d.clone() }.digest(), v < 19, "rule version {v}");
        assert!(OPS.iter().all(|c| d.runs(*c, 1) == (v >= 19)), "rule version {v}");
    }
    assert!(!Definition::later().champion_keys, "rule set L runs none of it");
    assert!(!Definition::later().ops.iter().any(|(c, _)| OPS.contains(c)), "rule set L");
    assert!(!Rules::with_later_ops([3; 32]).champion_keys());
    assert!(KEYS.is_empty());
}

#[test]
fn the_gate_is_the_flag_over_the_champions() {
    let champions = Rules::champions_preview([3; 32]);
    assert!(champions.champions() && !champions.champion_keys(), "the champions' preview runs none of it");
    let r = opened(champions.clone());
    assert!(r.champion_keys());
    assert_eq!((r.version, &r.price_table), (champions.version, &champions.price_table), "the rest kept");
    let mut d = Definition::of(&champions);
    open(&mut d);
    assert_eq!(Definition::of(&r), d, "define puts it in force");
    // The flag over a rule set without the champions keeps the gate shut.
    let bare = opened(Rules::with_later_ops([3; 32]));
    assert!(bare.champion_keys && !bare.champions() && !bare.champion_keys());
    // Step 1 reads the op list, not the gate: `open` there still lists
    // CHAMPION_RELEASE, so step 1 would run it. No row composes that (no
    // row of the table opens it), and without the champions no
    // CHAMPION_CREATE runs, so no Champion exists and the handler refuses
    // it 0x100F.
    assert!(bare.runs(code::CHAMPION_RELEASE, 1));
    // Without the flag, the champions alone open nothing.
    assert!(!Rules { champion_keys: false, ..rv18() }.champion_keys());
}

/// The founder's bound wallet, which signs CHAMPION_RELEASE.
fn founder_wallet() -> Wallet {
    Wallet::from_seed(b"rv18 founder wallet")
}

/// The founder, the header's principal.
const FOUNDER: B32 = [0x46; 32];

/// The champion it releases.
const C: B32 = [0x5c; 32];

fn release() -> Op {
    Op::ChampionRelease(ChampionRelease { champion: C })
}

/// The founder's transaction under `r`: its wallet's keyType 1 key,
/// principal the founder, fee mode 3.
fn header(r: &Rules) -> TxHeader {
    TxHeader {
        rule_version: r.version,
        principal: FOUNDER,
        key_type: 1,
        key_id: founder_wallet().key_id(),
        not_before: 0,
        expires_at: 3_600_000,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
        max_work: 1_000_000,
        ..TxHeader::default()
    }
}

/// `op` under `h` on `r`'s network, signed by the founder's wallet.
fn signed(r: &Rules, h: TxHeader, op: &Op) -> SignedTx {
    let mut t = SignedTx {
        network_id: r.network_id,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = t.tx_id().unwrap();
    t.signatures = vec![founder_wallet().entry(&id)];
    t
}

/// `raw` with its opType replaced by `op_type`: step 1 reads no further
/// for one it refuses.
fn with_op_type(r: &Rules, raw: &[u8], op_type: u16) -> Vec<u8> {
    let mut h = Vec::new();
    header(r).encode(&mut h);
    let at = 4 + 32 + h.len();
    let mut out = raw.to_vec();
    out[at..at + 2].copy_from_slice(&op_type.to_be_bytes());
    out
}

#[test]
fn the_schema_row_and_the_body() {
    let reg = registry();
    let o = reg.op(code::CHAMPION_RELEASE).expect("CHAMPION_RELEASE's row");
    assert_eq!(o.name, "CHAMPION_RELEASE");
    assert_eq!(o.primary, Some("ChampionRelease"));
    assert!(o.form == Form::Envelope);
    assert_eq!(code::CHAMPION_RELEASE, 0x1137);
    assert_eq!(ChampionRelease::FIELDS.to_vec(), vec!["champion"]);
    let t = reg.encode_type("ChampionRelease");
    assert!(
        t.starts_with(
            "ChampionRelease(TxHeader header,ChampionReleaseBody body)ChampionReleaseBody(bytes32 champion)TxHeader("
        ),
        "{t}"
    );
    // The section's typeHashes, from its vectors.
    let th = |n: &str| hex(&reg.type_hash(n));
    assert_eq!(th("ChampionReleaseBody"), "0xf1249f5a2d177975134a5e3c12607ef7e78adcb055b0233af20a1822dc36f182");
    assert_eq!(th("ChampionRelease"), "0x661ac7e8885d92bea6865b617cc986e2aed0dee0f8bb036e8174baddb640ceaa");
    assert!(reg.primary_type(code::CHAMPION_RELEASE, 2).is_none(), "opVersion 1 alone");
}

#[test]
fn release_step_6() {
    assert_eq!(check_release(&ChampionRelease { champion: C }), Ok(()));
    let zero = Err(Reject::field(codes::FIELD_RULE, 1, 0));
    assert_eq!(check_release(&ChampionRelease { champion: ZERO32 }), zero);
    let r = rv18();
    let h = header(&r);
    assert_eq!(release().check(&h, &r), Ok(()));
    assert_eq!(Op::ChampionRelease(ChampionRelease { champion: ZERO32 }).check(&h, &r), zero);
}

/// The body's wire bytes are the champion's 32 bytes and nothing else
/// (P28's CE of `ChampionReleaseBody(bytes32 champion)`), after the
/// opType 0x1137 and opVersion 1; only those bytes decode.
#[test]
fn release_bytes_exactly() {
    let r = rv18();
    let op = release();
    let tx = signed(&r, header(&r), &op);
    let body = tx.body_bytes().unwrap();
    assert_eq!(body, C.to_vec());
    assert_eq!(decode_body_bytes(0x1137, 1, &body), Ok(op.to_value()));
    assert_eq!(decode_body_bytes(0x1137, 1, &body[..31]), Err(codes::MALFORMED));
    let mut long = body.clone();
    long.push(0);
    assert_eq!(decode_body_bytes(0x1137, 1, &long), Err(codes::TRAILING_BYTES));
    assert_eq!(decode_body_bytes(0x1137, 2, &body), Err(codes::UNKNOWN_VERSION));
    // 0x1138, the module's next code, has no row.
    assert_eq!(decode_body_bytes(0x1138, 1, &body), Err(codes::UNKNOWN_OP));
    // The wire: the header, then opType, opVersion and the body, then the
    // signature list.
    let raw = tx.encode().unwrap();
    let mut h = Vec::new();
    tx.header.encode(&mut h);
    let at = 4 + 32 + h.len();
    assert_eq!(raw[at..at + 4], [0x11, 0x37, 0x00, 0x01]);
    assert_eq!(raw[at + 4..at + 36], C);
    assert_eq!(raw[at + 36..at + 40], 1u32.to_be_bytes(), "one signature entry");
    let back = SignedTx::decode(&raw).unwrap();
    assert_eq!(back, tx);
    assert_eq!(Op::from_value(back.op_type, &back.body), Some(op));
    assert_eq!(ChampionRelease::from_fields(&[Value::Bytes(C.to_vec())]), Some(ChampionRelease { champion: C }));
    assert_eq!(ChampionRelease::from_fields(&[]), None);
}

/// Build the complete private definition. No chain schedule changes.
fn joint(version: u32) -> Rules {
    let mut r = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
    for v in 1..=version {
        r.version = v;
        r.define(crate::versions::definition(v).unwrap());
        if let Some(e) = crate::versions::entry_params(v) {
            r.apply_params(&e).unwrap();
        }
    }
    if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = crate::ids::asset_6529();
        r.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        r.issuance_start_day = 20_810;
    }
    assert!(r.joint_19());
    r
}

/// The historical isolated definition lists the operation, but step 1
/// requires the joint row. A listed code alone never authorizes release.
#[test]
fn step_1_runs_release_only_with_the_joint_row() {
    let r18 = rv18();
    let raw = signed(&r18, header(&r18), &release()).encode().unwrap();
    for (name, r) in [
        ("rule set L", Rules::with_later_ops([3; 32])),
        ("the champions' preview", Rules::champions_preview([3; 32])),
        ("rule version 17", rv17()),
    ] {
        assert!(!r.runs(code::CHAMPION_RELEASE, 1), "{name}");
        let unknown_version = Err(Reject::new(codes::UNKNOWN_VERSION));
        assert_eq!(SignedTx::decode_admitted(&raw, &r).map(|_| ()), unknown_version, "{name}");
        assert_eq!(admit(&raw, &r).map(|_| ()), unknown_version, "{name}");
    }
    assert!(r18.runs(code::CHAMPION_RELEASE, 1));
    let denied = Err(Reject::new(codes::UNKNOWN_VERSION));
    assert_eq!(SignedTx::decode_admitted(&raw, &r18).map(|_| ()), denied);
    assert_eq!(admit(&raw, &r18).map(|_| ()), denied);
    for r in [joint(19), joint(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let raw = signed(&r, header(&r), &release()).encode().unwrap();
        assert!(SignedTx::decode_admitted(&raw, &r).is_ok());
    }
}

/// The founder's wallet can sign on the joint row. Principal zero and a
/// zero champion remain invalid. A grant cannot include a release.
#[test]
fn steps_5_and_6_for_release_on_the_joint_row() {
    for r in [joint(19), joint(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let a = admit(&signed(&r, header(&r), &release()).encode().unwrap(), &r).expect("admitted");
        assert_eq!(a.op, release());
        assert_eq!(a.policy_class(), Some(crate::shared::class::POLICY));
        // Principal zero: header row 2 (0x020C).
        let zero = TxHeader { principal: ZERO32, ..header(&r) };
        let raw = signed(&r, zero, &release()).encode().unwrap();
        assert_eq!(admit(&raw, &r).map(|_| ()), Err(Reject::header(codes::PRE_IDENTITY_OP, 2)));
        // A zero champion: step 6, body field 1.
        let none = Op::ChampionRelease(ChampionRelease { champion: ZERO32 });
        let raw = signed(&r, header(&r), &none).encode().unwrap();
        assert_eq!(admit(&raw, &r).map(|_| ()), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        // Wallet-only: the definition lists it, and no grant may.
        assert!(r.wallet_only_ops.contains(&code::CHAMPION_RELEASE));
        assert!(!r.grant_ops.contains(&code::CHAMPION_RELEASE));
    }
}

/// Step 5, the rule itself: a session key signing CHAMPION_RELEASE fails
/// 0x020D, naming header field 3.
#[test]
fn a_session_key_signs_no_release() {
    for r in [joint(19), joint(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        assert!(r.key_types.contains(&2), "session keys are enabled");
        let key_id = Wallet::from_seed(b"rv18 session key").key_id();
        let session = TxHeader { key_type: 2, key_id, auth_ref: [7; 32], ..header(&r) };
        let raw = signed(&r, session, &release()).encode().unwrap();
        assert_eq!(admit(&raw, &r).map(|_| ()), Err(Reject::header(codes::WALLET_ONLY_OP, 3)));
    }
}

/// One key type 1 signature under the joint profile. The operation
/// starts at 40,500 RU, including the two lifecycle checks. Admission
/// includes two duty-page reads and the empty duty book. The least
/// maxWork also includes the original 118-byte release record.
#[test]
fn its_price_and_classes() {
    for r in [joint(19), joint(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        assert_eq!(r.state_ru_per_byte, 50);
        assert_eq!(crate::work::champions::op_work(code::CHAMPION_RELEASE), Some(33_100));
        assert_eq!(crate::work::base_op_work_in(code::CHAMPION_RELEASE, &r), Some(33_100));
        let a = admit(&signed(&r, header(&r), &release()).encode().unwrap(), &r).expect("admitted");
        // One read for resignation and one for the closure notice. Earlier
        // profiles retain the same release start and registration charge.
        assert!(r.runs(crate::champion_lifecycle::DISSOLVE, 1));
        assert!(crate::champion_lifecycle::registration(&r));
        let read = r.prices().read();
        assert_eq!(read, 3_700);
        assert_eq!(crate::work::operation_base(&a.op, &r), Some(33_100 + 2 * read));
        assert_eq!(crate::work::admission_op_work(&a.op, &r), Some(33_100 + 2 * read));
        assert_eq!(crate::work::admission_bound(&a.op, &a.tx.signatures, &r, false), Some(134_900 + 2 * read));
        // Never infer an empty duty book from absence after release.
        // The extra two reads check both possible prior pages. Only
        // the first page is created, with no votes or assignments.
        let release = 34 + 4 + 8 + 8 + 64;
        let empty_book = 34 + 4 + 32 + 32 + 8 + 8 + 2 + 64;
        let growth = (release + empty_book) * u64::from(r.state_ru_per_byte);
        assert_eq!(release, crate::work::champions::RELEASE_BYTES);
        assert_eq!(empty_book, crate::work::champions::SERVICE_BYTES);
        assert_eq!(crate::work::champions::worst_state(&a.op, &r), Some(302));
        assert_eq!(crate::work::champions::admission_state(&a.op, &r), 16_600);
        assert_eq!(134_900 + 4 * read + growth, 164_800);
        assert_eq!(crate::work::champions::least_max_work(&a.op, &a.tx.signatures, &r), Some(164_800));
        let mut prior = r.clone();
        prior.ops.retain(|entry| *entry != (crate::champion_lifecycle::DISSOLVE, 1));
        // A partial definition is not a prior executable schedule. It
        // cannot admit the release even if its own operation is listed.
        assert!(!prior.joint_19());
        assert!(!crate::champion_lifecycle::registration(&prior));
        assert!(!prior.accepts_op(code::CHAMPION_RELEASE, 1));
        assert!(!prior.accepts_op(crate::champion_lifecycle::DISSOLVE, 1));
        assert_eq!(crate::holds::count(&a.op, &r), Ok(None));
        assert!(!crate::holds::debits_currency(&a.op, &r));
        assert_eq!(
            crate::wallet_rules::wallet_op(&a.op, 0, &r.currency_asset),
            Some(crate::wallet_rules::WalletOp::Policy)
        );
    }
}

// Where the list's vector strings come from. The section's vector script
// prints them, and its output has sha256
// 2500df549030bbaf011afe635d3b4cf02270238554d4bebc329917746a2b2ab0, which
// the section names beside the list's typeHashes. The strings copied from
// that output are:
// - the bitmaps;
// - both bodies' bytes;
// - the tag's hash;
// - the 16-seat list's bitmaps' keccak256;
// - both digests;
// - the network's ID, 0x6529 repeated.
// The section's text quotes only the typeHashes and the bodies' sizes.

/// The section's vectors' inputs, a first list: champion 0x11 repeated,
/// term 2, seatTable 0x22 repeated, attempt 1, step 1, turn 3, digest
/// 0x33 repeated, mark 0, senderDay 41, senderIndex 5 and a signature of
/// 96 bytes 0xaa, with the bitmaps `seats`, `out` and `endorsers` in hex.
fn vector_list(seats: &str, out: &str, endorsers: &str) -> ChampionList {
    let bits = |s: &str| unhex(s).expect("hex");
    ChampionList {
        champion: [0x11; 32],
        term: 2,
        seat_table: [0x22; 32],
        attempt: 1,
        step: 1,
        turn: 3,
        digest: [0x33; 32],
        mark: 0,
        sender_day: 41,
        sender_index: 5,
        seats: bits(seats),
        out: bits(out),
        endorsers: bits(endorsers),
        signature: vec![0xaa; 96],
    }
}

/// The 16-seat vector: 13 holders, every seat a dealer but 4 and 11,
/// holder 9 out, 11 holders endorsing.
fn list16() -> ChampionList {
    vector_list("eff7", "0002", "f71d")
}

/// The 128-seat vector: 100 holders, holders 7 and 50 out.
fn list128() -> ChampionList {
    vector_list("fff9ffe3fffffffffcffffffffffffff", "80000000000004000000000000", "7fffcffffffffbfffffffffb0f")
}

/// The 118 bytes before the bitmaps in both vectors' bodies, field by
/// field: champion, term, seatTable, attempt, step, turn, digest, mark,
/// senderDay and senderIndex.
const VECTOR_HEAD: &str = concat!(
    "1111111111111111111111111111111111111111111111111111111111111111",
    "00000002",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "00000001",
    "01",
    "00000003",
    "3333333333333333333333333333333333333333333333333333333333333333",
    "00",
    "00000029",
    "00000005"
);

/// A vector's body as its bytes are listed: `VECTOR_HEAD`, then each
/// bitmap, a uint32 length and its bytes, in hex, then the signature,
/// 0x00000060 and 96 bytes 0xaa.
fn vector_body(bitmaps: [&str; 3]) -> Vec<u8> {
    let mut b = unhex(VECTOR_HEAD).expect("hex");
    for m in bitmaps {
        b.extend(unhex(m).expect("hex"));
    }
    b.extend(unhex("00000060").expect("hex"));
    b.extend_from_slice(&[0xaa; 96]);
    b
}

/// The 16-seat vector's body, 236 bytes.
fn body_16() -> Vec<u8> {
    vector_body(["00000002eff7", "000000020002", "00000002f71d"])
}

/// The 128-seat vector's body, 272 bytes.
fn body_128() -> Vec<u8> {
    vector_body([
        "00000010fff9ffe3fffffffffcffffffffffffff",
        "0000000d80000000000004000000000000",
        "0000000d7fffcffffffffbfffffffffb0f",
    ])
}

/// The CE bytes of a list's body.
fn list_bytes(o: &ChampionList) -> Vec<u8> {
    let v = Op::ChampionList(Box::new(o.clone())).to_value();
    registry().encode_vec(&Ty::Struct("ChampionListBody"), &v).expect("a list's body encodes")
}

/// The uint32 length at each offset of `b` in `at`.
fn lengths(b: &[u8], at: &[usize]) -> Vec<u32> {
    at.iter().map(|&i| u32::from_be_bytes(b[i..i + 4].try_into().expect("4 bytes"))).collect()
}

/// `b` with the length at `at` one more, and one byte more after it.
fn grown(b: &[u8], at: usize) -> Vec<u8> {
    let n = lengths(b, &[at])[0];
    let mut g = b.to_vec();
    g[at..at + 4].copy_from_slice(&(n + 1).to_be_bytes());
    g.insert(at + 4 + n as usize, 0);
    g
}

/// `o`'s body is exactly `body`: `o` encodes to it, and it decodes to `o`
/// and back to the operation; one byte short is MALFORMED, one more
/// TRAILING_BYTES, and at opVersion 2 UNKNOWN_VERSION.
fn bytes_exactly(o: ChampionList, body: &[u8]) {
    assert_eq!(list_bytes(&o), body);
    let op = Op::ChampionList(Box::new(o));
    let v = decode_body_bytes(code::CHAMPION_LIST, 1, body).expect("it decodes");
    assert_eq!(v, op.to_value());
    assert_eq!(Op::from_value(code::CHAMPION_LIST, &v), Some(op));
    let short = decode_body_bytes(code::CHAMPION_LIST, 1, &body[..body.len() - 1]);
    assert_eq!(short, Err(codes::MALFORMED));
    let mut long = body.to_vec();
    long.push(0);
    assert_eq!(decode_body_bytes(code::CHAMPION_LIST, 1, &long), Err(codes::TRAILING_BYTES));
    assert_eq!(decode_body_bytes(code::CHAMPION_LIST, 2, body), Err(codes::UNKNOWN_VERSION));
}

/// Step 6's refusal naming body field `f`.
fn rule(f: u32) -> Result<(), Reject> {
    Err(Reject::field(codes::FIELD_RULE, f, 0))
}

/// Step 6 on the 16-seat vector's list as `f` changes it.
fn checked(f: impl FnOnce(&mut ChampionList)) -> Result<(), Reject> {
    let mut o = list16();
    f(&mut o);
    check_list(&o)
}

/// CHAMPION_LIST's schema row: its 14 fields, their types and bounds, its
/// encodeType, and the section's typeHashes, from its vectors.
#[test]
fn list_schema_row_and_type_hashes() {
    let reg = registry();
    let o = reg.op(code::CHAMPION_LIST).expect("CHAMPION_LIST's row");
    assert_eq!((o.name, o.primary), ("CHAMPION_LIST", Some("ChampionList")));
    assert!(o.form == Form::Envelope);
    assert_eq!(code::CHAMPION_LIST, 0x1136);
    assert!(reg.primary_type(code::CHAMPION_LIST, 2).is_none(), "opVersion 1 alone");
    assert_eq!((BITMAP_MAX, SIGNATURE_BYTES), (79, 96));
    let fields = [
        ("champion", Ty::BytesN(32)),
        ("term", Ty::Uint(32)),
        ("seatTable", Ty::BytesN(32)),
        ("attempt", Ty::Uint(32)),
        ("step", Ty::Uint(8)),
        ("turn", Ty::Uint(32)),
        ("digest", Ty::BytesN(32)),
        ("mark", Ty::Uint(8)),
        ("senderDay", Ty::Uint(32)),
        ("senderIndex", Ty::Uint(32)),
        ("seats", Ty::Bytes(79)),
        ("out", Ty::Bytes(79)),
        ("endorsers", Ty::Bytes(79)),
        ("signature", Ty::Bytes(96)),
    ];
    assert_eq!(reg.fields("ChampionListBody").expect("its body")[..], fields);
    assert_eq!(ChampionList::FIELDS, fields.map(|(n, _)| n));
    let body_type = concat!(
        "ChampionListBody(bytes32 champion,uint32 term,bytes32 seatTable,uint32 attempt,uint8 step,uint32 turn,",
        "bytes32 digest,uint8 mark,uint32 senderDay,uint32 senderIndex,bytes seats,bytes out,bytes endorsers,",
        "bytes signature)"
    );
    assert_eq!(reg.encode_type("ChampionListBody"), body_type);
    let header_type = reg.encode_type("TxHeader");
    let primary_type = format!("ChampionList(TxHeader header,ChampionListBody body){body_type}{header_type}");
    assert_eq!(reg.encode_type("ChampionList"), primary_type);
    let th = |n: &str| hex(&reg.type_hash(n));
    assert_eq!(th("ChampionListBody"), "0x030d2a947ca29fb1f70f778d3974bf1586ed403d1c99d7ebc16dd99658335862");
    assert_eq!(th("ChampionList"), "0xf30a7144a44917982aa60fc8229bf95f3f442a0678fbd799b98143d63dc7b661");
}

/// The 16-seat vector: its 236 bytes, each bitmap 2 bytes and the
/// signature 96, each after its uint32 length at the vector's offset.
#[test]
fn list_bytes_16_seats() {
    let body = body_16();
    assert_eq!(body.len(), 236);
    assert_eq!(lengths(&body, &[118, 124, 130, 136]), [2, 2, 2, 96]);
    bytes_exactly(list16(), &body);
}

/// The 128-seat vector: its 272 bytes, `seats` 16 bytes over the 128
/// seats, `out` and `endorsers` 13 over the 100 holders, and the
/// signature 96.
#[test]
fn list_bytes_128_seats() {
    let body = body_128();
    assert_eq!(body.len(), 272);
    assert_eq!(lengths(&body, &[118, 138, 155, 172]), [16, 13, 13, 96]);
    bytes_exactly(list128(), &body);
}

/// The section's table, at 128 seats and 128 holders: each field at its
/// offset, 278 bytes; a second list, `out` empty, 262.
#[test]
fn list_layout_at_128_holders() {
    let mut o = vector_list(&"ff".repeat(16), &"01".repeat(16), &"ff".repeat(16));
    let b = list_bytes(&o);
    assert_eq!(b.len(), 278);
    assert_eq!(b[..32], [0x11; 32], "champion at 0");
    assert_eq!(b[32..36], 2u32.to_be_bytes(), "term at 32");
    assert_eq!(b[36..68], [0x22; 32], "seatTable at 36");
    assert_eq!(b[68..72], 1u32.to_be_bytes(), "attempt at 68");
    assert_eq!(b[72], 1, "step at 72");
    assert_eq!(b[73..77], 3u32.to_be_bytes(), "turn at 73");
    assert_eq!(b[77..109], [0x33; 32], "digest at 77");
    assert_eq!(b[109], 0, "mark at 109");
    assert_eq!(b[110..114], 41u32.to_be_bytes(), "senderDay at 110");
    assert_eq!(b[114..118], 5u32.to_be_bytes(), "senderIndex at 114");
    assert_eq!(lengths(&b, &[118, 138, 158, 178]), [16, 16, 16, 96], "seats, out, endorsers, signature");
    (o.step, o.out) = (2, vec![]);
    let b = list_bytes(&o);
    assert_eq!(b.len(), 262);
    assert_eq!(lengths(&b, &[118, 138, 142, 162]), [16, 0, 16, 96]);
}

/// At the most seats a list carries, 626, each bitmap is 79 bytes and the
/// body 467, or 388 at step 2. A bitmap of 80 bytes or a signature of 97
/// is refused 0x0109 at decode, before step 6.
/// - The body's decode (`Registry::decode_body`) names the field.
/// - A transaction's step 1 names none. Its detail is 0, as CHAIN-SPEC 5.5
///   pins step 1, read here through `SignedTx::decode`, which reads the
///   body of any operation with a schema.
/// - A rule set that doesn't run the list refuses it 0x0107 at
///   `decode_admitted`, before its body (`step_1_runs_list_from_18`).
#[test]
fn list_bounds_at_decode() {
    let mut o = list16();
    (o.seats, o.out, o.endorsers) = (vec![0xff; 79], vec![0x01; 79], vec![0xff; 79]);
    let b = list_bytes(&o);
    assert_eq!(b.len(), 467);
    assert_eq!(lengths(&b, &[118, 201, 284, 367]), [79, 79, 79, 96]);
    let decode = |bytes: &[u8]| registry().decode_body("ChampionListBody", &mut Reader::new(bytes));
    assert_eq!(decode(&b), Ok(Op::ChampionList(Box::new(o.clone())).to_value()));
    for (at, field) in [(118, 11), (201, 12), (284, 13), (367, 14)] {
        assert_eq!(decode(&grown(&b, at)), Err(Reject::field(codes::FIELD_BOUND, field, 0)), "field {field}");
    }
    // The wire: the body after the header, opType and opVersion, and the
    // same faults with no detail.
    let r = rv18();
    let raw = signed(&r, header(&r), &Op::ChampionList(Box::new(o.clone()))).encode().unwrap();
    let mut h = Vec::new();
    header(&r).encode(&mut h);
    let body_at = 4 + 32 + h.len() + 4;
    assert_eq!(raw[body_at..body_at + b.len()], b[..]);
    assert!(SignedTx::decode(&raw).is_ok());
    for at in [118, 201, 284, 367] {
        assert_eq!(SignedTx::decode(&grown(&raw, body_at + at)), Err(Reject::new(codes::FIELD_BOUND)), "at {at}");
    }
    (o.step, o.out) = (2, vec![]);
    assert_eq!(list_bytes(&o).len(), 388);
}

/// Step 6, in field order, each 0x010D naming its field: both vectors
/// pass, and a second list, `out` empty, with mark 0 or 1; each rule
/// fails alone, and of two faults the lower field is named.
#[test]
fn list_step_6() {
    assert_eq!(check_list(&list16()), Ok(()));
    assert_eq!(check_list(&list128()), Ok(()));
    assert_eq!(checked(|o| (o.step, o.out) = (2, vec![])), Ok(()));
    assert_eq!(checked(|o| (o.step, o.mark, o.out) = (2, 1, vec![])), Ok(()), "a short second list");
    assert_eq!(checked(|o| o.champion = ZERO32), rule(1));
    assert_eq!(checked(|o| o.seat_table = ZERO32), rule(3));
    assert_eq!(checked(|o| o.step = 0), rule(5));
    assert_eq!(checked(|o| o.step = 3), rule(5));
    assert_eq!(checked(|o| o.mark = 2), rule(8));
    assert_eq!(checked(|o| o.mark = 1), rule(8), "a mark at step 1");
    assert_eq!(checked(|o| (o.step, o.mark, o.out) = (2, 2, vec![])), rule(8));
    assert_eq!(checked(|o| o.seats.clear()), rule(11));
    assert_eq!(checked(|o| o.out.clear()), rule(12), "out empty at step 1");
    assert_eq!(checked(|o| o.step = 2), rule(12), "out not empty at step 2");
    assert_eq!(checked(|o| o.endorsers.clear()), rule(13));
    assert_eq!(checked(|o| o.signature.truncate(95)), rule(14));
    assert_eq!(checked(|o| o.signature.push(0xaa)), rule(14));
    assert_eq!(checked(|o| (o.seat_table, o.signature) = (ZERO32, vec![])), rule(3), "the lower field");
    // The operation's check is step 6's.
    let r = rv18();
    let check = |o: ChampionList| Op::ChampionList(Box::new(o)).check(&header(&r), &r);
    assert_eq!(check(list16()), Ok(()));
    assert_eq!(check(ChampionList { champion: ZERO32, ..list16() }), rule(1));
}

/// A list is unavailable on rule set L, the champions'
/// preview and rule version 17. The isolated rule 18 composition also
/// refuses before reading a body. On the joint row, a list admits either
/// principal form and a release body is malformed as a list.
#[test]
fn step_1_runs_list_only_with_the_joint_row() {
    let r18 = rv18();
    let list = Op::ChampionList(Box::new(list16()));
    let raw = signed(&r18, header(&r18), &list).encode().unwrap();
    let release_raw = signed(&r18, header(&r18), &release()).encode().unwrap();
    let no_body = with_op_type(&r18, &release_raw, code::CHAMPION_LIST);
    let malformed = Err(Reject::new(codes::MALFORMED));
    assert_eq!(SignedTx::decode(&no_body).map(|_| ()), malformed, "no list body");
    for (name, r) in [
        ("rule set L", Rules::with_later_ops([3; 32])),
        ("the champions' preview", Rules::champions_preview([3; 32])),
        ("rule version 17", rv17()),
    ] {
        assert!(!r.runs(code::CHAMPION_LIST, 1), "{name}");
        let unknown_version = Err(Reject::new(codes::UNKNOWN_VERSION));
        for (what, bytes) in [("a list", &raw), ("a release's body", &no_body)] {
            assert_eq!(SignedTx::decode_admitted(bytes, &r).map(|_| ()), unknown_version, "{name}, {what}");
            assert_eq!(admit(bytes, &r).map(|_| ()), unknown_version, "{name}, {what}");
        }
    }
    assert!(r18.runs(code::CHAMPION_LIST, 1));
    let denied = Err(Reject::new(codes::UNKNOWN_VERSION));
    for bytes in [&raw, &no_body] {
        assert_eq!(SignedTx::decode_admitted(bytes, &r18).map(|_| ()), denied);
        assert_eq!(admit(bytes, &r18).map(|_| ()), denied);
    }
    for r in [joint(19), joint(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let raw = signed(&r, header(&r), &list).encode().unwrap();
        let release_raw = signed(&r, header(&r), &release()).encode().unwrap();
        let no_body = with_op_type(&r, &release_raw, code::CHAMPION_LIST);
        assert_eq!(SignedTx::decode_admitted(&no_body, &r).map(|_| ()), malformed);
        assert_eq!(admit(&raw, &r).expect("admitted at the founder's principal").op, list);
        let zero = TxHeader { principal: ZERO32, ..header(&r) };
        let at_zero = signed(&r, zero, &list).encode().unwrap();
        assert_eq!(admit(&at_zero, &r).expect("admitted at principal zero").op, list);
        assert!(r.principal_zero_ops.contains(&code::CHAMPION_LIST));
        assert!(!r.principal_zero_only_ops.contains(&code::CHAMPION_LIST));
        assert!(!r.wallet_only_ops.contains(&code::CHAMPION_LIST) && r.grant_ops.contains(&code::CHAMPION_LIST));
    }
}

/// A list's classes: none under an identity's policy, as STORE_ROOT_SET,
/// and EVERYDAY for a wallet with its own rules; outside an EVERYDAY
/// grant's default bounds, so a grant naming it is POLICY where one naming
/// PROFILE_REPLACE alone is EVERYDAY. Each class is read off the list as
/// rule version 18 admits it.
#[test]
fn list_classes() {
    use crate::ops::{CapabilityGrant, GRANTEE_KEY};
    use crate::wallet_rules::{wallet_op, WalletOp, EVERYDAY_GRANT_OPS};
    let r = joint(19);
    let list = Op::ChampionList(Box::new(list16()));
    let a = admit(&signed(&r, header(&r), &list).encode().unwrap(), &r).expect("admitted on the joint row");
    assert_eq!((a.policy_class(), a.policy_class_in(true)), (None, None));
    assert_eq!(wallet_op(&list, 0, &r.currency_asset), Some(WalletOp::Everyday));
    assert!(!EVERYDAY_GRANT_OPS.contains(&code::CHAMPION_LIST));
    let grant = |ops: Vec<u16>| {
        Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: GRANTEE_KEY,
            grantee: [7; 32],
            grantee_key_type: 2,
            grantee_public_key: vec![],
            ops,
            flags: 0,
            scopes: vec![],
            budgets: vec![],
            not_before: 0,
            expires_at: 1,
            accept_mode: 1,
        })
    };
    assert_eq!(wallet_op(&grant(vec![code::CHAMPION_LIST]), 0, &r.currency_asset), Some(WalletOp::Policy));
    assert_eq!(wallet_op(&grant(vec![code::PROFILE_REPLACE]), 0, &r.currency_asset), Some(WalletOp::Everyday));
}

/// Check 2's reach: the term holding the time, and the next from the
/// opening of the current term's switch window on; not the next before
/// it, two terms on, an earlier term, before the release or past the
/// clock's range.
#[test]
fn list_term_reach() {
    let t0 = 1_800_000_000_000;
    let t1 = t0 + CHAMPION_TERM_MS;
    let open = switch_opens(t0, 0).expect("term 0's window");
    assert_eq!(open, t1 - CHAMPION_SWITCH_MS);
    assert!(in_reach(t0, t0, 0) && in_reach(t0, open - 1, 0) && in_reach(t0, open, 0));
    assert!(!in_reach(t0, open - 1, 1), "the next term before its window");
    assert!(in_reach(t0, open, 1) && in_reach(t0, t1 - 1, 1), "from its opening");
    assert!(!in_reach(t0, open, 2), "two terms on");
    assert!(in_reach(t0, t1, 1) && !in_reach(t0, t1, 0), "an earlier term");
    assert!(!in_reach(t0, t0 - 1, 0), "before the release");
    assert!(!in_reach(0, u64::MAX, u32::MAX), "past the clock's range");
}

/// A list's window: 30 slots, the slot divided down; a window's last slot
/// and the next one's first.
#[test]
fn list_windows() {
    assert_eq!(LIST_WINDOW_SLOTS, 30);
    assert_eq!((list_window(0), list_window(29), list_window(30)), (0, 0, 1));
    assert_eq!((list_window(59), list_window(60)), (1, 2));
    assert_eq!(list_window(u64::MAX), u64::MAX / 30);
}

/// Check 5 and the write: a key's bit counts only in its value's window
/// and day; a list sets its bit beside those of its window and day, least
/// significant bit first, `ceil(keys / 8)` bytes, and starts a new bitmap
/// in a new window or day; an index at or past `keys`, and a held bitmap
/// of the same window and day of another length, give none.
#[test]
fn list_sent_bitmaps() {
    let first = list_sent_after(None, 7, 20_838, 2, 13).expect("index 2 of 13");
    assert_eq!(first, [0b0000_0100, 0]);
    let held = Some((7, 20_838, &first[..]));
    assert!(list_sent(held, 7, 20_838, 2));
    assert!(!list_sent(held, 7, 20_838, 3), "another key");
    assert!(!list_sent(held, 8, 20_838, 2), "the next window");
    assert!(!list_sent(held, 7, 20_839, 2), "the next day");
    assert!(!list_sent(None, 7, 20_838, 2), "no value");
    assert!(!list_sent(held, 7, 20_838, 99), "past the bitmap");
    let second = list_sent_after(held, 7, 20_838, 12, 13).expect("index 12");
    assert_eq!(second, [0b0000_0100, 0b0001_0000], "beside the first");
    assert_eq!(list_sent_after(held, 8, 20_838, 12, 13), Some(vec![0, 0b0001_0000]), "a new window");
    assert_eq!(list_sent_after(held, 7, 20_839, 0, 13), Some(vec![1, 0]), "a new day");
    assert_eq!(list_sent_after(None, 7, 20_838, 13, 13), None, "an index at keys");
    assert_eq!(list_sent_after(None, 7, 20_838, 0, 0), None, "no keys");
    assert_eq!(list_sent_after(Some((7, 20_838, &[0u8][..])), 7, 20_838, 0, 13), None, "another length");
    assert_eq!(list_sent_after(Some((6, 20_838, &[0u8][..])), 7, 20_838, 0, 13), Some(vec![1, 0]), "replaced");
    assert_eq!(list_sent_after(None, 0, 0, 31_999, 32_000).map(|s| s.len()), Some(4_000));
}

/// The list's digest against the section's two vectors: the tag, the
/// 16-seat list's bitmaps' keccak256 and each list's digest. The
/// network's ID is in it; `senderDay`, `senderIndex`, `endorsers` and
/// `signature` are not.
#[test]
fn list_digest_vectors() {
    let network = unhex32(&"6529".repeat(16)).expect("hex");
    assert_eq!(hex(&tag(LIST_TAG)), "0x51cf5690abae0e832e0db422977f53dfd4288d137c272c36e7a3b827e2fe261c");
    let o = list16();
    assert_eq!(hex(&keccak256(&o.seats)), "0x9517c92f36a36c616a581469a789aa0858ad77144f9e3bbde7907750d19895c9");
    assert_eq!(hex(&keccak256(&o.out)), "0x3f36a6d26b0e24b34ebff24e48cf83e846d3c7e6f8fc24b4c3536e4be3fe6e5b");
    let d16 = list_digest(&network, &o);
    assert_eq!(hex(&d16), "0x730f7146fb8b44b58b87250537f18e9b46cde707c72f445de4cba06892a963b0");
    let d128 = list_digest(&network, &list128());
    assert_eq!(hex(&d128), "0x568c401720a314b69107e02064b0d0759bcaa7d53e54f2a2b4ac289bbfefc4c3");
    let outside = ChampionList { sender_day: 42, sender_index: 6, endorsers: vec![1], signature: vec![], ..o.clone() };
    assert_eq!(list_digest(&network, &outside), d16);
    assert_ne!(list_digest(&[0x65; 32], &o), d16);
}

/// The term clock (rule version 18's constants, 30 days and 3 days): terms
/// count from the release's time, term k from `T0 + k x CHAMPION_TERM_MS`,
/// and term k's switch window opens `CHAMPION_SWITCH_MS` before term k + 1.
/// Before the release there is no term. A term past `u32` and a time past
/// `u64` give none, so no figure a block carries makes the clock panic.
#[test]
fn term_clock() {
    const DAY: u64 = 86_400_000;
    assert_eq!((CHAMPION_TERM_MS, CHAMPION_SWITCH_MS), (30 * DAY, 3 * DAY));
    let t0: u64 = 1_800_000_000_000;
    assert_eq!(term_of(t0, t0 - 1), None);
    assert_eq!(term_of(t0, t0), Some(0));
    assert_eq!(term_of(t0, t0 + CHAMPION_TERM_MS - 1), Some(0));
    assert_eq!(term_of(t0, t0 + CHAMPION_TERM_MS), Some(1));
    assert_eq!(term_of(0, u64::MAX), None, "a term past u32");
    assert_eq!(term_of(0, u64::from(u32::MAX) * CHAMPION_TERM_MS), Some(u32::MAX));
    assert_eq!(term_of(0, (u64::from(u32::MAX) + 1) * CHAMPION_TERM_MS), None);
    assert_eq!(term_start(t0, 0), Some(t0));
    assert_eq!(term_start(t0, 2), Some(t0 + 2 * CHAMPION_TERM_MS));
    assert_eq!(term_start(u64::MAX, 1), None);
    assert_eq!(switch_opens(t0, 0), Some(t0 + CHAMPION_TERM_MS - CHAMPION_SWITCH_MS));
    assert_eq!(switch_opens(t0, 1), Some(t0 + 2 * CHAMPION_TERM_MS - CHAMPION_SWITCH_MS));
    assert_eq!(term_of(t0, switch_opens(t0, 0).unwrap()), Some(0), "the window is the term's own last 3 days");
    assert_eq!(switch_opens(t0, u32::MAX), None);
    assert_eq!(switch_opens(u64::MAX - CHAMPION_TERM_MS, 0), Some(u64::MAX - CHAMPION_SWITCH_MS));
    assert_eq!(switch_opens(u64::MAX - CHAMPION_TERM_MS + 1, 0), None);
}

#[test]
fn champion_rows_use_only_existing_v1_authorities_at_the_joint_cut() {
    for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = versions::definition(v).expect("joint version");
        let enabled = v >= 19;
        assert_eq!(d.champion_keys, enabled);
        for op in OPS {
            assert_eq!(d.ops.iter().filter(|&&(code, _)| code == op).count(), enabled as usize);
            assert_eq!(d.runs(op, 1), enabled);
            assert!(!d.runs(op, 2));
            assert_eq!(d.grant_ops.contains(&op), enabled && op == code::CHAMPION_LIST);
            assert_eq!(d.wallet_only_ops.contains(&op), enabled && op == code::CHAMPION_RELEASE);
            assert_eq!(d.principal_zero_ops.contains(&op), enabled && op == code::CHAMPION_LIST);
            assert!(!d.principal_zero_only_ops.contains(&op));
        }
    }
    // The old preview constructor artificially enables these operations.
    // Use a real definition(18) here so even credible prior bodies are refused.
    let mut historical = rv18();
    historical.define(versions::definition(18).unwrap());
    assert!(!historical.champion_keys());
    let prior = rv18();
    for op in [release(), Op::ChampionList(Box::new(list16()))] {
        let raw = signed(&prior, header(&prior), &op).encode().unwrap();
        let denied = Err(Reject::new(codes::UNKNOWN_VERSION));
        assert_eq!(SignedTx::decode_admitted(&raw, &historical).map(|_| ()), denied);
        assert_eq!(admit(&raw, &historical).map(|_| ()), denied);
    }
}
