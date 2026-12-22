//! The stateless vectors of P61's "Private groups", at the rule version
//! that opens them, 18 (`vectors-private-groups.json`, made by the
//! reference's `vectors_private_groups.py` from `private_groups.py`;
//! the fixture manifest pins the copy), replayed against chain-tx:
//!
//! - `keyType4`: 1.3's header row 3 and the wallet-only rule, each
//!   operation with key types 1 to 6, a secp256k1 session key among them,
//!   as the rule (`private_groups::key_type_allowed` and the rule set's
//!   wallet-only list) and as step 5 (`envelope::check_header`) gives them
//!   for the section's operations, and with rule version 9's passkey
//!   wallets, key types 5 and 6 on the wallet's operations;
//! - `passkeyWallets`: the passkey wallets' signed operations, their txIds,
//!   step 8's key addresses and row 3;
//! - `walletClasses`: the classes under a wallet's policy (1.29) and an
//!   identity's (1.30);
//! - `tableClass`: the class step's class of each operation before private
//!   groups and with them;
//! - `stepOne`: each of 0x0510 to 0x0515 refused 0x0107 by a rule set
//!   without private groups, decoded by one with them;
//! - `step6`: every step-6 rule of the six bodies, and the eight small-order
//!   points 1.4's enrollment refuses;
//! - `prices`: each row's opWork, admission opWork and new state, the
//!   record sizes, the key-epoch bounds, the wallet operations' work bounds
//!   and the bodies' EIP-712 types.
//!
//! The stateful vectors (`log`, `walletReserve`, `worstPrices` and
//! `championPayer`) run in chain-exec (`handlers::private_groups_vectors`).

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{check_header, check_signature_list, SignedTx};
use chain_tx::hash::{address_word, unhex, unhex32, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ids;
use chain_tx::ops::{code, Op};
use chain_tx::private_groups::{self as pg, Row};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader};
use chain_tx::wallet_rules::{EscrowRead, WalletOp};
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-private-groups.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn u(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a u64: {j}"))
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

/// A result `[code, detail]`.
fn result(j: &Json) -> Result<(), Reject> {
    match (u(&j[0]) as u16, u(&j[1]) as u32) {
        (0, _) => Ok(()),
        (code, detail) => Err(Reject { code, detail }),
    }
}

/// An operation's code by its name in the vectors.
fn op_named(name: &str) -> u16 {
    pg::OPS.into_iter().find(|c| registry().op(*c).is_some_and(|o| o.name == name)).unwrap_or_else(|| panic!("{name}"))
}

/// The vectors' rule sets: the pTDH row's values with rule version 9's
/// passkey wallets, the messaging devices and, with private groups, their
/// `open`, on the network's network, `$fake6529` the currency.
fn with() -> Rules {
    let mut r = pg::preview(ids::NETWORK_ID_CHAIN_1);
    r.currency_asset = ids::asset_fake6529();
    r
}

fn without() -> Rules {
    let mut r = chain_tx::mls_devices::opened(chain_tx::rules::Rules::ptdh_preview(ids::NETWORK_ID_CHAIN_1));
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    r.define(&d);
    r.currency_asset = ids::asset_fake6529();
    r
}

/// A body of `op` from its CE.
fn decode_body(op: u16, raw: &[u8]) -> Result<Op, Reject> {
    let name = format!("{}Body", registry().primary_type(op, 1).unwrap());
    let mut r = Reader::new(raw);
    let v = registry().decode_body(&name, &mut r)?;
    r.finish().map_err(Reject::new)?;
    Ok(Op::from_value(op, &v).expect("a typed body"))
}

/// The base point: a strict key of prime order.
const BASE_POINT: B32 = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// A well-formed body of each of the section's operations, and two others.
fn sample(op: u16) -> Op {
    match op {
        code::PRIVATE_GROUP_CREATE => Op::PrivateGroupCreate(pg::PrivateGroupCreate {
            wave_id: [1; 32],
            class: pg::RULE,
            disclosure: pg::PUBLIC,
            commit_key: BASE_POINT,
            inbox_key: [2; 32],
            relay: [3; 32],
            day_cap: 1,
            pay_until_ms: 1,
        }),
        code::KEY_EPOCH_COMMIT => Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
            g: [1; 32],
            n: 0,
            ref_slot: 1,
            entry_hash: [2; 32],
            epoch_commitment: [3; 32],
            next_key: BASE_POINT,
            next_inbox: [4; 32],
            next_relay: [5; 32],
        })),
        code::KEY_EPOCH_PROPOSAL => {
            Op::KeyEpochProposal(pg::KeyEpochProposal { g: [1; 32], n: 0, index: 0, entry_hash: [2; 32] })
        }
        code::KEY_EPOCH_REPAIR => {
            Op::KeyEpochRepair(pg::KeyEpochRepair { g: [1; 32], m: 0, new_key: BASE_POINT, cause: pg::CAUSE_ABSENT })
        }
        code::PRIVATE_GROUP_RESTART => Op::PrivateGroupRestart(pg::PrivateGroupRestart {
            g: [1; 32],
            expected_epoch: 0,
            expected_policy_version: 1,
            class: pg::INVITE,
            disclosure: pg::SEALED,
            commit_key: BASE_POINT,
            inbox_key: [2; 32],
            relay: [3; 32],
            day_cap: 1,
            pay_until_ms: 1,
        }),
        code::PRIVATE_GROUP_PAYER_SET => {
            Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet { g: [1; 32], day_cap: 1, pay_until_ms: 1 })
        }
        other => panic!("0x{other:04X}"),
    }
}

/// A transaction of `op` whose header passes step 5 under `rules` for key
/// type `key_type` (a session key's `authRef` when `session`) but for what
/// the rule under test reads: a wallet's or a session key's header, or the
/// key-epoch envelope's, its `maxWork` the bound.
fn signed(op: &Op, key_type: u8, session: bool, rules: &Rules) -> SignedTx {
    let (fee_mode, max_work) = match (key_type, pg::max_work_range(op.code(), rules)) {
        (pg::KEY_TYPE_EPOCH, Some((least, _))) => (3, least),
        _ => (rules.fee_modes[0], 1_000_000),
    };
    let key_id = match key_type {
        1 | 3 | 5 | 6 => address_word(&[0xaa; 20]),
        _ => [0x5a; 32],
    };
    let header = TxHeader {
        rule_version: rules.version,
        principal: [1; 32],
        key_type,
        key_id,
        auth_ref: if session { [6; 32] } else { ZERO32 },
        not_before: 1,
        expires_at: 2,
        fee_mode,
        max_work,
        ..TxHeader::default()
    };
    let len = match key_type {
        1 => 65,
        _ => 64,
    };
    SignedTx {
        network_id: rules.network_id,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![SigEntry { role: 0, key_type, sig: vec![0; len], proof: vec![] }],
    }
}

/// `keyType4`: the rule each case pins (1.3's row 3, then the wallet-only
/// rule for the section's operations), and for the section's operations
/// step 5 itself, header and signature list, which must give the same.
#[test]
fn key_type_4() {
    let v = file();
    let rules = with();
    let cases = v["keyType4"].as_array().unwrap();
    for c in cases {
        let (op, kt, session) = (u(&c["op"]) as u16, u(&c["keyType"]) as u8, c["authRef"].as_bool().unwrap());
        let want = result(&c["result"]);
        let name = format!("0x{op:04X} keyType {kt} authRef {session}");
        let session_key = kt == 2 || (kt == 1 && session);
        let rule = if !rules.key_types.contains(&kt) || !pg::key_type_allowed(op, kt, &rules) {
            Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3))
        } else if session_key && pg::OPS.contains(&op) {
            Err(Reject::header(codes::WALLET_ONLY_OP, 3))
        } else {
            Ok(())
        };
        assert_eq!(rule, want, "{name}");
        if pg::OPS.contains(&op) {
            let tx = signed(&sample(op), kt, session, &rules);
            let got = check_header(&tx, &rules).and_then(|()| check_signature_list(&tx, &rules));
            assert_eq!(got, want, "{name}: step 5");
        }
    }
    assert_eq!(cases.len(), 8 * 7);
}

/// Every key type under a rule set with private groups behaves as under
/// the rule set before it on every operation that one runs: step 5 gives
/// the same verdict for each, key type 4 refused (0x0204) with private
/// groups and without.
#[test]
fn key_types_unchanged_outside_the_section() {
    let (w, wo) = (with(), without());
    let ops: Vec<u16> = wo.ops.iter().map(|(c, _)| *c).collect();
    assert!(ops.len() > 30 && ops.iter().all(|c| !pg::OPS.contains(c)));
    for op in ops {
        let zero = registry().zero(&chain_tx::schema::Ty::Struct(
            registry()
                .struct_names()
                .find(|n| *n == format!("{}Body", registry().primary_type(op, 1).unwrap()))
                .unwrap(),
        ));
        let o = Op::from_value(op, &zero).unwrap();
        for (kt, session) in [
            (0, false),
            (1, false),
            (1, true),
            (2, false),
            (2, true),
            (3, false),
            (4, false),
            (4, true),
            (5, false),
            (5, true),
            (6, false),
            (6, true),
            (7, false),
        ] {
            let tx = signed(&o, kt, session, &wo);
            let before = check_header(&tx, &wo).and_then(|()| check_signature_list(&tx, &wo));
            let after = check_header(&tx, &w).and_then(|()| check_signature_list(&tx, &w));
            assert_eq!(after, before, "0x{op:04X} keyType {kt} authRef {session}");
        }
    }
    // Key type 4 is refused by the rule set without private groups on every
    // operation, the section's two included, as any key type it does not
    // hold: 0x0204, header field 3.
    for op in [code::KEY_EPOCH_COMMIT, code::KEY_EPOCH_PROPOSAL] {
        let tx = signed(&sample(op), pg::KEY_TYPE_EPOCH, false, &w);
        assert_eq!(check_header(&tx, &wo), Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)), "0x{op:04X}");
        assert_eq!(check_header(&tx, &w), Ok(()), "0x{op:04X}");
    }
}

/// The rule set with private groups but not rule version 9's passkey
/// wallets: key types 1, 2 and 4 alone, for 5's and 6's refusals.
fn no_passkeys() -> Rules {
    let mut r = chain_tx::mls_devices::opened(chain_tx::rules::Rules::ptdh_preview(ids::NETWORK_ID_CHAIN_1));
    let mut d = chain_tx::versions::Definition::of(&r);
    pg::open(&mut d);
    r.define(&d);
    r.currency_asset = ids::asset_fake6529();
    r
}

/// A wallet of key type 1, 5 or 6 signs the section's wallet operations,
/// KEY_EPOCH_COMMIT's joiner form among them, under a rule set that lists
/// its key type: step 5's header and signature list pass. Without passkey
/// wallets 5 and 6 are refused as any key type the rule set does not hold
/// (0x0204). KEY_EPOCH_PROPOSAL is the epoch key's alone: 0x0204 for
/// every wallet's key type.
#[test]
fn passkey_wallets_at_step_5() {
    let (plain, passkeys) = (no_passkeys(), with());
    let step5 = |op: u16, kt: u8, r: &Rules| {
        let tx = signed(&sample(op), kt, false, r);
        check_header(&tx, r).and_then(|()| check_signature_list(&tx, r))
    };
    let refused = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    let wallet_ops = [
        code::PRIVATE_GROUP_CREATE,
        code::KEY_EPOCH_COMMIT,
        code::KEY_EPOCH_REPAIR,
        code::PRIVATE_GROUP_RESTART,
        code::PRIVATE_GROUP_PAYER_SET,
    ];
    for kt in [1, 5, 6] {
        for op in wallet_ops {
            assert_eq!(step5(op, kt, &passkeys), Ok(()), "0x{op:04X} keyType {kt}");
            let without = if kt == 1 { Ok(()) } else { refused };
            assert_eq!(step5(op, kt, &plain), without, "0x{op:04X} keyType {kt} without passkey wallets");
        }
        assert_eq!(step5(code::KEY_EPOCH_PROPOSAL, kt, &passkeys), refused, "KEY_EPOCH_PROPOSAL keyType {kt}");
        assert!(!pg::key_type_allowed(code::KEY_EPOCH_PROPOSAL, kt, &passkeys), "{kt}");
    }
}

/// `passkeyWallets`' signed operations: each passkey wallet's address is
/// its key address (`ids::key_address(6, keyDesc6)`); each entry is signed
/// for rule version 18, its txId is its header's and body's, and its
/// signature verifies as step 8 verifies key type 6 (`sig::wallet_signer`)
/// to that address, the keyId's, and row 3 and the wallet-only rule admit
/// it under the rule set with private groups. The cases run in chain-exec
/// (`handlers::private_groups_vectors`).
#[test]
fn passkey_wallets() {
    let v = file();
    let pk = &v["passkeyWallets"];
    for w in pk["passkeyWallets"].as_array().unwrap() {
        let (a, desc) = (bytes(&w[0]), bytes(&w[1]));
        assert_eq!(ids::key_address(6, &desc).to_vec(), a);
    }
    let rules = with();
    let nid = b32(&v["networkId"]);
    let signed = pk["signed"].as_array().unwrap();
    for e in signed {
        let name = s(&e["name"]);
        let h = &e["header"];
        let header = TxHeader {
            rule_version: u(&h["ruleVersion"]) as u32,
            principal: b32(&h["principal"]),
            key_type: u(&h["keyType"]) as u8,
            key_id: b32(&h["keyId"]),
            auth_ref: b32(&h["authRef"]),
            nonce_lane: u(&h["nonceLane"]) as u32,
            nonce: u(&h["nonce"]),
            not_before: u(&h["notBefore"]),
            expires_at: u(&h["expiresAt"]),
            eth_ref_number: u(&h["ethRefNumber"]),
            eth_ref_hash: b32(&h["ethRefHash"]),
            fee_mode: u(&h["feeMode"]) as u8,
            sponsor_ref: b32(&h["sponsorRef"]),
            max_fee: u128::from(u(&h["maxFee"])),
            max_work: u(&h["maxWork"]),
            tip_per_ru: u128::from(u(&h["tipPerRU"])),
        };
        let op_type = op_named(s(&e["op"]));
        let body = pk["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == e["name"])
            .map(|c| decode_body(op_type, &bytes(&c["body"])).unwrap())
            .unwrap_or_else(|| panic!("{name}: no case"));
        let tx =
            SignedTx { network_id: nid, header, op_type, op_version: 1, body: body.to_value(), signatures: vec![] };
        let id = tx.tx_id().unwrap();
        assert_eq!(id, b32(&e["txId"]), "{name}: txId");
        assert_eq!(tx.header.rule_version, pg::RULE_VERSION, "{name}: signed for private groups' rule version");
        let got = chain_tx::sig::wallet_signer(&chain_tx::sig::Native, &id, 6, &bytes(&e["sig"]), &bytes(&e["proof"]));
        let key: [u8; 20] = bytes(&e["keyAddress"]).try_into().unwrap();
        assert_eq!(got, Ok(key), "{name}: step 8");
        assert_eq!(address_word(&key), tx.header.key_id, "{name}: the keyId's wallet");
        assert!(pg::key_type_allowed(op_type, 6, &rules) && !tx.header.is_session_key(), "{name}: row 3");
        assert!(rules.wallet_only_ops.contains(&op_type), "{name}");
    }
    assert_eq!(signed.len(), 5);
}

/// `walletClasses`: each wallet's operation's class under a wallet's
/// version 2 policy (1.29) and the class an identity's policy gives it
/// (1.30), from the operation and its body alone, the latter also as step
/// 9 reads it (`Admitted::policy_class`). Each row, who signs on 1.29's
/// default personal wallet, replays through `wallet_rules::judge` in
/// chain-tx's wallet rules tests (`private_groups_classes`).
#[test]
fn wallet_classes() {
    let v = file();
    let cases = v["walletClasses"].as_array().unwrap();
    let rules = with();
    for c in cases {
        let name = s(&c["op"]);
        let op = decode_body(op_named(name), &bytes(&c["body"])).unwrap();
        let class = match s(&c["class"]) {
            "EVERYDAY" => pg::WalletClass::Everyday,
            "MONEY" => pg::WalletClass::Money,
            "REVOKE" => pg::WalletClass::Revoke,
            other => panic!("{name}: class {other}"),
        };
        assert_eq!(pg::wallet_class(&op), Some(class), "{name}");
        let identity = match &c["identityClass"] {
            Json::Null => None,
            j => {
                assert_eq!(s(j), "MONEY", "{name}");
                Some(chain_tx::shared::class::MONEY)
            }
        };
        assert_eq!(pg::identity_class(&op), identity, "{name}");
        let tx = signed(&op, 1, false, &rules);
        let a = chain_tx::envelope::Admitted { tx_id: tx.tx_id().unwrap(), tx, op, size: 0 };
        assert_eq!(a.policy_class(), identity, "{name}: step 9's class");
    }
    assert_eq!(cases.len(), 6);
    assert_eq!(pg::wallet_class(&sample(code::KEY_EPOCH_PROPOSAL)), None);
    assert_eq!(pg::identity_class(&sample(code::KEY_EPOCH_PROPOSAL)), None);
}

/// `tableClass`: the class 1.29's class step reads for each of the
/// section's operations at the rule version before private groups and at
/// theirs, PRIVATE_GROUP_PAYER_SET at caps 0 and 1. Before them none has
/// one, as the rule set before them runs none of the six (step 1 refuses
/// them, `step_one`); from theirs, `private_groups::wallet_class` and the
/// class step (`wallet_rules::wallet_op_in`): CREATE and RESTART MONEY, the
/// joiner's commit and REPAIR EVERYDAY, PAYER_SET REVOKE at cap 0 and MONEY
/// above it, and KEY_EPOCH_PROPOSAL none, since no wallet signs it.
#[test]
fn table_class() {
    let v = file();
    let rows = v["tableClass"].as_array().unwrap();
    let (before, opened) = (without(), with());
    for r in rows {
        let name = s(&r["op"]);
        let op = match (sample(op_named(name)), r.get("dayCap")) {
            (Op::PrivateGroupPayerSet(o), Some(cap)) => {
                Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet { day_cap: u128::from(u(cap)), ..o })
            }
            (op, _) => op,
        };
        let class = match &r["class"] {
            Json::Null => None,
            j => Some(match s(j) {
                "EVERYDAY" => (pg::WalletClass::Everyday, WalletOp::Everyday),
                "MONEY" => (pg::WalletClass::Money, WalletOp::Money),
                "REVOKE" => (pg::WalletClass::Revoke, WalletOp::Revoke),
                other => panic!("{name}: class {other}"),
            }),
        };
        let runs = |rules: &Rules| rules.ops.contains(&(op.code(), 1));
        if u(&r["ruleVersion"]) == u64::from(pg::RULE_VERSION) {
            assert!(runs(&opened), "{name}");
            assert_eq!(pg::wallet_class(&op), class.map(|(c, _)| c), "{name}");
            // The class step itself, as step 9 reads it for a wallet.
            let step = chain_tx::wallet_rules::wallet_op_in(&op, 0, &opened, EscrowRead::NotRead);
            assert_eq!(step, class.map(|(_, w)| w), "{name}: the class step");
        } else {
            assert_eq!(u(&r["ruleVersion"]), u64::from(pg::RULE_VERSION) - 1, "{name}");
            assert!(!runs(&before) && class.is_none(), "{name}");
        }
    }
    assert_eq!(rows.len(), 14);
}

/// `walletReserve.stopFree`: 1.29's rule for a group's stop
/// (`private_groups::group_stop_free`), free only with every condition,
/// each one broken leaving the stop counted against W's spent allowance
/// (0x0214). Step 9's reads for it run in chain-exec
/// (`handlers::private_groups_vectors::wallet_reserve`).
#[test]
fn stop_free() {
    let v = file();
    let rows = v["walletReserve"]["stopFree"].as_array().unwrap();
    for r in rows {
        let name = s(&r["case"]);
        let free = pg::group_stop_free(
            u(&r["opType"]) as u16,
            u128::from(u(&r["newCap"])),
            r["active"].as_bool().unwrap(),
            r["waveOpen"].as_bool().unwrap(),
            r["signerIsPayer"].as_bool().unwrap(),
            u128::from(u(&r["capNow"])),
        );
        assert_eq!(Some(free), r["free"].as_bool(), "{name}");
        let checked = r["allowancesChecked"].as_array().unwrap();
        assert_eq!(checked.is_empty(), free, "{name}");
        assert_eq!(s(&r["expect"]), if free { "admitted" } else { "0x0214" }, "{name}");
    }
    assert_eq!(rows.len(), 7);
    assert_eq!(rows.iter().filter(|r| r["free"] == true).count(), 1);
}

#[test]
fn step_one() {
    let v = file();
    let cases = v["stepOne"].as_array().unwrap();
    for c in cases {
        let name = s(&c["op"]);
        let raw = bytes(&c["tx"]);
        assert_eq!(
            SignedTx::decode_admitted(&raw, &without()).map(|_| ()),
            result(&c["withoutPrivateGroups"]),
            "{name}"
        );
        let got = SignedTx::decode_admitted(&raw, &with());
        assert_eq!(got.as_ref().map(|_| ()).map_err(|e| *e), result(&c["withPrivateGroups"]), "{name}");
        if let Ok(tx) = got {
            assert_eq!(tx.op_type, op_named(name), "{name}");
            assert_eq!(tx.encode().unwrap(), raw, "{name}: canonical");
        }
    }
    assert_eq!(cases.len(), 6);
}

#[test]
fn step_6() {
    let v = file();
    let st = &v["step6"];
    let points = st["smallOrderPoints"].as_array().unwrap();
    for p in points {
        assert!(!pg::strict_key(&b32(&p[1])), "small-order point {}", p[0]);
    }
    assert_eq!(points.len(), 8);
    let rules = with();
    let h = TxHeader { principal: [1; 32], key_type: 1, key_id: address_word(&[0xaa; 20]), ..TxHeader::default() };
    let cases = st["cases"].as_array().unwrap();
    for c in cases {
        let name = s(&c["name"]);
        let op = op_named(s(&c["op"]));
        let body = decode_body(op, &bytes(&c["body"])).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(body.check(&h, &rules), result(&c["result"]), "{name}");
    }
    assert_eq!(cases.len(), 28);
}

#[test]
fn prices() {
    let v = file();
    let pr = &v["prices"];
    let rules = with();
    let p = rules.prices();
    let rows = [
        ("create", Row::Create),
        ("commit", Row::Commit),
        ("joiner", Row::Joiner),
        ("proposal", Row::Proposal),
        ("repair", Row::Repair),
        ("restart", Row::Restart),
        ("payerSet", Row::PayerSet),
    ];
    for (name, row) in rows {
        assert_eq!(pg::base(row, p), u(&pr["base"][name]), "base {name}");
        assert_eq!(pg::admission(row, p), u(&pr["admission"][name]), "admission {name}");
        assert_eq!(pg::new_state(row), u(&pr["newState"][name]), "newState {name}");
    }
    let sizes = &pr["recordSizes"];
    assert_eq!(
        [
            pg::PRIVATE_GROUP_BYTES,
            pg::KEY_EPOCH_BYTES,
            pg::PROPOSAL_ENTRY_BYTES,
            pg::WAVE_GROUP_BYTES,
            pg::GROUP_MARK_BYTES
        ],
        ["PrivateGroup", "KeyEpoch", "ProposalEntry", "WaveGroup", "GroupMark"].map(|n| u(&sizes[n]))
    );
    let range = |j: &Json| (u(&j[0]), u(&j[1]));
    assert_eq!(pg::max_work_range(code::KEY_EPOCH_COMMIT, &rules), Some(range(&pr["commitMaxWork"])));
    assert_eq!(pg::max_work_range(code::KEY_EPOCH_PROPOSAL, &rules), Some(range(&pr["proposalMaxWork"])));
    // A wallet operation's work bound (5.4): admission opWork, the
    // signature's work, 90,000 for a keyType 1 wallet and 135,000 for 5 or
    // 6, and the envelope's 236 bytes; chain-tx's admission bound.
    let wallet = |op: Op, key_type: u8, len: usize| {
        let sig = [SigEntry { role: 0, key_type, sig: vec![0; len], proof: vec![] }];
        chain_tx::work::admission_bound(&op, &sig, &rules, false).unwrap()
    };
    for (name, op) in [
        ("create", code::PRIVATE_GROUP_CREATE),
        ("joiner", code::KEY_EPOCH_COMMIT),
        ("repair", code::KEY_EPOCH_REPAIR),
        ("restart", code::PRIVATE_GROUP_RESTART),
        ("payerSet", code::PRIVATE_GROUP_PAYER_SET),
    ] {
        let bounds = &pr["walletBounds"];
        assert_eq!(wallet(sample(op), 1, 65), u(&bounds["keyType1"][name]), "walletBounds keyType1 {name}");
        for kt in [5, 6] {
            assert_eq!(wallet(sample(op), kt, 64), u(&bounds["keyType5or6"][name]), "walletBounds {kt} {name}");
        }
    }
    // The paying wallet's policy read at its largest, which the epoch
    // key's admission counts, and the app's default cap: twice 288
    // commits' reservations at the ceiling maxWork.
    assert_eq!(u(&pr["walletPolicyReadMax"]), chain_tx::wallet_rules::WALLET_POLICY_READ_MAX);
    let cap = &pr["defaultCap"];
    let ceiling = u128::from(range(&pr["commitMaxWork"]).1);
    let at_ceiling =
        u128::from(u(&cap["commitBytes"])) * u128::from(u(&cap["b1"])) + ceiling * u128::from(u(&cap["b2"]));
    assert_eq!(at_ceiling, u128::from(u(&cap["commitAtCeiling"])));
    assert_eq!(2 * 288 * at_ceiling, u128::from(u(&cap["default"])));
    for (name, want) in pr["eip712"].as_object().unwrap() {
        let primary = registry().primary_type(op_named(name), 1).unwrap();
        assert_eq!(registry().encode_type(&format!("{primary}Body")), s(want), "{name}");
    }
    // 3.2's floor on maxTxWork the worst figures stay under (chain-exec's
    // `handlers::private_groups_vectors::worst_prices`): [17]'s 5,990,000.
    assert_eq!(u(&v["worstPrices"]["maxTxWorkFloor"]), chain_tx::cosign::FLOOR_FLAT);
    // A handler's opWork (`work::base_op_work_in`) is the row's base, the
    // same under rule set L as under the rule set with private groups.
    let l = Rules::with_later_ops([0; 32]);
    for (name, op) in [
        ("create", code::PRIVATE_GROUP_CREATE),
        ("joiner", code::KEY_EPOCH_COMMIT),
        ("proposal", code::KEY_EPOCH_PROPOSAL),
        ("repair", code::KEY_EPOCH_REPAIR),
        ("restart", code::PRIVATE_GROUP_RESTART),
        ("payerSet", code::PRIVATE_GROUP_PAYER_SET),
    ] {
        let want = Some(u(&pr["base"][name]));
        assert_eq!(chain_tx::work::base_op_work_in(op, &rules), want, "opWork {name}");
        assert_eq!(chain_tx::work::base_op_work_in(op, &l), want, "opWork {name} under rule set L");
    }
}
