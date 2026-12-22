//! A validator grant that a contract wallet's delegate signs (P53 §5.2,
//! §5.3, §7.3 and §8.2; P61 "A contract wallet's delegate: rule version
//! 19"), held to the spec's vectors.
//!
//! Grant, agreement and resolution cases use the same complete synthetic
//! vectors as transaction verification. The test checks the file digest.

use keys::bls::SecretKey;
use keys::eip712::{self, ValidatorGrant};
use keys::hex::{decode_fixed, encode0x};
use keys::{keccak256, Address, B32};
use protocol::ce::TopLevel;
use protocol::delegates::{ChainState, DelegateFacts, DelegateRecord, DelegateView, NoChain, NotDelegate};
use protocol::exclusion::ExclusionBook;
use protocol::grants::{self, validate_delegate_grant, validate_grant, Delegation, GrantBook, GrantError, NoGrant};
use protocol::messages::{DelegateGrant, Grant, GrantKey, Message};
use protocol::schema::GRANT_MAX;
use protocol::votes::GossipAction;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// SHA-256 of the complete delegate fixture in this release.
const SPEC_FILE_SHA256: &str = "966955934db2bcd03a8bbca10280be0f3ad70d8f925f8ea2ee187a094a4d7bb3";

fn vectors() -> Value {
    serde_json::from_slice(include_bytes!("../../chain-tx/vectors/spec/vectors-delegates.json")).unwrap()
}

/// A `0x` hex string of the vectors as `N` bytes.
fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    decode_fixed::<N>(v.as_str().unwrap_or_else(|| panic!("{v} is not a string"))).unwrap()
}

fn addr(v: &Value) -> Address {
    Address(bytes::<20>(v))
}

fn b32(v: &Value) -> B32 {
    bytes::<32>(v)
}

fn int(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v} is not a u64"))
}

/// The signed fields of the first `grant` case, which names no key.
fn first_grant_fields(g0: &Value) -> ValidatorGrant {
    assert_eq!(g0["keys"].as_array().map(Vec::len), Some(0));
    ValidatorGrant {
        account: addr(&g0["account"]),
        auth_version: int(&g0["authVersion"]),
        ref_block_number: int(&g0["refBlockNumber"]),
        ref_block_hash: b32(&g0["refBlockHash"]),
        keys: vec![],
    }
}

/// Check the complete fixture and the number of cases in each grant group.
#[test]
fn the_delegate_fixture_matches_its_release_digest() {
    let v = vectors();
    use sha2::{Digest, Sha256};
    let file = include_bytes!("../../chain-tx/vectors/spec/vectors-delegates.json");
    assert_eq!(format!("{:x}", Sha256::digest(file)), SPEC_FILE_SHA256);
    let mut groups: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    groups.sort_unstable();
    assert_eq!(
        groups,
        [
            "appointment",
            "attacks",
            "authVersionTop",
            "authorization",
            "controlChange",
            "delegateTransfer",
            "devnetNetworkId",
            "exit",
            "gate",
            "grant",
            "grantAgreement",
            "grantResolution",
            "laterEntries",
            "marks",
            "networkId",
            "oneWay",
            "parties",
            "policyChange",
            "prices",
            "provenance",
            "record",
            "ruleVersion",
            "rules",
            "systemBudget",
            "types",
            "walletRules"
        ]
    );
    assert_eq!(v["ruleVersion"], 19);
    assert_eq!(v["grant"].as_array().map(Vec::len), Some(19));
    assert_eq!(v["grantResolution"].as_array().map(Vec::len), Some(21));
    assert_eq!(v["grantAgreement"]["states"], 1_152);
    assert_eq!(v["grantAgreement"]["counted"], 4);
    for p in ["D", "E", "T", "W", "X"] {
        assert!(v["parties"][p].as_str().is_some_and(|a| a.len() == 42), "party {p}");
    }
}

/// The typed form: its `encodeType` and `typeHash` are the vectors'.
#[test]
fn the_typed_form_is_the_spec_s() {
    let v = vectors();
    let t = &v["types"]["types"]["ValidatorGrantByDelegate"];
    let encoded = eip712::VALIDATOR_GRANT_BY_DELEGATE_ENCODED;
    let types = [eip712::VALIDATOR_GRANT_BY_DELEGATE_TYPE, eip712::VALIDATOR_KEY_TYPE];
    assert_eq!(eip712::encode_type("ValidatorGrantByDelegate", &types), encoded);
    assert_eq!(t["encodeType"], encoded);
    assert_eq!(t["typeHash"], encode0x(&eip712::type_hash(encoded)));
}

/// The first `grant` case's fields in term 1: the typed form's digest is
/// its `grantHash`, and the account's own form gives the other digest.
#[test]
fn the_typed_form_s_digest_is_the_first_grant_s_hash() {
    let v = vectors();
    let g0 = &v["grant"][0];
    let fields = first_grant_fields(g0);
    let rd = keys::provisional::registry_domain();
    let seq = int(&g0["delegateSeq"]);
    assert_eq!(encode0x(&fields.digest_by_delegate(&rd, seq)), g0["grantHash"]);
    assert_eq!(encode0x(&fields.digest(&rd)), g0["digestOfTheAccountsOwnForm"]);
    assert_ne!(g0["grantHash"], g0["digestOfTheAccountsOwnForm"]);
    assert_ne!(fields.digest_by_delegate(&rd, seq + 1), fields.digest_by_delegate(&rd, seq));
}

/// The first `grant` case as a Grant of schemaVersion 2: its `grantHash`,
/// its signature, which recovers to W's delegate D, and the account's own
/// form's digest, which differs. Under the own form the same signature
/// recovers to neither W nor D.
#[test]
fn the_first_grant_on_the_wire() {
    let v = vectors();
    let g0 = &v["grant"][0];
    let rd = keys::provisional::registry_domain();
    let fields = first_grant_fields(g0);
    let d = DelegateGrant {
        grant: Grant {
            account: fields.account,
            auth_version: fields.auth_version,
            ref_block_number: fields.ref_block_number,
            ref_block_hash: fields.ref_block_hash,
            keys: vec![],
            wallet_signature: bytes::<65>(&g0["walletSignature"]),
        },
        delegate_seq: int(&g0["delegateSeq"]),
    };
    assert_eq!(d.message(), fields);
    assert_eq!(addr(&g0["account"]), addr(&v["parties"]["W"]));
    assert_eq!(encode0x(&d.grant_hash(&rd)), g0["grantHash"]);
    assert_eq!(encode0x(&d.grant.grant_hash(&rd)), g0["digestOfTheAccountsOwnForm"]);
    assert_eq!(eip712::check_encoding(&d.grant.wallet_signature), Ok(()));
    let signer = eip712::recover(&d.grant_hash(&rd), &d.grant.wallet_signature).unwrap();
    assert_eq!(signer, addr(&g0["recovered"]));
    assert_eq!(signer, addr(&v["parties"]["D"]));
    let own = eip712::recover(&d.grant.grant_hash(&rd), &d.grant.wallet_signature);
    assert!(!matches!(own, Ok(a) if a == signer || a == d.grant.account), "{own:?}");
    // On the wire: schemaVersion 2, the account's fields, then delegateSeq.
    let b = d.encode().unwrap();
    assert_eq!(b[..4], [0x53, 0x02, 0, 2]);
    assert_eq!(b.len(), d.grant.encode().unwrap().len() + 8);
    assert_eq!(Message::decode(&b), Ok(Message::DelegateGrant(d.clone())));
    // With 16 keys, the most a grant lists, it is within the Grant's size
    // bound.
    let keys: Vec<GrantKey> = (0..16u8)
        .map(|i| {
            let sk = SecretKey::from_ikm(&keccak256(&[i])).unwrap();
            GrantKey { pubkey: sk.public_key(), share: 1, pop: sk.sign_pop(&rd, &d.grant.account) }
        })
        .collect();
    let full = DelegateGrant { grant: Grant { keys, ..d.grant.clone() }, ..d };
    let n = full.encode().unwrap().len();
    assert_eq!(n, 4 + 20 + 8 + 8 + 32 + 4 + 16 * (48 + 2 + 96) + 65 + 8);
    assert!(n <= GRANT_MAX, "{n}");
}

// ------------------------------------------------------ the chain's side ----

/// The cycle these tests read: 16 December 2026, the day of the vectors'
/// block time.
const DAY: u32 = 20_803;

/// One state of the 6529 chain, as the vectors set one up.
#[derive(Clone, Debug)]
struct State {
    rule_version: u32,
    frozen: bool,
    contract_set: bool,
    records: BTreeMap<Address, DelegateRecord>,
    /// Addresses whose own Receivable has APPROVAL_SIGNER.
    approval_signers: BTreeSet<Address>,
}

impl State {
    /// Rule version 19, the input not frozen, `approvalsContract` set, and
    /// no record.
    fn running() -> Self {
        State {
            rule_version: 19,
            frozen: false,
            contract_set: true,
            records: BTreeMap::new(),
            approval_signers: BTreeSet::new(),
        }
    }

    fn with_record(mut self, account: Address, delegate: Address, seq: u64) -> Self {
        self.records.insert(account, DelegateRecord { delegate, seq });
        self
    }
}

/// The test double: the states of the chain a node holds.
#[derive(Clone, Debug, Default)]
struct Chain(BTreeMap<ChainState, State>);

impl Chain {
    /// A chain whose state for [`DAY`] is `s`, and no other.
    fn on_day(s: State) -> Self {
        Chain(BTreeMap::from([(ChainState::Cycle(DAY), s)]))
    }
}

impl DelegateView for Chain {
    fn facts(&self, at: ChainState, account: &Address) -> Option<DelegateFacts> {
        let s = self.0.get(&at)?;
        let record = s.records.get(account).copied();
        Some(DelegateFacts {
            rule_version: s.rule_version,
            eth_input_frozen: s.frozen,
            approvals_contract_set: s.contract_set,
            record,
            delegate_signs_by_approval: record.is_some_and(|r| s.approval_signers.contains(&r.delegate)),
        })
    }
}

/// The state a `grantResolution` case reads for [`DAY`]: its record of W,
/// in the settings its text names (the reference sets them beside the
/// case, not in it).
fn resolution_state(v: &Value, case: &Value) -> State {
    let text = case["case"].as_str().unwrap();
    let r = &case["record"];
    let mut s = State::running().with_record(addr(&v["parties"]["W"]), addr(&r["delegate"]), int(&r["seq"]));
    s.frozen = text.contains("frozen");
    s.contract_set = !text.contains("approvalsContract is zero");
    if text.contains("rule version 18") {
        s.rule_version = 18;
    }
    s
}

/// The delegate view reads one state: the double answers what each
/// `grantResolution` case's state holds for the day it holds, and nothing
/// for another day or the latest final state. A node with no chain answers
/// nothing for any state.
#[test]
fn the_delegate_view_reads_one_state() {
    let v = vectors();
    let w = addr(&v["parties"]["W"]);
    let x = addr(&v["parties"]["X"]);
    let mut settings = Vec::new();
    for (i, case) in v["grantResolution"].as_array().unwrap().iter().enumerate() {
        let s = resolution_state(&v, case);
        settings.push((i, s.rule_version, s.frozen, s.contract_set));
        let chain = Chain::on_day(s);
        let f = chain.facts(ChainState::Cycle(DAY), &w).unwrap();
        let r = &case["record"];
        assert_eq!(f.record, Some(DelegateRecord { delegate: addr(&r["delegate"]), seq: int(&r["seq"]) }));
        assert!(!f.delegate_signs_by_approval);
        assert_eq!(chain.facts(ChainState::Cycle(DAY), &x).map(|f| f.record), Some(None));
        assert_eq!(chain.facts(ChainState::Cycle(DAY + 1), &w), None);
        assert_eq!(chain.facts(ChainState::LatestFinal, &w), None);
        for at in [ChainState::Cycle(DAY), ChainState::Cycle(DAY + 1), ChainState::LatestFinal] {
            assert_eq!(NoChain.facts(at, &w), None);
        }
    }
    // The three cases the reference runs in other settings.
    let other: Vec<_> = settings.into_iter().filter(|s| *s != (s.0, 19, false, true)).collect();
    assert_eq!(other, [(11, 19, true, true), (12, 19, false, false), (13, 18, false, true)]);
}

// ------------------------------------------------------------- validity ----

/// A party's key: keccak256 of its label, whose address is the party's.
fn party_key(v: &Value, party: &str) -> [u8; 32] {
    let label = match party {
        "D" | "E" => format!("P61 delegates delegate {party}"),
        "T" => "P61 delegates stranger T".to_string(),
        _ => panic!("{party} has no key"),
    };
    let sk = keccak256(label.as_bytes());
    assert_eq!(eip712::address_of_secret(&sk).unwrap(), addr(&v["parties"][party]), "{label}");
    sk
}

/// Each `grant` case after the first: who signs, and for which account.
/// Then whether in the account's own form (a Grant of schemaVersion 1).
/// Last, the term the signature was made for, when the grant names another.
const GRANT_CASES: [(&str, &str, bool, Option<u64>); 18] = [
    ("D", "W", false, None),
    ("D", "W", false, None),
    ("D", "W", true, None),
    ("T", "W", false, None),
    ("D", "W", false, None),
    ("D", "W", false, None),
    ("D", "W", false, None),
    ("D", "W", false, Some(2)),
    ("D", "D", true, None),
    ("D", "W", false, None),
    ("E", "W", false, None),
    ("D", "W", false, None),
    ("D", "W", false, None),
    ("D", "W", false, None),
    ("D", "W", false, None),
    ("D", "X", false, None),
    ("D", "W", false, None),
    ("D", "W", false, None),
];

/// The state `grant` case `i` reads, as the reference sets them up. W
/// appoints D (seq 1), then E (seq 2), then D again (seq 3). Then W ends
/// the delegation (seq 4, the zero delegate). Case 2 runs rule version 18,
/// case 5 with the input frozen, case 6 with `approvalsContract` zero, and
/// in case 14 D signs by approval.
fn grant_case_state(v: &Value, i: usize) -> State {
    let p = |name: &str| addr(&v["parties"][name]);
    let (delegate, seq) = match i {
        1..=9 => (p("D"), 1),
        10 | 11 => (p("E"), 2),
        12..=16 => (p("D"), 3),
        _ => (Address([0; 20]), 4),
    };
    let mut s = State::running().with_record(p("W"), delegate, seq);
    match i {
        2 => s.rule_version = 18,
        5 => s.frozen = true,
        6 => s.contract_set = false,
        14 => {
            s.approval_signers.insert(p("D"));
        }
        _ => {}
    }
    s
}

/// Why `grant` case `i` does not count, when it does not.
fn grant_case_refusal(i: usize) -> Option<GrantError> {
    let not = |e| Some(GrantError::NotDelegate(e));
    match i {
        2 => not(NotDelegate::RuleVersion(18)),
        3 => Some(GrantError::WrongSigner),
        4 | 8 | 10 => not(NotDelegate::OtherSigner),
        5 => not(NotDelegate::InputFrozen),
        6 => not(NotDelegate::NoApprovalsContract),
        7 => not(NotDelegate::OtherTerm(1)),
        12 => not(NotDelegate::OtherTerm(3)),
        14 => not(NotDelegate::SignsByApproval),
        16..=18 => not(NotDelegate::NoDelegate),
        _ => None,
    }
}

/// Every `grant` case after the first, signed as the reference signs it
/// and checked in its state. P53 5.2's rule counts the grant exactly when
/// the case's `p53Counts` says so. A delegate's grant that does not count
/// fails the delegate test, which gossip ignores.
#[test]
fn every_grant_case_counts_as_the_spec_says() {
    let v = vectors();
    let rd = keys::provisional::registry_domain();
    let w = addr(&v["parties"]["W"]);
    assert_eq!(w.0[..], keccak256(b"P61 delegates contract wallet W")[12..]);
    assert_eq!(addr(&v["parties"]["X"]).0[..], keccak256(b"P61 delegates contract wallet X")[12..]);
    let g0 = &v["grant"][0];
    let cases = v["grant"].as_array().unwrap();
    assert_eq!(cases.len(), GRANT_CASES.len() + 1);
    let mut counted = 0;
    for (i, case) in cases.iter().enumerate().skip(1) {
        let (signer, account, own_form, signed_for) = GRANT_CASES[i - 1];
        let name = case["case"].as_str().unwrap();
        let sk = party_key(&v, signer);
        let fields = ValidatorGrant { account: addr(&v["parties"][account]), ..first_grant_fields(g0) };
        let chain = Chain::on_day(grant_case_state(&v, i));
        assert_eq!(int(&case["kind"]), if own_form { 2 } else { 6 }, "{name}");
        let got = if own_form {
            let wallet_signature = eip712::sign(&sk, &fields.digest(&rd)).unwrap();
            let g = Grant { wallet_signature, ..message_grant(&fields) };
            validate_grant(&g, &rd, true)
        } else {
            let named = int(&case["delegateSeq"]);
            let digest = fields.digest_by_delegate(&rd, signed_for.unwrap_or(named));
            let wallet_signature = eip712::sign(&sk, &digest).unwrap();
            let grant = Grant { wallet_signature, ..message_grant(&fields) };
            let d = DelegateGrant { grant, delegate_seq: named };
            let record = chain.facts(ChainState::Cycle(DAY), &fields.account).and_then(|f| f.record);
            assert_eq!(record.map_or(0, |r| r.seq), int(&case["recordSeq"]), "{name}");
            validate_delegate_grant(&d, &rd, &chain, &[ChainState::Cycle(DAY)], true)
        };
        assert_eq!(Some(got.is_ok()), case["p53Counts"].as_bool(), "{name}: {got:?}");
        assert_eq!(got.as_ref().err(), grant_case_refusal(i).as_ref(), "{name}");
        if let Ok(g) = got {
            // The account's own grant is valid for every cycle, with no
            // chain too; a delegate's only where its state holds.
            assert_eq!(g.delegation().is_none(), own_form);
            assert!(g.valid_for(&chain, DAY));
            assert_eq!(g.valid_for(&NoChain, DAY), own_form);
            assert_eq!(g.valid_for(&chain, DAY + 1), own_form);
            counted += 1;
        }
    }
    assert_eq!(counted, 5);
}

/// A [`Grant`] of `fields`, with no signature yet.
fn message_grant(fields: &ValidatorGrant) -> Grant {
    assert!(fields.keys.is_empty());
    Grant {
        account: fields.account,
        auth_version: fields.auth_version,
        ref_block_number: fields.ref_block_number,
        ref_block_hash: fields.ref_block_hash,
        keys: vec![],
        wallet_signature: [0; 65],
    }
}

/// The `grantAgreement` grid: P53 5.2's rule in every state of these.
/// - the rule version, `approvalsContract` and the input;
/// - W's record: none, the zero delegate, D or E, at seq 2;
/// - the term the grant names: one below the record's, equal, one above;
/// - the signer (W, D, E or T), and its Receivable (none, a key's, or
///   APPROVAL_SIGNER).
///
/// That is 1,152 states, and the grant counts in 4. Each is D's or E's,
/// as the record names it, in its term, with no APPROVAL_SIGNER. Each runs
/// rule version 19, with the gate open and the input not frozen.
#[test]
fn the_agreement_grid() {
    let v = vectors();
    let ga = &v["grantAgreement"];
    let p = |name: &str| addr(&v["parties"][name]);
    let axis = |name: &str| ga[name].as_array().unwrap().clone();
    let (w, d, e) = (p("W"), p("D"), p("E"));
    let mut states = 0;
    let mut counted = Vec::new();
    for rv in axis("ruleVersion") {
        for contract in axis("approvalsContract") {
            for frozen in axis("ethInputFrozen") {
                for holder in axis("recordDelegate") {
                    for off in axis("delegateSeqLessRecordSeq") {
                        for signer in axis("signer") {
                            for rcv in axis("signerReceivable") {
                                let signer = p(signer.as_str().unwrap());
                                let mut s = State::running();
                                s.rule_version = int(&rv) as u32;
                                s.contract_set = contract == "set";
                                s.frozen = frozen == 1;
                                let delegate = match holder.as_str().unwrap() {
                                    "no record" => None,
                                    "zero" => Some(Address([0; 20])),
                                    x => Some(p(x)),
                                };
                                if let Some(delegate) = delegate {
                                    s = s.with_record(w, delegate, 2);
                                }
                                if rcv == "APPROVAL_SIGNER" {
                                    s.approval_signers.insert(signer);
                                }
                                let seq = 2u64.checked_add_signed(off.as_i64().unwrap()).unwrap();
                                let facts = Chain::on_day(s).facts(ChainState::Cycle(DAY), &w);
                                states += 1;
                                if protocol::delegates::delegate_test(facts, &signer, seq).is_ok() {
                                    counted.push((rv.clone(), signer, rcv.clone()));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(states, int(&ga["states"]));
    assert_eq!(counted.len() as u64, int(&ga["counted"]));
    let at_19 = |a: Address, receivable: &str| (Value::from(19), a, Value::from(receivable));
    assert_eq!(counted, [at_19(d, "none"), at_19(d, "v1"), at_19(e, "none"), at_19(e, "v1")]);
}

/// The signer is recovered and the delegate test made before any `pop` is
/// verified (P53 7.3). Take keys whose proofs do not verify. Under a
/// stranger's signature the grant fails the delegate test, which gossip
/// ignores. Under the delegate's, it fails on the proof, which gossip
/// rejects. A grant valid in one state is tested again for each cycle.
#[test]
fn the_delegate_test_comes_before_any_pop() {
    let v = vectors();
    let rd = keys::provisional::registry_domain();
    let (w, d) = (addr(&v["parties"]["W"]), addr(&v["parties"]["D"]));
    let chain = Chain::on_day(State::running().with_record(w, d, 1));
    let sk = SecretKey::from_ikm(&keccak256(b"a validator key")).unwrap();
    // A proof made for another account.
    let key = GrantKey { pubkey: sk.public_key(), share: 1, pop: sk.sign_pop(&rd, &d) };
    let fields = first_grant_fields(&v["grant"][0]);
    let sign = |who: &str| {
        let grant = Grant { keys: vec![key.clone()], ..message_grant(&fields) };
        let mut g = DelegateGrant { grant, delegate_seq: 1 };
        g.grant.wallet_signature = eip712::sign(&party_key(&v, who), &g.grant_hash(&rd)).unwrap();
        g
    };
    let at = [ChainState::Cycle(DAY)];
    let stranger = validate_delegate_grant(&sign("T"), &rd, &chain, &at, true);
    assert_eq!(stranger, Err(GrantError::NotDelegate(NotDelegate::OtherSigner)));
    assert_eq!(validate_delegate_grant(&sign("D"), &rd, &chain, &at, true), Err(GrantError::BadPop(0)));
    // With a proof for W, the delegate's grant is valid for the day, and
    // for no day the node holds no state of.
    let good = GrantKey { pop: sk.sign_pop(&rd, &w), ..key.clone() };
    let mut g = sign("D");
    g.grant.keys = vec![good];
    g.grant.wallet_signature = eip712::sign(&party_key(&v, "D"), &g.grant_hash(&rd)).unwrap();
    let ok = validate_delegate_grant(&g, &rd, &chain, &at, true).unwrap();
    assert_eq!(ok.delegation(), Some(Delegation { signer: d, seq: 1 }));
    assert_eq!(ok.grant_hash(), g.grant_hash(&rd));
    assert_eq!(ok.to_message(), Message::DelegateGrant(g.clone()));
    assert!(ok.valid_for(&chain, DAY));
    assert!(!ok.valid_for(&chain, DAY + 1));
    assert!(!ok.valid_for(&NoChain, DAY));
    // The states are tried in turn; with none, or with no chain, none passes.
    let later = [ChainState::Cycle(DAY + 1), ChainState::Cycle(DAY)];
    assert!(validate_delegate_grant(&g, &rd, &chain, &later, true).is_ok());
    let none = Err(GrantError::NotDelegate(NotDelegate::NoState));
    assert_eq!(validate_delegate_grant(&g, &rd, &chain, &[], true), none);
    assert_eq!(validate_delegate_grant(&g, &rd, &NoChain, &at, true), none);
    assert_eq!(validate_delegate_grant(&g, &rd, &chain, &at, false), Err(GrantError::RefBlockNotCanonical));
    // The delegate's signature never makes the account's own grant.
    assert_eq!(validate_grant(&g.grant, &rd, true), Err(GrantError::WrongSigner));
}

// ----------------------------------------------------------- resolution ----

/// The delegate whose address `a` is: the resolution cases sign with D's
/// and E's keys.
fn delegate_named(v: &Value, a: &Address) -> &'static str {
    ["D", "E"].into_iter().find(|p| addr(&v["parties"][*p]) == *a).expect("a delegate's address")
}

/// Every `grantResolution` case: `grant_N(W)` for the cycle, from a book
/// that holds every grant the case lists, in the case's state. Each grant
/// is signed with its signer's key and names its stand-in hash as its
/// `refBlockHash`, so two of them are one grant exactly when the case
/// gives them one hash. The node took each delegate's grant when it passed
/// the delegate test, in a state whose record named its signer and its
/// term. Only the grants that are valid for the cycle are ranked, or void
/// an `authVersion`.
#[test]
fn every_resolution_case_resolves_as_the_spec_says() {
    let v = vectors();
    let rd = keys::provisional::registry_domain();
    let w = addr(&v["parties"]["W"]);
    let fields = first_grant_fields(&v["grant"][0]);
    let cases = v["grantResolution"].as_array().unwrap();
    assert_eq!(cases.len(), 21);
    let mut found = 0;
    for case in cases {
        let name = case["case"].as_str().unwrap();
        let mut book = GrantBook::new();
        // Each held grant's stand-in hash, by its own.
        let mut stand_in = BTreeMap::new();
        for g in case["grants"].as_array().unwrap() {
            let signer = addr(&g["signer"]);
            let sk = party_key(&v, delegate_named(&v, &signer));
            let hash = b32(&g["grantHash"]);
            let f = ValidatorGrant { auth_version: int(&g["authVersion"]), ref_block_hash: hash, ..fields.clone() };
            let grant = message_grant(&f);
            let valid = match g["delegateSeq"].as_u64() {
                Some(seq) => {
                    let mut d = DelegateGrant { grant, delegate_seq: seq };
                    d.grant.wallet_signature = eip712::sign(&sk, &d.grant_hash(&rd)).unwrap();
                    let then = Chain::on_day(State::running().with_record(w, signer, seq));
                    validate_delegate_grant(&d, &rd, &then, &[ChainState::Cycle(DAY)], true).unwrap()
                }
                None => {
                    // The account's own form, signed by a key that is not
                    // the account's: no node takes it.
                    let own = Grant { wallet_signature: eip712::sign(&sk, &grant.grant_hash(&rd)).unwrap(), ..grant };
                    assert_eq!(validate_grant(&own, &rd, true), Err(GrantError::WrongSigner), "{name}");
                    continue;
                }
            };
            let fresh = match stand_in.insert(valid.grant_hash(), hash) {
                None => true,
                Some(before) => {
                    assert_eq!(before, hash, "{name}");
                    false
                }
            };
            assert_eq!(book.insert(valid), fresh, "{name}");
        }
        let chain = Chain::on_day(resolution_state(&v, case));
        let got = match book.grant_for_wallet_in(&chain, DAY, &w, u64::MAX) {
            grants::WalletGrant::Grant(g) => Some(stand_in[&g.grant_hash()]),
            grants::WalletGrant::None | grants::WalletGrant::Voided(_) => None,
        };
        let want = case["resolved"].as_str().map(|_| b32(&case["resolved"]));
        assert_eq!(got, want, "{name}");
        found += got.is_some() as usize;
        // resolve_N takes it as W's, for a cluster that holds W; the grants
        // list no keys, so a found one is a revocation. A delegate's own
        // cluster gets none, and a node with no chain counts none.
        let (d, e) = (addr(&v["parties"]["D"]), addr(&v["parties"]["E"]));
        let as_w = if got.is_some() { NoGrant::Revoked } else { NoGrant::None };
        assert_eq!(grants::resolve_identity_in(&book, &chain, DAY, &[d, w], u64::MAX), Err(as_w), "{name}");
        assert_eq!(grants::resolve_identity_in(&book, &chain, DAY, &[d, e], u64::MAX), Err(NoGrant::None), "{name}");
        assert_eq!(grants::resolve_identity(&book, &[d, w], u64::MAX), Err(NoGrant::None), "{name}");
        assert_eq!(book.grant_for_wallet(&w, u64::MAX), grants::WalletGrant::None, "{name}");
    }
    assert_eq!(found, 12);
}

/// A delegate's grant resolves as its wallet's account's for the cycle it
/// is valid for, through each form of resolution that reads the chain. It
/// resolves for no other cycle, nor on a node with no chain.
#[test]
fn a_delegate_s_grant_resolves_for_its_wallet() {
    let v = vectors();
    let rd = keys::provisional::registry_domain();
    let (w, d) = (addr(&v["parties"]["W"]), addr(&v["parties"]["D"]));
    let chain = Chain::on_day(State::running().with_record(w, d, 1));
    let sk = SecretKey::from_ikm(&keccak256(b"a validator key")).unwrap();
    let key = GrantKey { pubkey: sk.public_key(), share: 7, pop: sk.sign_pop(&rd, &w) };
    let fields = first_grant_fields(&v["grant"][0]);
    let mut g = DelegateGrant { grant: Grant { keys: vec![key], ..message_grant(&fields) }, delegate_seq: 1 };
    g.grant.wallet_signature = eip712::sign(&party_key(&v, "D"), &g.grant_hash(&rd)).unwrap();
    let mut book = GrantBook::new();
    assert!(book.insert(validate_delegate_grant(&g, &rd, &chain, &[ChainState::Cycle(DAY)], true).unwrap()));
    let cid = keccak256(b"W's identity");
    let ids = BTreeMap::from([(cid, vec![d, w])]);
    let b_n = fields.ref_block_number;
    let r = grants::resolve_cycle_in(&book, &chain, DAY, &ids, b_n);
    let acct = &r.accounts[&cid];
    assert_eq!((acct.wallet, acct.grant_hash, acct.share_sum), (w, g.grant_hash(&rd), 7));
    assert_eq!(r.key(&sk.public_key().key_id()).map(|(a, _)| a.cid), Some(cid));
    assert_eq!(grants::resolve_cycle_with_in(&book, &chain, DAY, &ids, b_n, &ExclusionBook::default()), r);
    assert_eq!(grants::resolve_cycle_barred_in(&book, &chain, DAY, &ids, b_n, |_, _, _| false), r);
    let others = [
        grants::resolve_cycle_in(&book, &chain, DAY + 1, &ids, b_n),
        grants::resolve_cycle_in(&book, &chain, DAY, &ids, b_n - 1),
        grants::resolve_cycle(&book, DAY, &ids, b_n),
        grants::resolve_cycle_with(&book, DAY, &ids, b_n, &ExclusionBook::default()),
    ];
    for other in others {
        assert!(other.accounts.is_empty());
        assert_eq!(other.unresolved[&cid], NoGrant::None);
    }
}

// --------------------------------------------------------------- gossip ----

/// P53 7.3's gossip rule. A delegate's grant that fails the delegate test
/// is ignored, not rejected: it costs the relaying peer no score. The test
/// keeps no memory of a grant. Take the copy a peer one block ahead relays,
/// D's grant naming seq 2 while this node's states hold seq 1 (the `grant`
/// vectors' case 7). It is ignored, and the same bytes are taken once the
/// latest final state holds seq 2. Every other failure is rejected.
#[test]
fn a_grant_that_fails_the_delegate_test_is_ignored_and_tested_afresh() {
    let v = vectors();
    let rd = keys::provisional::registry_domain();
    let (w, d) = (addr(&v["parties"]["W"]), addr(&v["parties"]["D"]));
    let mut g = DelegateGrant { grant: message_grant(&first_grant_fields(&v["grant"][0])), delegate_seq: 2 };
    g.grant.wallet_signature = eip712::sign(&party_key(&v, "D"), &g.grant_hash(&rd)).unwrap();
    let at = [ChainState::Cycle(DAY), ChainState::LatestFinal];
    let mut chain = Chain::on_day(State::running().with_record(w, d, 1));
    chain.0.insert(ChainState::LatestFinal, State::running().with_record(w, d, 1));
    let e = validate_delegate_grant(&g, &rd, &chain, &at, true).unwrap_err();
    assert_eq!(e, GrantError::NotDelegate(NotDelegate::OtherTerm(1)));
    assert_eq!(e.gossip_action(), GossipAction::Ignore);
    // W names D again, seq 2, and the latest final state holds the write.
    chain.0.insert(ChainState::LatestFinal, State::running().with_record(w, d, 2));
    let taken = validate_delegate_grant(&g, &rd, &chain, &at, true).unwrap();
    assert!(taken.valid_in(&chain, &at));
    // Forwarded, but not valid for the day, whose state still holds seq 1.
    assert!(!taken.valid_for(&chain, DAY));
    let mut book = GrantBook::new();
    assert!(book.insert(taken));
    assert_eq!(book.latest_auth_version_in(&chain, &at, &w), Some(int(&v["grant"][0]["authVersion"])));
    assert_eq!(book.latest_auth_version_in(&chain, &at[..1], &w), None);
    assert_eq!(book.latest_auth_version_in(&NoChain, &at, &w), None);
    // A signature not of the canonical form, or that recovers to no
    // address: rejected, as is every failure but the delegate test's.
    let mut bad = g.clone();
    bad.grant.wallet_signature[64] = 29;
    let e = validate_delegate_grant(&bad, &rd, &chain, &at, true).unwrap_err();
    assert!(matches!(e, GrantError::WalletSignature(_)), "{e:?}");
    bad.grant.wallet_signature = [0; 65];
    bad.grant.wallet_signature[64] = 27;
    let e2 = validate_delegate_grant(&bad, &rd, &chain, &at, true).unwrap_err();
    assert!(matches!(e2, GrantError::WalletSignature(_)), "{e2:?}");
    let others = [
        e,
        e2,
        GrantError::WrongSigner,
        GrantError::TooManyKeys,
        GrantError::BadShare(0),
        GrantError::DuplicateKey(1),
        GrantError::NegatedKey(1),
        GrantError::BadPop(0),
        GrantError::RefBlockNotCanonical,
    ];
    for e in others {
        assert_eq!(e.gossip_action(), GossipAction::Reject, "{e:?}");
    }
}

/// An unknown schemaVersion behaves as it did before schemaVersion 2: a
/// Grant numbered 3, or 0, does not decode, so gossip rejects it. A
/// delegate's grant under the number 1 is no grant either. A Grant of
/// schemaVersion 1 decodes as before.
#[test]
fn an_unknown_schema_version_still_does_not_decode() {
    let v = vectors();
    let g0 = &v["grant"][0];
    let fields = first_grant_fields(g0);
    // The vectors' signature: the wire form writes only a well-formed one.
    let own = Grant { wallet_signature: bytes::<65>(&g0["walletSignature"]), ..message_grant(&fields) };
    let d = DelegateGrant { grant: own.clone(), delegate_seq: int(&g0["delegateSeq"]) };
    let by_delegate = d.encode().unwrap();
    for version in [0u16, 1, 3, 4, u16::MAX] {
        let mut b = by_delegate.clone();
        b[2..4].copy_from_slice(&version.to_be_bytes());
        assert!(Message::decode(&b).is_err(), "schemaVersion {version}");
    }
    assert_eq!(Message::decode(&by_delegate).unwrap(), Message::DelegateGrant(d));
    assert_eq!(Message::decode(&own.encode().unwrap()).unwrap(), Message::Grant(own));
}

/// A delegate's grant this node kept, read back from its own file. The key
/// list, the signature's form and every `pop` are checked again, and the
/// delegate test is left to each use. Read back, the grant counts for a
/// cycle only where the chain names its signer, as before it was saved. A
/// stranger's signature reads back too, and counts for no cycle.
#[test]
fn a_kept_delegate_s_grant_is_tested_at_each_use() {
    let v = vectors();
    let rd = keys::provisional::registry_domain();
    let (w, d) = (addr(&v["parties"]["W"]), addr(&v["parties"]["D"]));
    let chain = Chain::on_day(State::running().with_record(w, d, 1));
    let sk = SecretKey::from_ikm(&keccak256(b"a validator key")).unwrap();
    let key = GrantKey { pubkey: sk.public_key(), share: 1, pop: sk.sign_pop(&rd, &w) };
    let fields = first_grant_fields(&v["grant"][0]);
    let sign = |who: &str, key: &GrantKey| {
        let grant = Grant { keys: vec![key.clone()], ..message_grant(&fields) };
        let mut g = DelegateGrant { grant, delegate_seq: 1 };
        g.grant.wallet_signature = eip712::sign(&party_key(&v, who), &g.grant_hash(&rd)).unwrap();
        g
    };
    let keep = |g: &DelegateGrant| grants::validate_kept_delegate_grant(g, &rd);
    let at = [ChainState::Cycle(DAY)];
    let g = sign("D", &key);
    let kept = keep(&g).unwrap();
    assert_eq!(kept, validate_delegate_grant(&g, &rd, &chain, &at, true).unwrap());
    assert!(kept.valid_for(&chain, DAY));
    assert!(!kept.valid_for(&chain, DAY + 1));
    assert!(!kept.valid_for(&NoChain, DAY));
    let stranger = keep(&sign("T", &key)).unwrap();
    assert_eq!(stranger.delegation().map(|x| x.signer), Some(addr(&v["parties"]["T"])));
    assert!(!stranger.valid_for(&chain, DAY));
    assert!(!stranger.valid_in(&chain, &at));
    // A proof made for another account, or a signature that recovers to no
    // address, does not read back.
    let other = GrantKey { pop: sk.sign_pop(&rd, &d), ..key.clone() };
    assert_eq!(keep(&sign("D", &other)), Err(GrantError::BadPop(0)));
    let mut bad = g.clone();
    bad.grant.wallet_signature = [0; 65];
    bad.grant.wallet_signature[64] = 27;
    assert!(matches!(keep(&bad), Err(GrantError::WalletSignature(_))));
}
