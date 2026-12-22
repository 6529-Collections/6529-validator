//! The fit guard's figures and vectors (crates/node-ui/assets/fit.js): the
//! page checks that a shared wallet's rule for changing its members and
//! rules, and its recovery rule, can each be met in one transaction. It
//! pins chain-tx's figures and reads the node's (`GET /v1/ops`, `fit`), and
//! tools/fit-vectors.json holds what it computes for each case: the
//! unsigned and whole transaction's bytes, step 9's bound
//! (`work::admission_bound`) and its reads of the members' wallet records
//! (chain-exec `signer::member_wallets_read`). Here the node's figures are
//! the page's pins, under every rule set of the table that runs shared
//! wallets and the previews no tighter, and chain-tx builds each case's
//! transaction, its worst signature list of stand-ins
//! (`draft::stand_in_proof`), and gives the same numbers: the members'
//! reads exactly for plain members, and at most the page's for a member
//! with rules of its own.

use chain_exec::typed::{AccountPolicy, Principal};
use chain_exec::wallet::{self, WalletRecord};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{unhex, unhex32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_SIGNER};
use chain_tx::ops::Op;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
use chain_tx::work;

use super::*;

const VECTORS: &str = include_str!("../../../../node-ui/tools/fit-vectors.json");

/// Rule version 10's rule set over the wallet rules, as policy.rs's
/// `views10` makes it: row 9's preview with the proposals row.
pub(super) fn rules10() -> Rules {
    let mut x = Rules::v1(NID).into_row9_preview();
    let mut d = chain_tx::versions::Definition::of(&x);
    chain_tx::proposals::open(&mut d);
    x.define(&d);
    x
}

fn views10(s: &State) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut x = r.clone().into_row9_preview();
        let mut d = chain_tx::versions::Definition::of(&x);
        chain_tx::proposals::open(&mut d);
        x.define(&d);
        x
    });
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

fn vectors() -> J {
    serde_json::from_str(VECTORS).expect("fit-vectors.json")
}

pub(super) fn n(v: &J) -> u64 {
    v.as_u64().expect("a number")
}

/// A case's body as chain-tx's Policy.
pub(super) fn policy_of(b: &J) -> Policy {
    let members = b["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| PolicyMember { kind: n(&m["kind"]) as u8, id: unhex32(m["id"].as_str().unwrap()).unwrap() })
        .collect();
    let nodes = b["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| PolicyNode {
            class: n(&x["class"]) as u8,
            op: n(&x["op"]) as u8,
            inputs: x["inputs"].as_array().unwrap().iter().map(|i| n(i) as u8).collect(),
            arg: unhex(x["arg"].as_str().unwrap()).unwrap(),
        })
        .collect();
    Policy { version: n(&b["version"]) as u8, members, nodes }
}

#[test]
fn the_ops_read_serves_the_figures_the_page_pins() {
    let r = rules10();
    let hub = Hub::open(&dir("fit-ops")).unwrap();
    hub.set_views(views10(&state()));
    let fit = ok(&hub, "/v1/ops")["data"]["fit"].clone();
    assert_eq!(fit, vectors()["pins"], "the node's figures are the page's");
    // and each is chain-tx's
    assert_eq!(n(&fit["maxSignatures"]), u64::from(chain_tx::header::MAX_SIGNATURES));
    assert_eq!(n(&fit["maxCosigners"]), r.max_cosigners as u64);
    assert_eq!((n(&fit["maxTxBytes"]), n(&fit["maxTxWork"])), (r.max_tx_bytes as u64, r.max_tx_work));
    assert_eq!(n(&fit["sigWork"]["6"]), work::WEBAUTHN_SIG_WORK);
    assert_eq!(n(&fit["policyReadMax"]), work::POLICY_READ_MAX);
    assert_eq!(n(&fit["policyRecordBytes"]), 34 + work::POLICY_VALUE_MAX_BYTES + work::LEAF_OVERHEAD);
    // Rule set L prices the row lower (its 9 November figures): the node
    // says so, and the page keeps its own, the higher
    let l = Rules::with_later_ops(NID);
    let mut v = views_of(&state(), None);
    v.schedule = Arc::new(Schedule::new_l(vec![Entry::new(1, l.params(), 0, T0)], NID));
    hub.set_views(v);
    let low = ok(&hub, "/v1/ops")["data"]["fit"].clone();
    assert_eq!(n(&low["base"]["POLICY_SET"]), work::base_op_work_in(chain_tx::ops::code::POLICY_SET, &l).unwrap());
    assert!(n(&low["base"]["POLICY_SET"]) < n(&fit["base"]["POLICY_SET"]));
}

/// The figures under which a limit is at most the page's pin and a cost at
/// least it: the page's pins hold for `rules`.
fn pins_hold(rules: &Rules, what: &str) {
    let fit = super::super::draft::fit_json(rules);
    let v = vectors();
    let mut pins = v["pins"].clone();
    if rules.version >= chain_tx::approvals::RULE_VERSION {
        assert_eq!(n(&v["rule18MaxTxWork"]), chain_tx::approvals::MAX_TX_WORK_ENTRY);
        assert_eq!(n(&fit["maxTxWork"]), n(&v["rule18MaxTxWork"]), "{what}");
        pins["maxTxWork"] = v["rule18MaxTxWork"].clone();
    }
    for k in ["maxSignatures", "maxCosigners", "maxTxBytes", "maxTxWork"] {
        assert!(n(&fit[k]) <= n(&pins[k]), "{what}: {k} {} above the pin {}", fit[k], pins[k]);
    }
    for k in [
        "stateRuPerByte",
        "cosigner",
        "policyReadMax",
        "envelopeStateBytes",
        "policyRecordBytes",
        "newMember",
        "boundMember",
        "subset",
        "absent",
        "memberRecordReadMax",
    ] {
        assert!(n(&fit[k]) >= n(&pins[k]), "{what}: {k} {} below the pin {}", fit[k], pins[k]);
    }
    for t in ["1", "5", "6"] {
        assert!(n(&fit["sigWork"][t]) >= n(&pins["sigWork"][t]), "{what}: sigWork {t}");
    }
    for op in ["POLICY_SET", "RECOVERY_START"] {
        assert!(n(&fit["base"][op]) >= n(&pins["base"][op]), "{what}: {op}'s base");
    }
}

#[test]
fn every_rule_set_that_runs_shared_wallets_is_within_the_pins() {
    // the table's rows, each with the entries before it, as a chain runs
    // them; the switch included
    let mut r = Rules::v1(NID);
    let mut seen = 0;
    for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = chain_tx::versions::definition(v).unwrap_or_else(|| panic!("rule version {v}"));
        // as a schedule entry raising the version does (`schedule::Tail::push`):
        // the version first, which registers its keys, then its definition
        r.version = v;
        r.define(d);
        if let Some(p) = chain_tx::versions::entry_params(v) {
            r.apply_params(&p).unwrap_or_else(|e| panic!("rule version {v}'s entry: {e:?}"));
        }
        if r.runs(chain_tx::ops::code::SHARED_CREATE, 1) {
            pins_hold(&r, &format!("rule version {v}"));
            seen += 1;
        }
    }
    assert!(seen > 0, "a row runs shared wallets");
    // and the previews the tests run
    for (what, rules) in [
        ("rule version 10's preview", rules10()),
        ("the multisig preview", Rules::multisig_preview(NID)),
        ("the proposals preview", Rules::proposals_preview(NID)),
    ] {
        pins_hold(&rules, what);
    }
}

/// Shared account S with `policy` in force, its members bound to no one;
/// each wallet in `ruled` with rules of its own: 2 of its two keys.
fn shared_state(policy: &Policy, ruled: &[[u8; 20]]) -> State {
    let mut s = state();
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 5, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&S_ID), &pr).unwrap();
    chain_exec::policy::put(&mut s, &S_ID, &AccountPolicy { policy: policy.clone(), pending: None, seq: 0 }).unwrap();
    for (i, w) in ruled.iter().enumerate() {
        let k = |j: u8| PolicyMember {
            kind: 1,
            id: address_word(&[0xe0 + i as u8, j, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        };
        let both = || {
            vec![
                PolicyNode::new(node::MEMBER, vec![], vec![0]),
                PolicyNode::new(node::MEMBER, vec![], vec![1]),
                PolicyNode::new(node::ALL, vec![0, 1], vec![]),
            ]
        };
        let rules = vec![(class::MONEY, both()), (class::POLICY, both()), (class::RECOVERY, both())];
        let wp = chain_tx::wallet_rules::WalletPolicy::from_rules(vec![k(1), k(2)], rules, 0, 7);
        wallet::put(&mut s, w, &WalletRecord::first(wp), false).unwrap();
    }
    s
}

const S_ID: B32 = [0x5e; 32];

#[test]
fn chain_tx_gives_each_vectors_bytes_and_step_9_bound() {
    let r = rules10();
    let v = vectors();
    let most_sigs = u64::from(chain_tx::header::MAX_SIGNATURES).min(1 + r.max_cosigners as u64);
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let policy = policy_of(&c["body"]);
        let op = match c["op"].as_str().unwrap() {
            "POLICY_SET" => Op::PolicySet(policy),
            "RECOVERY_START" => Op::RecoveryStart(policy),
            other => panic!("{name}: no case for {other}"),
        };
        let signatures: Vec<SigEntry> = c["keys"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let key_type = n(t) as u8;
                let (sig, proof) = super::super::draft::stand_in_proof(key_type, None).unwrap();
                let role = if i == 0 { ROLE_SIGNER } else { ROLE_COSIGNER };
                SigEntry { role, key_type, sig: vec![0; sig], proof: vec![0; proof] }
            })
            .collect();
        let header = TxHeader { key_type: signatures[0].key_type, ..TxHeader::default() };
        let tx = SignedTx {
            network_id: NID,
            header,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: signatures.clone(),
        };
        let unsigned = tx.unsigned_bytes().unwrap().len() as u64;
        let bytes = tx.encode().unwrap().len() as u64;
        let step9 = work::admission_bound(&op, &signatures, &r, true).unwrap();
        assert_eq!(
            (unsigned, bytes, step9, signatures.len() as u64),
            (n(&c["unsigned"]), n(&c["bytes"]), n(&c["step9"]), n(&c["signatures"])),
            "{name}: unsigned, bytes, step 9's bound and signatures"
        );
        // the limits each case passes, by the rule set's figures
        let mut over = Vec::new();
        if signatures.len() as u64 > most_sigs {
            over.push("signatures");
        }
        if bytes > r.max_tx_bytes as u64 {
            over.push("bytes");
        }
        if n(&c["work"]) > r.max_tx_work {
            over.push("work");
        }
        let want: Vec<&str> = c["over"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
        assert_eq!(over, want, "{name}: the limits it passes");
        // step 9's reads of the members' wallet records, as the chain makes
        // them under rule version 10: exact for plain members, and never more
        // than the page's for members with rules of their own
        let members: Vec<[u8; 20]> = match &op {
            Op::PolicySet(p) | Op::RecoveryStart(p) => {
                p.members.iter().map(|m| chain_tx::hash::word_address(&m.id).unwrap()).collect()
            }
            _ => unreachable!(),
        };
        let ruled: Vec<[u8; 20]> = c["costs"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, x)| x["ruled"].as_bool() == Some(true))
            .map(|(i, _)| members[i])
            .collect();
        let policy = match &op {
            Op::PolicySet(p) | Op::RecoveryStart(p) => p.clone(),
            _ => unreachable!(),
        };
        let s = shared_state(&policy, &ruled);
        let read = chain_exec::signer::member_wallets_read(&s, &r, &S_ID, T0).unwrap();
        assert!(read > 0, "{name}: rule version 10 reads the members' records");
        if ruled.is_empty() {
            assert_eq!(read, n(&c["members"]), "{name}: the members' reads");
        } else {
            assert!(read <= n(&c["members"]), "{name}: the page's reads are the most");
        }
        assert_eq!(n(&c["work"]), step9 + n(&c["members"]), "{name}: the page's work");
    }
}
