//! P65's stateless vectors (`vectors-ptdh.json`, made by the reference's
//! `vectors_ptdh.py` from `ptdh.py` at the reference draft A;
//! the fixture manifest pins the copy), replayed against chain-tx:
//!
//! - `ptdhRegistry`: the keys, their types, values and 3.2 bounds, the
//!   key rules' faults, the entry (with the waves row first, and alone),
//!   the operations, codes, object kind and scope tag;
//! - `ptdhScope`: each scope's encoding, scopeId, families and vote keys,
//!   and every step-6 fault of the four bodies with its detail;
//! - `ptdhLists`: the CE maxima at step 1;
//! - `ptdhSigners`: the EIP-712 types and their hashes, the grant ids, and
//!   which capability grants may list the row's operations.
//!
//! The stateful vectors run in chain-exec (`ptdh::vectors`).

use chain_tx::codes::Reject;
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32};
use chain_tx::ids;
use chain_tx::ops::{BudgetLimit, CapabilityGrant, Op, RatingSet, Scope};
use chain_tx::params::key_name_type;
use chain_tx::ptdh_ops::{self as po, GrantScope, PtdhGrantee};
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::{Rules, TxHeader};
use serde_json::Value as Json;

mod common;

use common::v1::wallet_header;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-ptdh.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn u(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a u64: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap()
}

fn hex16(j: &Json) -> u16 {
    u16::from_str_radix(&s(j)[2..], 16).unwrap()
}

fn ids_of(j: &Json) -> Vec<B32> {
    j.as_array().unwrap().iter().map(b32).collect()
}

fn scope_of(j: &Json) -> GrantScope {
    GrantScope {
        flags: u(&j["flags"]) as u8,
        categories: ids_of(&j["categories"]),
        rep_waves: ids_of(&j["repWaves"]),
        waves: ids_of(&j["waves"]),
        decisions: ids_of(&j["decisions"]),
    }
}

/// A result `[code, detail]`, detail `field << 16 | item`.
fn result(j: &Json) -> Result<(), Reject> {
    match (u(&j[0]) as u16, u(&j[1]) as u32) {
        (0, _) => Ok(()),
        (code, detail) => Err(Reject { code, detail }),
    }
}

/// The 3.2 key the vectors name, found by its name.
fn key_named(name: &str) -> u16 {
    (0..=0x0FFFu16).find(|k| key_name_type(*k).is_some_and(|(n, _)| n == name)).unwrap_or_else(|| panic!("{name}"))
}

/// `r` with each key of `set` at its value.
fn with_keys(mut r: Rules, set: &Json) -> Rules {
    let mut params: Vec<(u16, Vec<u8>)> = set
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, v)| {
            let k = key_named(name);
            let w = key_name_type(k).unwrap().1.width();
            (k, u(v).to_be_bytes()[8 - w..].to_vec())
        })
        .collect();
    params.sort();
    r.apply_params(&params).unwrap_or_else(|e| panic!("{set}: {e:?}"));
    r
}

fn ptdh() -> Rules {
    Rules::ptdh_preview([0; 32])
}

#[test]
fn the_registry() {
    let v = &file()["ptdhRegistry"];
    let r = ptdh();
    for k in v["keys"].as_array().unwrap() {
        let key = hex16(&k["key"]);
        let (name, ce) = key_name_type(key).unwrap();
        assert_eq!((name.as_str(), ce.name()), (s(&k["name"]), s(&k["type"])), "0x{key:04X}");
        assert_eq!(r.param(key), Some(u(&k["value"]).to_be_bytes()[8 - ce.width()..].to_vec()), "{name}");
        // Each bound's edges hold, and one past each, where the type holds
        // it, is a fault of the key.
        let (lo, hi) = (u(&k["bound"][0]), u(&k["bound"][1]));
        let at = |x: u64| {
            let mut set = serde_json::Map::new();
            set.insert(name.clone(), Json::from(x));
            with_keys(ptdh(), &Json::Object(set)).faults()
        };
        assert_eq!((at(lo), at(hi)), (Vec::<String>::new(), Vec::<String>::new()), "{name} at its bounds");
        if lo > 0 {
            assert!(at(lo - 1).iter().any(|f| f.starts_with(&name)), "{name} below");
        }
        let type_max = if ce.width() >= 8 { u64::MAX } else { (1u64 << (8 * ce.width())) - 1 };
        if hi < type_max {
            assert!(at(hi + 1).iter().any(|f| f.starts_with(&name)), "{name} above");
        }
    }
    // The vectors name the keys a rule set faults on; the validator says
    // why, one line a rule, each starting with its key.
    for rule in v["keyRules"].as_array().unwrap() {
        let faults = with_keys(ptdh(), &rule["set"]).faults();
        let want: Vec<&str> = rule["faults"].as_array().unwrap().iter().map(s).collect();
        for f in &faults {
            assert!(want.iter().any(|w| f.starts_with(w)), "{}: {f} is no fault of {want:?}", rule["set"]);
        }
        for w in &want {
            assert!(faults.iter().any(|f| f.starts_with(w)), "{}: no fault of {w} in {faults:?}", rule["set"]);
        }
    }
    let entry: Vec<(u16, String)> = chain_tx::ptdh::entry_params().into_iter().map(|(k, b)| (k, hex(&b))).collect();
    let want = |j: &Json| -> Vec<(u16, String)> {
        j.as_array().unwrap().iter().map(|e| (hex16(&e["key"]), s(&e["value"]).to_string())).collect()
    };
    assert_eq!(entry, want(&v["entry"]), "the entry, the waves row first");
    // With the pTDH row first, its entry would lower importRecordsPerBlock
    // from 8,192 alone and leave maxVotesPerVoter to the waves row's.
    let first = want(&v["entryFirst"]);
    assert_eq!(first[0], (0x061D, hex(&7_000u32.to_be_bytes())));
    assert_eq!(&first[1..], &entry[2..], "the pTDH keys the same either way");
    let ops: Vec<(u16, String)> =
        v["operations"].as_array().unwrap().iter().map(|o| (hex16(&o[0]), s(&o[1]).to_string())).collect();
    assert_eq!(ops.iter().map(|o| o.0).collect::<Vec<_>>(), chain_tx::ptdh::OPS);
    for (c, name) in &ops {
        assert_eq!(registry().op(*c).map(|d| d.name), Some(name.as_str()), "0x{c:04X}");
    }
    for c in v["codes"].as_array().unwrap() {
        let code = hex16(&c[0]);
        assert_eq!(chain_tx::codes::name(code), s(&c[1]), "0x{code:04X}");
    }
    assert_eq!(hex16(&v["objectKind"]), ids::kind::PTDH_GRANT);
    assert_eq!(s(&v["scopeTag"]), po::SCOPE_TAG);
}

#[test]
fn the_scope_encodings() {
    let v = &file()["ptdhScope"];
    for c in v["encodings"].as_array().unwrap() {
        let sc = scope_of(&c["scope"]);
        let name = s(&c["name"]);
        assert_eq!(hex(&sc.encode()), s(&c["ce"]), "{name}");
        assert_eq!(hex(&keccak256(&sc.encode())), s(&c["ceHash"]), "{name}");
        assert_eq!(hex(&sc.scope_id()), s(&c["scopeId"]), "{name}");
        let f = sc.families();
        let mut fams = Vec::new();
        for (on, n) in [(f.decisions, "dec"), (f.nic, "nic"), (f.rep, "rep"), (f.wave_rep, "waveRep")] {
            if on {
                fams.push(n);
            }
        }
        let mut want: Vec<&str> = c["families"].as_array().unwrap().iter().map(s).collect();
        want.sort_unstable();
        fams.sort_unstable();
        assert_eq!(fams, want, "{name}");
        let keys: Vec<(u8, B32)> =
            c["voteKeys"].as_array().unwrap().iter().map(|k| (u(&k[0]) as u8, b32(&k[1]))).collect();
        assert_eq!(sc.vote_keys(), keys, "{name}");
    }
}

fn grant_body(b: &Json) -> po::PtdhGrant {
    po::PtdhGrant {
        scope: scope_of(&b["scope"]),
        end_day: u(&b["endDay"]) as u32,
        grantees: b["grantees"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| PtdhGrantee { kind: u(&g["kind"]) as u8, id: b32(&g["id"]) })
            .collect(),
        amounts: b["amounts"].as_array().unwrap().iter().map(u).collect(),
    }
}

fn rate_body(b: &Json) -> po::PtdhRate {
    po::PtdhRate {
        rating: RatingSet {
            matter: u(&b["matter"]) as u8,
            target_kind: u(&b["targetKind"]) as u8,
            target: b32(&b["target"]),
            category: b32(&b["category"]),
            category_name: s(&b["categoryName"]).to_string(),
            value: b["value"].as_i64().unwrap(),
            prior_version: u(&b["priorVersion"]),
        },
        grant_id: b32(&b["grantId"]),
    }
}

#[test]
fn step_6() {
    let v = &file()["ptdhScope"];
    let base = with_keys(ptdh(), &v["rules"]);
    let h = wallet_header();
    let mut ran = 0;
    for c in v["step6"].as_array().unwrap() {
        let name = s(&c["name"]);
        let want = result(&c["result"]);
        let r = match c.get("rules") {
            Some(set) => with_keys(base.clone(), set),
            None => base.clone(),
        };
        let op = match (s(&c["op"]), c.get("scope")) {
            ("PTDH_GRANT", Some(sc)) => {
                assert_eq!(po::check_scope(&scope_of(sc), 1, &r), want, "{name}");
                ran += 1;
                continue;
            }
            ("PTDH_GRANT", None) => Op::PtdhGrant(Box::new(grant_body(&c["body"]))),
            ("PTDH_REVOKE", _) => Op::PtdhRevoke(po::PtdhRevoke { grant_ids: ids_of(&c["body"]["grantIds"]) }),
            ("PTDH_END_SET", _) => Op::PtdhEndSet(po::PtdhEndSet {
                grant_id: b32(&c["body"]["grantId"]),
                end_day: u(&c["body"]["endDay"]) as u32,
            }),
            ("PTDH_RATE", _) => Op::PtdhRate(rate_body(&c["body"])),
            (other, _) => panic!("{name}: {other}"),
        };
        // Without the waves row a wave target is no target at all: the rule
        // set before it, with the row's vote bound.
        let r = match c.get("wavesRow").and_then(Json::as_bool) {
            Some(false) => Rules { max_vote_abs: r.max_vote_abs, ..Rules::v1([0; 32]) },
            _ => r,
        };
        assert_eq!(op.check(&h, &r), want, "{name}");
        ran += 1;
    }
    assert_eq!(ran, v["step6"].as_array().unwrap().len());
}

#[test]
fn the_lists_ce_maxima() {
    let v = &file()["ptdhLists"];
    let r = registry();
    for c in v["decode"].as_array().unwrap() {
        let name = s(&c["name"]);
        let ty = match name.split(['.', ' ']).next().unwrap() {
            "GrantScope" => "GrantScope",
            "PtdhRevokeBody" => "PtdhRevokeBody",
            _ => "PtdhGrantBody",
        };
        let bytes = unhex(s(&c["ce"])).unwrap();
        let t = Ty::Struct(r.struct_names().find(|n| *n == ty).unwrap());
        let got = r.decode(&t, &mut Reader::new(&bytes)).map(|_| ());
        assert_eq!(got.map_err(Reject::new), result(&c["result"]), "{name}");
    }
}

#[test]
fn the_signers() {
    let v = &file()["ptdhSigners"];
    let r = registry();
    for (name, et) in v["types"].as_object().unwrap() {
        assert_eq!(r.encode_type(name), s(et), "{name}");
        assert_eq!(hex(&r.type_hash(name)), s(&v["typeHashes"][name]), "{name}");
    }
    let g = &v["grantIds"];
    assert_eq!(hex16(&g["kind"]), ids::kind::PTDH_GRANT);
    let tx = b32(&g["txId"]);
    for (i, id) in g["ids"].as_array().unwrap().iter().enumerate() {
        assert_eq!(hex(&ids::object_id(&tx, i as u32, ids::kind::PTDH_GRANT)), s(id), "grant {i}");
    }
    // Each grant as the vectors give it, whole, judged by step 6 under the
    // row's currency, session lifetime and grantable list, at its header's
    // notBefore.
    let h = wallet_header();
    for c in v["capabilityGrant"].as_array().unwrap() {
        let name = s(&c["name"]);
        let b = &c["body"];
        let grant = CapabilityGrant {
            grantee_kind: u(&b["granteeKind"]) as u8,
            grantee: b32(&b["grantee"]),
            grantee_key_type: u(&b["granteeKeyType"]) as u8,
            grantee_public_key: unhex(s(&b["granteePublicKey"])).unwrap(),
            ops: b["ops"].as_array().unwrap().iter().map(|o| u(o) as u16).collect(),
            flags: u(&b["flags"]) as u16,
            scopes: b["scopes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|sc| Scope { object_kind: u(&sc["objectKind"]) as u16, object_id: b32(&sc["objectId"]) })
                .collect(),
            budgets: b["budgets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| BudgetLimit {
                    kind: u(&x["kind"]) as u8,
                    asset_id: b32(&x["assetId"]),
                    limit: x["limit"].as_u64().map(u128::from).unwrap_or_else(|| s(&x["limit"]).parse().unwrap()),
                })
                .collect(),
            not_before: u(&b["notBefore"]),
            expires_at: u(&b["expiresAt"]),
            accept_mode: u(&b["acceptMode"]) as u8,
        };
        let rules = Rules {
            currency_asset: b32(&c["currencyAsset"]),
            max_session_lifetime_ms: u(&c["maxSessionLifetimeMs"]),
            grant_ops: c["grantable"].as_array().unwrap().iter().map(hex16).collect(),
            ..ptdh()
        };
        let header = TxHeader { not_before: u(&c["headerNotBefore"]), ..h.clone() };
        assert_eq!(Op::CapabilityGrant(grant).check(&header, &rules), result(&c["result"]), "{name}");
    }
}
