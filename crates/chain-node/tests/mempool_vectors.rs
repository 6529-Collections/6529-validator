//! CHAIN-SPEC 6.6's mempool vectors (`mempoolWindow`, `versions`,
//! `fivePlusOne`) run through the mempool machine. The file in
//! `vectors/spec` holds the three, copied unchanged from the spec branch's
//! `vectors.json` at the commit its `source` field names.

mod mempool_util;

use std::collections::BTreeMap;

use chain_node::sm::mempool::{Dropped, Effect, Event, Head, Source, Tx};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::B32;
use chain_tx::mempool::Version;
use mempool_util::*;
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/p61-6.6-mempool.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

fn num(v: &Value) -> u128 {
    v.as_u64().map(u128::from).unwrap_or_else(|| s(v).parse().unwrap())
}

fn code(v: &Value) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap()
}

fn b32(v: &Value) -> B32 {
    let h = s(v).trim_start_matches("0x");
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn t_version(t: &Tx) -> Version {
    Version { tx_id: t.tx_id, max_fee: t.max_fee, tip_per_ru: t.tip_per_ru }
}

/// A version from the vectors, as a transaction of nonce 0 in one
/// namespace.
fn version_tx(j: &Value) -> Tx {
    Tx {
        tx_id: b32(&j["txId"]),
        max_fee: num(&j["maxFee"]),
        tip_per_ru: num(&j["tipPerRU"]),
        ..tx(ns("A", 0), 0, 0, 0, 0)
    }
}

/// `mempoolWindow`: the entry window around a next nonce of 5 (0x0301 and
/// 0x0381, 1.7 and 6.5's entry), and the four ways a held transaction
/// leaves or stays at a head (6.5's leaving).
#[test]
fn mempool_window() {
    let v = vectors();
    let mw = &v["mempoolWindow"];
    let rules = v1();
    assert_eq!(u64::from(rules.nonce_window), n(&mw["nonceWindow"]));
    let a = ns("A", 0);
    for w in mw["window"].as_array().unwrap() {
        let t = tx(a, n(&w["nonce"]), 1, 0, 0);
        let (m, fx) = pool(rules, B2).step(offer(t, n(&w["next"]), Source::Chosen, 0));
        let got = match fx.as_slice() {
            [Effect::Forward(id)] if *id == t.tx_id => 0,
            [Effect::Refuse { tx_id, reject }] if *tx_id == t.tx_id => {
                assert_eq!(reject.detail, codes::detail(codes::HEADER_FIELD + 7, 0), "header field 7, the nonce");
                assert!(m.is_empty());
                reject.code
            }
            other => panic!("nonce {}: {other:?}", w["nonce"]),
        };
        assert_eq!(got, code(&w["code"]), "nonce {}", w["nonce"]);
    }
    let mut left = 0;
    for w in mw["leaving"].as_array().unwrap() {
        let t = Tx { expires_at: n(&w["expiresAt"]), ..tx(a, n(&w["nonce"]), 1, 0, 0) };
        let (m, _) = pool(rules, B2).step(offer(t, 5, Source::Chosen, 0));
        let bad = Reject::new(codes::FEE_UNCOVERED);
        let head = Head {
            nexts: vec![(a, n(&w["next"]))],
            slot_ms: n(&w["slotMs"]),
            inadmissible: if w["admissibleExceptNonce"].as_bool().unwrap() { vec![] } else { vec![(t.tx_id, bad)] },
            ..head_keeping(&m, 0)
        };
        let (m, fx) = m.step(Event::Head(head));
        let why = match fx.as_slice() {
            [] => {
                assert!(m.get(&t.tx_id).is_some());
                None
            }
            [Effect::Drop { tx_id, why }] if *tx_id == t.tx_id => {
                assert!(m.is_empty());
                if let Dropped::Inadmissible(r) = why {
                    assert_eq!(*r, bad, "the shell's code");
                }
                left += 1;
                Some(why.why())
            }
            other => panic!("{}: {other:?}", s(&w["name"])),
        };
        assert_eq!(why, w["leaves"].as_str(), "{}", s(&w["name"]));
    }
    assert_eq!(left, 3);
}

/// `versions`: twelve cases of the version rule at their RU base fee, each
/// offer's result, the versions held after it in rank order, the count
/// accepted and whether the nonce is contested. A held version is
/// forwarded, a refused one is not (0x0383, for the reason chain-tx gives
/// and the vector names), and the held ones it beats are dropped as
/// replaced. In the last case the held version leaves (here: no
/// longer admissible) and the count starts again.
#[test]
fn mempool_versions() {
    let v = vectors();
    let cases = v["versions"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    let a = ns("A", 0);
    let (mut refused, mut left, mut replaced) = (0, 0, 0);
    for c in cases {
        let name = s(&c["name"]);
        let mut m = pool(v1(), num(&c["ruBaseFee"]));
        let mut labels: BTreeMap<B32, String> = BTreeMap::new();
        for step in c["steps"].as_array().unwrap() {
            let before: Vec<B32> =
                m.versions(&a, 0).map(|nv| nv.held.iter().map(|x| x.tx_id).collect()).unwrap_or_default();
            if let Some(gone) = step.get("leave") {
                let id = *labels.iter().find(|(_, l)| l.as_str() == s(gone)).unwrap().0;
                let head = Head { inadmissible: vec![(id, Reject::new(codes::FEE_UNCOVERED))], ..head_keeping(&m, 0) };
                let fx = m.apply(Event::Head(head));
                assert!(matches!(fx.as_slice(), [Effect::Drop { tx_id, .. }] if *tx_id == id), "{name}");
                left += 1;
            } else {
                let o = &step["offer"];
                let t = version_tx(o);
                labels.insert(t.tx_id, s(&o["label"]).to_string());
                // chain-tx's reason for a refusal, from the versions the
                // machine holds before the offer.
                let why = m.versions(&a, 0).cloned().unwrap_or_default().offer(t_version(&t), m.b2()).err();
                let fx = m.apply(offer(t, 0, Source::Chosen, 0));
                let result = match fx.first() {
                    Some(Effect::Forward(id)) if *id == t.tx_id => {
                        // Every held version the new one pushed out is dropped as replaced.
                        let now: Vec<B32> = m.versions(&a, 0).unwrap().held.iter().map(|x| x.tx_id).collect();
                        let out: Vec<Effect> = before
                            .iter()
                            .filter(|id| !now.contains(id))
                            .map(|id| Effect::Drop { tx_id: *id, why: Dropped::Replaced })
                            .collect();
                        assert_eq!(fx[1..], out[..], "{name}");
                        replaced += out.len();
                        "held".to_string()
                    }
                    Some(Effect::Refuse { tx_id, reject }) if *tx_id == t.tx_id => {
                        assert_eq!(*reject, Reject::new(codes::REPLACEMENT_UNDERPRICED), "{name}");
                        assert_eq!(fx.len(), 1, "{name}: nothing else changes");
                        refused += 1;
                        format!("refused 0x0383: {}", why.expect("chain-tx refuses it too").why())
                    }
                    other => panic!("{name}: {other:?}"),
                };
                assert_eq!(result, s(&step["result"]), "{name}");
                assert_eq!(
                    m.versions(&a, 0).is_some_and(|nv| nv.contested()),
                    step["contested"].as_bool().unwrap(),
                    "{name}"
                );
            }
            let held: Vec<&str> =
                m.versions(&a, 0).map_or(vec![], |nv| nv.held.iter().map(|x| labels[&x.tx_id].as_str()).collect());
            let want: Vec<&str> = step["held"].as_array().unwrap().iter().map(s).collect();
            assert_eq!(held, want, "{name}");
            assert_eq!(m.versions(&a, 0).map_or(0, |nv| nv.accepted) as u64, n(&step["accepted"]), "{name}");
            assert_eq!(m.len(), want.len(), "{name}: the machine holds exactly the nonce's versions");
            m.check().unwrap();
        }
    }
    assert_eq!((refused, left), (3, 1));
    assert!(replaced > 0);
}

/// `fivePlusOne`: five versions within 10% and one that beats the first,
/// offered in all 720 orders, leave the same held set (6.5's "Order").
#[test]
fn mempool_five_plus_one() {
    let v = vectors();
    let f = &v["fivePlusOne"];
    let all: Vec<(Tx, String)> =
        f["versions"].as_array().unwrap().iter().map(|j| (version_tx(j), s(&j["label"]).to_string())).collect();
    let want: Vec<&str> = f["heldSet"].as_array().unwrap().iter().map(s).collect();
    let a = ns("A", 0);
    let mut orders = 0u64;
    let mut idx: Vec<usize> = (0..all.len()).collect();
    let mut run = |idx: &[usize]| {
        let mut m = pool(v1(), B2);
        for &k in idx {
            m.apply(offer(all[k].0, 0, Source::Chosen, 0));
        }
        let held: Vec<&str> = m
            .versions(&a, 0)
            .unwrap()
            .held
            .iter()
            .map(|x| all.iter().find(|(t, _)| t.tx_id == x.tx_id).unwrap().1.as_str())
            .collect();
        assert_eq!(held, want, "order {idx:?}");
        assert_eq!(m.len(), want.len());
        orders += 1;
    };
    // Heap's algorithm over the six.
    let mut c = vec![0usize; idx.len()];
    run(&idx);
    let mut i = 0;
    while i < idx.len() {
        if c[i] < i {
            idx.swap(if i % 2 == 0 { 0 } else { c[i] }, i);
            run(&idx);
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    assert_eq!(orders, n(&f["ordersChecked"]));
}
