//! CHAIN-SPEC 6.5's two kinds of bundle failure as the node takes them
//! from chain-exec's `bundle_verdict`, and the 24-hour bar on a failed
//! bundle's senders. 8.9's `staged.bundle` vectors give each refusal's
//! verdict and the relay case; chain-exec's own tests hold each refusal's
//! kind.

use std::collections::BTreeMap;

use chain_exec::consensus::bundle::{BundlePassed, Verdict};
use chain_node::sm::bundles::verdict::{class, Bars, Class, Effect, Event, Illegal, BAR_MS};
use chain_tx::codes::{self, detail, Reject};
use chain_tx::hash::{keccak256, B32};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/p61-bundles.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn r(code: u16, f: u32, i: u32) -> Reject {
    Reject { code, detail: detail(f, i) }
}

/// 6.5: the core's first kind bars, its second drops, and a pass is no
/// failure.
#[test]
fn the_class_is_the_cores() {
    let passed = BundlePassed {
        items: Vec::new(),
        vote_digests: [[1; 32], [2; 32]],
        keys: Vec::new(),
        native_day: 0,
        earlier_slot: 0,
        earlier_day: 0,
        own: false,
        roster_roots: BTreeMap::new(),
    };
    assert_eq!(class(&Verdict::Keep(passed)), None);
    assert_eq!(class(&Verdict::Bar(r(codes::STAGED_HELD, 4, 2))), Some(Class::Bar));
    assert_eq!(class(&Verdict::Bar(r(codes::STAGED_FORM, 3, 0))), Some(Class::Bar));
    assert_eq!(class(&Verdict::Bar(r(codes::MALFORMED, 2, 0))), Some(Class::Bar));
    assert_eq!(class(&Verdict::Drop(r(codes::EVIDENCE_TOO_OLD, 2, 0))), Some(Class::Drop));
    assert_eq!(class(&Verdict::Drop(r(codes::STAGED_FORM, 1, 0))), Some(Class::Drop), "keyId, two days");
}

/// 8.9's refusals, each with its verdict: a bar is the core's first kind
/// and bars; a drop drops whichever kind the core gives it, since 0x2C23
/// field 1, a keyId other than the lowest key both votes carry, and
/// fields 5 and 6, the announced key count and weight, drop since
/// the reference though the core still bars them for votes of one
/// day.
#[test]
fn the_vectors_refusals() {
    let v = vectors();
    assert_eq!(v["source"]["release"], "0.31.18");
    let refusals = v["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 13);
    for x in refusals {
        let code = x["refusal"]["code"].as_u64().unwrap() as u16;
        let detail = x["refusal"]["detail"].as_u64().unwrap() as u32;
        let rej = Reject { code, detail };
        match x["verdict"].as_str().unwrap() {
            "bar" => assert_eq!(class(&Verdict::Bar(rej)), Some(Class::Bar), "{}", x["name"]),
            "drop" => {
                assert_eq!(class(&Verdict::Drop(rej)), Some(Class::Drop), "{}", x["name"]);
                if code == codes::STAGED_FORM {
                    assert_eq!(class(&Verdict::Bar(rej)), Some(Class::Drop), "{} over the core's bar", x["name"]);
                }
            }
            other => panic!("{other}"),
        }
    }
    let named = |n: &str| refusals.iter().find(|x| x["name"] == n).unwrap();
    let other_root = named("keyId not the lowest key both votes carry, under a list held by another root");
    assert_eq!(
        (other_root["refusal"]["code"].as_u64(), other_root["refusal"]["detail"].as_u64()),
        (Some(0x2C01), Some(0x1_0001))
    );
    assert_eq!(named("both votes with foreign keys")["refusal"]["detail"], 0);
}

/// The same rule on every field 1, 5 and 6 refusal, of one day or two.
#[test]
fn key_id_and_announced_figures_drop_whatever_the_core_says() {
    for f in [1, 5, 6] {
        assert_eq!(class(&Verdict::Bar(r(codes::STAGED_FORM, f, 0))), Some(Class::Drop), "field {f}");
        assert_eq!(class(&Verdict::Drop(r(codes::STAGED_FORM, f, 0))), Some(Class::Drop), "field {f}");
    }
    assert_eq!(class(&Verdict::Bar(r(codes::STAGED_FORM, 4, 5))), Some(Class::Bar), "field 4 still bars");
}

fn root(name: &str) -> B32 {
    keccak256(name.as_bytes())
}

/// The vector's relay: a stale bundle drops with no bar; a junk one bars
/// both its senders until 24 hours after the failure, each charged once.
#[test]
fn the_vectors_relay() {
    let v = vectors();
    let relay = &v["relay"];
    let at = relay["atMs"].as_u64().unwrap();
    let senders: Vec<String> =
        relay["senders"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().into()).collect();
    let mut bars: Bars<String> = Bars::new();
    assert_eq!(relay["stale"]["verdict"], "drop");
    let fx =
        bars.apply(Event::Failed { root: root("stale"), senders: senders.clone(), class: Class::Drop, now_ms: at });
    assert_eq!(fx, vec![Effect::Drop { root: root("stale") }]);
    assert!(senders.iter().all(|p| !bars.barred(p, at)));
    assert!(!bars.refused(&root("stale"), at), "another head can pass it");
    assert_eq!(relay["junk"]["verdict"], "bar");
    let fx = bars.apply(Event::Failed { root: root("junk"), senders: senders.clone(), class: Class::Bar, now_ms: at });
    let until = at + BAR_MS;
    let mut want = Vec::new();
    let mut sorted = senders.clone();
    sorted.sort();
    for p in &sorted {
        assert_eq!(relay["junk"]["barred"][p.as_str()].as_u64().unwrap(), until);
        want.push(Effect::Bar { peer: p.clone(), until_ms: until });
        want.push(Effect::Charge { peer: p.clone() });
    }
    want.push(Effect::Drop { root: root("junk") });
    assert_eq!(fx, want);
    assert!(senders.iter().all(|p| bars.barred(p, until - 1) && !bars.barred(p, until)));
}

/// The bar lasts 24 hours from the failure, and then ends; the refused
/// bundle is checked once in that time.
#[test]
fn the_bar_ends_after_24_hours() {
    let mut bars: Bars<String> = Bars::new();
    let p = "p".to_string();
    bars.apply(Event::Failed { root: root("x"), senders: vec![p.clone()], class: Class::Bar, now_ms: 5 });
    assert!(bars.barred(&p, 5 + BAR_MS - 1) && bars.refused(&root("x"), 5 + BAR_MS - 1));
    bars.apply(Event::Tick { now_ms: 5 + BAR_MS });
    assert!(!bars.barred(&p, 5 + BAR_MS) && !bars.refused(&root("x"), 5 + BAR_MS));
    assert_eq!(
        bars.apply(Event::Seen { root: root("x"), peer: "q".into(), now_ms: 6 + BAR_MS }),
        vec![],
        "x is no longer refused"
    );
}

/// A peer that announces or sends a refused bundle within its bar
/// announced or sent it too: barred, and charged once for it.
#[test]
fn a_later_sender_of_a_refused_bundle() {
    let mut bars: Bars<String> = Bars::new();
    let (p, q) = ("p".to_string(), "q".to_string());
    bars.apply(Event::Failed { root: root("x"), senders: vec![p.clone()], class: Class::Bar, now_ms: 0 });
    let fx = bars.apply(Event::Seen { root: root("x"), peer: q.clone(), now_ms: 100 });
    assert_eq!(fx, vec![Effect::Bar { peer: q.clone(), until_ms: 100 + BAR_MS }, Effect::Charge { peer: q.clone() }]);
    // Again: the bar stands, no second charge for the same bundle.
    assert_eq!(
        bars.apply(Event::Seen { root: root("x"), peer: q.clone(), now_ms: 150 }),
        vec![Effect::Bar { peer: q.clone(), until_ms: 150 + BAR_MS }]
    );
    // The first sender again: no charge, already charged for it.
    let fx = bars.apply(Event::Seen { root: root("x"), peer: p.clone(), now_ms: 200 });
    assert_eq!(fx, vec![Effect::Bar { peer: p.clone(), until_ms: 200 + BAR_MS }]);
    // A bundle never refused bars no one.
    assert_eq!(bars.apply(Event::Seen { root: root("y"), peer: "r".into(), now_ms: 200 }), vec![]);
}

/// Each failure charges each of its senders once; another failure charges
/// them again. Duplicate senders count once.
#[test]
fn one_charge_a_failure() {
    let mut bars: Bars<String> = Bars::new();
    let p = "p".to_string();
    let fx = bars.apply(Event::Failed {
        root: root("x"),
        senders: vec![p.clone(), p.clone()],
        class: Class::Bar,
        now_ms: 0,
    });
    assert_eq!(fx.iter().filter(|e| matches!(e, Effect::Charge { .. })).count(), 1);
    let fx = bars.apply(Event::Failed { root: root("y"), senders: vec![p.clone()], class: Class::Bar, now_ms: 10 });
    assert_eq!(
        fx,
        vec![
            Effect::Bar { peer: p.clone(), until_ms: 10 + BAR_MS },
            Effect::Charge { peer: p },
            Effect::Drop { root: root("y") }
        ]
    );
}

/// Repeated drops bar no one: a fork can make an honest relay's bundles
/// drop again and again.
#[test]
fn repeated_drops_bar_no_one() {
    let mut bars: Bars<String> = Bars::new();
    let p = "p".to_string();
    for i in 0..100u64 {
        let fx = bars.apply(Event::Failed {
            root: root(&format!("{i}")),
            senders: vec![p.clone()],
            class: Class::Drop,
            now_ms: i,
        });
        assert_eq!(fx, vec![Effect::Drop { root: root(&format!("{i}")) }]);
    }
    assert!(!bars.barred(&p, 100));
}

/// A clock that goes back is reported and changes nothing.
#[test]
fn a_clock_going_back() {
    let mut bars: Bars<String> = Bars::new();
    bars.apply(Event::Tick { now_ms: 100 });
    let before = bars.clone();
    let fx = bars.apply(Event::Failed { root: root("x"), senders: vec!["p".into()], class: Class::Bar, now_ms: 99 });
    assert_eq!(fx, vec![Effect::Illegal(Illegal::ClockBack { now_ms: 99, was_ms: 100 })]);
    assert_eq!(bars, before);
}
