use super::*;
use crate::status::{TorAttempt, TorView};

/// An empty Tor view: on, `OFF`, no attempts (the vectors' default).
fn tor() -> TorView {
    TorView { enabled: true, state: "OFF".into(), ..TorView::default() }
}

/// A whole status, the one the Tor report's tests read.
fn snapshot() -> crate::status::StatusSnapshot {
    serde_json::from_str(include_str!("../../tests/diagnose_status.json")).expect("the sample is a status")
}

/// `vectors/display/tor_use.json`: the cases the page's fixtures check too.
#[test]
fn tor_use_matches_every_shared_vector() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../vectors/display/tor_use.json")).expect("the vectors are JSON");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 20, "{} cases", cases.len());
    for c in cases {
        let mut t = serde_json::to_value(tor()).expect("a Tor view is JSON");
        for (k, x) in c["in"]["tor"].as_object().expect("in.tor") {
            t[k] = x.clone();
        }
        let t: TorView = serde_json::from_value(t).expect("the case is a Tor view");
        let mode = c["in"]["mode"].as_str().expect("in.mode");
        let want: TorUse = serde_json::from_value(c["out"].clone()).expect("out is a TorUse");
        assert_eq!(tor_use(&t, mode), want, "{}", c["name"]);
    }
}

/// Every combination of the inputs the rule reads, as classes: a state
/// outside the four named ones stands for any other string.
#[test]
fn tor_use_is_total_and_keeps_its_promises_over_every_input() {
    let states = ["OFF", "BOOTSTRAPPING", "READY", "BLOCKED", "STARTING"];
    let rows: [&[&str]; 5] = [&[], &["trying"], &["failed"], &["failed", "failed"], &["failed", "trying"]];
    let mut n = 0;
    for enabled in [false, true] {
        for state in states {
            for here in [None, Some(false), Some(true)] {
                for (net, answers) in [
                    (None, None),
                    (Some("OFFLINE"), None),
                    (Some("PORTAL"), None),
                    (None, Some(false)),
                    (None, Some(true)),
                    (Some("OFFLINE"), Some(false)),
                ] {
                    for row in rows {
                        for next in [None, Some(2000)] {
                            for lost in [None, Some(1000)] {
                                for mode in ["home", "rack"] {
                                    for relays in [None, Some(true)] {
                                        let t = TorView {
                                            enabled,
                                            state: state.into(),
                                            without_tor_here: here,
                                            network_state: net.map(String::from),
                                            attempts: row
                                                .iter()
                                                .map(|s| TorAttempt {
                                                    way: "relays".into(),
                                                    state: (*s).into(),
                                                    ..TorAttempt::default()
                                                })
                                                .collect(),
                                            next_try_unix: next,
                                            lost_since_unix: lost,
                                            relays_fallback: relays,
                                            proxy_answers: answers,
                                            ..TorView::default()
                                        };
                                        let u = tor_use(&t, mode);
                                        n += 1;
                                        let at = format!("{t:?} {mode} -> {u:?}");
                                        if !enabled {
                                            assert_eq!(u, TorUse::Off, "{at}");
                                        }
                                        if enabled && here == Some(true) {
                                            assert_eq!(u, TorUse::OffHere, "{at}");
                                        }
                                        let rack_off = mode == "rack" && state == "OFF";
                                        assert_eq!(
                                            u == TorUse::Relays,
                                            enabled && here != Some(true) && !rack_off && relays.is_some(),
                                            "{at}"
                                        );
                                        assert_eq!(
                                            u == TorUse::Ready,
                                            enabled && here != Some(true) && relays.is_none() && state == "READY",
                                            "{at}"
                                        );
                                        if u == TorUse::Failed {
                                            assert!(!row.is_empty() && row.iter().all(|s| *s == "failed"), "{at}");
                                        }
                                        // What a test of state == BLOCKED meant on the page before
                                        // tor.use (Tor on, used here) is never read as connecting.
                                        if enabled && here != Some(true) && relays.is_none() && state == "BLOCKED" {
                                            assert!(u.stuck(), "{at}");
                                        }
                                        if u == TorUse::Connecting {
                                            assert!(
                                                enabled && here != Some(true) && state != "READY" && state != "BLOCKED",
                                                "{at}"
                                            );
                                            assert!(net.is_none() && lost.is_none() && relays.is_none(), "{at}");
                                        }
                                        // A proxy that doesn't answer comes before any other
                                        // reason Tor isn't getting through.
                                        let down = enabled
                                            && here != Some(true)
                                            && !rack_off
                                            && relays.is_none()
                                            && state != "READY"
                                            && answers == Some(false);
                                        assert_eq!(u == TorUse::ProxyDown, down, "{at}");
                                        assert_eq!(
                                            u.is_the_way(),
                                            !matches!(u, TorUse::Off | TorUse::OffHere | TorUse::Relays),
                                            "{at}"
                                        );
                                        assert!(!(u.carries() && u.stuck()), "{at}");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(n, 14_400);
}

#[test]
fn the_groups_are_the_ones_the_page_and_the_tray_copy() {
    assert_eq!(CARRIES, [TorUse::Ready]);
    for u in HOLDER_CAN_ACT {
        assert!(u.stuck(), "{u:?}: the holder acts only where Tor is stuck");
    }
    assert!(!TorUse::Connecting.stuck() && !TorUse::Connecting.holder_can_act());
    assert!(!TorUse::Blocked.holder_can_act(), "still trying: nothing for the holder yet");
    assert!(TorUse::ProxyDown.holder_can_act(), "the holder opens the proxy program, or stops using it");
    // vectors/display/tor_groups.json: what the page, the tray and the CLI
    // copy, word for word.
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../vectors/display/tor_groups.json")).expect("the vector is JSON");
    let words = |g: &[TorUse]| serde_json::to_value(g).expect("words");
    assert_eq!(v["CARRIES"], words(&CARRIES));
    assert_eq!(v["STUCK"], words(&STUCK));
    assert_eq!(v["HOLDER_CAN_ACT"], words(&HOLDER_CAN_ACT));
}

#[test]
fn the_wire_names_are_the_ones_the_page_reads() {
    let all = [
        (TorUse::Off, "OFF"),
        (TorUse::OffHere, "OFF_HERE"),
        (TorUse::Offline, "OFFLINE"),
        (TorUse::Portal, "PORTAL"),
        (TorUse::ProxyDown, "PROXY_DOWN"),
        (TorUse::Relays, "RELAYS"),
        (TorUse::Connecting, "CONNECTING"),
        (TorUse::Blocked, "BLOCKED"),
        (TorUse::Failed, "FAILED"),
        (TorUse::Lost, "LOST"),
        (TorUse::Ready, "READY"),
    ];
    for (u, s) in all {
        assert_eq!(serde_json::to_value(u).expect("json"), serde_json::json!(s));
    }
    let mut t = tor();
    t.r#use = Some(TorUse::OffHere);
    let j = serde_json::to_value(&t).expect("json");
    assert_eq!(j["use"], "OFF_HERE", "the field is tor.use: {j}");
    let back: TorView = serde_json::from_value(j).expect("back");
    assert_eq!(back.r#use, Some(TorUse::OffHere));
}

#[test]
fn an_older_nodes_status_is_read_by_the_same_rules() {
    let mut s = snapshot();
    s.tor = TorView { without_tor_here: Some(true), ..tor() };
    assert_eq!(s.tor.r#use, None);
    assert_eq!(s.tor_use(), TorUse::OffHere, "computed when the field is absent");
    s.tor.r#use = Some(TorUse::Ready);
    assert_eq!(s.tor_use(), TorUse::Ready, "the node's field when it is there");

    s.data.history_held = None;
    s.setup_pending = vec!["HISTORY".into()];
    assert!(!s.history_held());
    s.setup_pending.clear();
    assert!(s.history_held());
    s.data.history_held = Some(false);
    assert!(!s.history_held(), "the node's field when it is there");
}

/// Tor's way-in check failing while peers are connected through it (three
/// testers saw "Blocked" next to "All good"): at home the node serves
/// READY. With no peer, in a data center, or for any other value, the
/// rule of Tor's own state stands.
#[test]
fn at_home_connected_peers_read_as_tor_carrying() {
    let way = |state: &str| TorAttempt { way: "relays".into(), state: state.into(), ..TorAttempt::default() };
    let blocked = TorView { state: "BLOCKED".into(), attempts: vec![way("failed"), way("trying")], ..tor() };
    let failed = TorView { state: "BLOCKED".into(), attempts: vec![way("failed"), way("failed")], ..tor() };
    assert_eq!(tor_use(&blocked, "home"), TorUse::Blocked);
    assert_eq!(tor_use(&failed, "home"), TorUse::Failed);
    assert_eq!(tor_use_with_peers(&blocked, "home", 3), TorUse::Ready);
    assert_eq!(tor_use_with_peers(&failed, "home", 3), TorUse::Ready);
    assert_eq!(tor_use_with_peers(&blocked, "home", 0), TorUse::Blocked);
    assert_eq!(tor_use_with_peers(&failed, "home", 0), TorUse::Failed);
    // A data center's peers needn't go through Tor.
    assert_eq!(tor_use_with_peers(&blocked, "rack", 3), TorUse::Blocked);
    // The other values stay. Lost, no internet, a sign-in page and a proxy
    // that doesn't answer say something stopped on this network now, which
    // the peer count only notices later; connecting is a round's first
    // 90 s; and the relays, or no Tor here, aren't Tor carrying the peers.
    for t in [
        TorView { lost_since_unix: Some(1), ..blocked.clone() },
        TorView { network_state: Some("OFFLINE".into()), ..blocked.clone() },
        TorView { proxy_answers: Some(false), ..blocked.clone() },
        TorView { relays_fallback: Some(true), ..blocked.clone() },
        TorView { without_tor_here: Some(true), ..blocked.clone() },
        TorView { state: "BOOTSTRAPPING".into(), ..tor() },
        TorView { enabled: false, ..blocked.clone() },
    ] {
        assert_eq!(tor_use_with_peers(&t, "home", 3), tor_use(&t, "home"), "{t:?}");
    }
    // The node's answer: fill reads the snapshot's peers.
    let mut s = snapshot();
    s.mode = "home".into();
    s.tor = blocked.clone();
    s.net.peers = 3;
    fill(&mut s);
    assert_eq!(s.tor.r#use, Some(TorUse::Ready));
    s.net.peers = 0;
    fill(&mut s);
    assert_eq!(s.tor.r#use, Some(TorUse::Blocked));
    // An older node's status without the field: the rule it applied.
    s.net.peers = 3;
    s.tor.r#use = None;
    assert_eq!(s.tor_use(), TorUse::Blocked);
}

#[test]
fn fill_writes_tor_use_and_names_what_contradicts_itself() {
    let mut s = snapshot();
    s.tor = TorView { enabled: true, state: "READY".into(), network_state: Some("OFFLINE".into()), ..tor() };
    s.data.history_held = Some(true);
    s.data.history_stage = Some("PEERS".into());
    let found = fill(&mut s);
    assert_eq!(s.tor.r#use, Some(TorUse::Ready));
    assert_eq!(found, vec![Contradiction::TorNetworkStateWhileReady, Contradiction::HistoryHeldWithStage]);

    s.tor = TorView { enabled: false, state: "BLOCKED".into(), ..tor() };
    s.data.history_stage = None;
    assert_eq!(fill(&mut s), vec![Contradiction::TorStateWhileOff]);
    assert_eq!(s.tor.r#use, Some(TorUse::Off));

    s.tor = TorView { state: "STARTING".into(), ..tor() };
    assert_eq!(fill(&mut s), vec![Contradiction::TorStateUnknown]);
    assert_eq!(s.tor.r#use, Some(TorUse::Connecting));

    s.tor = TorView { state: "BOOTSTRAPPING".into(), ..tor() };
    assert!(fill(&mut s).is_empty());
    for c in [
        Contradiction::TorStateWhileOff,
        Contradiction::TorStateUnknown,
        Contradiction::TorNetworkStateWhileReady,
        Contradiction::HistoryHeldWithStage,
    ] {
        assert!(!c.words().is_empty());
    }
}

/// `vectors/display/day.json`: every status the page's own tests fed its
/// classifier (views.js `derive`), with the state it chose. The node's
/// rule gives the same state for each.
#[test]
fn day_matches_every_state_the_page_chose() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../vectors/display/day.json")).expect("the vectors are JSON");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 200, "{} cases", cases.len());
    let mut wrong = vec![];
    for (n, c) in cases.iter().enumerate() {
        let i = &c["in"];
        let mut input = super::DayIn::from_json(
            i["status"].clone(),
            Some(i["network"].clone()).filter(|x| !x.is_null()),
            Some(i["keys"].clone()).filter(|x| !x.is_null()),
        )
        .expect("the case reads as the views");
        input.cycles = serde_json::from_value(i["cycles"].clone()).unwrap_or_default();
        let got = super::day(&input);
        let want: super::DayState = serde_json::from_value(c["out"]["state"].clone()).expect("a state");
        let agreed = c["out"]["day_one_agreed"].as_bool().unwrap_or(false);
        let stopping = c["out"]["stopping"].as_u64().map(|d| d as u32);
        let split = c["out"]["split"].as_bool().unwrap_or(false);
        if got.state != want || (agreed && !got.day_one_agreed) || got.stopping != stopping || got.split != split {
            wrong.push(format!("#{n} {}: want {want:?} agreed {agreed} stopping {stopping:?}, got {got:?}", c["from"]));
        }
    }
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), cases.len(), wrong.join("\n"));
}

/// A status as the page's tests build one: a key that signs today, the
/// day before final, Tor connected; `f` changes it.
fn day_case(f: impl FnOnce(&mut serde_json::Value)) -> super::DayView {
    let t: u64 = 20_770;
    let mut s = serde_json::json!({
        "today": t, "now_unix": t * 86_400 + 15 * 3600, "setup_pending": [], "signing_paused": false,
        "network": {"kind": "mainnet", "chain_id": "6529-validator-1"},
        "tor": {"use": "READY"}, "clock": {"health": "SYNCHRONIZED"},
        "data": {"history": "NETWORK_AGREED"},
        "keys": [{"key": {"key_id": "0xaa"}, "granted_for": "0x7a3f", "standing": "AUTHORIZED", "last_signed_day": t - 1}],
        "cycles": [{"day": t, "state": "OPEN", "window": {"opens": t * 86_400}, "keys": [{"outcome": "PENDING"}]}],
    });
    f(&mut s);
    let net = serde_json::json!({"recent": [{"cycle_day": t - 1, "cycle_root": "0x11", "flags": ["FINAL"], "signed_weight": 80}]});
    super::day(&super::DayIn::from_json(s, Some(net), None).expect("a day's input"))
}

#[test]
fn ready_needs_checked_history_and_both_local_programs_today() {
    use super::DayState as D;
    use serde_json::{json, Value};

    fn first_day(change: impl FnOnce(&mut Value)) -> D {
        day_case(|s| {
            s["keys"][0]["last_signed_day"] = Value::Null;
            s["cycles"][0] = json!({
                "day": 20_770, "state": "CERTIFIED", "cycle_root": "0x11", "history_kind": "NETWORK_AGREED",
                "dual_run": {"implementations": 3, "outcome": "AGREED", "differences": [], "millis": [1, 1, 0]}
            });
            change(s);
        })
        .state
    }

    assert_eq!(first_day(|_| {}), D::Ready);
    assert_eq!(first_day(|s| s["cycles"][0]["dual_run"]["implementations"] = 7.into()), D::Ready);
    for reason in ["BEFORE_START", "BEFORE_HISTORY", "BEFORE_GRANT"] {
        let d = first_day(|s| {
            s["cycles"][0]["state"] = "NOT_SIGNED".into();
            s["cycles"][0]["not_signed"] = reason.into();
        });
        assert_eq!(d, D::Ready);
    }
    for bits in [0, 1, 2, 5, 6] {
        assert_ne!(first_day(|s| s["cycles"][0]["dual_run"]["implementations"] = bits.into()), D::Ready);
    }
    assert_ne!(
        first_day(|s| {
            s["cycles"][0]["compare"] = json!({"status": "COMPARED"});
            s["cycles"][0]["dual_run"] = Value::Null;
        }),
        D::Ready
    );
    assert_ne!(first_day(|s| s["cycles"][0]["dual_run"]["outcome"] = "MISMATCH".into()), D::Ready);
    assert_ne!(first_day(|s| s["cycles"][0]["day"] = 20_769.into()), D::Ready);
    assert_ne!(first_day(|s| s["cycles"][0]["cycle_root"] = Value::Null), D::Ready);
    assert_ne!(first_day(|s| s["cycles"][0]["history_kind"] = "UNCHECKED".into()), D::Ready);
    assert_ne!(first_day(|s| s["data"]["history_held"] = false.into()), D::Ready);
    assert_ne!(first_day(|s| s["data"]["history"] = "REPLAY".into()), D::Ready);
    assert_ne!(first_day(|s| s["setup_pending"] = json!(["HISTORY"])), D::Ready);
    assert_ne!(first_day(|s| s["keys"] = json!([])), D::Ready);
    assert_ne!(first_day(|s| s["keys"][0]["last_signed_day"] = 20_769.into()), D::Ready);
    assert_ne!(first_day(|s| s["keys"][0]["first_signed_day"] = 20_700.into()), D::Ready);
    let retired = first_day(|s| {
        s["cycles"].as_array_mut().unwrap().push(json!({"day": 20_769, "keys": [{"outcome": "SIGNED"}]}));
    });
    assert_eq!(retired, D::FinalWithout);
    let later = json!({"outcome": "NOT_SIGNED", "reason": "BEFORE_GRANT"});
    assert_eq!(first_day(|s| s["cycles"][0]["keys"] = json!([later])), D::Ready);
    let mixed = |other: Value| first_day(|s| s["cycles"][0]["keys"] = json!([later, other]));
    assert_eq!(mixed(json!({"outcome": "PENDING"})), D::FinalWithout);
    assert_eq!(mixed(json!({"outcome": "SIGNED", "in_certificate": true})), D::Final);
    assert_eq!(mixed(json!({"outcome": "NOT_SIGNED", "reason": "SIGNER_STATE"})), D::SignerState);
    assert_eq!(first_day(|s| s["cycles"][0]["not_signed"] = "DUAL_RUN_MISMATCH".into()), D::Error);
    assert_eq!(first_day(|s| s["cycles"][0]["state"] = "COMPUTING".into()), D::Computing);
    assert_eq!(first_day(|s| s["data"]["history_progress_permille"] = 990.into()), D::Syncing);
    assert_eq!(first_day(|s| s["tor"]["use"] = "OFFLINE".into()), D::Offline);
    assert_eq!(first_day(|s| s["signing_paused"] = true.into()), D::Paused);
}

/// A previous signature belongs in History when today's record is absent.
#[test]
fn a_missing_day_does_not_inherit_the_last_signature() {
    let d = day_case(|s| {
        s["cycles"][0] = serde_json::json!({
            "day": 20_769, "state": "SIGNED", "window": {"opens": 20_769 * 86_400_u64},
            "keys": [{"outcome": "SIGNED", "published_unix": 20_769 * 86_400_u64 + 900}]
        });
    });
    assert!(!d.signed);
    assert_eq!(d.state, super::DayState::Waiting);
}

/// LB3: a day already signed outranks the connection's state.
#[test]
fn a_signed_day_outranks_a_blocked_tor() {
    use super::DayState as D;
    let signed = |s: &mut serde_json::Value| {
        s["cycles"][0]["state"] = "SIGNED".into();
        s["cycles"][0]["keys"][0] = serde_json::json!({"outcome": "SIGNED", "published_unix": 1});
    };
    for (u, before) in [
        ("BLOCKED", D::TorBlocked),
        ("FAILED", D::TorBlocked),
        ("LOST", D::TorBlocked),
        // rc.13: the proxy Tor goes through doesn't answer.
        ("PROXY_DOWN", D::TorBlocked),
        ("OFFLINE", D::Offline),
        ("PORTAL", D::Portal),
    ] {
        assert_eq!(day_case(|s| s["tor"]["use"] = u.into()).state, before, "{u} before the signature");
        let d = day_case(|s| {
            s["tor"]["use"] = u.into();
            signed(s);
        });
        assert_eq!((d.state, d.signed), (D::Sent, true), "{u} after the signature");
    }
}

/// LB5: waiting for the day before's weights is its own state.
#[test]
fn a_day_waiting_for_the_weights_is_computing_the_day_before() {
    let d = day_case(|s| {
        s["cycles"][0]["state"] = "CLOSED".into();
        s["cycles"][0]["waiting"] = "WAITING_WEIGHTS".into();
    });
    assert_eq!(d.state, super::DayState::ComputingEarlier);
    assert_eq!(serde_json::to_value(d.state).unwrap(), "COMPUTING_EARLIER");
}

/// LB4: two results only where this computer's isn't the heaviest.
#[test]
fn a_smaller_second_result_is_not_two_results() {
    let with_other = |w: u64| {
        day_case(move |s| {
            s["cycles"][0] = serde_json::json!({
                "day": 20_770, "state": "CERTIFIED", "window": {"opens": 0}, "cycle_root": "0x11",
                "keys": [{"outcome": "SIGNED", "in_certificate": true}],
                "certificate": {"cycle_day": 20_770, "cycle_root": "0x11", "flags": ["FINAL"], "signed_weight": 80, "ours": true, "signed_keys": 4, "signing_accounts": 4},
                "other_roots": [{"cycle_day": 20_770, "cycle_root": "0x22", "flags": [], "signed_weight": w, "signed_keys": 1, "signing_accounts": 1}],
            });
        })
        .state
    };
    assert_eq!(with_other(10), super::DayState::Final);
    assert_eq!(with_other(90), super::DayState::Differs);
}

/// A split day (the certificate's SPLIT flag) is this computer's other
/// result only where its own is: its signed root isn't the certificate's,
/// or another root weighs at least as much. Signed on the certificate's own
/// root, the day keeps its signed or final state and carries the network's
/// note, `split` (0.29.1: "Other result" showed on every validator of day
/// 20787, the certificate's signers too).
#[test]
fn a_split_day_is_another_result_only_where_this_computers_is() {
    use super::DayState as D;
    // `cert_root` the certificate's root, `own` this computer's signed root,
    // `flags` the certificate's, `state` the record's, `others` the other
    // roots' weights
    let case = |cert_root: &str, own: &str, flags: &[&str], state: &str, others: &[u64]| {
        let flags = flags.to_vec();
        let others: Vec<serde_json::Value> = others
            .iter()
            .map(|w| serde_json::json!({"cycle_day": 20_770, "cycle_root": "0x33", "flags": [], "signed_weight": w, "signed_keys": 2, "signing_accounts": 2}))
            .collect();
        let (cert_root, own, state) = (cert_root.to_string(), own.to_string(), state.to_string());
        day_case(move |s| {
            s["cycles"][0] = serde_json::json!({
                "day": 20_770, "state": state, "window": {"opens": 0}, "cycle_root": own,
                "keys": [{"outcome": "SIGNED", "in_certificate": cert_root == own, "published_unix": 1}],
                "certificate": {"cycle_day": 20_770, "cycle_root": cert_root, "flags": flags, "signed_weight": 80, "signed_keys": 6, "signing_accounts": 6},
                "other_roots": others,
            });
        })
    };
    // signed the certificate's root on a split day: signed or final, with the note
    let d = case("0x11", "0x11", &["SPLIT"], "SIGNED", &[10]);
    assert_eq!((d.state, d.split, d.signed), (D::InCertificate, true, true), "signed, in the certificate");
    let d = case("0x11", "0x11", &["FINAL", "SPLIT"], "CERTIFIED", &[10]);
    assert_eq!((d.state, d.split), (D::Final, true), "final");
    assert_eq!(serde_json::to_value(d).unwrap()["split"], true);
    // its own root isn't the certificate's: another result, no note
    let d = case("0x11", "0x22", &["SPLIT"], "SIGNED", &[10]);
    assert_eq!((d.state, d.split), (D::Differs, false));
    // another root at or above the certificate's weight: another result
    let d = case("0x11", "0x11", &["SPLIT"], "SIGNED", &[80]);
    assert_eq!((d.state, d.split), (D::Differs, false));
    // no split: no note, and absent from the JSON
    let d = case("0x11", "0x11", &["FINAL"], "CERTIFIED", &[]);
    assert_eq!((d.state, d.split), (D::Final, false));
    assert!(serde_json::to_value(d).unwrap().get("split").is_none(), "absent when false");
}

/// Paused hides nothing: a state ranked above it still carries `signed`,
/// and the page offers Resume under any state (LB2, views.js).
#[test]
fn the_day_carries_signed_beside_any_state() {
    let d = day_case(|s| {
        s["signing_paused"] = true.into();
        s["cycles"][0]["state"] = "SIGNED".into();
        s["cycles"][0]["keys"][0] = serde_json::json!({"outcome": "SIGNED"});
    });
    assert_eq!((d.state, d.signed), (super::DayState::Sending, true), "paused after the signature: the day stands");
    let d = day_case(|s| s["signing_paused"] = true.into());
    assert_eq!((d.state, d.signed), (super::DayState::Paused, false));
}

/// `vectors/display/day-more.json`: hand-written cases the recorded ones
/// don't reach, `signed` checked too.
#[test]
fn day_matches_every_hand_written_case() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../vectors/display/day-more.json")).expect("the vectors are JSON");
    let mut wrong = vec![];
    for c in v["cases"].as_array().expect("cases") {
        let i = &c["in"];
        let input = super::DayIn::from_json(
            i["status"].clone(),
            Some(i["network"].clone()).filter(|x| !x.is_null()),
            Some(i["keys"].clone()).filter(|x| !x.is_null()),
        )
        .expect("the case reads as the views");
        let mut ordered = input.clone();
        ordered.order_keys();
        let got = super::day(&ordered);
        let want: super::DayState = serde_json::from_value(c["out"]["state"].clone()).expect("a state");
        let signed = c["out"]["signed"].as_bool().expect("signed");
        let stopping = c["out"]["stopping"].as_u64().map(|d| d as u32);
        if got.state != want || got.signed != signed || got.stopping != stopping {
            wrong.push(format!("{}: want {want:?} signed {signed} stopping {stopping:?}, got {got:?}", c["name"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The safety lane's wait: a day's steps held until the clock is trusted
/// is the clock's state, whatever the clock's health says.
#[test]
fn a_day_held_for_the_clock_is_the_clocks_state() {
    let d = day_case(|s| {
        s["clock"]["health"] = "UNKNOWN".into();
        s["cycles"][0]["state"] = "CLOSED".into();
        s["cycles"][0]["waiting"] = "CLOCK".into();
    });
    assert_eq!(d.state, super::DayState::Clock);
    // A signed day held for the clock stays the signed day.
    let d = day_case(|s| {
        s["clock"]["health"] = "UNKNOWN".into();
        s["cycles"][0]["state"] = "SIGNED".into();
        s["cycles"][0]["waiting"] = "CLOCK".into();
        s["cycles"][0]["keys"][0] = serde_json::json!({"outcome": "SIGNED", "published_unix": 1});
    });
    assert_eq!(d.state, super::DayState::Sent);
}

/// `vectors/display/needs_you.json`: the app lane's table of what needs the
/// holder (node_api::alerts::spec), row by row, for the page's test
/// fixtures, which give each alert the `needs_you` a node would serve. It
/// must be the table exactly: regenerate it with `DISPLAY_WRITE_VECTORS=1`.
#[test]
fn the_needs_you_table_the_page_fixtures_read_is_the_nodes() {
    use crate::alerts::{spec, AlertCode, Needs};
    use crate::types::AlertLevel;
    let mut rows = vec![];
    for code in AlertCode::ALL {
        for dated in [false, true] {
            for level in [AlertLevel::AL1, AlertLevel::AL2, AlertLevel::AL3, AlertLevel::AL4] {
                let Some(sp) = spec(code, dated.then_some(1), level) else { continue };
                let needs = match sp.needs {
                    Needs::Never => serde_json::json!("NEVER"),
                    Needs::Always => serde_json::json!("ALWAYS"),
                    Needs::AtLevel(l) => serde_json::json!({ "AT_LEVEL": l }),
                    Needs::AfterHeld(secs) => serde_json::json!({ "AFTER_HELD": secs }),
                    Needs::ForDays(n) => serde_json::json!({ "FOR_DAYS": n }),
                };
                rows.push(serde_json::json!({ "code": code.as_str(), "dated": dated, "level": level, "needs": needs }));
            }
        }
    }
    let mut text = String::from("{\"about\": \"The app lane's table of what needs the holder (node_api::alerts::spec), one row per code, day shape and level, for the page's test fixtures (crates/node-ui/tools/nodeview.mjs). Written by crates/node-api/src/display/tests.rs.\",\n\"rows\": [\n");
    text.push_str(&rows.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(",\n"));
    text.push_str("\n]}\n");
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/display/needs_you.json");
    if std::env::var_os("DISPLAY_WRITE_VECTORS").is_some() {
        std::fs::write(path, &text).expect("the vectors folder is writable");
    }
    let held = std::fs::read_to_string(path).unwrap_or_default().replace("\r\n", "\n");
    assert_eq!(held, text, "vectors/display/needs_you.json is not the table: regenerate it");
}

/// 0.31.7, the family pack: an account's current key is the first by
/// `key_rank` among the keys that serve it (`KeyView::account`), else among
/// those of no account yet; with no key naming its account (one account
/// here, an older node), among all, as before. The page's `keyOf` reads the
/// same rule.
#[test]
fn an_accounts_current_key_is_its_own_first_by_rank() {
    let key = |id: u8, account: Option<&str>, standing: &str, created: u64| -> crate::status::KeyView {
        let info = crate::types::KeyInfo {
            key_id: crate::hex::h32(&[id; 32]),
            pubkey: String::new(),
            account: None,
            label: None,
            created_unix: created,
        };
        serde_json::from_value(serde_json::json!({
            "key": info, "streak_days": 0, "standing": standing, "account": account,
        }))
        .unwrap()
    };
    let (a, b) = ("0x00000000000000000000000000000000000000aa", "0x00000000000000000000000000000000000000bb");
    let id = |k: Option<&crate::status::KeyView>| k.map(|k| k.key.key_id.clone());
    // B's key is the newest, so it ranks first overall.
    let keys = vec![key(1, Some(a), "AUTHORIZED", 10), key(2, Some(b), "AUTHORIZED", 20), key(3, None, "NONE", 30)];
    assert_eq!(id(current_key(&keys, Some(a))), Some(crate::hex::h32(&[1; 32])));
    let upper = b.to_uppercase().replace("0X", "0x");
    assert_eq!(id(current_key(&keys, Some(upper.as_str()))), Some(crate::hex::h32(&[2; 32])), "any case");
    assert_eq!(id(current_key(&keys, None)), Some(crate::hex::h32(&[2; 32])), "any account: the first by rank");
    // An account with no key here: the key of no account.
    let c = "0x00000000000000000000000000000000000000cc";
    assert_eq!(id(current_key(&keys, Some(c))), Some(crate::hex::h32(&[3; 32])));
    // One account: no key names it, so the address picks nothing out.
    let one = vec![key(1, None, "AUTHORIZED", 10), key(2, None, "NOT_GRANTED", 20)];
    assert_eq!(id(current_key(&one, Some(a))), id(current_key(&one, None)));
    assert_eq!(id(current_key(&one, Some(a))), Some(crate::hex::h32(&[1; 32])), "listed first, as key_rank orders");
}

/// 0.31.7: the status as one account sees it holds its keys in its order
/// (the first account also a key no account is named for yet), each day's
/// outcomes of its keys, it as the account and its record; an address that
/// isn't one of the accounts, or a status with one, is none.
#[test]
fn a_scoped_status_is_one_accounts() {
    use crate::status::{CycleRecord, KeyOutcome, Outcome, RecordView, WindowView};
    use crate::types::CycleState;
    let (a, b) = ("0x00000000000000000000000000000000000000aa", "0x00000000000000000000000000000000000000bb");
    let id = |n: u8| crate::hex::h32(&[n; 32]);
    let key = |n: u8, account: &str| -> crate::status::KeyView {
        let info = crate::types::KeyInfo {
            key_id: id(n),
            pubkey: String::new(),
            account: None,
            label: None,
            created_unix: u64::from(n),
        };
        serde_json::from_value(serde_json::json!({
            "key": info, "streak_days": 0, "standing": "AUTHORIZED", "account": account,
        }))
        .unwrap()
    };
    let record = |certificates: u32| RecordView {
        certificates,
        first_day: Some(20_760),
        last_day: Some(20_760),
        network_first_day: false,
        signed_not_final: vec![],
    };
    let view = |address: &str, keys: Vec<String>, r: u32| -> crate::status::AccountView {
        let mut v: crate::status::AccountView = serde_json::from_value(serde_json::json!({
            "address": address, "wallets": [address], "tdh": null, "tdh_source": "none", "tdh_day": null,
            "weight_ppm": null, "is_contract": false, "delegate_only": false, "latest_grant": null,
        }))
        .unwrap();
        v.keys = keys;
        v.record = Some(record(r));
        v
    };
    let mut s = snapshot();
    assert_eq!(scoped(&s, a), None, "one account: no list");
    let mut fresh = key(4, a);
    fresh.account = None;
    s.keys = vec![key(1, a), key(2, b), key(3, a), fresh];
    let w = WindowView { opens: 0, closes: 1, final_at: 2, frozen_at: 3, late: false };
    let mut r = CycleRecord::new(20_760, CycleState::Signed, w, 0);
    let outcome = |n: u8| KeyOutcome {
        key_id: id(n),
        outcome: Outcome::Signed,
        reason: None,
        signed_unix: Some(1),
        published_unix: None,
        grant_hash: None,
        in_certificate: true,
    };
    r.keys = vec![outcome(1), outcome(2), outcome(3)];
    s.cycles = vec![r];
    s.record = Some(record(9));
    s.accounts = vec![view(a, vec![id(3), id(1)], 5), view(b, vec![id(2)], 4)];
    let upper = a.to_uppercase().replace("0X", "0x");
    let one = scoped(&s, &upper).expect("one of the accounts, in any case");
    let ids = |v: &[crate::status::KeyView]| v.iter().map(|k| k.key.key_id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&one.keys), vec![id(3), id(1), id(4)], "its keys in its order, then the fresh one");
    let days: Vec<_> = one.cycles[0].keys.iter().map(|o| o.key_id.clone()).collect();
    assert_eq!(days, vec![id(1), id(3)]);
    let it = one.account.as_ref().unwrap();
    assert_eq!((it.address.as_str(), it.keys.len()), (a, 0));
    assert_eq!(one.record, Some(record(5)), "its record, not the computer's");
    assert_eq!(one.accounts, s.accounts, "the list stays, for the selector");
    let other = scoped(&s, b).unwrap();
    assert_eq!((ids(&other.keys), other.record), (vec![id(2)], Some(record(4))));
    assert_eq!(scoped(&s, "0x00000000000000000000000000000000000000cc"), None);
}
