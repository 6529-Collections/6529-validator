//! Every alert code a node can raise is in the code table
//! (`node_api::alerts`): the alerts machine reports any other as an illegal
//! move. The codes come from the node's sources (each literal passed to
//! `alert(`, `alert_about(`, `alert_ok(` and `clear_alert(`), the constants
//! other parts raise them through, and the reasons a day goes unsigned.
//! Another part that adds a code adds it to the table first.

use node_api::alerts::AlertCode;
use std::path::{Path, PathBuf};

fn sources(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).expect("a source folder") {
        let p = e.expect("an entry").path();
        if p.is_dir() {
            out.extend(sources(&p));
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push((p.clone(), std::fs::read_to_string(&p).expect("a source file")));
        }
    }
    out
}

/// The first string literal after `at` that looks like a code
/// (`"ROSTER"`, `"WAITING_SOURCE:{day}"`), within the call's first 300
/// bytes.
fn code_after(text: &str, at: usize) -> Option<String> {
    let tail = &text[at..up_to(text, at + 300)];
    let mut rest = tail;
    while let Some(i) = rest.find('"') {
        let after = &rest[i + 1..];
        let end = after.find('"')?;
        let lit = &after[..end];
        let code = lit.split(':').next().unwrap_or("");
        if code.len() >= 3 && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
            return Some(code.to_string());
        }
        // A message, not a code: the call names its code first.
        if !code.is_empty() {
            return None;
        }
        rest = &after[end + 1..];
    }
    None
}

/// `end`, or the text's end, moved back to the start of a character.
fn up_to(text: &str, end: usize) -> usize {
    let mut end = end.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn every_literal_code_the_node_raises_is_in_the_table() {
    let mut seen = 0;
    for (path, text) in sources(&root().join("node").join("src")) {
        for call in ["alert(", "alert_about(", "alert_ok(", "clear_alert(", "alerts.push(("] {
            for (at, _) in text.match_indices(call) {
                if let Some(code) = code_after(&text, at + call.len()) {
                    seen += 1;
                    assert!(AlertCode::parse(&code).is_some(), "{}: {code} is not in node_api::alerts", path.display());
                }
            }
        }
        // The lists a pass raises or clears from: `for code in ["A", "B"]`.
        for (at, _) in text.match_indices("for code in [") {
            let list = &text[at..up_to(&text, at + 200)];
            let list = &list[..list.find(']').unwrap_or(list.len())];
            for lit in list.split('"').skip(1).step_by(2) {
                seen += 1;
                assert!(AlertCode::parse(lit).is_some(), "{}: {lit} is not in node_api::alerts", path.display());
            }
        }
    }
    assert!(seen > 40, "the scan found {seen} codes: it no longer reads the calls");
}

/// A raise whose level and day the call names in the source: the table has
/// a row for that code at that id shape and level. (A debug build also
/// fails at once on a raise with no row; this covers the raises no test
/// reaches.)
#[test]
fn every_literal_raise_has_a_row_at_its_level_and_shape() {
    use node_api::alerts::spec;
    use node_api::types::AlertLevel;
    let mut checked = 0;
    for (path, text) in sources(&root().join("node").join("src")) {
        for call in ["alert(", "alert_about(", "alerts.push(("] {
            for (at, _) in text.match_indices(call) {
                let tail = &text[at..up_to(&text, at + 300)];
                let Some(code) = code_after(&text, at + call.len()) else { continue };
                let Some(lit) = tail.find(&format!("\"{code}")) else { continue };
                let level = tail[..lit].rfind("AlertLevel::AL").and_then(|i| match &tail[i + 14..i + 15] {
                    "1" => Some(AlertLevel::AL1),
                    "2" => Some(AlertLevel::AL2),
                    "3" => Some(AlertLevel::AL3),
                    "4" => Some(AlertLevel::AL4),
                    _ => None,
                });
                let after =
                    tail[lit + 1..].find('"').map(|e| tail[lit + 2 + e..].trim_start_matches([',', ' ', '\n', '\r']));
                // A day pushed beside the code is raised with Some(day).
                let day = match after {
                    _ if call == "alerts.push((" => Some(true),
                    Some(a) if a.starts_with("Some(") || a.starts_with("today") => Some(true),
                    Some(a) if a.starts_with("None") => Some(false),
                    _ => None,
                };
                let (Some(level), Some(day)) = (level, day) else { continue };
                let c = AlertCode::parse(&code).expect("checked above");
                assert!(
                    spec(c, day.then_some(1), level).is_some(),
                    "{}: {code} at {level:?}{} has no row in node_api::alerts",
                    path.display(),
                    if day { " with a day" } else { "" }
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 20, "the scan checked {checked} raises: it no longer reads them");
}

/// A success (`alert_ok`) ends only a Retry: every code the node sends one
/// for is a Retry at some id shape and level, so no success call is aimed
/// at a code that can't end that way.
#[test]
fn every_success_the_node_reports_ends_a_retry() {
    use node_api::alerts::{spec, Kind};
    use node_api::types::AlertLevel::{AL1, AL2, AL3, AL4};
    let mut seen = 0;
    let mut found = std::collections::BTreeSet::new();
    for (path, text) in sources(&root().join("node").join("src")) {
        for (at, _) in text.match_indices("alert_ok(\"") {
            let Some(code) = code_after(&text, at + "alert_ok(".len()) else { continue };
            let c = AlertCode::parse(&code).unwrap_or_else(|| panic!("{}: {code}", path.display()));
            let retry = [None, Some(1)]
                .into_iter()
                .flat_map(|d| [AL1, AL2, AL3, AL4].map(move |l| (d, l)))
                .any(|(d, l)| spec(c, d, l).is_some_and(|r| r.kind == Kind::Retry));
            assert!(retry, "{}: alert_ok({code}) ends no Retry", path.display());
            found.insert(code);
            seen += 1;
        }
    }
    assert!(seen >= 8, "the scan found {seen} success calls");
    // Each code a success ends is raised somewhere (COMPUTE_STUCK was ended
    // and never raised); PANIC and SIGNER_STATE are raised with a subject.
    let mut raised = std::collections::BTreeSet::new();
    for (_, text) in sources(&root().join("node").join("src")) {
        for call in ["alert(", "alert_about(", "alerts.push(("] {
            for (at, _) in text.match_indices(call) {
                if let Some(code) = code_after(&text, at + call.len()) {
                    raised.insert(code);
                }
            }
        }
    }
    for code in &found {
        assert!(raised.contains(code), "alert_ok({code}) ends a code nothing raises");
    }
    // Each "tries again" alert has its success: removing one fails here.
    for code in ["DATA_SOURCE", "NODE", "ROSTER", "CERTIFICATE", "PANIC", "SIGNER_STATE", "LOCATION", "COMPUTE_STUCK"] {
        assert!(found.contains(code), "no alert_ok(\"{code}\") in the node");
    }
}

#[test]
fn every_code_raised_through_a_constant_is_in_the_table() {
    let consts = [node::elsewhere::ALERT, node_api::sm::ILLEGAL_TRANSITION, node_api::other_keys::OTHER_KEY_STOPPED];
    // rc.27: raised through its constant at its level, about a day.
    let row = node_api::alerts::spec(AlertCode::OtherKeyStopped, Some(1), node_api::other_keys::LEVEL);
    assert!(row.is_some(), "OTHER_KEY_STOPPED at its level with a day");
    let local = node::node::LOCAL_CODES.iter().copied();
    let updates = node_api::updates::CODES.iter().copied();
    for code in consts.into_iter().chain(local).chain(updates) {
        assert!(AlertCode::parse(code).is_some(), "{code}");
    }
    // The driver's NO_PEERS, and node-net's watchers, which send theirs
    // through NetEvent::Alert.
    let mut found = 0;
    for crate_dir in ["node", "node-net"] {
        for (path, text) in sources(&root().join(crate_dir).join("src")) {
            for pat in ["_ALERT: &str = ", "NO_PEERS: &str = "] {
                for (at, _) in text.match_indices(pat) {
                    let code = code_after(&text, at).expect("a constant's code");
                    found += 1;
                    assert!(AlertCode::parse(&code).is_some(), "{}: {code}", path.display());
                }
            }
        }
    }
    assert_eq!(found, 4, "NO_PEERS, NO_MESH, ONION_UNREACHABLE and SETTINGS");
}

/// A day that goes unsigned raises its reason's code. Two reasons have no
/// row: no data source gives them (READS_MISSING), or the key's own alert
/// says it (EXCLUDED is KEY_EXCLUDED). If one is ever raised, the alerts
/// machine keeps it and reports the move.
#[test]
fn every_reason_a_day_goes_unsigned_for_is_in_the_table() {
    let mut missing = Vec::new();
    for r in (1..=10u8).filter_map(protocol::messages::NotSignedReason::from_code) {
        let code = node_api::types::reason_code(r);
        if AlertCode::parse(code).is_none() {
            missing.push(code);
        }
    }
    assert_eq!(missing, vec!["READS_MISSING", "EXCLUDED"]);
    // The reasons a data source or the gate gives a day are raised at AL2
    // with the day (driver.rs's no-result and gate paths): each has that row.
    use protocol::messages::NotSignedReason as N;
    for r in [N::UnknownFormat, N::InputInvalid, N::DualRunMismatch, N::WaitingSource] {
        let code = AlertCode::parse(node_api::types::reason_code(r)).unwrap();
        let row = node_api::alerts::spec(code, Some(1), node_api::types::AlertLevel::AL2);
        assert!(row.is_some(), "{code} at AL2 with a day");
    }
}
