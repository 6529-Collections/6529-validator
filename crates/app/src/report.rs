//! Report a problem: one plain text report of what this computer's
//! validator service is doing, for the Ministry of Validation wave, which
//! the download page's Send feedback section links. The
//! owner: "a 1 click bug report to ministry of validation capturing and
//! cleansing all relevant information and allowing for a text message above
//! with user comment".
//!
//! The holder sees the whole report before anything leaves the computer,
//! writes a comment above it if they like, and either copies both and opens
//! Send feedback in the browser, from where they paste and post it in the
//! wave, or saves both as a file. Nothing is ever sent by the app, and it
//! needs no 6529.io sign-in.
//!
//! [`cleanse`] takes out account addresses, IP addresses, onion addresses,
//! peer IDs and the user name in a home folder (crate::logview's scrub, as
//! the Log view's copies do), this computer's name and every URL's query
//! string. The report stays under
//! [`BUDGET`] characters, so a drop holds it: the oldest events go first.

use crate::logview::{self, Line};
use crate::progress::{elapsed_words, Progress};
use crate::state::Service;
use serde_json::Value;

/// The download page's Send feedback section, which links the Ministry of
/// Validation wave (the repo keeps no wave link of its own:
/// scripts/scrub_check.py, rule link-6529).
pub const FEEDBACK_URL: &str = "https://6529.io/validator#send-feedback";

/// The wave's name.
pub const WAVE: &str = "Ministry of Validation";

/// The most characters a report holds, its comment aside.
pub const BUDGET: usize = 3_800;

/// How many of the log's important events it carries at most.
pub const EVENTS: usize = 30;

/// What names this computer and its user, to take out of a report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Who {
    /// The computer's name (`COMPUTERNAME`, the host name).
    pub computer: String,
    /// The signed-in user's name.
    pub user: String,
}

impl Who {
    /// This computer's and this user's names.
    pub fn here() -> Who {
        let var = |k: &str| std::env::var(k).unwrap_or_default();
        let computer = if cfg!(windows) { var("COMPUTERNAME") } else { var("HOSTNAME") };
        let user = if cfg!(windows) { var("USERNAME") } else { var("USER") };
        Who { computer, user }
    }
}

/// The text with nothing in it that tells who or where someone is.
pub fn cleanse(text: &str, who: &Who) -> String {
    let t = logview::scrub(text);
    let t = hide_queries(&t);
    let mut t = hide_word(&t, &who.computer, "<computer>");
    // The user name in a path the scrub didn't know (another drive's
    // Users folder, a profile folder).
    if who.user.chars().count() >= 3 {
        for sep in ['\\', '/'] {
            t = replace_ci(&t, &format!("{sep}{}{sep}", who.user), &format!("{sep}<user>{sep}"));
        }
    }
    t
}

/// Every `http(s)://…?query` loses its query (an access key may hide there).
fn hide_queries(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (before, after) = rest.split_at(at + 3);
        out.push_str(before);
        let end =
            after.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | ']')).unwrap_or(after.len());
        let url = &after[..end];
        match url.find('?') {
            Some(q) => {
                out.push_str(&url[..q]);
                out.push_str("?<hidden>");
            }
            None => out.push_str(url),
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// `word` as a whole word, any case, becomes `with`.
fn hide_word(text: &str, word: &str, with: &str) -> String {
    if word.chars().count() < 3 {
        return text.to_string();
    }
    let lower = text.to_lowercase();
    let w = word.to_lowercase();
    if lower.len() != text.len() {
        return replace_ci(text, word, with);
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut from = 0;
    while let Some(p) = lower[from..].find(&w) {
        let s = from + p;
        let e = s + w.len();
        let ok_before = s == 0 || !lower.as_bytes()[s - 1].is_ascii_alphanumeric();
        let ok_after = e == lower.len() || !lower.as_bytes()[e].is_ascii_alphanumeric();
        if ok_before && ok_after {
            out.push_str(&text[last..s]);
            out.push_str(with);
            last = e;
        }
        from = e;
    }
    out.push_str(&text[last..]);
    out
}

/// Every `needle`, any case, becomes `with`.
fn replace_ci(text: &str, needle: &str, with: &str) -> String {
    if needle.is_empty() {
        return text.to_string();
    }
    let lower = text.to_lowercase();
    let n = needle.to_lowercase();
    if lower.len() != text.len() {
        return text.replace(needle, with);
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut from = 0;
    while let Some(p) = lower[from..].find(&n) {
        let s = from + p;
        out.push_str(&text[last..s]);
        out.push_str(with);
        last = s + n.len();
        from = last;
    }
    out.push_str(&text[last..]);
    out
}

/// What the report is made of, beside the log.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// This app's release.
    pub app_release: String,
    /// "Windows 10.0 build 26100.2894 (24H2)", "macOS 15.1".
    pub os: String,
    /// The service manager's word for the service.
    pub service: Option<Service>,
    /// The tray's status line.
    pub status_line: String,
    /// The node's `GET /api/v1/status`, when it answers.
    pub status: Option<Value>,
    /// `run/progress.json`, when there is one.
    pub progress: Option<Progress>,
    /// Now (Unix ms).
    pub now_ms: u64,
    /// macOS: what the app found of its validator's agent when it opened.
    pub agent_at_open: Option<crate::control::AgentSeen>,
}

/// The report's line for what the Mac app found of its validator's
/// background item when it opened: only when macOS had it switched off, the
/// open's load of it failed, or an earlier open found it switched off with
/// no Stop on file (the cases a report needs it for). launchctl's exit code
/// only, as on the page: not what it wrote.
pub fn agent_line(s: &crate::control::AgentSeen) -> Option<String> {
    if !s.switched_off && s.load_failed.is_none() && s.first_off_unix.is_none() {
        return None;
    }
    let when = |t: u64| crate::applog::utc(t).replace('T', " ").trim_end_matches('Z').to_string();
    let mut line = format!(
        "App opened {} UTC: the validator's background item was {}, {} in macOS, and {}",
        when(s.at_unix),
        if s.loaded { "loaded" } else { "not loaded" },
        if s.switched_off { "switched off" } else { "not switched off" },
        if s.stop_on_file { "a Stop was on file" } else { "no Stop was on file" },
    );
    if let Some(e) = &s.load_failed {
        line.push_str(&format!("; loading it failed ({})", e.shown));
    }
    if let Some(t) = s.first_off_unix {
        line.push_str(&format!(". First found switched off in macOS with no Stop on file: {} UTC", when(t)));
    }
    Some(line)
}

fn service_words(s: Service) -> &'static str {
    match s {
        Service::Running => "running",
        Service::Changing => "starting",
        Service::Stopping => "stopping",
        Service::Stopped => "stopped (by Stop)",
        Service::Down => "not running (set to start by itself)",
        Service::Missing => "not installed",
        Service::Unknown => "unknown",
    }
}

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_str()
}

fn n(v: &Value, path: &[&str]) -> Option<u64> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_u64()
}

/// The report's lines before its events: the release, the computer, the
/// start, Tor, peers, Ethereum servers and today's line.
pub fn head(f: &Facts) -> Vec<String> {
    let mut out = vec![format!(
        "6529 Validator report, {} UTC",
        crate::applog::utc(f.now_ms / 1000).replace('T', " ").trim_end_matches('Z')
    )];
    let st = f.status.as_ref();
    let pr = f.progress.as_ref();
    let release = st
        .and_then(|v| s(v, &["release"]))
        .map(str::to_string)
        .or_else(|| pr.map(|p| p.release.clone()).filter(|r| !r.is_empty()));
    let mut line = format!("Release: {}", release.unwrap_or_else(|| "unknown".into()));
    if release_differs(&f.app_release, st, pr) {
        line.push_str(&format!(" (the app is {})", f.app_release));
    }
    if let Some(id) = pr.and_then(|p| p.software_id.as_deref()) {
        line.push_str(&format!(", software ID {id}"));
    }
    match pr.and_then(|p| p.development.as_deref()) {
        Some(why) if why.contains("another binary") => line.push_str(&format!(", a mixed install: {why}")),
        Some(why) => line.push_str(&format!(", a development build: {why}")),
        None if pr.is_some_and(|p| p.software_id.is_some()) => line.push_str(", a release build"),
        None => {}
    }
    out.push(line);
    let mode = st.and_then(|v| s(v, &["mode"])).map(|m| if m == "rack" { "data center" } else { m });
    let role = st.and_then(|v| s(v, &["role"]));
    out.push(format!(
        "Computer: {}; mode {}{}; from the app; the validator service is {}",
        f.os,
        mode.unwrap_or("unknown"),
        role.map(|r| format!(", role {}", r.to_lowercase())).unwrap_or_default(),
        f.service.map(service_words).unwrap_or("unknown"),
    ));
    if let Some(line) = f.agent_at_open.as_ref().and_then(agent_line) {
        out.push(line);
    }
    if !f.status_line.is_empty() {
        out.push(format!("Today: {}", today_line(f)));
    }
    if let Some(p) = pr {
        if let Some(now) = p.now_step() {
            let since = now.since_unix_ms.unwrap_or(f.now_ms);
            let detail = now.detail.as_deref().map(|d| format!("{d}, ")).unwrap_or_default();
            out.push(format!("Now: {}: {detail}{}", now.doing, elapsed_words(f.now_ms.saturating_sub(since))));
        }
        let steps: Vec<String> = p
            .steps
            .iter()
            .map(|st| {
                let time = match st.state.as_str() {
                    "done" => st.took_ms.map(elapsed_words),
                    "running" => st.since_unix_ms.map(|t| elapsed_words(f.now_ms.saturating_sub(t))),
                    _ => None,
                };
                let detail = st.detail.as_deref().map(|d| format!(", {d}")).unwrap_or_default();
                match time {
                    Some(t) => format!("{} {} {t}{detail}", st.step, st.state),
                    None => format!("{} {}{detail}", st.step, st.state),
                }
            })
            .collect();
        if !steps.is_empty() {
            out.push(format!("Start: {}", steps.join("; ")));
        }
        if let Some(prev) = &p.previous {
            out.push(format!("Restarts: {} in a row; {}.", p.restarts, ending(prev, "the last run")));
        }
        if let Some(failed) = &p.failed {
            out.push(format!("{}.", ending(failed, "This run")));
        }
    }
    if let Some(v) = st {
        let tor = &v["tor"];
        if tor.is_object() {
            let mut t = format!("Tor: {}", s(tor, &["state"]).unwrap_or("unknown"));
            if let Some(p) = s(tor, &["progress"]) {
                t.push_str(&format!(", {p}"));
            }
            if let Some(via) = s(tor, &["via"]) {
                t.push_str(&format!(", connected through {via}"));
            }
            if let Some(trying) = s(tor, &["trying"]) {
                t.push_str(&format!(", trying {trying}"));
            }
            if let Some(tried) = tor["tried"].as_array().filter(|a| !a.is_empty()) {
                let each: Vec<String> = tried
                    .iter()
                    .map(|x| match x {
                        Value::String(w) => w.clone(),
                        o => {
                            let way = s(o, &["way"]).or_else(|| s(o, &["name"])).unwrap_or("?");
                            match s(o, &["result"]).or_else(|| s(o, &["outcome"])) {
                                Some(r) => format!("{way} {r}"),
                                None => way.to_string(),
                            }
                        }
                    })
                    .collect();
                t.push_str(&format!("; tried: {}", each.join(", ")));
            }
            if let Some(r) = s(tor, &["reason"]) {
                t.push_str(&format!("; {r}"));
            }
            out.push(t);
        }
        if let Some(peers) = n(v, &["net", "peers"]) {
            let mut t = format!("Peers: {peers} connected, {} in the mesh", n(v, &["net", "mesh_peers"]).unwrap_or(0));
            // A home's onion host (the peer-to-peer release): its count
            // only. Its peer ID is the stable identity other validators
            // know the home's onion address by; a posted report would tie
            // the holder to it, so it is never read here.
            if let Some(o) = n(v, &["net", "onion_host_peers"]).filter(|o| *o > 0) {
                t.push_str(&format!("; {o} on the onion host"));
            }
            out.push(t);
        }
        if let Some(servers) = v["data"]["servers"].as_array().filter(|a| !a.is_empty()) {
            let each: Vec<String> = servers
                .iter()
                .map(|x| {
                    let name = s(x, &["name"]).unwrap_or("?");
                    let role = s(x, &["role"]).unwrap_or("");
                    let state = s(x, &["state"]).filter(|w| !w.is_empty()).unwrap_or(if x["healthy"] == true {
                        "OK"
                    } else {
                        "failing"
                    });
                    let tor = if x["via_tor"] == true { ", through Tor" } else { "" };
                    let err = s(x, &["last_error"]).map(|e| format!(": {e}")).unwrap_or_default();
                    format!("{name} ({role}{tor}) {state}{err}")
                })
                .collect();
            out.push(format!("Ethereum servers: {}", each.join("; ")));
        }
    }
    if let Some(r) = tor_report(f) {
        out.push(String::new());
        out.push(r.trim_end().to_string());
    }
    out
}

/// The Tor report (node-api's `diagnose`) the validator made by itself
/// once Tor had not connected for ten minutes (`tor.report`), cleaned
/// there of every address and bridge line.
fn tor_report(f: &Facts) -> Option<String> {
    s(f.status.as_ref()?, &["tor", "report", "text"]).map(str::to_string)
}

/// The tray's line for Today, with the codes of the alerts that need the
/// holder where the line only counts them ("Needs you: one alert",
/// "Needs you: 2 alerts", state.rs): "Needs you: ONION_UNREACHABLE", so
/// whoever reads the report knows which. The codes come from the status
/// the report already holds, each alert's code and nothing else of it.
fn today_line(f: &Facts) -> String {
    let line = f.status_line.as_str();
    let counted = line.strip_prefix("Needs you: ").is_some_and(|rest| {
        rest == "one alert" || rest.strip_suffix(" alerts").is_some_and(|n| n.parse::<u32>().is_ok())
    });
    if !counted {
        return line.to_string();
    }
    // each code once, in the status's order (two alerts of one code, for
    // two days, are one code to look up)
    let mut codes: Vec<&str> = Vec::new();
    for x in f.status.as_ref().and_then(|v| v["alerts"].as_array()).into_iter().flatten() {
        if let Some(c) = s(x, &["code"]).filter(|c| x["needs_you"] == true && !codes.contains(c)) {
            codes.push(c);
        }
    }
    if codes.is_empty() {
        return line.to_string();
    }
    format!("Needs you: {}", codes.join(", "))
}

/// How a run ended, as one clause about `run`: "the last run stopped
/// because no Ethereum server answered through Tor", "the last run ended
/// without logging a reason", "the last run was stopped by Windows" (a
/// stop on purpose, ended `stopped`, whose text names who stopped it: "by
/// Windows", or nothing).
fn ending(e: &crate::progress::Ending, run: &str) -> String {
    let text = e.text.trim().trim_end_matches('.');
    if e.ended == "unclean" {
        return format!("{run} ended without logging a reason");
    }
    if let Some(rest) = text.strip_prefix("It stopped ") {
        return format!("{run} stopped {rest}");
    }
    let mut c = text.chars();
    let lower: String = c.next().map(|f| f.to_lowercase().chain(c).collect()).unwrap_or_default();
    if e.ended == "stopped" {
        if let Some(who) = lower.strip_prefix("by ") {
            return format!("{run} was stopped by {who}");
        }
        if lower.is_empty() {
            return format!("{run} was stopped");
        }
    }
    format!("{run} stopped because {lower}")
}

fn release_differs(app: &str, st: Option<&Value>, pr: Option<&Progress>) -> bool {
    let service = st.and_then(|v| s(v, &["release"])).or_else(|| pr.map(|p| p.release.as_str()));
    service.is_some_and(|r| !r.is_empty() && r != app)
}

/// The log's lines as the report writes them.
fn event_line(l: &Line) -> String {
    let time = l.unix_ms.map(|ms| crate::applog::utc(ms / 1000)).unwrap_or_else(|| "-".into());
    format!("{time} {} {}: {}", l.level.tag(), l.part.label().to_lowercase(), l.text)
}

/// The whole report: [`head`] and the last `events` (oldest first), cut
/// to [`BUDGET`] from the oldest event, cleansed. `title` names what the
/// events are.
pub fn build(f: &Facts, events: &[&Line], title: &str, who: &Who) -> String {
    let head = head(f).join("\n");
    let mut lines: Vec<String> = events.iter().map(|l| event_line(l)).collect();
    let mut text = assemble(&head, title, &lines);
    let mut cleaned = cleanse(&text, who);
    while cleaned.chars().count() > BUDGET && !lines.is_empty() {
        lines.remove(0);
        text = assemble(&head, title, &lines);
        cleaned = cleanse(&text, who);
    }
    if cleaned.chars().count() > BUDGET {
        cleaned = cleaned.chars().take(BUDGET - 1).collect::<String>() + "…";
    }
    cleaned
}

fn assemble(head: &str, title: &str, lines: &[String]) -> String {
    if lines.is_empty() {
        return format!("{head}\n");
    }
    format!("{head}\n\n{title}:\n{}\n", lines.join("\n"))
}

/// The report of Report a problem: the last [`EVENTS`] important events of
/// the log, or the service's own events from `run/progress.json` when the
/// log can't be read.
pub fn problem(f: &Facts, log: &[Line], who: &Who) -> String {
    let important: Vec<&Line> = log.iter().filter(|l| l.important).collect();
    if !important.is_empty() {
        let skip = important.len().saturating_sub(EVENTS);
        return build(
            f,
            &important[skip..],
            &format!("The log's last {} important lines", important.len() - skip),
            who,
        );
    }
    let from_progress: Vec<Line> = f
        .progress
        .iter()
        .flat_map(|p| p.events.iter())
        .map(|e| Line {
            unix_ms: Some(e.unix_ms),
            level: match e.level.as_str() {
                "error" => logview::Level::Error,
                "warn" => logview::Level::Warn,
                _ => logview::Level::Info,
            },
            part: logview::Part::from_word(&e.part).unwrap_or(logview::Part::Validator),
            important: true,
            target: String::new(),
            text: e.text.clone(),
        })
        .collect();
    let skip = from_progress.len().saturating_sub(EVENTS);
    let refs: Vec<&Line> = from_progress[skip..].iter().collect();
    build(f, &refs, "The validator service's last events", who)
}

/// What is copied or saved: the comment, then the report.
pub fn with_comment(comment: &str, report: &str) -> String {
    let c = comment.trim();
    if c.is_empty() {
        report.to_string()
    } else {
        format!("{c}\n\n{report}")
    }
}

/// The name a saved report gets: `6529-validator-report-20261104-193001.txt`.
pub fn file_name(now_ms: u64) -> String {
    let t = crate::applog::utc(now_ms / 1000);
    let digits: String = t.chars().filter(|c| c.is_ascii_digit()).collect();
    format!("6529-validator-report-{}-{}.txt", &digits[..8], &digits[8..14])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who() -> Who {
        Who { computer: "DESKTOP-K7Q2".into(), user: "alice".into() }
    }

    /// The cleanser takes out everything the owner named, and leaves the
    /// rest.
    #[test]
    fn the_cleanser() {
        let w = who();
        for (raw, want) in [
            ("grant 0x7a3f00000000000000000000000000000000c91e ok", "grant 0x<account> ok"),
            ("dial 192.0.2.7:4001 failed", "dial <ip>:4001 failed"),
            ("peer [2001:db8::1]:9000", "peer [<ip>]:9000"),
            ("peer 12D3KooWCS128ZBGy2QdSfT8F7AucJ4ZJUjV1EzbTUyP9DUtRWZU connected", "peer <peer> connected"),
            ("old QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N id", "old <peer> id"),
            ("https://beacon.example/eth/v1/x?key=abc123 failed", "https://beacon.example/eth/v1/x?<hidden> failed"),
            ("on DESKTOP-K7Q2 and desktop-k7q2.", "on <computer> and <computer>."),
            (r"C:\Users\alice\AppData\Local", r"C:\Users\<user>\AppData\Local"),
            (r"D:\Profiles\alice\x", r"D:\Profiles\<user>\x"),
            (
                "root 0x12a99f8f29210c2993e1d66a4c6c9183e5c7d0f2617432d3f75ff12bf59434b3",
                "root 0x12a99f8f29210c2993e1d66a4c6c9183e5c7d0f2617432d3f75ff12bf59434b3",
            ),
            ("0.1.0-rc.7 at 19:30:01, 76.4%, cycle 20761", "0.1.0-rc.7 at 19:30:01, 76.4%, cycle 20761"),
        ] {
            let got = cleanse(raw, &w);
            assert!(got.contains(want), "{raw}\n -> {got}");
        }
        // A v3 onion address, made here so the repo holds none.
        let onion = format!("{}.onion", "abcdefgh234567".repeat(4));
        assert!(!cleanse(&format!("xyz.onion is {onion}"), &w).contains("abcdefgh2345"));
        // A short computer name is left alone, not cut out of words.
        assert_eq!(cleanse("the pc", &Who { computer: "pc".into(), user: String::new() }), "the pc");
    }

    fn line(ms: u64, level: logview::Level, text: &str) -> Line {
        Line {
            unix_ms: Some(ms),
            level,
            part: logview::Part::Tor,
            important: true,
            target: "p2p::tor".into(),
            text: text.into(),
        }
    }

    /// rc.10: once Tor hasn't connected for ten minutes, the report
    /// carries the Tor report the validator made.
    #[test]
    fn a_report_carries_the_tor_report_while_tor_is_not_connected() {
        let facts = |status: serde_json::Value| Facts {
            app_release: "0.1.0-rc.10".into(),
            os: "macOS 15.1".into(),
            service: Some(Service::Running),
            status_line: "Connecting to Tor".into(),
            status: Some(status),
            progress: None,
            now_ms: 1_793_996_400_000,
            agent_at_open: None,
        };
        let own = serde_json::json!({
            "release": "0.1.0-rc.10", "mode": "home",
            "tor": { "state": "BLOCKED", "report": { "made_unix": 1_793_996_400u64, "automatic": true,
                "text": "Tor report, 6529 Validator 0.1.0-rc.10, 2026-11-06 20:20 UTC\nWays this round:\n  Snowflake: failed" } }
        });
        let r = problem(&facts(own), &[], &who());
        assert!(
            r.contains(
                "\nTor report, 6529 Validator 0.1.0-rc.10, 2026-11-06 20:20 UTC\nWays this round:\n  Snowflake: failed"
            ),
            "{r}"
        );
        // None made yet (under ten minutes, or connected): no section.
        let none = serde_json::json!({ "release": "0.1.0-rc.10", "mode": "home", "tor": { "state": "BLOCKED" } });
        assert!(!problem(&facts(none), &[], &who()).contains("Tor report"));
    }

    /// The onion host's peer ID never reaches a report, whatever the
    /// status holds; its peer count does.
    #[test]
    fn a_report_never_carries_the_onion_hosts_peer_id() {
        // Shaped like a peer ID, and a made-up word that no scrub would
        // take out, so the test shows the report never reads the field.
        for id in ["12D3KooWFakeOnionHostPeerIdThatIsLongEnoughToLookReal1234", "onion-host-identity-marker"] {
            let status = serde_json::json!({
                "release": "0.1.0-rc.15", "mode": "home", "role": "SIGNER",
                "net": { "peers": 3, "mesh_peers": 2, "onion_host_peers": 7, "onion_host_peer_id": id }
            });
            let f = Facts {
                app_release: "0.1.0-rc.15".into(),
                os: "Linux".into(),
                service: Some(Service::Running),
                status_line: "Running".into(),
                status: Some(status),
                progress: None,
                now_ms: 0,
                agent_at_open: None,
            };
            let r = problem(&f, &[], &who());
            assert!(!r.contains(id), "the onion host's peer ID in\n{r}");
            assert!(r.contains("Peers: 3 connected, 2 in the mesh; 7 on the onion host"), "{r}");
        }
    }

    #[test]
    fn a_report_is_compact_and_whole() {
        let progress: Progress = serde_json::from_str(
            r#"{"pid":1,"release":"0.1.0-rc.7","software_id":"0x12ab","development":"release.json lists another binary",
               "started_unix_ms":1000,"written_unix_ms":2000,"under_service":true,
               "steps":[{"step":"data","label":"Read","doing":"Reading","state":"done","since_unix_ms":1000,"took_ms":1800},
                        {"step":"tor","label":"Connect to Tor","doing":"Connecting to Tor","state":"running","since_unix_ms":2000,"detail":"40%"}],
               "restarts":2,"previous":{"ended":"failed","unix_ms":500,"step":"ethereum","text":"No Ethereum server answered through Tor."}}"#,
        )
        .unwrap();
        let status = serde_json::json!({
            "release": "0.1.0-rc.7", "mode": "home", "role": "SIGNER",
            "tor": { "state": "BLOCKED", "progress": "Stuck at 40%", "tried": ["relays", "webtunnel"], "reason": "TIMEOUT" },
            "net": { "peers": 0, "mesh_peers": 0 },
            "data": { "servers": [ { "name": "publicnode-beacon", "role": "beacon", "healthy": false, "via_tor": true,
                                      "last_error": "over Tor to 192.0.2.9: no stream within 60 s", "state": "FAILING" } ] }
        });
        let f = Facts {
            app_release: "0.1.0-rc.7".into(),
            os: "Windows 10.0 build 26100.2894 (24H2)".into(),
            service: Some(Service::Running),
            status_line: "Getting ready".into(),
            status: Some(status),
            progress: Some(progress),
            now_ms: 182_000,
            agent_at_open: None,
        };
        let log: Vec<Line> = (0..200)
            .map(|i| {
                line(
                    i * 1000,
                    logview::Level::Warn,
                    &format!("Tor could not connect via 198.51.100.{} (try {i})", i % 250),
                )
            })
            .collect();
        let r = problem(&f, &log, &who());
        assert!(r.chars().count() <= BUDGET, "{}", r.len());
        for want in [
            "Release: 0.1.0-rc.7, software ID 0x12ab, a mixed install: release.json lists another binary",
            "Computer: Windows 10.0 build 26100.2894 (24H2); mode home, role signer; from the app; the validator service is running",
            "Today: Getting ready",
            "Now: Connecting to Tor: 40%, 3 min",
            "Start: data done 1 s; tor running 3 min, 40%",
            "Restarts: 2 in a row; the last run stopped because no Ethereum server answered through Tor.",
            "Tor: BLOCKED, Stuck at 40%; tried: relays, webtunnel; TIMEOUT",
            "Peers: 0 connected, 0 in the mesh",
            "Ethereum servers: publicnode-beacon (beacon, through Tor) FAILING: over Tor to <ip>: no stream within 60 s",
            "The log's last 30 important lines:",
            "(try 199)",
        ] {
            assert!(r.contains(want), "missing {want:?} in\n{r}");
        }
        assert!(!r.contains("(try 169)"), "30 at most");
        assert!(!r.contains("Tor report"), "no report of the node's yet: no section");
        assert!(!r.contains("198.51.100."));
        // The comment goes above, as typed.
        assert!(with_comment("  It loops.  ", &r).starts_with("It loops.\n\n6529 Validator report"));
        assert_eq!(with_comment(" ", "x"), "x");
        assert_eq!(file_name(1_793_820_601_000), "6529-validator-report-20261104-193001.txt");
    }

    /// One clause each, never a reason sentence pasted after a colon.
    #[test]
    fn how_a_run_ended() {
        let e = |ended: &str, text: &str| crate::progress::Ending {
            ended: ended.into(),
            text: text.into(),
            ..Default::default()
        };
        assert_eq!(
            ending(&e("unclean", "It ended without saying why."), "the last run"),
            "the last run ended without logging a reason"
        );
        assert_eq!(
            ending(&e("failed", "No Ethereum server answered through Tor."), "This run"),
            "This run stopped because no Ethereum server answered through Tor"
        );
        assert_eq!(
            ending(
                &e("failed", "It stopped while reading its key and history: the node store: denied"),
                "the last run"
            ),
            "the last run stopped while reading its key and history: the node store: denied"
        );
        // a stop on purpose names who stopped it (validator service.rs
        // write_stopped "by Windows"), in either case, or no one
        assert_eq!(ending(&e("stopped", "by Windows"), "the last run"), "the last run was stopped by Windows");
        assert_eq!(ending(&e("stopped", "By Windows."), "the last run"), "the last run was stopped by Windows");
        assert_eq!(
            ending(&e("stopped", "By the service manager"), "This run"),
            "This run was stopped by the service manager"
        );
        assert_eq!(ending(&e("stopped", ""), "the last run"), "the last run was stopped");
        for t in ["by Windows", "By Windows.", "By the service manager", ""] {
            assert!(!ending(&e("stopped", t), "the last run").contains("because"), "{t:?}");
        }
        // only a stop on purpose: a failure whose reason starts "By" stays one
        assert_eq!(
            ending(&e("failed", "By the time Tor connected, the key file was gone"), "This run"),
            "This run stopped because by the time Tor connected, the key file was gone"
        );
    }

    /// Today's line names the codes of the alerts that need the holder
    /// where the tray's line only counts them, from the status the report
    /// holds; any other line stays as the tray has it.
    #[test]
    fn todays_line_names_the_alerts_that_need_the_holder() {
        let status = |alerts: Value| Some(serde_json::json!({ "alerts": alerts }));
        let f = |line: &str, status: Option<Value>| Facts { status_line: line.into(), status, ..Facts::default() };
        let onion = serde_json::json!([
            { "code": "ONION_UNREACHABLE", "needs_you": true, "message": "x" },
            { "code": "NO_PEERS", "needs_you": false, "message": "y" },
        ]);
        assert_eq!(today_line(&f("Needs you: one alert", status(onion.clone()))), "Needs you: ONION_UNREACHABLE");
        let two = serde_json::json!([
            { "code": "ONION_UNREACHABLE", "needs_you": true },
            { "code": "NO_MESH", "needs_you": true },
        ]);
        assert_eq!(today_line(&f("Needs you: 2 alerts", status(two))), "Needs you: ONION_UNREACHABLE, NO_MESH");
        // one code for two alerts of it (two days' NO_MESH): named once
        let twice = serde_json::json!([
            { "code": "NO_MESH", "needs_you": true, "cycle_day": 20790 },
            { "code": "ONION_UNREACHABLE", "needs_you": true },
            { "code": "NO_MESH", "needs_you": true, "cycle_day": 20791 },
        ]);
        assert_eq!(today_line(&f("Needs you: 3 alerts", status(twice))), "Needs you: NO_MESH, ONION_UNREACHABLE");
        // in the report's head
        let r = head(&f("Needs you: one alert", status(onion.clone())));
        assert!(r.contains(&"Today: Needs you: ONION_UNREACHABLE".to_string()), "{r:?}");
        // a line that isn't a count, no status, or none that needs the holder: as the tray has it
        assert_eq!(
            today_line(&f("Needs you: Tor is blocked here", status(onion.clone()))),
            "Needs you: Tor is blocked here"
        );
        assert_eq!(today_line(&f("Running", status(onion))), "Running");
        assert_eq!(today_line(&f("Needs you: one alert", None)), "Needs you: one alert");
        assert_eq!(
            today_line(&f(
                "Needs you: one alert",
                status(serde_json::json!([{ "code": "NO_PEERS", "needs_you": false }]))
            )),
            "Needs you: one alert"
        );
    }

    #[test]
    fn without_the_log_the_services_own_events() {
        let progress: Progress = serde_json::from_str(
            r#"{"pid":1,"steps":[],"events":[{"unix_ms":5000,"part":"ethereum","level":"warn","text":"Server 1 of 4 did not answer through Tor within 60 s."}]}"#,
        )
        .unwrap();
        let f = Facts {
            app_release: "0.1.0-rc.7".into(),
            os: "macOS 15.1".into(),
            progress: Some(progress),
            now_ms: 9_000,
            ..Facts::default()
        };
        let r = problem(&f, &[], &who());
        assert!(r.contains("The validator service's last events:"), "{r}");
        assert!(r.contains("WARN ethereum: Server 1 of 4 did not answer through Tor within 60 s."), "{r}");
        assert!(r.contains("Release: unknown (the app is 0.1.0-rc.7)") || r.contains("Release: unknown"), "{r}");
    }

    /// macOS: what the app found of its validator's background item at
    /// open goes in the report, in plain words with the time, only when
    /// macOS had it switched off, loading it failed, or an earlier open
    /// found it switched off with no Stop on file; one found as it should
    /// be adds nothing.
    #[test]
    fn the_mac_agent_at_open_goes_in_the_report_only_when_it_matters() {
        use crate::control::{AgentSeen, LaunchctlFailed};
        let (at, first) = (1_796_369_527, 1_796_336_411);
        let off = AgentSeen { at_unix: at, switched_off: true, ..AgentSeen::default() };
        assert_eq!(
            agent_line(&off).as_deref(),
            Some(
                "App opened 2026-12-04 07:32:07 UTC: the validator's background item was not loaded, switched off \
                 in macOS, and no Stop was on file"
            )
        );
        let failed = AgentSeen {
            at_unix: at,
            load_failed: Some(LaunchctlFailed::exited(
                Some(5),
                b"Bootstrap failed: 5: Input/output error\nTry re-running the command as root for richer errors.\n",
            )),
            ..AgentSeen::default()
        };
        let line = agent_line(&failed).unwrap();
        assert_eq!(
            line,
            "App opened 2026-12-04 07:32:07 UTC: the validator's background item was not loaded, not switched off in \
             macOS, and no Stop was on file; loading it failed (exit code 5)"
        );
        assert!(!line.contains("root"), "launchctl's exit code only, as on the page");
        // A Stop the open after the first sighting put on file, told from
        // the holder's by that sighting.
        let flagged = AgentSeen {
            at_unix: at,
            loaded: true,
            switched_off: true,
            stop_on_file: true,
            first_off_unix: Some(first),
            ..AgentSeen::default()
        };
        assert_eq!(
            agent_line(&flagged).as_deref(),
            Some(
                "App opened 2026-12-04 07:32:07 UTC: the validator's background item was loaded, switched off in \
                 macOS, and a Stop was on file. First found switched off in macOS with no Stop on file: 2026-12-03 \
                 22:20:11 UTC"
            )
        );
        // Running again (macOS let it): the first sighting still says what
        // happened, until the holder's own Start, Stop or Restart.
        let back = AgentSeen { at_unix: at, loaded: true, first_off_unix: Some(first), ..AgentSeen::default() };
        let line = agent_line(&back).unwrap();
        assert!(line.ends_with("with no Stop on file: 2026-12-03 22:20:11 UTC"), "{line}");
        for fine in [
            AgentSeen::default(),
            AgentSeen { loaded: true, ..AgentSeen::default() },
            AgentSeen { stop_on_file: true, ..AgentSeen::default() },
        ] {
            assert_eq!(agent_line(&fine), None, "{fine:?}");
        }
        // In the head, after the computer's line; nothing when it doesn't
        // matter, nor when the app found no agent (Windows, the daemon).
        let mac = Facts { os: "macOS 27.2.1".into(), ..Facts::default() };
        let h = head(&Facts { agent_at_open: Some(off), ..mac.clone() });
        let i = h.iter().position(|l| l.starts_with("App opened ")).expect("the line");
        assert!(h[i - 1].starts_with("Computer: macOS 27.2.1;"), "{h:?}");
        let found = Facts { agent_at_open: Some(AgentSeen { loaded: true, ..AgentSeen::default() }), ..mac.clone() };
        for f in [found, mac] {
            assert!(!head(&f).iter().any(|l| l.starts_with("App opened")), "{:?}", f.agent_at_open);
        }
    }
}
