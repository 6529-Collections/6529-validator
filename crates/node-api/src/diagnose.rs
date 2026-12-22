//! The Tor report: what this computer tried to reach Tor and how far each
//! way got, the Ethereum servers asked through it, the clock, the system
//! and the release, as plain text a holder can copy and paste for help.
//! The owner: "automatic diagnostics ... so that [testers] and others with
//! Tor issues can copy / paste for us what is actually happening".
//!
//! [`tor_text`] reads a [`StatusSnapshot`] alone, so the node's API (`GET
//! /api/v1/diagnose/tor`, and the status's own report once Tor has not
//! connected for [`TOR_REPORT_AFTER_SECS`]), `validator diagnose tor` and
//! the app's Report a problem say the same. It is made of the status's
//! fields; the few words that come from Tor, the bridge program or a
//! server pass [`clean`] first. No IP address, bridge line, fingerprint,
//! onion or account address, URL or host name goes in, and no server is
//! named unless it is one this release ships.

use crate::config::{ServerRole, ServerSpec};
use crate::status::{StatusSnapshot, TorAttempt, TorState, TorView};
use std::fmt::Write as _;

/// Seconds without a Tor connection after which the status carries a
/// report by itself ([`crate::status::TorView::report`]).
pub const TOR_REPORT_AFTER_SECS: u64 = 600;

/// The most characters of one piece of Tor's, the bridge program's or a
/// server's own words.
const WORDS_MAX: usize = 120;

/// Whether the status should carry a report by itself: Tor on, used on
/// this network, and not connected for [`TOR_REPORT_AFTER_SECS`].
pub fn automatic_due(t: &TorView, now_unix: u64) -> bool {
    t.enabled
        && !matches!(t.tor_state(), Some(TorState::Ready | TorState::Off))
        && t.without_tor_here != Some(true)
        && t.since_unix.is_some_and(|s| now_unix >= s.saturating_add(TOR_REPORT_AFTER_SECS))
}

/// The report of `s`, made at `now_unix` on a computer `os` describes
/// ([`os_words`]).
pub fn tor_text(s: &StatusSnapshot, os: &str, now_unix: u64) -> String {
    let t = &s.tor;
    let mut o = String::new();
    let _ = writeln!(o, "Tor report, 6529 Validator {}, {} UTC", s.release, date_time(now_unix));
    let mode = if s.mode == "rack" { "in a data center" } else { "at home" };
    let _ = writeln!(o, "Computer: {os}; {mode}");
    let _ = writeln!(o, "Clock: {}", clock_words(s));
    let _ = writeln!(o, "Tor: {}", state_words(t, now_unix));
    if let Some(lost) = t.lost_since_unix {
        let _ = writeln!(
            o,
            "Tor was connected here until {} UTC, {} ago",
            time_of_day(lost),
            duration(now_unix.saturating_sub(lost))
        );
    }
    if t.relays_fallback == Some(true) {
        let _ = writeln!(o, "Peers: through the configured relays (p2p.relays), which see this computer's address");
    }
    if t.tor_state() != Some(TorState::Ready) {
        if let Some(p) = t.progress.as_deref().map(clean).filter(|p| !p.is_empty()) {
            let _ = writeln!(o, "Tor says: {p}");
        }
        if let Some(d) = t.detail.as_deref().map(clean).filter(|d| !d.is_empty()) {
            let _ = writeln!(o, "Held up by: {d}");
        }
    }
    if t.enabled {
        // W10: Hide which blocks are mine applies only at home.
        let hide = (s.mode != "rack").then_some((s.net.hide_block_turns, s.net.turns_shown));
        let _ = writeln!(o, "Settings: {}", settings_words(t, hide));
    }
    match t.network_state.as_deref() {
        Some("OFFLINE") => {
            let _ = writeln!(o, "Network: no internet connection");
        }
        Some("PORTAL") => {
            let _ = writeln!(o, "Network: it shows its own sign-in page first");
        }
        _ => {}
    }
    if !t.attempts.is_empty() {
        let _ = writeln!(o, "Ways this round:");
        for a in &t.attempts {
            let _ = writeln!(o, "  {}", attempt_words(a, now_unix));
        }
    }
    if let Some(next) = t.next_try_unix.filter(|n| *n > now_unix) {
        let _ = writeln!(o, "Next try: {} UTC", time_of_day(next));
    }
    let (mut servers, not_asked) = servers_words(s);
    if not_asked > 0 {
        servers.push(format!("{not_asked} more not asked yet"));
    }
    if !servers.is_empty() {
        let _ = writeln!(o, "Ethereum servers through Tor: {}", servers.join("; "));
    }
    o
}

fn clock_words(s: &StatusSnapshot) -> String {
    match (s.clock.health.as_str(), s.clock.offset_secs) {
        ("SYNCHRONIZED", Some(off)) => format!("right ({} s off)", off.abs()),
        ("SYNCHRONIZED", None) => "right".into(),
        ("OFF", Some(off)) => {
            let way = if off > 0 { "behind" } else { "ahead" };
            format!("{} s {way}, too far off to sign", off.abs())
        }
        ("OFF", None) => "too far off to sign".into(),
        _ => "not checked yet".into(),
    }
}

fn state_words(t: &TorView, now_unix: u64) -> String {
    if !t.enabled {
        return "off in the settings".into();
    }
    if t.without_tor_here == Some(true) {
        return "off on this network, as the holder chose".into();
    }
    let reason = t.reason.as_deref().map(|r| format!(", {r}")).unwrap_or_default();
    match t.tor_state() {
        Some(TorState::Ready) => match t.via.as_deref() {
            Some(v) => format!("connected, by {}", way_label(v)),
            None => "connected".into(),
        },
        _ => {
            let state = t.state.as_str();
            let since = t
                .since_unix
                .map(|s| format!(" for {} (since {} UTC)", duration(now_unix.saturating_sub(s)), time_of_day(s)))
                .unwrap_or_default();
            let percent = t.percent.map(|p| format!(" at {p}%")).unwrap_or_default();
            format!("not connected{since}; {state}{percent}{reason}")
        }
    }
}

/// The Tor settings in force; `hide_block_turns` is `[tor]
/// hide_block_turns` as the running hosts read it, `None` in a data center,
/// where it does nothing.
fn settings_words(t: &TorView, hide_block_turns: Option<(bool, u64)>) -> String {
    let on = |b: Option<bool>| match b {
        Some(true) => "on",
        Some(false) => "off",
        None => "unknown",
    };
    let proxy = match t.proxy {
        Some(true) => "set",
        Some(false) => "none",
        None => "unknown",
    };
    let hide = hide_block_turns
        .map(|(h, shown)| {
            let shown = match shown {
                0 => String::new(),
                1 => " (1 turn went out unpadded)".into(),
                n => format!(" ({n} turns went out unpadded)"),
            };
            format!("; Hide which blocks are mine {}{shown}", on(Some(h)))
        })
        .unwrap_or_default();
    format!(
        "own bridges {}; Always use a bridge {}; the bridge service {}; proxy {proxy}{hide}",
        t.bridges,
        on(t.always_bridge),
        on(t.bridge_service)
    )
}

/// A way's name for people.
pub fn way_label(way: &str) -> &str {
    match way {
        "relays" => "Tor's relays",
        "snowflake" => "Snowflake",
        "obfs4" => "obfs4",
        "webtunnel" => "WebTunnel",
        "meek_lite" => "meek",
        "moat" => "Tor's bridge service",
        "configured" => "own bridges",
        other => other,
    }
}

fn attempt_words(a: &TorAttempt, now_unix: u64) -> String {
    let label = way_label(&a.way);
    let remembered = if a.remembered { " (worked here before)" } else { "" };
    let when = match (a.since_unix, a.ended_unix) {
        (Some(s), Some(e)) => format!(" {}-{} UTC ({})", time_of_day(s), time_of_day(e), duration(e.saturating_sub(s))),
        (Some(s), None) => format!(" since {} UTC ({})", time_of_day(s), duration(now_unix.saturating_sub(s))),
        _ => String::new(),
    };
    let mut parts: Vec<String> = Vec::new();
    if a.tried > 0 {
        parts.push(format!("{} of {} bridges answered", a.answered, a.tried));
    }
    match a.stuck.as_deref() {
        Some("OFFLINE") if a.way == "relays" => parts.push("no relay reached".into()),
        Some("OFFLINE") => parts.push("nothing reached".into()),
        Some("FILTERING") => parts.push("connections opened, then their handshakes failed".into()),
        Some("CLOCK") => parts.push("the relays say the clock is off".into()),
        _ => {}
    }
    // The percentage where Tor was given the way: the relays, or a bridge
    // that answered (a bridge way none of whose lines answered never
    // reached Tor).
    let given = a.way == "relays" || a.way == "configured" || a.answered > 0;
    if let Some(p) = a.percent.filter(|p| *p > 0 || (given && a.state != "waiting")) {
        parts.push(format!("Tor reached {p}%"));
    }
    if let Some(r) = a.reason.as_deref() {
        let detail = a.detail.as_deref().map(clean).filter(|d| !d.is_empty());
        parts.push(match detail {
            Some(d) => format!("{r}: {d}"),
            None => r.to_string(),
        });
    }
    let tail = if parts.is_empty() { String::new() } else { format!(": {}", parts.join("; ")) };
    format!("{label}{remembered}: {}{when}{tail}", a.state)
}

/// The names of the servers this release ships ([`ServerSpec::public_defaults`]).
fn shipped(name: &str) -> bool {
    [ServerRole::Execution, ServerRole::Beacon, ServerRole::Archive, ServerRole::Logs]
        .into_iter()
        .any(|r| ServerSpec::public_defaults(r).iter().any(|s| s.name == name))
}

/// The servers asked through Tor, each with how it answered, and how many
/// more were not asked yet.
fn servers_words(s: &StatusSnapshot) -> (Vec<String>, usize) {
    let mut own = 0;
    let through_tor: Vec<_> = s.data.servers.iter().filter(|x| x.via_tor).collect();
    let not_asked = through_tor.iter().filter(|x| x.state == crate::status::SERVER_NOT_ASKED).count();
    let words = through_tor
        .into_iter()
        .filter(|x| x.state != crate::status::SERVER_NOT_ASKED)
        .map(|x| {
            let name = if shipped(&x.name) {
                x.name.clone()
            } else {
                own += 1;
                format!("own server {own}")
            };
            let state = if x.state.is_empty() {
                if x.healthy {
                    "OK"
                } else {
                    "FAILING"
                }
            } else {
                x.state.as_str()
            };
            let err = x
                .last_error
                .as_deref()
                .filter(|_| state != "OK")
                .map(clean)
                .filter(|e| !e.is_empty())
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            format!("{name} {} {state}{err}", x.role)
        })
        .collect();
    (words, not_asked)
}

/// `text` with what could say who or where someone is taken out: IP
/// addresses (with or without a port), host names and `host:port`, URLs,
/// onion addresses, account addresses, relay and bridge fingerprints,
/// libp2p peer IDs and the parameters of a bridge line (`cert=`, `url=`,
/// `fingerprint=`, `front=`, `ice=`). Cut at [`WORDS_MAX`] characters.
pub fn clean(text: &str) -> String {
    let words: Vec<String> = text.split_whitespace().map(clean_word).collect();
    let mut out = words.join(" ");
    if out.chars().count() > WORDS_MAX {
        out = out.chars().take(WORDS_MAX - 1).collect::<String>() + "…";
    }
    out
}

fn clean_word(word: &str) -> String {
    let marks = |c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\'' | '<' | '>' | '{' | '}');
    let mut core = word.trim_matches(marks);
    loop {
        let next = core.strip_suffix(['.', ':']).unwrap_or(core).trim_matches(marks);
        if next == core {
            break;
        }
        core = next;
    }
    if core.is_empty() {
        return word.to_string();
    }
    // `[2001:db8::1]:443`: the address in the brackets.
    if let Some((inner, _)) = core.split_once(']') {
        if is_ip(inner) {
            return word.replacen(inner, "<address>", 1);
        }
    }
    match hidden(core) {
        Some(h) => word.replacen(core, h, 1),
        None => word.to_string(),
    }
}

fn hidden(w: &str) -> Option<&'static str> {
    let lower = w.to_ascii_lowercase();
    if lower.contains("://") {
        return Some("<url>");
    }
    if let Some((key, _)) = lower.split_once('=') {
        if ["cert", "url", "fingerprint", "front", "fronts", "ice", "addr", "host", "utls-imitate"].contains(&key) {
            return Some("<bridge parameter>");
        }
    }
    if lower.contains(".onion") {
        return Some("<onion>");
    }
    if lower.starts_with("0x") && lower.len() >= 42 && lower[2..].chars().take(40).all(|c| c.is_ascii_hexdigit()) {
        return Some("<account>");
    }
    if (lower.starts_with("12d3koo") || lower.starts_with("qm")) && w.len() >= 46 {
        return Some("<peer>");
    }
    let hex = w.chars().filter(char::is_ascii_hexdigit).count();
    if w.len() >= 32 && hex == w.len() {
        return Some("<fingerprint>");
    }
    if is_ip(w) {
        return Some("<address>");
    }
    if is_host(w) {
        return Some("<host>");
    }
    None
}

/// An IPv4 or IPv6 address, with or without a port.
fn is_ip(w: &str) -> bool {
    let w = w.trim_start_matches('[');
    // IPv4, maybe with :port or /prefix.
    let v4 = w.split([':', '/']).next().unwrap_or("");
    let parts: Vec<&str> = v4.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    // IPv6: two colons or more, hex digits and colons only (a closing
    // bracket and port after it).
    let v6 = w.split(']').next().unwrap_or("");
    v6.matches(':').count() >= 2 && v6.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
}

/// A host name (`eth.example.org`, `example.org:443`): two labels or more,
/// the last of letters.
fn is_host(w: &str) -> bool {
    let host = w.split(':').next().unwrap_or("");
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && labels.last().is_some_and(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic()))
        && labels.iter().any(|l| l.chars().any(|c| c.is_ascii_alphabetic()))
}

/// This computer's system, as a report names it: "Windows 10.0.26100
/// (x86_64)", "macOS 15.1 (aarch64)", "Ubuntu 24.04.1 LTS (x86_64)". Read
/// once a process.
pub fn os_words() -> String {
    static WORDS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    WORDS.get_or_init(read_os).clone()
}

fn read_os() -> String {
    let arch = std::env::consts::ARCH;
    let run = |program: &str, args: &[&str]| {
        std::process::Command::new(program)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let name = match std::env::consts::OS {
        // "Windows 10.0.26100.2894", from the registry's numbers: `ver`
        // says something else on a Windows in Spanish.
        "windows" => crate::winreg::windows_version(
            |n| crate::winreg::machine_u32(crate::winreg::CURRENT_VERSION, n),
            |n| crate::winreg::machine_string(crate::winreg::CURRENT_VERSION, n),
        )
        .map_or_else(|| "Windows".to_string(), |v| format!("Windows {v}")),
        "macos" => {
            run("/usr/bin/sw_vers", &["-productVersion"]).map_or_else(|| "macOS".into(), |v| format!("macOS {v}"))
        }
        "linux" => std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|t| {
                t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| v.trim_matches('"').to_string())
            })
            .unwrap_or_else(|| "Linux".into()),
        other => other.to_string(),
    };
    format!("{} ({arch})", clean(&name))
}

/// `2026-11-06 18:20` (UTC).
fn date_time(unix: u64) -> String {
    let (days, rem) = (unix / 86_400, unix % 86_400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3_600, rem % 3_600 / 60)
}

/// `18:20:05` (UTC).
fn time_of_day(unix: u64) -> String {
    let rem = unix % 86_400;
    format!("{:02}:{:02}:{:02}", rem / 3_600, rem % 3_600 / 60, rem % 60)
}

/// `45 s`, `1 min 32 s`, `12 min`, `2 h 5 min`.
fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..600 if !secs.is_multiple_of(60) => format!("{} min {} s", secs / 60, secs % 60),
        60..3_600 => format!("{} min", secs / 60),
        _ => format!("{} h {} min", secs / 3_600, secs % 3_600 / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{ClockView, ServerView};

    const NOW: u64 = 1_793_996_400; // 2026-11-06 20:20:00 UTC

    fn attempt(way: &str, state: &str) -> TorAttempt {
        TorAttempt { way: way.into(), state: state.into(), ..TorAttempt::default() }
    }

    /// A computer whose Tor hasn't connected for twelve minutes, with words
    /// from Tor, the bridge program and a server that name addresses.
    fn blocked() -> StatusSnapshot {
        let mut s: StatusSnapshot = serde_json::from_str(SAMPLE).unwrap();
        s.release = "0.1.0-rc.10".into();
        s.mode = "home".into();
        s.clock = ClockView { health: "SYNCHRONIZED".into(), offset_secs: Some(-2), scale: 1 };
        s.tor = TorView {
            enabled: true,
            state: "BLOCKED".into(),
            progress: Some("0%: connecting to the internet (192.0.2.7:9001 refused)".into()),
            bridges: 0,
            since_unix: Some(NOW - 720),
            percent: Some(0),
            reason: Some("TIMEOUT".into()),
            detail: Some("Unable to connect to 2001:db8::7 or [2001:db8::8]:443".into()),
            always_bridge: Some(false),
            bridge_service: Some(true),
            proxy: Some(false),
            next_try_unix: Some(NOW + 300),
            attempts: vec![
                TorAttempt {
                    since_unix: Some(NOW - 700),
                    ended_unix: Some(NOW - 608),
                    reason: Some("TIMEOUT".into()),
                    detail: Some("timed out".into()),
                    stuck: Some("OFFLINE".into()),
                    percent: Some(0),
                    ..attempt("relays", "failed")
                },
                TorAttempt {
                    since_unix: Some(NOW - 600),
                    ended_unix: Some(NOW - 555),
                    tried: 3,
                    answered: 0,
                    reason: Some("TIMEOUT".into()),
                    detail: Some("timed out".into()),
                    ..attempt("snowflake", "failed")
                },
                TorAttempt {
                    since_unix: Some(NOW - 600),
                    ended_unix: Some(NOW - 480),
                    tried: 12,
                    answered: 2,
                    percent: Some(15),
                    reason: Some("OTHER".into()),
                    detail: Some(
                        "dial tcp 198.51.100.4:443: obfs4 198.51.100.4:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=AbCd+ef/gh iat-mode=0 reset"
                            .into(),
                    ),
                    ..attempt("obfs4", "failed")
                },
                attempt("webtunnel", "waiting"),
                TorAttempt { since_unix: Some(NOW - 60), ..attempt("moat", "trying") },
            ],
            ..TorView::default()
        };
        s.data.servers = vec![
            ServerView {
                name: "lodestar".into(),
                role: "beacon".into(),
                healthy: false,
                via_tor: true,
                last_error: Some(
                    "error sending request for url (https://lodestar-mainnet.chainsafe.io/eth/v1/x): timed out".into(),
                ),
                state: "FAILING".into(),
            },
            ServerView {
                name: "my-node.lan".into(),
                role: "execution".into(),
                healthy: false,
                via_tor: true,
                last_error: Some("dns error for my-node.lan:8545 at 10.0.0.5".into()),
                state: "TOR_REFUSED".into(),
            },
            ServerView {
                name: "6529-beacon".into(),
                role: "beacon".into(),
                healthy: true,
                via_tor: true,
                last_error: None,
                state: "OK".into(),
            },
            ServerView {
                name: "senseinode".into(),
                role: "execution".into(),
                healthy: true,
                via_tor: true,
                last_error: None,
                state: "NOT_ASKED".into(),
            },
            ServerView {
                name: "direct-one".into(),
                role: "execution".into(),
                healthy: true,
                via_tor: false,
                last_error: None,
                state: "OK".into(),
            },
        ];
        s
    }

    #[test]
    fn a_report_says_each_way_how_far_it_got_and_hides_every_address() {
        let text = tor_text(&blocked(), "Windows 10.0.26100.2894 (x86_64)", NOW);
        for want in [
            "Tor report, 6529 Validator 0.1.0-rc.10, 2026-11-06 20:20 UTC",
            "Computer: Windows 10.0.26100.2894 (x86_64); at home",
            "Clock: right (2 s off)",
            "Tor: not connected for 12 min (since 20:08:00 UTC); BLOCKED at 0%, TIMEOUT",
            "Settings: own bridges 0; Always use a bridge off; the bridge service on; proxy none; Hide which blocks are mine off",
            "  Tor's relays: failed 20:08:20-20:09:52 UTC (1 min 32 s): no relay reached; Tor reached 0%; TIMEOUT: timed out",
            "  Snowflake: failed 20:10:00-20:10:45 UTC (45 s): 0 of 3 bridges answered; TIMEOUT: timed out",
            "  obfs4: failed 20:10:00-20:12:00 UTC (2 min): 2 of 12 bridges answered; Tor reached 15%; OTHER:",
            "  WebTunnel: waiting",
            "  Tor's bridge service: trying since 20:19:00 UTC (1 min)",
            "Next try: 20:25:00 UTC",
            "Ethereum servers through Tor: lodestar beacon FAILING (error sending request for url (<url>): timed out); own server 1 execution TOR_REFUSED",
            "6529-beacon beacon OK; 1 more not asked yet",
        ] {
            assert!(text.contains(want), "missing {want:?} in:\n{text}");
        }
        for leak in [
            "192.0.2.7",
            "2001:db8",
            "198.51.100.4",
            "0123456789ABCDEF",
            "AbCd+ef",
            "chainsafe.io",
            "my-node",
            "10.0.0.5",
            "8545",
            "direct-one",
        ] {
            assert!(!text.contains(leak), "{leak:?} in:\n{text}");
        }
        assert!(text.contains("<bridge parameter>") && text.contains("<address>"), "{text}");
    }

    #[test]
    fn reports_hide_names_that_are_no_longer_defaults() {
        let mut s = blocked();
        s.data.servers[0].name = "publicnode-beacon".into();
        s.data.servers[1].name = "mevblocker".into();
        let text = tor_text(&s, "Linux", NOW);
        assert!(text.contains("own server 1 beacon FAILING"), "{text}");
        assert!(text.contains("own server 2 execution TOR_REFUSED"), "{text}");
        assert!(!text.contains("publicnode-beacon") && !text.contains("mevblocker"), "{text}");
    }

    /// A loss after READY and the relay fallback say so in the report
    /// (rc.11): a network that never let Tor in reads differently from Tor
    /// that was connected and dropped.
    #[test]
    fn a_report_says_tor_was_connected_and_dropped() {
        let mut s = blocked();
        s.tor.attempts.clear();
        s.tor.lost_since_unix = Some(NOW - 600);
        let text = tor_text(&s, "Windows 11, x86_64", NOW);
        assert!(text.contains("Tor was connected here until "), "{text}");
        assert!(text.contains(", 10 min ago"), "{text}");
        assert!(!text.contains("configured relays"), "{text}");
        s.tor.lost_since_unix = None;
        s.tor.relays_fallback = Some(true);
        let text = tor_text(&s, "Windows 11, x86_64", NOW);
        assert!(text.contains("Peers: through the configured relays"), "{text}");
        assert!(!text.contains("was connected here"), "{text}");
    }

    #[test]
    fn a_report_of_a_connected_or_switched_off_tor_says_so() {
        let mut s = blocked();
        s.tor.state = "READY".into();
        s.tor.via = Some("obfs4".into());
        let text = tor_text(&s, "macOS 15.1 (aarch64)", NOW);
        assert!(text.contains("Tor: connected, by obfs4"), "{text}");
        assert!(!text.contains("Tor says:"), "{text}");
        s.tor.without_tor_here = Some(true);
        assert!(tor_text(&s, "x", NOW).contains("Tor: off on this network, as the holder chose"));
        s.tor.enabled = false;
        let text = tor_text(&s, "x", NOW);
        assert!(text.contains("Tor: off in the settings") && !text.contains("Settings:"), "{text}");
        s.clock = ClockView { health: "OFF".into(), offset_secs: Some(75), scale: 1 };
        assert!(tor_text(&s, "x", NOW).contains("Clock: 75 s behind, too far off to sign"));
    }

    /// W10: the settings line says whether Hide which blocks are mine runs,
    /// at home only; in a data center it does nothing, so it isn't named.
    #[test]
    fn a_report_names_hide_which_blocks_are_mine_at_home() {
        let mut s = blocked();
        s.net.hide_block_turns = true;
        assert!(tor_text(&s, "x", NOW).contains("proxy none; Hide which blocks are mine on\n"));
        // Turns that went out unpadded are named.
        s.net.turns_shown = 1;
        assert!(tor_text(&s, "x", NOW).contains("Hide which blocks are mine on (1 turn went out unpadded)\n"));
        s.net.turns_shown = 2;
        assert!(tor_text(&s, "x", NOW).contains("Hide which blocks are mine on (2 turns went out unpadded)\n"));
        s.mode = "rack".into();
        let text = tor_text(&s, "x", NOW);
        assert!(text.contains("proxy none\n") && !text.contains("Hide which blocks"), "{text}");
    }

    /// A bridge way that never reached Tor (the bridge program missing, or
    /// no line answered) says no percentage; the relays always do.
    #[test]
    fn a_way_says_a_percentage_only_where_tor_was_given_it() {
        let failed = |way: &str| TorAttempt {
            reason: Some("OTHER".into()),
            detail: Some("the bridge program did not start".into()),
            percent: Some(0),
            ..attempt(way, "failed")
        };
        assert_eq!(attempt_words(&failed("obfs4"), NOW), "obfs4: failed: OTHER: the bridge program did not start");
        assert!(attempt_words(&failed("relays"), NOW).contains("Tor reached 0%"));
        let answered = TorAttempt { tried: 2, answered: 1, ..failed("snowflake") };
        assert!(attempt_words(&answered, NOW).contains("1 of 2 bridges answered; Tor reached 0%"));
    }

    #[test]
    fn the_status_carries_a_report_after_ten_minutes_without_tor() {
        let mut t = blocked().tor;
        assert!(automatic_due(&t, NOW));
        assert!(!automatic_due(&t, NOW - 121), "11 min 59 s before: not yet");
        t.since_unix = Some(NOW - TOR_REPORT_AFTER_SECS);
        assert!(automatic_due(&t, NOW), "ten minutes exactly");
        for (state, here) in [("READY", None), ("OFF", None), ("BOOTSTRAPPING", Some(true))] {
            let mut u = t.clone();
            u.state = state.into();
            u.without_tor_here = here;
            assert!(!automatic_due(&u, NOW), "{state} {here:?}");
        }
        t.state = "BOOTSTRAPPING".into();
        assert!(automatic_due(&t, NOW), "still connecting after ten minutes");
        t.enabled = false;
        assert!(!automatic_due(&t, NOW));
    }

    #[test]
    fn clean_takes_out_addresses_lines_and_names() {
        for (dirty, clean_) in [
            ("refused by 192.0.2.7:9001.", "refused by <address>."),
            ("at [2001:db8::1]:443 and fe80::1", "at [<address>]:443 and <address>"),
            ("see https://example.org/x?y=1", "see <url>"),
            ("abcdefghijklmnopabcdefghijklmnop.onion:80 down", "<onion> down"),
            ("from 0x7a3f00000000000000000000000000000000c91e", "from <account>"),
            ("relay 0123456789ABCDEF0123456789ABCDEF01234567 gone", "relay <fingerprint> gone"),
            ("cert=AbC+/= iat-mode=0", "<bridge parameter> iat-mode=0"),
            ("lookup eth.example.org failed", "lookup <host> failed"),
            ("12D3KooWQYhTNQdmr3ArTeUHRYzFg94BKyTkoWBDWez9kSCVe2Xo left", "<peer> left"),
            ("Tor reached 15% in 0.1.0-rc.10", "Tor reached 15% in 0.1.0-rc.10"),
            ("timed out", "timed out"),
        ] {
            assert_eq!(clean(dirty), clean_, "{dirty}");
        }
        assert_eq!(clean(&"x".repeat(500)).chars().count(), WORDS_MAX);
    }

    #[test]
    fn os_words_name_the_system_and_its_processor() {
        let w = os_words();
        assert!(w.ends_with(&format!("({})", std::env::consts::ARCH)), "{w}");
        assert!(!is_ip(&w) && w.len() > 5, "{w}");
    }

    /// A status the node serves, trimmed to what the report reads.
    const SAMPLE: &str = include_str!("../tests/diagnose_status.json");
}
