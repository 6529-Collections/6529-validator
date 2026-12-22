//! Bridge lines as people give them, checked with Arti's own parser (B139).
//!
//! Arti reads every bridge line when its configuration is built, and one
//! line it cannot read stops the whole configuration: on rc.7 the bridge
//! page's own address, saved as a line, stopped the validator at every
//! start. So each line is checked here first, on its own: Settings refuses
//! a line that fails, and a start leaves it out and says so.

use arti_client::config::BridgeConfigBuilder;

/// The transports of bridge lines this validator carries: lyrebird's
/// ([`super::lyrebird::TRANSPORTS`]). A line with none is a plain bridge.
pub use super::lyrebird::TRANSPORTS;

/// Why a bridge line can't be used here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineProblem {
    /// A web address, such as the bridge page's own: the page that gives
    /// bridge lines, not a line.
    WebAddress,
    /// The line needs a transport this validator doesn't carry
    /// (`meek_lite`, `conjure`, ...).
    Transport(String),
    /// The line needs Tor's bridge program for its transport, and there is
    /// none beside the validator (a build from source, macOS 11).
    NoProgram(String),
    /// Arti can't read it as a bridge line: Arti's words, for the log.
    Unreadable(String),
}

impl LineProblem {
    /// A code for the status and the page: `WEB_ADDRESS`, `TRANSPORT`,
    /// `NO_PROGRAM`, `UNREADABLE`.
    pub fn code(&self) -> &'static str {
        match self {
            LineProblem::WebAddress => "WEB_ADDRESS",
            LineProblem::Transport(_) => "TRANSPORT",
            LineProblem::NoProgram(_) => "NO_PROGRAM",
            LineProblem::Unreadable(_) => "UNREADABLE",
        }
    }

    /// The transport the line names, for `TRANSPORT` and `NO_PROGRAM`.
    pub fn transport(&self) -> Option<&str> {
        match self {
            LineProblem::Transport(t) | LineProblem::NoProgram(t) => Some(t),
            _ => None,
        }
    }

    /// What is wrong, in a few plain words that follow "because": for the
    /// alert and the log.
    pub fn words(&self) -> String {
        match self {
            LineProblem::WebAddress => "it's the address of the page that gives bridge lines, not a line itself".into(),
            LineProblem::Transport(t) => format!("it needs {t}, which this validator doesn't have"),
            LineProblem::NoProgram(t) => {
                format!("it needs {t}, and Tor's bridge program isn't beside the validator")
            }
            LineProblem::Unreadable(_) => "Tor can't read it as a bridge line".into(),
        }
    }
}

/// A line that passed: as Tor gets it, and its transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedLine {
    /// The line with single spaces and no leading `Bridge` word (torrc's),
    /// so its first word is its transport or its address.
    pub line: String,
    /// `obfs4`, `webtunnel`, `snowflake`, ...; None for a plain bridge.
    pub transport: Option<String>,
}

/// Checks one bridge line with Arti's parser, as Arti reads it when the
/// Tor client starts. `transports`: the transports a program here carries
/// lines for; None takes any transport Arti can name (the holder's own
/// program, `tor.pluggable_transport`).
///
/// # Errors
///
/// [`LineProblem`]: a web address, a transport not carried, or a line Arti
/// can't read.
pub fn check_line(line: &str, transports: Option<&[&str]>) -> Result<CheckedLine, LineProblem> {
    let mut words: Vec<&str> = line.split_whitespace().collect();
    if words.first().is_some_and(|w| w.eq_ignore_ascii_case("bridge")) {
        words.remove(0);
    }
    let first = words.first().copied().unwrap_or_default();
    if first.is_empty() {
        return Err(LineProblem::Unreadable("an empty line".into()));
    }
    if web_address(first) {
        return Err(LineProblem::WebAddress);
    }
    let line = words.join(" ");
    let b: BridgeConfigBuilder = line.parse().map_err(|e| LineProblem::Unreadable(format!("{e}")))?;
    b.build().map_err(|e| LineProblem::Unreadable(e.to_string()))?;
    let transport = b.get_transport().filter(|t| !t.is_empty()).map(str::to_string);
    if let (Some(t), Some(carried)) = (&transport, transports) {
        if !carried.contains(&t.as_str()) {
            return Err(LineProblem::Transport(t.clone()));
        }
    }
    Ok(CheckedLine { line, transport })
}

/// A line's first word that is a web address: a scheme, a path or query
/// (`bridges.torproject.org/bridges?transport=vanilla`), or a host name with
/// no port. A transport's name or a bridge's address holds none of these.
fn web_address(first: &str) -> bool {
    let lower = first.to_ascii_lowercase();
    if lower.starts_with("http:") || lower.starts_with("https:") || lower.starts_with("www.") {
        return true;
    }
    if first.contains(['/', '?', '#']) {
        return true;
    }
    first.contains('.') && !first.contains(':') && first.parse::<std::net::IpAddr>().is_err()
}

/// A line as an alert or a log names it: its first 28 characters, then
/// "…". Enough to tell which line, not a whole bridge's address and keys.
pub fn shorten(line: &str) -> String {
    const SHOWN: usize = 28;
    let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= SHOWN {
        return line;
    }
    let mut s: String = line.chars().take(SHOWN).collect();
    s.push('…');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const OURS: Option<&[&str]> = Some(&TRANSPORTS);

    /// B139's line: the bridge page's address, as its Copy button copies it.
    const PAGE: &str = "bridges.torproject.org/bridges?transport=vanilla";

    #[test]
    fn the_bridge_page_address_is_a_web_address_and_never_reaches_arti() {
        assert_eq!(check_line(PAGE, OURS), Err(LineProblem::WebAddress));
        // What rc.7 did with it: Arti refused the whole configuration.
        let e = PAGE.parse::<BridgeConfigBuilder>().unwrap_err().to_string();
        assert!(e.contains("as PT name"), "{e}");
        for web in [
            "https://bridges.torproject.org/bridges?transport=obfs4",
            "http://bridges.torproject.org",
            "bridges.torproject.org",
            "www.torproject.org",
            "Bridge bridges.torproject.org/options",
            "  bridges.torproject.org/bridges?transport=vanilla  ",
        ] {
            assert_eq!(check_line(web, OURS), Err(LineProblem::WebAddress), "{web}");
        }
        assert_eq!(LineProblem::WebAddress.code(), "WEB_ADDRESS");
    }

    #[test]
    fn the_shapes_this_release_carries_pass() {
        let plain = format!("192.0.2.10:443 {FP}");
        let obfs4 = format!("obfs4 192.0.2.7:443 {FP} cert=a+b/c== iat-mode=0");
        let webtunnel = format!("webtunnel [2001:db8::1]:443 {FP} url=https://example.com/x ver=0.0.3");
        let snowflake = format!(
            "snowflake 192.0.2.3:80 {FP} fingerprint={FP} url=https://example.com/ fronts=example.net \
             ice=stun:stun.example.org:3478 utls-imitate=hellorandomizedalpn"
        );
        for (l, t) in
            [(&plain, None), (&obfs4, Some("obfs4")), (&webtunnel, Some("webtunnel")), (&snowflake, Some("snowflake"))]
        {
            let c = check_line(l, OURS).unwrap_or_else(|e| panic!("{e:?}: {l}"));
            assert_eq!(c.transport.as_deref(), t, "{l}");
            assert_eq!(&c.line, l);
        }
        // torrc's form: the Bridge word dropped, the spaces made single.
        let c = check_line(&format!("Bridge   obfs4 192.0.2.7:443  {FP} cert=x iat-mode=0 "), OURS).unwrap();
        assert_eq!(c.line, format!("obfs4 192.0.2.7:443 {FP} cert=x iat-mode=0"));
        assert_eq!(c.transport.as_deref(), Some("obfs4"));
    }

    #[test]
    fn a_transport_this_release_does_not_carry_is_named() {
        let meek = format!("meek_lite 192.0.2.18:80 {FP} url=https://example.com/ front=example.net");
        assert_eq!(check_line(&meek, OURS), Err(LineProblem::Transport("meek_lite".into())));
        assert_eq!(
            check_line(&format!("conjure 192.0.2.9:443 {FP}"), OURS),
            Err(LineProblem::Transport("conjure".into()))
        );
        // The holder's own program may carry it.
        assert_eq!(check_line(&meek, None).unwrap().transport.as_deref(), Some("meek_lite"));
        let p = LineProblem::Transport("meek_lite".into());
        assert_eq!((p.code(), p.transport()), ("TRANSPORT", Some("meek_lite")));
        assert_eq!(p.words(), "it needs meek_lite, which this validator doesn't have");
    }

    #[test]
    fn lines_arti_cannot_read_are_refused_with_its_words() {
        for bad in [
            "".to_string(),
            "   ".to_string(),
            "garbage".to_string(),
            "192.0.2.10:443".to_string(),
            "192.0.2.10".to_string(),
            format!("192.0.2.10 {FP}"),
            "obfs4 192.0.2.7:443 cert=x iat-mode=0".to_string(),
            format!("obfs4 192.0.2.7:443 {FP} junk"),
            format!("192.0.2.10:443 {FP} cert=x"),
            format!("999.1.1.1:443 {FP}"),
            "obfs4 192.0.2.7:443 0123 cert=x".to_string(),
        ] {
            match check_line(&bad, OURS) {
                Err(LineProblem::Unreadable(w)) => assert!(!w.is_empty(), "{bad}"),
                other => panic!("{bad:?}: {other:?}"),
            }
        }
        assert_eq!(LineProblem::Unreadable("x".into()).words(), "Tor can't read it as a bridge line");
    }

    #[test]
    fn every_line_that_passes_arti_takes_in_a_configuration() {
        let lines = [
            format!("192.0.2.10:443 {FP}"),
            format!("Bridge obfs4 192.0.2.7:443 {FP} cert=x iat-mode=0"),
            format!("webtunnel [2001:db8::1]:443 {FP} url=https://example.com/x ver=0.0.3"),
        ];
        for l in &lines {
            let c = check_line(l, OURS).unwrap();
            let pt = super::super::ProxiedTransport {
                protocols: c.transport.iter().cloned().collect(),
                addr: "127.0.0.1:9".parse().unwrap(),
            };
            let pts = if c.transport.is_some() { vec![pt] } else { vec![] };
            let s = super::super::TorSettings::in_dir(std::env::temp_dir()).with_bridges(vec![c.line.clone()], pts);
            s.check().unwrap_or_else(|e| panic!("{e}: {l}"));
        }
    }

    #[test]
    fn a_line_is_named_by_its_start() {
        assert_eq!(shorten(PAGE), "bridges.torproject.org/bridg…");
        assert_eq!(shorten("192.0.2.10:443  ABC"), "192.0.2.10:443 ABC");
        assert_eq!(shorten(&format!("obfs4 192.0.2.7:443 {FP}")).chars().count(), 29);
    }
}
