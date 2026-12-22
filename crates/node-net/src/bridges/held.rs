//! The holder's own bridge lines (`[tor] bridges`) as Tor can use them on
//! this computer (B139).
//!
//! Arti refuses its whole configuration over one line it can't read, so a
//! bad line saved on rc.7 (the bridge page's address) stopped the validator
//! at every start. Each line is checked here first, with Arti's parser
//! ([`p2p::tor::lines::check_line`]): a line that fails is left out, the
//! node starts without it, and an alert names it. A configuration whose
//! lines all fail runs as one with none: the bridge ladder chooses.
//!
//! The same check backs Settings (node's `configure`), which refuses such a
//! line, so the two never disagree.

use std::path::{Path, PathBuf};

use node_api::config::TorSection;
use p2p::tor::lines::{check_line, shorten, LineProblem, TRANSPORTS};

/// A line left out, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedLine {
    /// The line as it is in `config.toml`, trimmed.
    pub line: String,
    /// Why Tor can't use it here.
    pub problem: LineProblem,
}

/// `[tor] bridges` and `pluggable_transport`, sorted into what Tor uses and
/// what it leaves out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldBridges {
    /// The lines Tor uses, as it gets them (single spaces, no `Bridge`
    /// word), each once.
    pub lines: Vec<String>,
    /// The transports those lines name (`obfs4`, ...), sorted.
    pub protocols: Vec<String>,
    /// The program that carries them: the holder's, else the lyrebird
    /// beside the validator. None when no line needs one.
    pub program: Option<PathBuf>,
    /// The lines left out.
    pub skipped: Vec<SkippedLine>,
    /// `pluggable_transport` when it names a program that isn't there; the
    /// lyrebird beside the validator is used instead.
    pub missing_program: Option<PathBuf>,
}

impl HeldBridges {
    /// What was left out, as the alert and the log say it; None when
    /// nothing was.
    pub fn words(&self) -> Option<String> {
        let mut out = Vec::new();
        match self.skipped.as_slice() {
            [] => {}
            [one] => out.push(format!(
                "Tor skipped the bridge line \"{}\" because {}. The validator runs without it.",
                shorten(&one.line),
                one.problem.words()
            )),
            [first, ..] => out.push(format!(
                "Tor skipped {} bridge lines it can't use, starting with \"{}\", because {}. The validator runs \
                 without them.",
                self.skipped.len(),
                shorten(&first.line),
                first.problem.words()
            )),
        }
        if let Some(p) = &self.missing_program {
            out.push(format!(
                "config.toml's tor.pluggable_transport names a program that isn't there ({}), so Tor uses the \
                 validator's own bridge program.",
                p.display()
            ));
        }
        (!out.is_empty()).then(|| out.join(" "))
    }

    /// What of this is still in `tor` (`config.toml` read again): the
    /// skipped lines it still lists, the missing program if it still names
    /// it. Once the holder removed them, nothing.
    pub fn still_in(&self, tor: &TorSection) -> HeldBridges {
        let listed = |l: &str| tor.bridges.iter().any(|b| b.split_whitespace().eq(l.split_whitespace()));
        HeldBridges {
            skipped: self.skipped.iter().filter(|s| listed(&s.line)).cloned().collect(),
            missing_program: self.missing_program.clone().filter(|p| tor.pluggable_transport.as_ref() == Some(p)),
            ..self.clone()
        }
    }
}

impl HeldBridges {
    /// As the node takes it ([`node_api::config::BridgeSort`]).
    pub fn sort(&self) -> node_api::config::BridgeSort {
        node_api::config::BridgeSort {
            lines: self.lines.clone(),
            skipped: self
                .skipped
                .iter()
                .map(|s| node_api::config::BridgeSkip {
                    line: s.line.clone(),
                    code: s.problem.code().into(),
                    transport: s.problem.transport().map(str::to_string),
                })
                .collect(),
            missing_program: self.missing_program.is_some(),
        }
    }
}

/// The node's bridge check (`Node::set_bridge_check`): [`held`] as a
/// [`node_api::config::BridgeSort`].
pub fn check() -> node_api::config::BridgeCheck {
    std::sync::Arc::new(|tor: &TorSection| held(tor).sort())
}

/// [`held_with`] with the lyrebird beside this program.
pub fn held(tor: &TorSection) -> HeldBridges {
    held_with(tor, p2p::tor::lyrebird::beside_this_program())
}

/// Sorts `tor.bridges`: each line through Arti's parser; a line with a
/// transport needs a program for it, the holder's (`pluggable_transport`,
/// any transport) or `beside` (lyrebird's [`TRANSPORTS`]).
pub fn held_with(tor: &TorSection, beside: Option<PathBuf>) -> HeldBridges {
    let lines_given = tor.bridges.iter().any(|l| !l.trim().is_empty());
    let own = tor.pluggable_transport.clone().filter(|p| program_here(p));
    let missing_program = tor.pluggable_transport.clone().filter(|_| own.is_none() && lines_given);
    let carried: Option<&[&str]> = if own.is_some() { None } else { Some(&TRANSPORTS) };
    let program = own.or(beside);
    let mut out = HeldBridges { missing_program, ..HeldBridges::default() };
    for given in tor.bridges.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
        let skip = |problem| SkippedLine { line: given.to_string(), problem };
        match check_line(given, carried) {
            Err(problem) => out.skipped.push(skip(problem)),
            Ok(c) => match c.transport {
                Some(t) if program.is_none() => out.skipped.push(skip(LineProblem::NoProgram(t))),
                t => {
                    out.protocols.extend(t);
                    if !out.lines.contains(&c.line) {
                        out.lines.push(c.line);
                    }
                }
            },
        }
    }
    out.protocols.sort();
    out.protocols.dedup();
    out.program = program.filter(|_| !out.protocols.is_empty());
    out
}

/// Whether a `pluggable_transport` names a program here: a file, or a bare
/// name, which is looked up on the PATH when the transport starts.
fn program_here(p: &Path) -> bool {
    p.is_file() || (p.components().count() == 1 && !p.is_absolute() && !p.as_os_str().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const PAGE: &str = "bridges.torproject.org/bridges?transport=vanilla";

    fn tor(lines: &[&str]) -> TorSection {
        TorSection { bridges: lines.iter().map(|s| s.to_string()).collect(), ..TorSection::default() }
    }

    /// rc.7's saved line alone: left out, and the node runs as with no
    /// bridges (the ladder chooses).
    #[test]
    fn a_configuration_of_only_bad_lines_runs_as_one_with_none() {
        let h = held_with(&tor(&[PAGE]), Some("/opt/validator/lyrebird".into()));
        assert!(h.lines.is_empty() && h.protocols.is_empty() && h.program.is_none(), "{h:?}");
        assert_eq!(h.skipped, vec![SkippedLine { line: PAGE.into(), problem: LineProblem::WebAddress }]);
        assert_eq!(
            h.words().unwrap(),
            "Tor skipped the bridge line \"bridges.torproject.org/bridg…\" because it's the address of the page \
             that gives bridge lines, not a line itself. The validator runs without it."
        );
    }

    #[test]
    fn good_lines_stay_and_bad_ones_are_named() {
        let obfs4 = format!("obfs4 192.0.2.7:443 {FP} cert=x iat-mode=0");
        let plain = format!("192.0.2.10:443 {FP}");
        let meek = format!("meek_lite 192.0.2.18:80 {FP} url=https://example.com/ front=example.net");
        let torrc = format!("Bridge {obfs4}");
        let h = held_with(&tor(&[&obfs4, PAGE, "", &plain, &meek, &torrc]), Some("/opt/lyrebird".into()));
        assert_eq!(h.lines, vec![obfs4.clone(), plain.clone()], "the torrc copy of the same line once");
        assert_eq!(h.protocols, vec!["obfs4".to_string()]);
        assert_eq!(h.program, Some(PathBuf::from("/opt/lyrebird")));
        assert_eq!(h.skipped.iter().map(|s| s.problem.code()).collect::<Vec<_>>(), vec!["WEB_ADDRESS", "TRANSPORT"]);
        assert!(h.words().unwrap().starts_with("Tor skipped 2 bridge lines it can't use, starting with \"bridges."));
        // Without lyrebird a transport's line can't run; a plain one can.
        let none = held_with(&tor(&[&obfs4, &plain]), None);
        assert_eq!(none.lines, vec![plain.clone()]);
        assert_eq!(none.skipped[0].problem, LineProblem::NoProgram("obfs4".into()));
        assert!(none.program.is_none());
    }

    #[test]
    fn the_holders_own_program_must_be_there() {
        let meek = format!("meek_lite 192.0.2.18:80 {FP} url=https://example.com/ front=example.net");
        let obfs4 = format!("obfs4 192.0.2.7:443 {FP} cert=x iat-mode=0");
        // A program that is here carries any transport Arti can name.
        let here = std::env::current_exe().unwrap();
        let t = TorSection { pluggable_transport: Some(here.clone()), ..tor(&[&meek, &obfs4]) };
        let h = held_with(&t, None);
        assert_eq!((h.lines.len(), h.program.as_ref(), h.missing_program.as_ref()), (2, Some(&here), None));
        assert_eq!(h.protocols, vec!["meek_lite".to_string(), "obfs4".to_string()]);
        // A bare name is looked up on the PATH.
        let t = TorSection { pluggable_transport: Some("obfs4proxy".into()), ..tor(&[&obfs4]) };
        assert_eq!(held_with(&t, None).program, Some(PathBuf::from("obfs4proxy")));
        // One that isn't there: lyrebird instead, and said.
        let gone = std::env::temp_dir().join(format!("no-such-dir-b139-{}", std::process::id())).join("obfs4proxy");
        let t = TorSection { pluggable_transport: Some(gone.clone()), ..tor(&[&meek, &obfs4]) };
        let h = held_with(&t, Some("/opt/lyrebird".into()));
        assert_eq!(h.missing_program.as_ref(), Some(&gone));
        assert_eq!((&h.lines, &h.program), (&vec![obfs4.clone()], &Some(PathBuf::from("/opt/lyrebird"))));
        assert_eq!(h.skipped[0].problem, LineProblem::Transport("meek_lite".into()));
        assert!(h.words().unwrap().contains("names a program that isn't there"));
        // No line, no program needed: nothing to say.
        let t = TorSection { pluggable_transport: Some(gone), ..TorSection::default() };
        assert_eq!(held_with(&t, None).words(), None);
    }

    #[test]
    fn the_alert_goes_once_the_lines_are_removed() {
        let plain = format!("192.0.2.10:443 {FP}");
        let h = held_with(&tor(&[PAGE, &plain]), None);
        assert!(h.still_in(&tor(&[&format!("  {PAGE} "), &plain])).words().is_some());
        assert_eq!(h.still_in(&tor(&[&plain])).words(), None);
        assert_eq!(h.still_in(&TorSection::default()).words(), None);
    }
}
