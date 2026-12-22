//! `validator diagnose tor`: the Tor report (node-api's `diagnose`), the
//! same text the page offers with Copy once Tor has not connected for ten
//! minutes, for a holder to paste where they ask for help. The owner:
//! "automatic diagnostics ... so that [testers] and others with Tor issues
//! can copy / paste for us what is actually happening".
//!
//! It reads the running validator's status (or, when it doesn't answer,
//! the last status it wrote) and makes the report here, so a validator of
//! an older release gets one too. The report holds no IP address, bridge
//! line, onion or account address, URL or host name.

use crate::common::{self, Fail, Res};
use crate::status::{snapshot, Source};
use node_api::status::TorReport;

/// `validator diagnose tor`.
pub fn run_tor(p: &crate::cli::Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    common::readable(&data, "diagnose tor", &[])?;
    let (s, source) = snapshot(&data)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(s.now_unix, |d| d.as_secs());
    let report = report(&s, &source, &node_api::diagnose::os_words(), now);
    if p.has("--json") {
        let text = serde_json::to_string_pretty(&report).map_err(|e| Fail::failed(e.to_string()))?;
        println!("{text}");
    } else {
        print!("{}", report.text);
    }
    Ok(())
}

/// The report of `s`: from the running validator as it is, else from its
/// last status, said so first.
pub fn report(s: &node_api::status::StatusSnapshot, source: &Source, os: &str, now_unix: u64) -> TorReport {
    let (made, note) = match source {
        Source::Live => (s.now_unix, String::new()),
        Source::NoApi { age_secs } | Source::Stale { age_secs, .. } => {
            let running =
                if matches!(source, Source::NoApi { .. }) { "runs without its page" } else { "isn't running" };
            (
                now_unix,
                format!(
                    "The validator {running}: this is from the last status it wrote, {} ago.\n",
                    common::ago(*age_secs)
                ),
            )
        }
    };
    // As at the status's own time: a file's says how long Tor had not
    // connected when it was written, never counting the time since.
    let text = node_api::diagnose::tor_text(s, os, s.now_unix);
    TorReport { made_unix: made, automatic: false, text: format!("{note}{text}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_from_the_last_status_says_so() {
        let mut s = crate::status::tests::sample();
        s.tor.enabled = true;
        s.tor.state = "BLOCKED".into();
        s.tor.since_unix = Some(s.now_unix - 900);
        let live = report(&s, &Source::Live, "Windows 10.0.26100 (x86_64)", s.now_unix + 5);
        assert!(live.text.starts_with("Tor report, 6529 Validator "), "{}", live.text);
        assert!(live.text.contains("Computer: Windows 10.0.26100 (x86_64)"), "{}", live.text);
        assert!(live.text.contains("not connected for 15 min"), "{}", live.text);
        let stale = Source::Stale { age_secs: 600, why: "x".into(), start: "validator run".into() };
        let old = report(&s, &stale, "Windows 10.0.26100 (x86_64)", s.now_unix + 600);
        assert!(
            old.text.starts_with(
                "The validator isn't running: this is from the last status it wrote, 10 min ago.\nTor report"
            ),
            "{}",
            old.text
        );
        let no_api = report(&s, &Source::NoApi { age_secs: 20 }, "x", s.now_unix + 20);
        assert!(no_api.text.starts_with("The validator runs without its page"), "{}", no_api.text);
        assert!(!live.automatic && !old.automatic);
    }
}
