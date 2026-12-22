//! `validator pause` and `validator resume` (UI-SPEC A14): the page's Pause
//! and Resume, from a terminal. They ask the running node (`PauseSigning`,
//! `ResumeSigning`); the node keeps the setting across restarts. Paused,
//! it signs no new vote; it still computes, checks certificates and
//! reports, and a key's day says PAUSED.

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use node_api::status::{ControlCommand, ControlReply};
use serde_json::json;
use std::time::Duration;

/// Asks the running node to pause (`true`) or resume signing.
///
/// # Errors
///
/// No node runs (exit 3), or it refused.
pub fn set(api: &Api, pause: bool) -> Res<()> {
    let command = if pause { ControlCommand::PauseSigning } else { ControlCommand::ResumeSigning };
    match api.control(&command) {
        Ok(ControlReply::Ok) => Ok(()),
        Ok(other) => Err(Fail::failed(format!("the running validator gave an unexpected answer: {other:?}"))),
        Err(ApiError::NotRunning(m)) => Err(Fail::waiting(format!("the validator isn't running ({m})"))),
        Err(e) => Err(Fail::failed(e.to_string())),
    }
}

/// rc.7: `validator resume --key KEY`, the key's code or keyId: the
/// running node signs again with a key it stopped because the key also
/// signed on another computer (`ControlCommand::ResumeKey`).
fn resume_key(api: &Api, key: &str, json: bool) -> Res<()> {
    let st = api.status().map_err(|e| Fail::waiting(format!("the validator isn't running ({e})")))?;
    let want = key.trim().trim_start_matches("0x").to_ascii_lowercase();
    let found = st.keys.iter().find(|k| {
        k.key.key_id.trim_start_matches("0x").eq_ignore_ascii_case(&want)
            || node_api::hex::key_code_hex(&k.key.pubkey).is_some_and(|c| c == want)
    });
    let Some(k) = found else {
        return Err(Fail::usage(format!("{key} isn't a key of this validator; `validator status` lists them")));
    };
    let code = node_api::hex::key_code_hex(&k.key.pubkey).unwrap_or_else(|| k.key.key_id.clone());
    if k.elsewhere.is_none() {
        return Err(Fail::failed(format!("key {code} isn't stopped; it signs as it is")));
    }
    match api.control(&ControlCommand::ResumeKey { key_id: k.key.key_id.clone() }) {
        Ok(ControlReply::Ok) => {}
        Ok(other) => return Err(Fail::failed(format!("the running validator gave an unexpected answer: {other:?}"))),
        Err(ApiError::NotRunning(m)) => return Err(Fail::waiting(format!("the validator isn't running ({m})"))),
        Err(e) => return Err(Fail::failed(e.to_string())),
    }
    if json {
        common::print_json(&json!({ "key_id": k.key.key_id, "resumed": true }));
    } else {
        println!(
            "Key {code} signs again on this computer from tomorrow's signing time at the latest. Keep the validator on \
             the other computer stopped, or give it a key of its own."
        );
    }
    Ok(())
}

fn run_with(p: &Parsed, pause: bool) -> Res<()> {
    let data = common::found_data_dir(p);
    common::readable(&data, if pause { "pause" } else { "resume" }, &[])?;
    // As `validator status` says it (status.rs snapshot).
    let api = Api::from_data_dir(&data)
        .map_err(|_| {
            Fail::waiting(format!(
                "the validator isn't running. Open 6529 Validator to start it, or run `validator run{}`",
                common::data_dir_flag(&data)
            ))
        })?
        .with_timeout(Duration::from_secs(30));
    if let (false, Some(key)) = (pause, p.get("--key")) {
        return resume_key(&api, key, p.has("--json"));
    }
    set(&api, pause)?;
    if p.has("--json") {
        common::print_json(&json!({ "signing_paused": pause }));
    } else if pause {
        for line in PAUSED_WORDS {
            println!("{line}");
        }
    } else {
        println!("Resumed. This validator signs today if today's signing time is still open.");
    }
    Ok(())
}

/// What `validator pause` says: what happened, then the one thing that
/// changes after 7 days, in Today's words (views.js; round 6's operator:
/// the CLI left out the 7 days). What it still does while paused is
/// `validator status --verbose`'s.
pub const PAUSED_WORDS: [&str; 2] = [
    "Paused. This validator signs nothing new until validator resume, and a paused day is never a fault.",
    // "Until its next signature, which counts the same day" read as a knot
    // of days (language round 6).
    "If no key of yours signs for 7 days in a row, your account stops counting toward agreement. It counts again \
     from the day it next signs.",
];

/// `validator pause`.
pub fn run_pause(p: &Parsed) -> Res<()> {
    run_with(p, true)
}

/// `validator resume`.
pub fn run_resume(p: &Parsed) -> Res<()> {
    run_with(p, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pausing_says_the_roster_rule_as_the_page_does() {
        assert!(PAUSED_WORDS[1].contains("your account stops counting toward agreement. It counts again from the day"));
    }

    #[test]
    fn pause_asks_the_running_node() {
        let (url, rx) = crate::api_client::tests::serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"reply\":\"ok\"}".to_vec(),
        );
        set(&Api::new(&url, "tok").unwrap(), true).unwrap();
        assert!(rx.recv().unwrap().contains(r#"{"command":"pause_signing"}"#));
        let (url, rx) = crate::api_client::tests::serve_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"reply\":\"ok\"}".to_vec(),
        );
        set(&Api::new(&url, "tok").unwrap(), false).unwrap();
        assert!(rx.recv().unwrap().contains(r#"{"command":"resume_signing"}"#));
    }

    #[test]
    fn without_a_node_it_waits() {
        let d = std::env::temp_dir().join(format!("validator-pause-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = crate::cli::parse(&crate::cli::PAUSE, &["--data-dir".to_string(), d.display().to_string()]).unwrap();
        assert_eq!(run_pause(&p).unwrap_err().code, crate::cli::exit::WAITING);
    }
}
