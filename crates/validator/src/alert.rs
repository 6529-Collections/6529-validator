//! `validator alert dismiss`: the page's "That was me", from a terminal.
//! It asks the running node to mark one open GRANT_CHANGED alert as seen
//! (`ControlCommand::Acknowledge`). It no longer needs the holder, so
//! `validator status` stops counting it; History still lists it. The
//! holder's own change of the account's authorization, made on another of
//! their computers, raises GRANT_CHANGED here; this is how they say so.
//! Only this computer can dismiss its alerts: a thief with a wallet can't.
//!
//! - **GRANT_CHANGED only:** every other alert ends when its cause does, and
//!   Today reads the open ones (an Ethereum store that won't open, an unsafe
//!   release). Dismissing one would hide a state that still holds.
//! - **One at a time:** when several are open, it lists them, each with its
//!   day, and the holder picks one. An alert holding more than one change
//!   needs `--raised` with the time it was raised, as this command prints
//!   it, so one raised again since is refused. A single change is
//!   dismissed as it stands when the command runs, and its words are
//!   printed.

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use node_api::alerts::served_needs_you;
use node_api::status::{ControlCommand, ControlReply};
use node_api::types::Alert;
use serde_json::json;
use std::time::Duration;

/// The one code dismissed here.
pub const DISMISSED: &str = "GRANT_CHANGED";

/// `Sat 14 Nov`, the alert's day.
fn day_of(a: &Alert) -> String {
    a.cycle_day.map_or_else(String::new, |d| common::weekday_date_of(u64::from(d)))
}

/// The open alert `what` names (its code, `GRANT_CHANGED`, or its id,
/// `GRANT_CHANGED:20771`, either case) among those that still need the
/// holder at `now_unix` (older ones need nothing), or why there is none to
/// dismiss.
pub fn pick<'a>(alerts: &'a [Alert], what: &str, now_unix: u64) -> Result<&'a Alert, String> {
    let what = what.trim();
    let want = what.to_ascii_uppercase();
    let code = want.split(':').next().unwrap_or_default();
    if code != DISMISSED {
        return Err(format!("Only {DISMISSED} can be dismissed. The other alerts end when their cause does."));
    }
    let named: Vec<&Alert> =
        alerts.iter().filter(|a| a.code == DISMISSED && (a.id == want || want == DISMISSED)).collect();
    // Those that still need the holder; when none does, the older ones
    // validator status still lists (named by id, any of them).
    let needing: Vec<&Alert> = named.iter().copied().filter(|a| served_needs_you(a, now_unix)).collect();
    let found = if needing.is_empty() || want != DISMISSED { named } else { needing };
    match found.as_slice() {
        [] => Err(format!("No open alert has the code or id {what}. validator status lists the open ones.")),
        [a] => Ok(a),
        many => Err(format!(
            "{} {DISMISSED} alerts are open. Dismiss them one at a time:\n{}",
            many.len(),
            many.iter()
                .map(|a| format!("  {}: {}\n    validator alert dismiss {}", day_of(a), a.message.trim(), a.id))
                .collect::<Vec<_>>()
                .join("\n")
        )),
    }
}

/// `validator alert dismiss CODE|ID`.
///
/// # Errors
///
/// No node runs (exit 3), no single open GRANT_CHANGED matches, or it
/// refused.
pub fn run_dismiss(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    common::readable(&data, "alert dismiss", &[])?;
    let not_running = |m: &str| Fail::waiting(format!("the validator isn't running ({m})"));
    let api = Api::from_data_dir(&data)
        .map_err(|_| {
            Fail::waiting(format!(
                "the validator isn't running. Open 6529 Validator to start it, or run `validator run{}`",
                common::data_dir_flag(&data)
            ))
        })?
        .with_timeout(Duration::from_secs(30));
    let st = api.status().map_err(|e| match e {
        ApiError::NotRunning(m) => not_running(&m),
        e => Fail::failed(e.to_string()),
    })?;
    let what = p.positional.first().cloned().unwrap_or_default();
    let a = pick(&st.alerts, &what, st.now_unix).map_err(Fail::failed)?;
    let raised = match p.get("--raised") {
        Some(r) => r.trim().parse::<u64>().map_err(|_| Fail::usage(format!("--raised takes a number, not {r:?}")))?,
        None => unseen(a).map_or(Ok(a.raised_unix), |e| Err(Fail::failed(e)))?,
    };
    match api.control(&ControlCommand::Acknowledge { id: a.id.clone(), raised_unix: Some(raised) }) {
        Ok(ControlReply::Ok) => {}
        Ok(other) => return Err(Fail::failed(format!("the running validator gave an unexpected answer: {other:?}"))),
        Err(ApiError::NotRunning(m)) => return Err(not_running(&m)),
        Err(e) => return Err(Fail::failed(e.to_string())),
    }
    if p.has("--json") {
        common::print_json(&json!({ "dismissed": a.id, "message": a.message }));
    } else {
        println!("{}", dismissed_words(a));
    }
    Ok(())
}

/// Why an alert holding more than one change isn't dismissed without
/// `--raised`: the holder may have read only one of them. Its words in
/// full, then the command naming the raise they read, so one raised again
/// meanwhile is refused (the node checks it). `None` for one change.
pub fn unseen(a: &Alert) -> Option<String> {
    let n = a.message.matches("Your account").count();
    (n > 1).then(|| {
        format!(
            "{} for {} holds {n} changes: {}\nIf you made every one of them on another computer, run: validator alert \
             dismiss {} --raised {}",
            a.code,
            day_of(a),
            a.message.trim(),
            a.id,
            a.raised_unix
        )
    })
}

/// What `validator alert dismiss` says: the day and the alert's own words,
/// then what dismissing it did.
pub fn dismissed_words(a: &Alert) -> String {
    format!(
        "Dismissed {} for {}: {} It no longer needs you. History still lists it. A later change of your account's \
         authorization raises it again.",
        a.code,
        day_of(a),
        a.message.trim()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::types::AlertLevel;

    /// Sat 14 Nov, noon: the alerts of 14 and 16 Nov still need the holder.
    const NOW: u64 = 20_771 * 86_400 + 43_200;

    fn alert(code: &str, day: Option<u32>) -> Alert {
        Alert {
            id: day.map_or(code.to_string(), |d| format!("{code}:{d}")),
            level: AlertLevel::AL1,
            code: code.into(),
            cycle_day: day,
            message: format!("{code} words."),
            raised_unix: NOW - 60,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        }
    }

    #[test]
    fn one_open_grant_changed_is_dismissed_by_its_code_or_id() {
        let one = [alert("GRANT_CHANGED", Some(20_771)), alert("CLOCK", None)];
        assert_eq!(pick(&one, "grant_changed", NOW).map(|a| a.id.as_str()), Ok("GRANT_CHANGED:20771"));
        assert_eq!(pick(&one, " GRANT_CHANGED:20771 ", NOW).map(|a| a.id.as_str()), Ok("GRANT_CHANGED:20771"));
        assert_eq!(
            pick(&one, "GRANT_CHANGED:20770", NOW),
            Err("No open alert has the code or id GRANT_CHANGED:20770. validator status lists the open ones.".into())
        );
        assert_eq!(
            dismissed_words(&one[0]),
            "Dismissed GRANT_CHANGED for Sat 14 Nov: GRANT_CHANGED words. It no longer needs you. History still lists \
             it. A later change of your account's authorization raises it again."
        );
    }

    /// Two open: neither is dismissed by the code (the holder may have read
    /// only one); each is listed with its day, words and command.
    #[test]
    fn two_open_are_listed_never_dismissed_together() {
        let two = [alert("GRANT_CHANGED", Some(20_771)), alert("GRANT_CHANGED", Some(20_773))];
        let e = pick(&two, "GRANT_CHANGED", NOW).unwrap_err();
        assert!(e.starts_with("2 GRANT_CHANGED alerts are open. Dismiss them one at a time:\n"), "{e}");
        assert!(
            e.contains("  Mon 16 Nov: GRANT_CHANGED words.\n    validator alert dismiss GRANT_CHANGED:20773"),
            "{e}"
        );
        assert_eq!(pick(&two, "GRANT_CHANGED:20773", NOW).map(|a| a.cycle_day), Ok(Some(20_773)));
    }

    /// A GRANT_CHANGED that no longer needs the holder (its four days
    /// passed, never dismissed) isn't open here: weeks-old ones never make
    /// "2 are open".
    #[test]
    fn old_ones_that_need_nothing_are_left_out() {
        let mut old = alert("GRANT_CHANGED", Some(20_740));
        old.raised_unix = 20_740 * 86_400;
        let two = [old.clone(), alert("GRANT_CHANGED", Some(20_771))];
        assert_eq!(pick(&two, "GRANT_CHANGED", NOW).map(|a| a.cycle_day), Ok(Some(20_771)));
        // Named by id, or the only one left: still dismissed (validator
        // status lists it, with the command).
        assert_eq!(pick(&two, "GRANT_CHANGED:20740", NOW).map(|a| a.cycle_day), Ok(Some(20_740)));
        assert_eq!(pick(&[old], "GRANT_CHANGED", NOW).map(|a| a.cycle_day), Ok(Some(20_740)));
    }

    /// Two changes in one alert: never dismissed on its code alone. The
    /// words in full and the command with the raise they read.
    #[test]
    fn two_changes_need_the_raise_they_were_read_at() {
        let mut a = alert("GRANT_CHANGED", Some(20_771));
        a.message = "Your account's authorization changed. It adds key 09090909. Your account's authorization \
                     changed. It lists the same keys."
            .into();
        let e = unseen(&a).expect("two changes");
        assert!(e.starts_with("GRANT_CHANGED for Sat 14 Nov holds 2 changes: Your account's"), "{e}");
        assert!(
            e.ends_with(&format!("run: validator alert dismiss GRANT_CHANGED:20771 --raised {}", a.raised_unix)),
            "{e}"
        );
        assert!(unseen(&alert("GRANT_CHANGED", Some(20_771))).is_none());
    }

    /// Every other alert holds until its cause ends: never dismissed here,
    /// open or not (display: a dismissed DATA_STORE made Today say
    /// "Getting ready to sign" over a store that still won't open).
    #[test]
    fn other_codes_are_refused() {
        for code in ["DATA_STORE", "CLOCK", "KEY_ELSEWHERE", "UNSAFE_RELEASE", "KEY_EXCLUDED", "SPLIT"] {
            let e = pick(&[alert(code, None)], code, NOW).unwrap_err();
            assert_eq!(e, "Only GRANT_CHANGED can be dismissed. The other alerts end when their cause does.", "{code}");
        }
    }
}
