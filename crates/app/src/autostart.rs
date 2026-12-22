//! Start at login, per user, switched off and on from the menu.
//!
//! - Windows: the value "6529 Validator" under
//!   `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, which runs
//!   `"<app>" --background`. Task Manager's Startup tab switches such an
//!   entry off with a flag under `...\Explorer\StartupApproved\Run`; the
//!   menu's check mark honours it, and switching on from the menu clears it.
//! - macOS: `~/Library/LaunchAgents/io.6529.validator.app.plist`, which
//!   launchd runs at login (no KeepAlive: Quit stays quit until the next
//!   login).

use std::path::Path;

/// The Run value's name, as Task Manager's Startup tab shows it.
pub const RUN_VALUE: &str = "6529 Validator";
/// `HKCU\` + this: the per-user Run key.
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// `HKCU\` + this: Task Manager's on/off flags for the Run key's entries.
pub const APPROVED_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
/// The app's own LaunchAgent label on macOS.
pub const MAC_LABEL: &str = "io.6529.validator.app";
/// The flag that starts the app in the tray, without a window.
pub const BACKGROUND: &str = "--background";

/// The Run value's command line.
pub fn run_command(app: &Path) -> String {
    format!("\"{}\" {BACKGROUND}", app.display())
}

/// Whether a StartupApproved flag leaves the entry on: Task Manager writes
/// 12 bytes whose first is even when on (02, 06) and odd when off (03, 07).
/// No flag means on.
pub fn approved(flag: Option<&[u8]>) -> bool {
    flag.and_then(|b| b.first()).is_none_or(|b| b & 1 == 0)
}

/// A click on Start at login ([`after_click`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Click {
    /// Start at login from now on.
    pub on: bool,
    /// The item's tick was set back to what is set before the click
    /// arrived: read from the tick, the click would have undone itself.
    pub raced: bool,
}

/// Start at login after a click on its menu item: the other of what is set
/// now (`on_file`: the Run value Task Manager leaves on, or the login
/// item's file). Never the item's tick (`ticked`): the menu flips it itself
/// before the click arrives, and a look at the service meanwhile sets it
/// back to the file's state, so it may already say either. The tick only
/// tells whether that happened.
pub fn after_click(on_file: bool, ticked: bool) -> Click {
    Click { on: !on_file, raced: ticked == on_file }
}

/// The macOS LaunchAgent that starts the app at login.
pub fn mac_plist(app_binary: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- 6529 Validator: the app in the menu bar at login (its menu, Start at login). -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{MAC_LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{}</string>
		<string>{BACKGROUND}</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#,
        xml(&app_binary.display().to_string())
    )
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_run_value_quotes_the_path() {
        assert_eq!(
            run_command(Path::new(r"C:\Program Files\6529 Validator\validator-app.exe")),
            r#""C:\Program Files\6529 Validator\validator-app.exe" --background"#
        );
    }

    #[test]
    fn task_managers_flag() {
        assert!(approved(None));
        assert!(approved(Some(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])));
        assert!(approved(Some(&[6, 0, 0, 0])));
        assert!(!approved(Some(&[3, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])));
        assert!(!approved(Some(&[7])));
        assert!(approved(Some(&[])));
    }

    /// A click turns over what is set, whatever the tick says by then: the
    /// menu's own flip (it agrees), or a look that set it back first, which
    /// the click says.
    #[test]
    fn a_click_on_start_at_login_turns_over_what_is_set() {
        assert_eq!(after_click(false, true), Click { on: true, raced: false }, "the menu's flip");
        assert_eq!(after_click(true, false), Click { on: false, raced: false }, "the menu's flip");
        assert_eq!(after_click(false, false), Click { on: true, raced: true }, "set back first");
        assert_eq!(after_click(true, true), Click { on: false, raced: true }, "set back first");
    }

    #[test]
    fn the_mac_agent_runs_the_app_in_the_menu_bar() {
        let p = mac_plist(Path::new("/Applications/6529 Validator.app/Contents/MacOS/validator-app"));
        assert!(p.contains("<string>io.6529.validator.app</string>"));
        assert!(p.contains("<string>/Applications/6529 Validator.app/Contents/MacOS/validator-app</string>"));
        assert!(p.contains("<string>--background</string>"));
        assert!(p.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(!p.contains("KeepAlive"), "Quit stays quit");
        assert!(mac_plist(Path::new("/A&B/<x>")).contains("/A&amp;B/&lt;x&gt;"));
    }
}
