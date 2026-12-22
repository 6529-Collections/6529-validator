//! `validator tor proxy` (rc.13): the proxy Tor goes through, from a
//! terminal, as Settings › Privacy sets it. Some networks let connections out
//! only through a proxy program on this computer; Tor goes through it only
//! once the holder chooses so. The running validator writes `[tor] proxy`
//! and puts it in place at once (`Configure` with `tor_proxy`).

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use node_api::status::{ControlCommand, ControlReply};
use serde_json::json;
use std::time::Duration;

/// What the holder asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ask {
    /// Show the proxy.
    Show,
    /// Tor through this proxy.
    Use(String),
    /// Tor through this computer's own proxy.
    System,
    /// Tor directly again.
    Off,
}

fn ask_of(p: &Parsed) -> Res<Ask> {
    let url = p.positional.first();
    let asked = [url.is_some(), p.has("--system"), p.has("--off")].iter().filter(|x| **x).count();
    if asked > 1 {
        return Err(Fail::usage("give one of a proxy, --system or --off"));
    }
    Ok(match url {
        Some(u) => Ask::Use(node_api::proxy::check(u).map_err(Fail::usage)?),
        None if p.has("--system") => Ask::System,
        None if p.has("--off") => Ask::Off,
        None => Ask::Show,
    })
}

/// The proxy without its scheme, as the words say it.
fn address(proxy: &str) -> String {
    node_api::proxy::socket_addr(proxy).map_or_else(|| proxy.to_string(), |a| a.to_string())
}

/// `validator tor proxy`.
pub fn run(p: &Parsed) -> Res<()> {
    let ask = ask_of(p)?;
    let data = common::found_data_dir(p);
    common::readable(&data, "tor proxy", &[])?;
    let api = Api::from_data_dir(&data)
        .map_err(|_| {
            Fail::waiting(format!(
                "the validator isn't running. Open 6529 Validator to start it, or run `validator run{}`",
                common::data_dir_flag(&data)
            ))
        })?
        .with_timeout(Duration::from_secs(70));
    let st = api.status().map_err(|e| Fail::waiting(format!("the validator isn't running ({e})")))?;
    // This computer's own proxy: the node's word (macOS, or the app's for
    // Windows), else this command's own reading, which runs as the person.
    let system = st.tor.system_proxy.clone().or_else(node_api::proxy::detect_here);
    let json = p.has("--json");
    let value = match ask {
        Ask::Show => {
            if json {
                common::print_json(&json!({
                    "tor": st.tor.enabled,
                    "proxy": st.tor.proxy_url,
                    "system_proxy": system,
                }));
                return Ok(());
            }
            if !st.tor.enabled {
                println!("Tor is off in this validator's settings.");
            } else {
                match (&st.tor.proxy_url, st.tor.proxy) {
                    (Some(u), _) => println!("Tor goes through the proxy at {}.", address(u)),
                    // An older validator says that, not where.
                    (None, Some(true)) => println!("Tor goes through a proxy (config.toml, [tor] proxy)."),
                    _ => println!("Tor connects directly, through no proxy."),
                }
            }
            match &system {
                Some(s) if st.tor.proxy_url.as_ref() != Some(s) => println!(
                    "This computer's proxy is at {}. To use it for Tor: validator tor proxy --system{}",
                    address(s),
                    common::data_dir_flag(&data)
                ),
                Some(_) => {}
                None => println!("This computer's settings name no proxy Tor can use."),
            }
            return Ok(());
        }
        Ask::Use(u) => u,
        Ask::System => system.ok_or_else(|| {
            Fail::failed(
                "this computer's settings name no proxy Tor can use. Give one: validator tor proxy \
                 http://127.0.0.1:7890",
            )
        })?,
        Ask::Off => String::new(),
    };
    // A validator before rc.13 ignores the field it doesn't know: it would
    // answer as if it took it.
    if api.setup().is_ok_and(|s| !s.configurable.iter().any(|f| f == "tor_proxy")) {
        return Err(Fail::failed(
            "the running validator is older than 0.1.0-rc.13 and can't set a proxy for Tor. Update it, or set [tor] \
             proxy in config.toml and restart it",
        ));
    }
    let command: ControlCommand = serde_json::from_value(json!({ "command": "configure", "tor_proxy": value }))
        .map_err(|e| Fail::failed(e.to_string()))?;
    let (restart, warnings) = match api.control(&command) {
        Ok(ControlReply::Configured { restart, warnings }) => (restart, warnings),
        Ok(other) => return Err(Fail::failed(format!("the running validator gave an unexpected answer: {other:?}"))),
        Err(ApiError::NotRunning(m)) => return Err(Fail::waiting(format!("the validator isn't running ({m})"))),
        Err(e) => return Err(Fail::failed(e.to_string())),
    };
    // A change still being put in place after the wait goes on by itself.
    let going = warnings.iter().find(|w| w.contains("goes on by itself"));
    if json {
        common::print_json(&json!({
            "proxy": (!value.is_empty()).then_some(&value),
            "in_effect": !restart && going.is_none(),
        }));
    } else if let Some(w) = going {
        println!("Saved. {w}");
    } else {
        println!("{}", done_words(&value, restart));
    }
    Ok(())
}

/// What it says once the running validator took the change.
fn done_words(value: &str, restart: bool) -> String {
    match (value.is_empty(), restart) {
        (true, false) => "Tor connects directly again.".into(),
        (true, true) => "Saved. Tor connects directly from the validator's next start.".into(),
        (false, false) => format!(
            "Tor goes through the proxy at {} from now on. The proxy sees that this computer connects to Tor, never \
             what it sends.",
            address(value)
        ),
        (false, true) => {
            format!("Saved. Tor goes through the proxy at {} from the validator's next start.", address(value))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(args: &str) -> Res<Ask> {
        let a: Vec<String> = args.split_whitespace().map(str::to_string).collect();
        let p = crate::cli::parse(&crate::cli::TOR_PROXY, &a).map_err(Fail::usage)?;
        ask_of(&p)
    }

    #[test]
    fn one_ask_at_a_time_in_the_form_config_keeps() {
        assert_eq!(parsed("").unwrap(), Ask::Show);
        assert_eq!(parsed("localhost:7890").unwrap(), Ask::Use("http://127.0.0.1:7890".into()));
        assert_eq!(parsed("socks5://127.0.0.1:7891").unwrap(), Ask::Use("socks5://127.0.0.1:7891".into()));
        assert_eq!(parsed("--system").unwrap(), Ask::System);
        assert_eq!(parsed("--off --json").unwrap(), Ask::Off);
        assert!(parsed("--off --system").is_err());
        assert!(parsed("http://127.0.0.1:7890 --off").is_err());
        assert!(parsed("http://proxy.example:3128").is_err(), "a host name Tor can't use");
    }

    #[test]
    fn it_says_what_changed_and_when() {
        assert_eq!(done_words("", false), "Tor connects directly again.");
        assert!(done_words("http://127.0.0.1:7890", false).starts_with("Tor goes through the proxy at 127.0.0.1:7890"));
        assert!(done_words("socks5://127.0.0.1:7891", true).contains("next start"));
    }
}
