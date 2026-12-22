//! A proxy for Tor: the form `[tor] proxy` takes, and this computer's own
//! proxy setting as Tor would use it.
//!
//! Some networks let connections out only through a proxy program the
//! holder runs. Tor goes through it only once the holder chooses so
//! (`[tor] proxy`); the node never uses a proxy it found by itself.
//!
//! Tor (Arti) takes a proxy by IP address. Every release since rc.10 reads
//! `[tor] proxy` as `socks5://`, `socks4://`, `socks4a://` or `http://`
//! (HTTP CONNECT) and an IP address with its port, with no user name, so
//! [`check`] takes that form only: a file written here still starts an
//! older release.
//!
//! Where this computer's own proxy is read ([`detect_here`]):
//!
//! | System | Where |
//! | --- | --- |
//! | macOS | The network settings (`scutil --proxy`): SOCKS, then HTTPS, then HTTP |
//! | Windows | The Internet Options of the person signed in, which the app reads and sends ([`from_windows`]); the service runs as its own account and can't read them |
//! | Everywhere | `ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY` of the validator's own environment ([`from_env`]) |
//!
//! A PAC script is not read. A proxy named by a host name other than
//! `localhost`, or with a user name, is left out: Tor can't use it in this
//! form.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// What [`check`] says when the text isn't a proxy Tor can use.
pub const FORM: &str =
    "Use socks5://, socks4:// or http:// and an IP address with its port, such as http://127.0.0.1:7890.";

/// What [`check`] says of a proxy with a user name.
pub const NO_LOGIN: &str = "A proxy that asks for a user name and password can't be used for Tor yet.";

/// The schemes [`check`] takes, as every release since rc.10 reads them.
pub const SCHEMES: [&str; 4] = ["socks5", "socks4", "socks4a", "http"];

/// `text` as `[tor] proxy` keeps it: `scheme://IP:port`, the scheme in
/// lower case, `localhost` as `127.0.0.1`. A text without a scheme is an
/// HTTP proxy (Windows writes its proxy so).
///
/// # Errors
///
/// [`FORM`] or [`NO_LOGIN`], in words for the holder.
pub fn check(text: &str) -> Result<String, String> {
    let t = text.trim();
    let (scheme, rest) = match t.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_string(), t),
    };
    if !SCHEMES.contains(&scheme.as_str()) {
        return Err(FORM.into());
    }
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('@') {
        return Err(NO_LOGIN.into());
    }
    let addr = socket_addr_of(authority).ok_or_else(|| FORM.to_string())?;
    Ok(format!("{scheme}://{addr}"))
}

/// The proxy's address, of a value [`check`] takes.
pub fn socket_addr(proxy: &str) -> Option<SocketAddr> {
    let (_, rest) = proxy.trim().split_once("://")?;
    socket_addr_of(rest.strip_suffix('/').unwrap_or(rest))
}

/// `IP:port`, `[IPv6]:port` or `localhost:port`.
fn socket_addr_of(authority: &str) -> Option<SocketAddr> {
    if let Ok(a) = authority.parse::<SocketAddr>() {
        // An IPv6 zone (`%2`) is left out: Arti's parser refuses it, and a
        // start would then stop on it.
        let zoned = matches!(a, SocketAddr::V6(v) if v.scope_id() != 0 || v.flowinfo() != 0);
        return (a.port() != 0 && !zoned).then_some(a);
    }
    let (host, port) = authority.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    if host.eq_ignore_ascii_case("localhost") {
        return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    None
}

/// The proxy of Windows' Internet Options (`ProxyServer`, while
/// `ProxyEnable` is 1): `host:port` for every protocol, or a list such as
/// `http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891`, from
/// which HTTPS, then HTTP, then SOCKS (as SOCKS5). `host:port` alone is an
/// HTTP proxy.
pub fn from_windows(server: &str) -> Option<String> {
    let v = server.trim();
    if v.is_empty() {
        return None;
    }
    if !v.contains('=') {
        return check(v).ok();
    }
    let entry = |name: &str| {
        v.split(';').find_map(|e| {
            let (k, s) = e.split_once('=')?;
            (k.trim().eq_ignore_ascii_case(name) && !s.trim().is_empty()).then(|| s.trim().to_string())
        })
    };
    let http = |s: String| check(s.strip_prefix("http://").unwrap_or(&s)).ok();
    entry("https")
        .and_then(http)
        .or_else(|| entry("http").and_then(http))
        .or_else(|| entry("socks").and_then(|s| check(&format!("socks5://{s}")).ok()))
}

/// The proxy of `reg query` over Windows' Internet Options key: its
/// `ProxyEnable` and `ProxyServer` lines ([`from_windows`]).
pub fn from_reg_query(text: &str) -> Option<String> {
    let mut enabled = false;
    let mut server = None;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some("ProxyEnable"), Some("REG_DWORD")) => {
                enabled = words.next().is_some_and(|v| v.trim_start_matches("0x").trim_start_matches('0') == "1");
            }
            (Some("ProxyServer"), Some("REG_SZ")) => server = Some(words.collect::<Vec<_>>().join(" ")),
            _ => {}
        }
    }
    from_windows(&server.filter(|_| enabled)?)
}

/// The proxy of `scutil --proxy`'s answer: SOCKS (as SOCKS5), then HTTPS,
/// then HTTP, the first that is on (`SOCKSEnable : 1` with `SOCKSProxy`
/// and `SOCKSPort`, and the same for `HTTPS` and `HTTP`).
pub fn from_scutil(text: &str) -> Option<String> {
    let mut keys = std::collections::BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if let Some((k, v)) = line.split_once(" : ") {
            keys.entry(k.trim().to_string()).or_insert_with(|| v.trim().to_string());
        }
    }
    [("SOCKS", "socks5"), ("HTTPS", "http"), ("HTTP", "http")].iter().find_map(|(p, scheme)| {
        if keys.get(&format!("{p}Enable")).map(String::as_str) != Some("1") {
            return None;
        }
        let host = keys.get(&format!("{p}Proxy"))?;
        let port = keys.get(&format!("{p}Port"))?;
        let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.clone() };
        check(&format!("{scheme}://{host}:{port}")).ok()
    })
}

/// The proxy of the environment: `ALL_PROXY`, then `HTTPS_PROXY`, then
/// `HTTP_PROXY`, each in upper then lower case. `socks5h://` is taken as
/// `socks5://` (Tor's relays are addresses); `https://`, a proxy reached
/// over TLS, is left out.
pub fn from_env(var: impl Fn(&str) -> Option<String>) -> Option<String> {
    const NAMES: [&str; 6] = ["ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"];
    NAMES.iter().find_map(|&n| {
        let v = var(n)?;
        let v = v.trim();
        let v = match v.split_once("://") {
            // GNOME writes `socks://`, a SOCKS5 proxy.
            Some((s, r)) if s.eq_ignore_ascii_case("socks5h") || s.eq_ignore_ascii_case("socks") => {
                format!("socks5://{r}")
            }
            Some((s, _)) if s.eq_ignore_ascii_case("https") => return None,
            _ => v.to_string(),
        };
        check(&v).ok()
    })
}

/// This computer's own proxy, as this program can read it: macOS's network
/// settings, else the environment. On Windows, the Internet Options of the
/// account this program runs as (`reg query`): the person's own for the
/// command line, the service's own account for the service, which hears
/// the person's from the app instead.
pub fn detect_here() -> Option<String> {
    platform().or_else(|| from_env(|n| std::env::var(n).ok().filter(|v| !v.trim().is_empty())))
}

#[cfg(target_os = "macos")]
fn platform() -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/scutil").arg("--proxy").output().ok()?;
    from_scutil(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(windows)]
fn platform() -> Option<String> {
    use std::os::windows::process::CommandExt;
    // No console window for it (the app and the service have none).
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new(reg_exe()?)
        .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    from_reg_query(&String::from_utf8_lossy(&out.stdout))
}

/// Windows' reg.exe by its full path, from the registry's own record of
/// the Windows folder: by its bare name, the one beside this program would
/// run first, and another account may change that folder when the
/// validator is installed outside Program Files.
#[cfg(windows)]
fn reg_exe() -> Option<String> {
    let root = crate::winreg::machine_string(crate::winreg::CURRENT_VERSION, "SystemRoot")?;
    Some(format!(r"{}\System32\reg.exe", root.trim_end_matches('\\')))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn platform() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// reg.exe from the system folder, by its full path.
    #[cfg(windows)]
    #[test]
    fn reg_runs_from_the_system_folder() {
        let reg = reg_exe().unwrap();
        assert!(reg.to_ascii_lowercase().ends_with(r"\system32\reg.exe"), "{reg}");
        assert!(std::path::Path::new(&reg).is_absolute() && std::path::Path::new(&reg).is_file(), "{reg}");
    }

    #[test]
    fn the_form_is_the_one_every_release_since_rc10_reads() {
        assert_eq!(check("socks5://127.0.0.1:7891").unwrap(), "socks5://127.0.0.1:7891");
        assert_eq!(check(" HTTP://127.0.0.1:7890/ ").unwrap(), "http://127.0.0.1:7890");
        assert_eq!(check("127.0.0.1:7890").unwrap(), "http://127.0.0.1:7890");
        assert_eq!(check("socks5://localhost:1080").unwrap(), "socks5://127.0.0.1:1080");
        assert_eq!(check("socks4a://[::1]:9050").unwrap(), "socks4a://[::1]:9050");
        assert_eq!(check("http://192.0.2.7:3128").unwrap(), "http://192.0.2.7:3128");
        assert_eq!(check("socks5://user:secret@127.0.0.1:1080").unwrap_err(), NO_LOGIN);
        for bad in [
            "",
            "https://127.0.0.1:7890",
            "socks5h://127.0.0.1:1080",
            "http://proxy.example:3128",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:7890/path",
            "ftp://127.0.0.1:21",
            "socks5://[fe80::1%2]:1080",
        ] {
            assert_eq!(check(bad).unwrap_err(), FORM, "{bad:?}");
        }
        assert_eq!(socket_addr("http://127.0.0.1:7890"), Some("127.0.0.1:7890".parse().unwrap()));
        assert_eq!(socket_addr("socks5://[::1]:1080"), Some("[::1]:1080".parse().unwrap()));
    }

    /// Whatever [`check`] keeps passes the config file's own check, which
    /// rc.10 and later run at start.
    #[test]
    fn what_it_keeps_starts_every_release_since_rc10() {
        for v in ["socks5://127.0.0.1:7891", "localhost:7890", "socks4://[::1]:9050", "socks4a://192.0.2.9:1080"] {
            let kept = check(v).unwrap();
            let prefix = ["socks5://", "socks4://", "socks4a://", "http://"].iter().find_map(|s| kept.strip_prefix(s));
            assert!(prefix.is_some_and(|a| a.parse::<SocketAddr>().is_ok()), "{kept}");
        }
    }

    /// Windows' Internet Options as proxy programs write them: one
    /// `host:port` (an HTTP proxy), or a list by protocol.
    #[test]
    fn windows_internet_options() {
        assert_eq!(from_windows("127.0.0.1:7890").as_deref(), Some("http://127.0.0.1:7890"));
        assert_eq!(from_windows("localhost:10809").as_deref(), Some("http://127.0.0.1:10809"));
        assert_eq!(from_windows("http://127.0.0.1:7890").as_deref(), Some("http://127.0.0.1:7890"));
        assert_eq!(
            from_windows("http=127.0.0.1:7890;https=127.0.0.1:7899;socks=127.0.0.1:7891").as_deref(),
            Some("http://127.0.0.1:7899")
        );
        assert_eq!(from_windows("ftp=192.0.2.8:21;socks=127.0.0.1:1080").as_deref(), Some("socks5://127.0.0.1:1080"));
        assert_eq!(from_windows("proxy.corp.example:8080"), None);
        assert_eq!(from_windows(""), None);
        let reg = "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    \
                   ProxyEnable    REG_DWORD    0x1\r\n    ProxyServer    REG_SZ    127.0.0.1:7890\r\n    \
                   ProxyOverride    REG_SZ    localhost;127.*;<local>\r\n";
        assert_eq!(from_reg_query(reg).as_deref(), Some("http://127.0.0.1:7890"));
        assert_eq!(from_reg_query(&reg.replace("0x1", "0x0")), None);
        assert_eq!(from_reg_query("    ProxyEnable    REG_DWORD    0x1\r\n"), None);
    }

    /// macOS's network settings with a proxy program in system-proxy mode:
    /// the SOCKS entry first.
    #[test]
    fn macos_network_settings() {
        let all = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : 127.0.0.1\n    1 : localhost\n  }\n  \
                   HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n  \
                   HTTPSPort : 7890\n  HTTPSProxy : 127.0.0.1\n  SOCKSEnable : 1\n  SOCKSPort : 7890\n  \
                   SOCKSProxy : 127.0.0.1\n}\n";
        assert_eq!(from_scutil(all).as_deref(), Some("socks5://127.0.0.1:7890"));
        let https = all.replace("SOCKSEnable : 1", "SOCKSEnable : 0");
        assert_eq!(from_scutil(&https).as_deref(), Some("http://127.0.0.1:7890"));
        let none = https.replace("HTTPSEnable : 1", "HTTPSEnable : 0").replace("HTTPEnable : 1", "HTTPEnable : 0");
        assert_eq!(from_scutil(&none), None);
        let pac = "<dictionary> {\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://127.0.0.1/p.pac\n}";
        assert_eq!(from_scutil(pac), None);
        let named = all.replace("SOCKSProxy : 127.0.0.1", "SOCKSProxy : proxy.example");
        assert_eq!(from_scutil(&named).as_deref(), Some("http://127.0.0.1:7890"));
    }

    #[test]
    fn the_environment() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |n: &str| pairs.iter().find(|(k, _)| *k == n).map(|(_, v)| (*v).to_string())
        };
        assert_eq!(
            from_env(env(&[("ALL_PROXY", "socks5h://127.0.0.1:7891")])).as_deref(),
            Some("socks5://127.0.0.1:7891")
        );
        assert_eq!(
            from_env(env(&[("https_proxy", "http://127.0.0.1:7890"), ("HTTP_PROXY", "http://127.0.0.1:1")])).as_deref(),
            Some("http://127.0.0.1:7890")
        );
        assert_eq!(
            from_env(env(&[("all_proxy", "socks://127.0.0.1:1080/")])).as_deref(),
            Some("socks5://127.0.0.1:1080")
        );
        assert_eq!(from_env(env(&[("HTTPS_PROXY", "https://127.0.0.1:443")])), None);
        assert_eq!(from_env(env(&[("HTTPS_PROXY", "http://u:p@127.0.0.1:3128")])), None);
        assert_eq!(from_env(env(&[])), None);
    }
}
