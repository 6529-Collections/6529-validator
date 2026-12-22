//! What a direct call takes from this machine (B119): the operating
//! system's root certificates beside Mozilla's, and the system's HTTPS
//! proxy. Calls through Tor use neither: their TLS ends at the server,
//! beyond any firewall here (node-outbound's `TorHttp`).
//!
//! **Roots.** A firewall that inspects TLS, as many office networks do,
//! signs every server's certificate with a root the IT department installs
//! in each computer's store. With Mozilla's roots alone, every direct call
//! then fails. [`DirectSettings::system`] trusts both: Mozilla's
//! (webpki-root-certs) and the system's (rustls-native-certs: Windows' ROOT
//! store, the macOS keychains' trust settings, the CA bundle on Linux, or
//! `SSL_CERT_FILE` and `SSL_CERT_DIR` when set). That firewall can then read
//! and change what this node reads directly. It still cannot make the node
//! accept a forgery: every header links to the light client's verified
//! anchor, every receipt rebuilds its header's root, and the light client
//! takes only what the beacon chain's sync committee signed (P27 §3.1).
//!
//! **Proxy.** [`SystemProxy::detect`] reads, in this order:
//!
//! | Where | What |
//! | --- | --- |
//! | The environment | `HTTPS_PROXY`, `ALL_PROXY`, `HTTP_PROXY` (either case), and `NO_PROXY` |
//! | Windows, Internet Options | `ProxyEnable`, `ProxyServer`, `ProxyOverride` of the account the validator runs as, then the machine's when a policy makes them per machine |
//! | Windows, WinHTTP | The machine's default (`netsh winhttp set proxy`), which services use |
//! | macOS | The network settings' HTTPS proxy and its exceptions (`scutil --proxy`) |
//!
//! Only an HTTP or HTTPS proxy is used (a CONNECT tunnel, so TLS still ends
//! at the server). A proxy auto-config (PAC) script is not read, and a
//! proxy that asks for NTLM or Kerberos is not answered. Local hosts never
//! go through the proxy: loopback, private and link-local addresses,
//! `localhost`, `*.localhost` and `*.local` ([`is_local_host`]), so the
//! operator's own node on this machine or the LAN is reached as before.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};
use ureq::tls::{Certificate, RootCerts, TlsConfig};

/// The roots and the proxy a direct call uses.
#[derive(Clone)]
pub struct DirectSettings {
    roots: Arc<Vec<Certificate<'static>>>,
    system_roots: usize,
    proxy: Option<SystemProxy>,
}

impl DirectSettings {
    /// This machine's: Mozilla's roots and the system's, and the system's
    /// proxy, read once per process.
    #[must_use]
    pub fn system() -> DirectSettings {
        static SYSTEM: OnceLock<DirectSettings> = OnceLock::new();
        SYSTEM
            .get_or_init(|| {
                let native = rustls_native_certs::load_native_certs();
                let der: Vec<Vec<u8>> = native.certs.iter().map(|c| c.as_ref().to_vec()).collect();
                DirectSettings::builtin().with_roots(&der).with_proxy(SystemProxy::detect())
            })
            .clone()
    }

    /// Mozilla's roots alone and no proxy, as before B119.
    #[must_use]
    pub fn builtin() -> DirectSettings {
        let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().map(|c| Certificate::from_der(c).to_owned());
        DirectSettings { roots: Arc::new(roots.collect()), system_roots: 0, proxy: None }
    }

    /// These roots too (DER), each once.
    #[must_use]
    pub fn with_roots(mut self, der: &[Vec<u8>]) -> DirectSettings {
        let mut seen: BTreeSet<Vec<u8>> = self.roots.iter().map(|c| c.der().to_vec()).collect();
        let mut roots = self.roots.as_ref().clone();
        for d in der {
            if seen.insert(d.clone()) {
                roots.push(Certificate::from_der(d).to_owned());
                self.system_roots += 1;
            }
        }
        self.roots = Arc::new(roots);
        self
    }

    /// This proxy, or none.
    #[must_use]
    pub fn with_proxy(mut self, proxy: Option<SystemProxy>) -> DirectSettings {
        self.proxy = proxy;
        self
    }

    /// The roots trusted beside Mozilla's: the system's not already among
    /// them.
    #[must_use]
    pub fn system_roots(&self) -> usize {
        self.system_roots
    }

    /// The proxy, if there is one.
    #[must_use]
    pub fn proxy(&self) -> Option<&SystemProxy> {
        self.proxy.as_ref()
    }

    /// One line for the log: the roots and the proxy, never credentials.
    #[must_use]
    pub fn describe(&self) -> String {
        let proxy = match &self.proxy {
            Some(p) => format!("through the proxy {} ({})", p.authority(), p.source),
            None => "no proxy".into(),
        };
        format!("direct calls: Mozilla's roots and {} from this system; {proxy}", self.system_roots)
    }

    fn tls(&self) -> TlsConfig {
        TlsConfig::builder().root_certs(RootCerts::Specific(self.roots.clone())).build()
    }
}

impl std::fmt::Debug for DirectSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectSettings")
            .field("roots", &self.roots.len())
            .field("system_roots", &self.system_roots)
            .field("proxy", &self.proxy)
            .finish()
    }
}

/// The agent of a direct call: one through the proxy, and one for local
/// hosts and the proxy's exceptions ([`SystemProxy::bypasses`]).
#[derive(Clone, Debug)]
pub struct DirectAgents {
    plain: ureq::Agent,
    proxied: Option<(ureq::Agent, SystemProxy)>,
}

/// An agent's configuration as its caller wants it, before the roots and
/// the proxy are set.
pub type Configure = fn(
    ureq::config::ConfigBuilder<ureq::typestate::AgentScope>,
) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope>;

impl DirectAgents {
    /// Agents over `settings`, each configured by `configure` first.
    #[must_use]
    pub fn new(settings: &DirectSettings, configure: Configure) -> DirectAgents {
        Self::build(settings, configure, ureq::Agent::new_with_config)
    }

    /// The same agents with `layer` over every connection they open, as
    /// node-outbound's streamed fetches put a limit on each wait for data.
    #[must_use]
    pub fn layered<L>(settings: &DirectSettings, configure: Configure, layer: L) -> DirectAgents
    where
        L: ureq::unversioned::transport::Connector<Box<dyn ureq::unversioned::transport::Transport>> + Clone,
    {
        Self::build(settings, configure, |config| {
            let connector = ureq::unversioned::transport::Connector::chain(
                ureq::unversioned::transport::DefaultConnector::new(),
                layer.clone(),
            );
            ureq::Agent::with_parts(config, connector, ureq::unversioned::resolver::DefaultResolver::default())
        })
    }

    fn build(
        settings: &DirectSettings,
        configure: Configure,
        agent: impl Fn(ureq::config::Config) -> ureq::Agent,
    ) -> DirectAgents {
        let build = |proxy: Option<ureq::Proxy>| {
            agent(configure(ureq::Agent::config_builder()).tls_config(settings.tls()).proxy(proxy).build())
        };
        let proxied = settings.proxy.as_ref().and_then(|p| {
            let proxy = ureq::Proxy::new(&p.url).ok()?;
            Some((build(Some(proxy)), p.clone()))
        });
        DirectAgents { plain: build(None), proxied }
    }

    /// The agent for `url`: through the proxy unless its host bypasses it.
    #[must_use]
    pub fn agent(&self, url: &str) -> &ureq::Agent {
        match (&self.proxied, host_of(url)) {
            (Some((agent, p)), Some(host)) if !p.bypasses(&host) => agent,
            _ => &self.plain,
        }
    }

    /// Whether a call to `url` goes through the proxy.
    #[must_use]
    pub fn proxied(&self, url: &str) -> bool {
        !std::ptr::eq(self.agent(url), &self.plain)
    }
}

/// The host of `url`: lower case, without brackets or a trailing dot.
#[must_use]
pub fn host_of(url: &str) -> Option<String> {
    let uri: ureq::http::Uri = url.parse().ok()?;
    let host = uri.host()?;
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Whether `host` is this machine or its network: `localhost`,
/// `*.localhost`, `*.local`, or a loopback, private, link-local, unique
/// local or unspecified address. Such a call never goes through a proxy.
#[must_use]
pub fn is_local_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let h = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(&h);
    if h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => local_v4(a),
        Ok(IpAddr::V6(a)) => {
            a.to_ipv4_mapped().is_some_and(local_v4)
                || a.is_loopback()
                || a.is_unspecified()
                || (a.segments()[0] & 0xfe00) == 0xfc00
                || (a.segments()[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

fn local_v4(a: Ipv4Addr) -> bool {
    a.is_loopback() || a.is_private() || a.is_link_local() || a.is_unspecified()
}

/// Where a [`SystemProxy`] came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxySource {
    /// `HTTPS_PROXY`, `ALL_PROXY` or `HTTP_PROXY`.
    Environment(&'static str),
    /// Windows' Internet Options of the account the validator runs as.
    WindowsUser,
    /// Windows' Internet Options, set per machine by a policy.
    WindowsMachine,
    /// WinHTTP's default proxy (`netsh winhttp set proxy`).
    WinHttp,
    /// The macOS network settings.
    MacOs,
}

impl std::fmt::Display for ProxySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxySource::Environment(v) => write!(f, "{v}"),
            ProxySource::WindowsUser => write!(f, "Windows Internet Options"),
            ProxySource::WindowsMachine => write!(f, "Windows Internet Options, per machine"),
            ProxySource::WinHttp => write!(f, "WinHTTP"),
            ProxySource::MacOs => write!(f, "macOS network settings"),
        }
    }
}

/// An HTTP or HTTPS proxy the system names, and the hosts it does not
/// serve.
#[derive(Clone, PartialEq, Eq)]
pub struct SystemProxy {
    /// `http://host:port` or `https://host:port`, with any credentials.
    url: String,
    authority: String,
    /// Where it came from.
    pub source: ProxySource,
    bypass: Vec<String>,
    /// Dotless names bypass it (Windows' `<local>`, macOS's "exclude
    /// simple hostnames").
    simple_names: bool,
}

impl std::fmt::Debug for SystemProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemProxy")
            .field("authority", &self.authority)
            .field("source", &self.source)
            .field("bypass", &self.bypass)
            .field("simple_names", &self.simple_names)
            .finish_non_exhaustive()
    }
}

impl SystemProxy {
    /// A proxy from `value` (`http://host:port`, `https://host:port`,
    /// `host:port`, with optional `user:password@`), bypassed for the hosts
    /// of `bypass` (comma, semicolon or space separated). `None` for an
    /// empty value, another scheme (SOCKS) or no host.
    #[must_use]
    pub fn parse(value: &str, bypass: &str, source: ProxySource) -> Option<SystemProxy> {
        let v = value.trim();
        if v.is_empty() {
            return None;
        }
        let (scheme, rest) = match v.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => ("http".to_string(), v),
        };
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let rest = rest.split(['/', '?', '#']).next().unwrap_or("");
        let authority = rest.rsplit_once('@').map_or(rest, |(_, a)| a).to_string();
        let host = authority.rsplit_once(':').filter(|(_, p)| p.parse::<u16>().is_ok()).map_or(&*authority, |(h, _)| h);
        if host.trim_matches(['[', ']']).is_empty() {
            return None;
        }
        let url = format!("{scheme}://{rest}");
        ureq::Proxy::new(&url).ok()?;
        let mut simple_names = false;
        let mut list = Vec::new();
        for entry in bypass.split([',', ';', ' ', '\t', '\n']).map(str::trim).filter(|e| !e.is_empty()) {
            if entry.eq_ignore_ascii_case("<local>") {
                simple_names = true;
            } else {
                list.push(entry.to_ascii_lowercase());
            }
        }
        Some(SystemProxy { url, authority, source, bypass: list, simple_names })
    }

    /// `host:port`, without credentials.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Whether a call to `host` goes around the proxy: a local host
    /// ([`is_local_host`]), a dotless name when the system says so, or a
    /// match of the exceptions: `*` (all), an exact host, `.example.com`
    /// or `*.example.com` or `example.com` (it and its subdomains), a
    /// pattern with `*` (`10.*`), or an address range (`10.0.0.0/8`).
    #[must_use]
    pub fn bypasses(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        let h = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(&h).to_string();
        if is_local_host(&h) || (self.simple_names && !h.contains('.') && !h.contains(':')) {
            return true;
        }
        self.bypass.iter().any(|p| bypass_matches(p, &h))
    }

    /// The system's proxy, from the places in the module's table, first
    /// found first.
    #[must_use]
    pub fn detect() -> Option<SystemProxy> {
        from_env(|k| std::env::var(k).ok()).or_else(platform)
    }
}

/// One exception of a bypass list against a lower-case host.
fn bypass_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim_end_matches('.');
    if p == "*" {
        return true;
    }
    if let Some((net, bits)) = p.split_once('/') {
        return in_range(net, bits, host);
    }
    let p = p.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(p);
    // A port in the pattern is not compared: calls are to 443 or the
    // server's own port, and an exception names the host.
    let p = match p.rsplit_once(':') {
        Some((h, port)) if port.parse::<u16>().is_ok() && !h.contains(':') => h,
        _ => p,
    };
    if let Some(suffix) = p.strip_prefix("*.").or_else(|| p.strip_prefix('.')) {
        if !suffix.contains('*') {
            return host == suffix || host.ends_with(&format!(".{suffix}"));
        }
    }
    if p.contains('*') {
        return glob(p.as_bytes(), host.as_bytes());
    }
    host == p || (p.parse::<IpAddr>().is_err() && host.ends_with(&format!(".{p}")))
}

/// `*` matches any run of characters.
fn glob(p: &[u8], s: &[u8]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| glob(rest, &s[i..])),
        Some((c, rest)) => s.split_first().is_some_and(|(d, srest)| c == d && glob(rest, srest)),
    }
}

/// Whether `host`, an address, is in `net/bits`.
fn in_range(net: &str, bits: &str, host: &str) -> bool {
    let net = net.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(net);
    let (Ok(net), Ok(bits), Ok(addr)) = (net.parse::<IpAddr>(), bits.parse::<u32>(), host.parse::<IpAddr>()) else {
        return false;
    };
    match (net, addr) {
        (IpAddr::V4(n), IpAddr::V4(a)) if bits <= 32 => {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) if bits <= 128 => {
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

/// The proxy of the environment: `HTTPS_PROXY`, then `ALL_PROXY`, then
/// `HTTP_PROXY`, each in upper then lower case; `NO_PROXY` for the
/// exceptions.
fn from_env(var: impl Fn(&str) -> Option<String>) -> Option<SystemProxy> {
    const NAMES: [&str; 6] = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"];
    let bypass = var("NO_PROXY").or_else(|| var("no_proxy")).unwrap_or_default();
    NAMES.iter().find_map(|&n| SystemProxy::parse(&var(n)?, &bypass, ProxySource::Environment(n)))
}

/// Windows' `ProxyServer` value: `host:port` for every protocol, or a
/// list such as `http=a:80;https=b:443`, from which the `https` entry.
#[must_use]
pub fn windows_proxy_server(value: &str) -> Option<&str> {
    let v = value.trim();
    if !v.contains('=') {
        return (!v.is_empty()).then_some(v);
    }
    v.split(';').find_map(|e| {
        let (k, server) = e.split_once('=')?;
        (k.trim().eq_ignore_ascii_case("https") && !server.trim().is_empty()).then(|| server.trim())
    })
}

/// WinHTTP's default proxy, from the `WinHttpSettings` value: four
/// little-endian 32-bit words (a size, a counter, the flags, the proxy's
/// length), the proxy, then the bypass list's length and the list. Flag 2
/// means a proxy is set; `netsh winhttp reset proxy` leaves flag 1 alone.
#[must_use]
pub fn winhttp_settings(blob: &[u8]) -> Option<(String, String)> {
    let word = |at: usize| -> Option<u32> {
        let b = blob.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let flags = word(8)?;
    if flags & 2 == 0 {
        return None;
    }
    let len = usize::try_from(word(12)?).ok()?;
    let proxy = blob.get(16..16usize.checked_add(len)?)?;
    let at = 16 + len;
    let bypass = match word(at).and_then(|n| usize::try_from(n).ok()) {
        Some(n) => blob.get(at + 4..(at + 4).checked_add(n)?).unwrap_or_default(),
        None => &[],
    };
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim_end_matches('\0').trim().to_string();
    let proxy = text(proxy);
    (!proxy.is_empty()).then(|| (proxy, text(bypass)))
}

/// The HTTPS proxy of `scutil --proxy`'s answer: `HTTPSEnable : 1`,
/// `HTTPSProxy`, `HTTPSPort`, `ExceptionsList` and
/// `ExcludeSimpleHostnames`.
#[must_use]
pub fn scutil_proxy(text: &str) -> Option<SystemProxy> {
    let mut enabled = false;
    let (mut host, mut port) = (None, None);
    let mut exceptions = Vec::new();
    let mut simple = false;
    let mut in_exceptions = false;
    for line in text.lines().map(str::trim) {
        if in_exceptions {
            if line.starts_with('}') {
                in_exceptions = false;
            } else if let Some((_, v)) = line.split_once(" : ") {
                exceptions.push(v.trim().to_string());
            }
            continue;
        }
        let Some((k, v)) = line.split_once(" : ") else { continue };
        match k.trim() {
            "HTTPSEnable" => enabled = v.trim() == "1",
            "HTTPSProxy" => host = Some(v.trim().to_string()),
            "HTTPSPort" => port = v.trim().parse::<u16>().ok(),
            "ExcludeSimpleHostnames" => simple = v.trim() == "1",
            "ExceptionsList" => in_exceptions = v.trim().starts_with("<array>"),
            _ => {}
        }
    }
    let host = host.filter(|_| enabled)?;
    let authority = match port {
        Some(p) => format!("{host}:{p}"),
        None => host,
    };
    let mut bypass = exceptions.join(",");
    if simple {
        bypass.push_str(",<local>");
    }
    SystemProxy::parse(&authority, &bypass, ProxySource::MacOs)
}

#[cfg(windows)]
fn platform() -> Option<SystemProxy> {
    use windows_registry::{CURRENT_USER, LOCAL_MACHINE};
    const SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let options = |key: &windows_registry::Key, source: ProxySource| -> Option<SystemProxy> {
        let k = key.open(SETTINGS).ok()?;
        if k.get_u32("ProxyEnable").ok()? != 1 {
            return None;
        }
        let server = k.get_string("ProxyServer").ok()?;
        let bypass = k.get_string("ProxyOverride").unwrap_or_default();
        SystemProxy::parse(windows_proxy_server(&server)?, &bypass, source)
    };
    let per_machine = LOCAL_MACHINE
        .open(r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings")
        .and_then(|k| k.get_u32("ProxySettingsPerUser"))
        .is_ok_and(|v| v == 0);
    let user = if per_machine { None } else { options(CURRENT_USER, ProxySource::WindowsUser) };
    user.or_else(|| per_machine.then(|| options(LOCAL_MACHINE, ProxySource::WindowsMachine)).flatten()).or_else(|| {
        let blob = LOCAL_MACHINE.open(format!(r"{SETTINGS}\Connections")).ok()?.get_value("WinHttpSettings").ok()?;
        let (server, bypass) = winhttp_settings(&blob)?;
        SystemProxy::parse(windows_proxy_server(&server)?, &bypass, ProxySource::WinHttp)
    })
}

#[cfg(target_os = "macos")]
fn platform() -> Option<SystemProxy> {
    let out = std::process::Command::new("/usr/sbin/scutil").arg("--proxy").output().ok()?;
    scutil_proxy(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn platform() -> Option<SystemProxy> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_hosts_are_this_machine_and_its_network() {
        for h in ["localhost", "node.localhost", "nas.local", "127.0.0.1", "10.1.2.3", "192.168.0.9", "172.16.0.1"] {
            assert!(is_local_host(h), "{h}");
        }
        for h in ["169.254.1.1", "::1", "[::1]", "fd00::1", "fe80::1", "::ffff:192.168.1.1", "0.0.0.0"] {
            assert!(is_local_host(h), "{h}");
        }
        for h in ["198.51.100.7", "2001:db8::1", "rpc.example", "localhost.example", "192.0.2.1", "203.0.113.9"] {
            assert!(!is_local_host(h), "{h}");
        }
    }

    #[test]
    fn a_proxy_is_an_http_or_https_url_or_host_and_port() {
        let p = SystemProxy::parse("http://proxy.example:8080", "", ProxySource::WinHttp).unwrap();
        assert_eq!((p.authority(), p.url.as_str()), ("proxy.example:8080", "http://proxy.example:8080"));
        let p = SystemProxy::parse("proxy.example:3128", "", ProxySource::WinHttp).unwrap();
        assert_eq!(p.url, "http://proxy.example:3128");
        let p = SystemProxy::parse("https://user:secret@proxy.example:443/", "", ProxySource::WinHttp).unwrap();
        assert_eq!(p.authority(), "proxy.example:443", "never the credentials");
        assert!(!format!("{p:?}").contains("secret"));
        assert!(SystemProxy::parse("socks5://proxy.example:1080", "", ProxySource::WinHttp).is_none());
        assert!(SystemProxy::parse("  ", "", ProxySource::WinHttp).is_none());
        assert!(SystemProxy::parse("http://:8080", "", ProxySource::WinHttp).is_none());
    }

    #[test]
    fn exceptions_follow_windows_curl_and_macos() {
        let p = SystemProxy::parse(
            "proxy.example:8080",
            "*.corp.example; 10.*;.intra.example, build.example 203.0.113.0/24 [2001:db8::]/48 <local>",
            ProxySource::WindowsUser,
        )
        .unwrap();
        for h in ["a.corp.example", "corp.example", "10.9.9.9", "x.intra.example", "build.example"] {
            assert!(p.bypasses(h), "{h}");
        }
        for h in ["ci.build.example", "203.0.113.200", "2001:db8::5", "printer", "localhost", "192.168.1.20"] {
            assert!(p.bypasses(h), "{h}");
        }
        for h in ["rpc.example", "corp.example.org", "192.0.2.10", "198.51.100.1", "2001:db8:1::1", "notcorp.example"] {
            assert!(!p.bypasses(h), "{h}");
        }
        let all = SystemProxy::parse("proxy.example:8080", "*", ProxySource::MacOs).unwrap();
        assert!(all.bypasses("rpc.example"));
        let none = SystemProxy::parse("proxy.example:8080", "", ProxySource::MacOs).unwrap();
        assert!(!none.bypasses("printer"), "a dotless name goes through unless the system says so");
        assert!(none.bypasses("127.0.0.1"));
    }

    #[test]
    fn the_environment_names_https_first() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_string())
        };
        let p = from_env(env(&[("HTTP_PROXY", "http://a.example:1"), ("https_proxy", "http://b.example:2")])).unwrap();
        assert_eq!((p.authority(), p.source), ("b.example:2", ProxySource::Environment("https_proxy")));
        let p = from_env(env(&[("ALL_PROXY", "socks5://c.example:1080"), ("HTTP_PROXY", "d.example:3")])).unwrap();
        assert_eq!(p.authority(), "d.example:3", "a SOCKS proxy is passed over");
        let p = from_env(env(&[("HTTPS_PROXY", "e.example:4"), ("no_proxy", "rpc.example")])).unwrap();
        assert!(p.bypasses("rpc.example") && !p.bypasses("beacon.example"));
        assert!(from_env(env(&[])).is_none());
    }

    #[test]
    fn windows_lists_give_their_https_proxy() {
        assert_eq!(windows_proxy_server("proxy.example:8080"), Some("proxy.example:8080"));
        assert_eq!(
            windows_proxy_server("http=a.example:80;https=b.example:443;ftp=c.example:21"),
            Some("b.example:443")
        );
        assert_eq!(windows_proxy_server("http=a.example:80"), None);
        assert_eq!(windows_proxy_server(""), None);
    }

    /// `netsh winhttp set proxy proxy.example:8080 "<local>;*.corp.example"`
    /// and `netsh winhttp reset proxy`, as the registry holds them.
    #[test]
    fn winhttp_settings_are_read_from_the_registry_blob() {
        let mut blob = Vec::new();
        for w in [0x28u32, 7, 3, 18] {
            blob.extend(w.to_le_bytes());
        }
        blob.extend(b"proxy.example:8080");
        blob.extend(22u32.to_le_bytes());
        blob.extend(b"<local>;*.corp.example");
        assert_eq!(winhttp_settings(&blob), Some(("proxy.example:8080".into(), "<local>;*.corp.example".into())));
        let reset = [0x18, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(winhttp_settings(&reset), None);
        assert_eq!(winhttp_settings(&blob[..20]), None, "cut short");
        let mut huge = blob.clone();
        huge[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(winhttp_settings(&huge), None);
    }

    #[test]
    fn scutil_gives_the_https_proxy_and_its_exceptions() {
        let text = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n    2 : \
                    *.corp.example\n  }\n  ExcludeSimpleHostnames : 1\n  FTPPassive : 1\n  HTTPEnable : 1\n  \
                    HTTPPort : 8080\n  HTTPProxy : proxy.example\n  HTTPSEnable : 1\n  HTTPSPort : 8443\n  \
                    HTTPSProxy : proxy.example\n}\n";
        let p = scutil_proxy(text).unwrap();
        assert_eq!((p.authority(), p.source), ("proxy.example:8443", ProxySource::MacOs));
        assert!(p.bypasses("git.corp.example") && p.bypasses("printer") && !p.bypasses("rpc.example"));
        assert!(scutil_proxy(&text.replace("HTTPSEnable : 1", "HTTPSEnable : 0")).is_none());
        assert!(scutil_proxy("<dictionary> {\n  HTTPEnable : 0\n}\n").is_none());
    }

    #[test]
    fn system_roots_are_added_once_and_described() {
        let builtin = DirectSettings::builtin();
        let n = builtin.roots.len();
        assert!(n > 100, "Mozilla's roots: {n}");
        let one = builtin.roots[0].der().to_vec();
        let s = builtin.with_roots(&[one, vec![1, 2, 3], vec![1, 2, 3]]);
        assert_eq!((s.roots.len(), s.system_roots()), (n + 1, 1));
        let p = SystemProxy::parse("http://u:pw@proxy.example:8080", "", ProxySource::WinHttp);
        let d = s.with_proxy(p).describe();
        assert_eq!(
            d,
            "direct calls: Mozilla's roots and 1 from this system; through the proxy proxy.example:8080 (WinHTTP)"
        );
    }

    #[test]
    fn local_hosts_and_exceptions_skip_the_proxy_agent() {
        let p = SystemProxy::parse("proxy.example:8080", "beacon.example", ProxySource::WinHttp);
        let a = DirectAgents::new(&DirectSettings::builtin().with_proxy(p), |c| c);
        assert!(a.proxied("https://rpc.example/key"));
        assert!(!a.proxied("https://beacon.example/eth/v1/node/version"));
        assert!(!a.proxied("http://127.0.0.1:8545"));
        assert!(!a.proxied("http://[::1]:8545"));
        assert!(!a.proxied("http://192.168.1.5:8545"));
        let none = DirectAgents::new(&DirectSettings::builtin(), |c| c);
        assert!(!none.proxied("https://rpc.example"));
    }
}
