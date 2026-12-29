//! Which servers a run reads from.
//!
//! Every list is configuration: a command-line flag, else an environment
//! variable, else the public defaults below. An entry is `name=url` or a
//! bare `url` (named after its host); entries are separated by commas. Any
//! server may be added; none is required, and no list is fixed to one
//! operator's server. 6529's own node is in the execution and beacon
//! defaults through its public gateway (D154), one server of the mix.
//!
//! Nothing a server says is trusted for what the run signs or reports as
//! checked: headers are hash-linked to the node's own light client, floors
//! are proven against stateRoot(B_N), and the history from `eth_getLogs` is
//! labelled UNCHECKED (the development mode, P53 VA21).

/// One server: a name for logs and provenance, and its URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerSpec {
    pub name: String,
    pub url: String,
}

impl ServerSpec {
    #[cfg(test)]
    fn new(name: &str, url: &str) -> Self {
        ServerSpec { name: name.into(), url: url.into() }
    }

    /// `scheme://host[:port]` only: what provenance records, so that a
    /// path or query holding an access key never reaches an output.
    pub fn origin(&self) -> String {
        origin(&self.url)
    }
}

/// `scheme://host[:port]` of `url`, without user info, path or query.
pub fn origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    format!("{scheme}://{host}")
}

/// Parses `name=url,url,...`.
///
/// # Errors
///
/// An empty list, an entry that is not an `http://` or `https://` URL with
/// a host, or two entries with one name.
pub fn parse_list(s: &str) -> Result<Vec<ServerSpec>, String> {
    let mut out: Vec<ServerSpec> = Vec::new();
    for entry in s.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (name, url) = match entry.split_once('=') {
            Some((n, u)) if !n.contains("://") => (n.trim().to_string(), u.trim().to_string()),
            _ => (String::new(), entry.to_string()),
        };
        let host_ok = ["https://", "http://"]
            .iter()
            .find_map(|p| url.strip_prefix(p))
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'));
        if !host_ok {
            return Err("expected an HTTP or HTTPS server URL with a host".into());
        }
        let name =
            if name.is_empty() { origin(&url).split_once("://").map_or(url.clone(), |(_, h)| h.into()) } else { name };
        if out.iter().any(|s| s.name == name) {
            return Err(format!("two servers are named {name:?}"));
        }
        out.push(ServerSpec { name, url });
    }
    if out.is_empty() {
        return Err("an empty server list".into());
    }
    Ok(out)
}

/// The four server roles of a development-mode run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Servers {
    /// Execution JSON-RPC: headers for the cutoff search and the walk that
    /// links B_(N-1) and B_N to the light client's anchor.
    pub rpc: Vec<ServerSpec>,
    /// Beacon API with the light-client routes.
    pub beacon: Vec<ServerSpec>,
    /// `eth_getLogs` over the whole history (UNCHECKED).
    pub history: Vec<ServerSpec>,
    /// `eth_getProof` at B_N, hours old: archive state.
    pub archive: Vec<ServerSpec>,
}

/// The environment variables a flag falls back to.
pub const ENV_RPC: &str = "VALIDATOR_RPC";
pub const ENV_BEACON: &str = "VALIDATOR_BEACON";
pub const ENV_HISTORY: &str = "VALIDATOR_HISTORY_RPC";
pub const ENV_ARCHIVE: &str = "VALIDATOR_ARCHIVE_RPC";
pub const ENV_CHECKPOINT: &str = "VALIDATOR_CHECKPOINT";

impl Servers {
    /// The node's public defaults (`node_api::config::ServerSpec::public_defaults`),
    /// so the node and this command line never drift apart. The history
    /// list is the node's `logs` role. The optional testnet diagnostic
    /// `tools/servers/qualify.py` measures each default.
    pub fn public_defaults() -> Self {
        use node_api::config::{ServerRole, ServerSpec as NodeSpec};
        let list = |role| {
            NodeSpec::public_defaults(role).into_iter().map(|s| ServerSpec { name: s.name, url: s.url }).collect()
        };
        Servers {
            rpc: list(ServerRole::Execution),
            beacon: list(ServerRole::Beacon),
            history: list(ServerRole::Logs),
            archive: list(ServerRole::Archive),
        }
    }

    /// The lists as provenance records: role, name and origin only.
    pub fn provenance(&self) -> serde_json::Value {
        let list = |v: &[ServerSpec]| -> serde_json::Value {
            v.iter().map(|s| serde_json::json!({"name": s.name, "origin": s.origin()})).collect()
        };
        serde_json::json!({
            "rpc": list(&self.rpc),
            "beacon": list(&self.beacon),
            "history": list(&self.history),
            "archive": list(&self.archive),
        })
    }
}

fn transport_warning(servers: &[ServerSpec]) -> Option<&'static str> {
    servers.iter().find_map(|s| node_api::config::ServerSpec::parse(&s.url).ok()?.transport_warning())
}

/// A role's list: the flag's value, else the environment variable, else
/// the default.
///
/// # Errors
///
/// As [`parse_list`].
pub fn resolve(flag: Option<&str>, env: &str, default: Vec<ServerSpec>) -> Result<Vec<ServerSpec>, String> {
    let servers = match flag.map(str::to_string).or_else(|| std::env::var(env).ok()) {
        Some(v) => parse_list(&v).map_err(|e| format!("{env} or its flag: {e}"))?,
        None => default,
    };
    if let Some(warning) = transport_warning(&servers) {
        eprintln!("validator compute: warning: {warning}");
    }
    Ok(servers)
}

/// Parses a 32-byte hex root such as a beacon block root.
///
/// # Errors
///
/// Anything but `0x` and 64 hex digits.
pub fn parse_root(s: &str) -> Result<[u8; 32], String> {
    tdh_core::types::parse_word(s.trim()).map_err(|e| format!("checkpoint: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethereum_transport_warns_for_a_mixed_compute_list_without_echoing_inputs() {
        let safe = parse_list("http://localhost:8545,http://[::1]:5052,https://rpc.example.invalid").unwrap();
        assert_eq!(transport_warning(&safe), None);
        let mixed = parse_list("http://127.0.0.1,fixture=http://node.invalid/marker?tag=check").unwrap();
        assert_eq!(
            transport_warning(&mixed),
            Some("A remote Ethereum server uses HTTP. Use HTTPS to protect requests and API keys in transit.")
        );
    }

    #[test]
    fn malformed_ethereum_server_error_omits_input() {
        for entry in ["fixture=https:///marker?tag=check", "ftp://node.invalid/marker?tag=check"] {
            let error = resolve(Some(entry), ENV_RPC, Vec::new()).unwrap_err();
            assert_eq!(error, "VALIDATOR_RPC or its flag: expected an HTTP or HTTPS server URL with a host");
        }
    }

    #[test]
    fn lists_parse_with_and_without_names() {
        let l = parse_list("own=https://node.example:8545/key/abc?x=1, https://eth.example/rpc").unwrap();
        assert_eq!(l[0], ServerSpec::new("own", "https://node.example:8545/key/abc?x=1"));
        assert_eq!(l[1].name, "eth.example");
        // Provenance never carries the path or query, where keys live.
        assert_eq!(l[0].origin(), "https://node.example:8545");
        assert_eq!(origin("https://user:pw@host.example/p"), "https://host.example");
        for bad in ["", " , ", "ftp://x", "https://", "https:///p", "a=https://x,a=https://y", "name=notaurl"] {
            assert!(parse_list(bad).is_err(), "{bad:?}");
        }
    }

    /// D154: 6529's node is in the execution and beacon defaults through
    /// its gateway, as the entries `6529` and `6529-beacon` (the node's own
    /// rule: `node_api::config`); nothing else of 6529's is a default, and
    /// every list has an independent alternative.
    #[test]
    fn defaults_name_no_single_operator() {
        let d = Servers::public_defaults();
        let is_6529 = |s: &&ServerSpec| s.url.contains("6529") || s.name.contains("6529");
        for (list, gateway) in
            [(&d.rpc, Some("6529")), (&d.beacon, Some("6529-beacon")), (&d.history, None), (&d.archive, None)]
        {
            assert!(list.iter().any(|s| !is_6529(&s)), "every list has an independent server");
            for s in list.iter().filter(is_6529) {
                assert_eq!(Some(s.name.as_str()), gateway, "{} is not the D154 gateway's entry", s.name);
            }
        }
        let p = d.provenance();
        assert_eq!(p["rpc"][0]["origin"], "https://eth.senseinode.com");
    }

    #[test]
    fn a_flag_wins_over_the_default() {
        let d = Servers::public_defaults();
        let r = resolve(Some("x=https://a.example"), "VALIDATOR_TEST_UNSET_VARIABLE", d.rpc.clone()).unwrap();
        assert_eq!(r, vec![ServerSpec::new("x", "https://a.example")]);
        assert_eq!(resolve(None, "VALIDATOR_TEST_UNSET_VARIABLE", d.rpc.clone()).unwrap(), d.rpc);
        assert!(parse_root("0x12").is_err());
        assert_eq!(parse_root(&format!("0x{}", "ab".repeat(32))).unwrap(), [0xab; 32]);
    }
}
