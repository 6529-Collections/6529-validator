//! `validator id`: this node's libp2p peer ID, the last part of the address
//! other validators add for this one in `p2p.bootstrap` (`.../p2p/<peer id>`).
//!
//! The running node is asked first (`StatusSnapshot.net.onion_host_peer_id`
//! at a home with two hosts, else `net.peer_id`). Without
//! one, a node with a stable identity (rack, devnet, or home with
//! `p2p.identity = "stable"`) has its peer ID in `<data>/p2p/identity.key`,
//! created here when missing exactly as `validator run` would create it. A
//! home node with a fresh identity per session has none until it runs.

use crate::api_client::Api;
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use node_api::config::{IdentityChoice, NetworkChoice};
use serde_json::json;
use std::time::Duration;

/// Where the peer ID came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The running node's status.
    Running,
    /// The stable identity file; `true` when created now.
    IdentityFile(bool),
}

/// The peer ID and where it came from.
///
/// # Errors
///
/// No configuration; an identity file that holds no identity; a home node
/// with a fresh identity that is not running (exit 3).
pub fn peer_id(data: &node_api::DataDir) -> Res<(String, Source, Vec<String>)> {
    if let Ok(api) = Api::from_data_dir(data) {
        if let Ok(s) = api.with_timeout(Duration::from_secs(3)).status() {
            // At a home with two hosts, the onion host's: the one other
            // validators reach (rc.18). Its addresses come with its ID.
            if let Some(id) = s.net.onion_host_peer_id.or(s.net.peer_id) {
                let addrs = announced_with(&s.net.announced, &id);
                return Ok((id, Source::Running, addrs));
            }
        }
    }
    let l = common::load(data, None)?;
    let devnet = l.config.config.network == NetworkChoice::Devnet;
    if !devnet && l.config.identity != IdentityChoice::Stable {
        return Err(Fail::waiting(
            "At home this validator gives its ID only while it runs. Start it first (validator run).",
        ));
    }
    let path = l.data.p2p_identity();
    let existed = path.exists();
    let key = node_net::hosts::load_or_create_identity(&path).map_err(|e| Fail::failed(e.to_string()))?;
    let id = key.public().to_peer_id().to_base58();
    let addrs: Vec<String> = match (&l.genesis, l.config.config.devnet.as_ref()) {
        (Some(g), Some(d)) => {
            g.nodes.get(d.node_index as usize).map(|n| format!("{}/p2p/{id}", n.listen)).into_iter().collect()
        }
        _ => l.config.config.p2p.external.iter().map(|a| format!("{a}/p2p/{id}")).collect(),
    };
    Ok((id, Source::IdentityFile(!existed), addrs))
}

/// `validator id`.
pub fn run(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    common::readable(&data, "id", &[data.config()])?;
    let (id, source, addrs) = peer_id(&data)?;
    if p.has("--json") {
        common::print_json(&json!({
            "peer_id": id,
            "source": match source { Source::Running => "running node", Source::IdentityFile(_) => "identity file" },
            "identity_file": data.p2p_identity(),
            "created": source == Source::IdentityFile(true),
            "bootstrap_addresses": addrs,
        }));
        return Ok(());
    }
    println!("{id}");
    match source {
        Source::Running => eprintln!("(from the running node)"),
        Source::IdentityFile(created) => eprintln!(
            "({} {})",
            if created { "a new stable identity, kept in" } else { "the stable identity in" },
            data.p2p_identity().display()
        ),
    }
    for line in entry_lines(&addrs) {
        println!("{line}");
    }
    Ok(())
}

/// The bootstrap entries, on stdout with the ID: what another operator
/// pastes, and what the page's Add a peer reads whole (round 6's cautious
/// holder: `validator id | grep onion3` found nothing, because these went
/// to stderr). Scripts take the ID alone from --json.
pub fn entry_lines(addrs: &[String]) -> Vec<String> {
    addrs.iter().map(|a| format!("the address another validator adds for this one: {a}")).collect()
}

/// The running node's announced addresses with `/p2p/<id>`, kept as they
/// are when they name a peer ID already (a home's onion host's, rc.18), as
/// the page's Settings > Peers does.
fn announced_with(announced: &[String], id: &str) -> Vec<String> {
    announced.iter().map(|a| if a.contains("/p2p/") { a.clone() } else { format!("{a}/p2p/{id}") }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round 6: the entries print as the page's Add a peer reads them whole
    /// (peers-check.test.mjs pastes these very lines).
    #[test]
    fn the_entries_read_as_the_page_takes_them() {
        let a = "/onion3/abcd:6529/p2p/12D3KooWExample".to_string();
        assert_eq!(
            entry_lines(std::slice::from_ref(&a)),
            vec![format!("the address another validator adds for this one: {a}")]
        );
        assert!(entry_lines(&[]).is_empty());
    }

    /// rc.18: an address the status gives with its peer ID (a home's onion
    /// host's) keeps it; the others take the ID given.
    #[test]
    fn an_address_with_its_peer_id_keeps_it() {
        let announced = ["/onion3/abcd:6529/p2p/12D3KooWOnion".to_string(), "/ip4/192.0.2.4/tcp/4001".to_string()];
        let got = announced_with(&announced, "12D3KooWOnion");
        assert_eq!(got, vec!["/onion3/abcd:6529/p2p/12D3KooWOnion", "/ip4/192.0.2.4/tcp/4001/p2p/12D3KooWOnion"]);
    }

    #[test]
    fn a_rack_node_keeps_one_peer_id_and_a_fresh_home_node_has_none() {
        let dir = std::env::temp_dir().join(format!("validator-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = node_api::DataDir::new(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = node_api::Config::defaults(node_api::Mode::Rack);
        c.format = node_api::config::CONFIG_FORMAT;
        c.p2p.external = vec!["/ip4/192.0.2.10/tcp/6530".into()];
        std::fs::write(data.config(), c.to_toml()).unwrap();
        let (a, s, addrs) = peer_id(&data).unwrap();
        assert_eq!(s, Source::IdentityFile(true));
        assert!(a.starts_with("12D3KooW"), "{a}");
        assert_eq!(addrs, vec![format!("/ip4/192.0.2.10/tcp/6530/p2p/{a}")]);
        let (b, s, _) = peer_id(&data).unwrap();
        assert_eq!((b, s), (a, Source::IdentityFile(false)), "the same identity next time");

        let mut home = node_api::Config::defaults(node_api::Mode::Home);
        home.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(data.config(), home.to_toml()).unwrap();
        let e = peer_id(&data).unwrap_err();
        assert_eq!(e.code, crate::cli::exit::WAITING);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
