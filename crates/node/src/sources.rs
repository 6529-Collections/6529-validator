//! Who served this node its history (D156), for transparency only.
//!
//! A joining node takes its history from any machine and checks it against
//! its history checkpoint (`protocol::checkpoint`): who served it counts
//! for nothing. It still shows which machines served it, where each is,
//! and which account runs each where that is known:
//!
//! - **Where.** The history client's words for each machine's connections
//!   (node-net's `location`): Tor, a local network, a relay, or its network
//!   prefix, never its address.
//! - **Which account.** A Signer's keys each sign that they run on the
//!   machine with its peer ID (`ObjectQuery::PeerKeys`). A statement names
//!   the wallet whose newest authorization lists the key, checked against
//!   the grants the join verified (`protocol::peerkeys`). A machine whose
//!   statements name no account, or that has no key (a Sentry, a
//!   Bootstrap, a Watcher), or whose release does not answer, is shown as
//!   one that named no account.
//!
//! The note says what the history was checked against, and names the
//! account when one runs every machine that served it (D156). It never
//! counts the machines or the accounts (language round 3: "account
//! 0x5eed…00ab runs 1 of them, and 1 named no account" read as a tally).
//!
//! This node answers the same question for its own keys
//! ([`statements`]): one statement per key of its own that stands
//! authorized, none from a machine with no such key.

use node_api::ports::HistorySource;
use node_api::status::{HistorySourceView, HistorySources, SOURCE_RELAY, SOURCE_SIGNER};
use node_api::B32;
use protocol::grants::GrantBook;

/// The machines that served the history, each with the accounts its
/// statements name, checked against `book` on the network `network_id`.
pub fn checked(sources: &[HistorySource], book: &GrantBook, network_id: &B32) -> Vec<HistorySourceView> {
    sources
        .iter()
        .map(|s| {
            let statements = s.statements.as_deref().unwrap_or_default();
            let accounts: Vec<String> =
                protocol::peerkeys::accounts_of(s.peer.0.as_bytes(), statements, book, network_id)
                    .iter()
                    .map(ToString::to_string)
                    .collect();
            HistorySourceView {
                peer_id: s.peer.0.clone(),
                location: s.location.clone(),
                role: if accounts.is_empty() { SOURCE_RELAY } else { SOURCE_SIGNER }.to_string(),
                accounts,
                // Marked when the status is read (api.rs), from the
                // release's list then.
                built_in: false,
            }
        })
        .collect()
}

/// `0x5eed…00ab`: a wallet as the note names it.
fn short(address: &str) -> String {
    if address.len() > 14 && address.is_char_boundary(6) && address.is_char_boundary(address.len() - 4) {
        format!("{}…{}", &address[..6], &address[address.len() - 4..])
    } else {
        address.to_string()
    }
}

/// A location as the note lists it: "Tor" for "Tor, location unknown".
/// The status's words for who served the history: what it was checked
/// against, and the account when one runs every machine that served it.
/// The machines themselves are listed beside it (`HistorySources`), never
/// counted. `None` when no machine is known.
pub fn note(h: &HistorySources) -> Option<String> {
    let n = h.machines.len();
    if n == 0 {
        return None;
    }
    let mut accounts: Vec<&String> = h.machines.iter().flat_map(|m| &m.accounts).collect();
    accounts.sort();
    accounts.dedup();
    let every_named = h.machines.iter().all(|m| !m.accounts.is_empty());
    let checked = "This validator checked the history against a record of an agreed day that 6529 signed, so";
    Some(match (h.checkpoint, accounts.as_slice()) {
        (true, [one]) if every_named && n == 1 => {
            format!(
                "The machine that served it is run by account {}. {checked} that account could not change it.",
                short(one)
            )
        }
        (true, [one]) if every_named => {
            format!(
                "Every machine that served it is run by account {}. {checked} that account could not change it.",
                short(one)
            )
        }
        (true, _) => format!("{checked} no machine that served it could change it."),
        (false, _) => "This test network sets no history checkpoint, so this validator took the history that most of \
                       the validators it asked served."
            .to_string(),
    })
}

/// This node's answer to `ObjectQuery::PeerKeys`, kept: the statements of
/// `keys` for `peer_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnStatements {
    /// The peer ID they were signed for.
    pub peer_id: String,
    /// The keys that stood authorized.
    pub keys: Vec<B32>,
    /// One per key.
    pub statements: Vec<Vec<u8>>,
}

/// This node's own statements (D156), as it answers `ObjectQuery::PeerKeys`:
/// for its peer ID `peer_id`, one per key of `keys` (those that stand
/// authorized) that `sign` signs; a key it cannot sign with (locked, gone)
/// is left out.
pub fn statements(
    peer_id: &str,
    keys: &[B32],
    sign: impl Fn(&B32, &[u8]) -> Option<keys::bls::Signature>,
) -> Vec<Vec<u8>> {
    keys.iter()
        .filter_map(|k| {
            let signature = sign(k, peer_id.as_bytes())?;
            Some(protocol::peerkeys::PeerKeyStatement { key_id: *k, signature }.encode())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::ports::{PeerRef, LOCATION_TOR, LOCATION_UNKNOWN};

    const A: &str = "0x5eed0000000000000000000000000000000000ab";
    const B: &str = "0x5eed0000000000000000000000000000000000cd";

    fn machine(peer: &str, location: &str, accounts: &[&str]) -> HistorySourceView {
        HistorySourceView {
            peer_id: peer.into(),
            location: location.into(),
            role: if accounts.is_empty() { SOURCE_RELAY } else { SOURCE_SIGNER }.into(),
            accounts: accounts.iter().map(|a| a.to_string()).collect(),
            built_in: false,
        }
    }

    fn sources(machines: Vec<HistorySourceView>) -> HistorySources {
        HistorySources { cycle_day: 20_745, checkpoint: true, machines }
    }

    #[test]
    fn one_account_behind_every_machine_is_said_plainly() {
        let h = sources(vec![machine("p1", LOCATION_TOR, &[A]), machine("p2", "192.0.0.0/16", &[A])]);
        assert_eq!(
            note(&h).unwrap(),
            "Every machine that served it is run by account 0x5eed…00ab. This validator checked the history \
             against a record of an agreed day that 6529 signed, so that account could not change it."
        );
        let one = sources(vec![machine("p1", LOCATION_TOR, &[A])]);
        assert!(note(&one).unwrap().starts_with("The machine that served it is run by account 0x5eed…00ab."));
        let three = sources(vec![
            machine("p1", LOCATION_TOR, &[A]),
            machine("p2", LOCATION_TOR, &[A]),
            machine("p3", LOCATION_TOR, &[A]),
        ]);
        assert!(note(&three).unwrap().starts_with("Every machine that served it is run by account 0x5eed…00ab."));
    }

    /// D156: sources are shown, never counted (language round 3).
    #[test]
    fn machines_and_accounts_are_never_counted() {
        let checked = "This validator checked the history against a record of an agreed day that 6529 signed, so \
                       no machine that served it could change it.";
        let mixed = sources(vec![machine("p1", LOCATION_TOR, &[A]), machine("p2", LOCATION_UNKNOWN, &[])]);
        assert_eq!(note(&mixed).unwrap(), checked);
        let two = sources(vec![machine("p1", LOCATION_UNKNOWN, &[A]), machine("p2", LOCATION_UNKNOWN, &[B])]);
        assert_eq!(note(&two).unwrap(), checked);
        let none = sources(vec![machine("p1", LOCATION_UNKNOWN, &[]), machine("p2", LOCATION_TOR, &[])]);
        assert_eq!(note(&none).unwrap(), checked);
        for n in [note(&mixed), note(&two), note(&none)].into_iter().flatten() {
            assert!(!n.replace("6529", "").chars().any(|c| c.is_ascii_digit()), "no count: {n}");
        }
        let mut devnet = sources(vec![machine("p1", LOCATION_UNKNOWN, &[A])]);
        devnet.checkpoint = false;
        assert!(note(&devnet).unwrap().starts_with("This test network sets no history checkpoint"));
        assert_eq!(note(&sources(vec![])), None);
    }

    #[test]
    fn a_source_is_a_signer_only_when_a_statement_checks() {
        use protocol::peerkeys::PeerKeyStatement;
        let nid = [7; 32];
        let rd = [8; 32];
        let wallet_secret = keys::keccak256(b"sources test wallet");
        let wallet = keys::eip712::address_of_secret(&wallet_secret).unwrap();
        let sk = keys::bls::SecretKey::from_ikm(&[5; 32]).unwrap();
        let mut g = protocol::messages::Grant {
            account: wallet,
            auth_version: 1,
            ref_block_number: 10,
            ref_block_hash: [1; 32],
            keys: vec![protocol::messages::GrantKey {
                pubkey: sk.public_key(),
                share: 1,
                pop: sk.sign_pop(&rd, &wallet),
            }],
            wallet_signature: [0; 65],
        };
        g.wallet_signature = keys::eip712::sign(&wallet_secret, &g.grant_hash(&rd)).unwrap();
        let mut book = GrantBook::new();
        book.insert(protocol::grants::validate_grant(&g, &rd, true).unwrap());
        let own = PeerKeyStatement::sign(&sk, &nid, b"peer-1").encode();
        let src = |peer: &str, statements: Option<Vec<Vec<u8>>>| HistorySource {
            peer: PeerRef(peer.into()),
            location: LOCATION_UNKNOWN.into(),
            statements,
        };
        let views = checked(
            &[src("peer-1", Some(vec![own.clone()])), src("peer-2", Some(vec![own])), src("peer-3", None)],
            &book,
            &nid,
        );
        assert_eq!(views[0].role, SOURCE_SIGNER);
        assert_eq!(views[0].accounts, vec![wallet.to_string()]);
        assert_eq!((views[1].role.as_str(), views[1].accounts.len()), (SOURCE_RELAY, 0), "another machine's statement");
        assert_eq!(views[2].role, SOURCE_RELAY, "an older release");
        // This node's own: one per key it can sign with.
        let mine = statements("peer-1", &[sk.public_key().key_id(), [9; 32]], |k, p| {
            (*k == sk.public_key().key_id()).then(|| sk.sign_peer_key(&nid, p))
        });
        assert_eq!(mine.len(), 1);
        assert_eq!(protocol::peerkeys::account_of(b"peer-1", &mine[0], &book, &nid), Ok(wallet));
    }
}
