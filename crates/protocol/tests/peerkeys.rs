//! D156: a key's statement that it runs on a machine names the account
//! that runs the machine, and nothing else does.

mod common;

use common::{bls, grant, wallet};
use keys::B32;
use protocol::grants::{validate_grant, GrantBook};
use protocol::peerkeys::{
    account_of, accounts_of, authorizing_wallet, PeerKeyError, PeerKeyStatement, PEER_KEY_STATEMENT_LEN,
};

const PEER: &[u8] = b"12D3KooWExampleServingPeer";
const OTHER_PEER: &[u8] = b"12D3KooWExampleOtherPeer";

fn nid() -> B32 {
    keys::provisional::network_id()
}

/// Puts `wallet`'s grant `version` for `keys` into `book`.
fn hold(book: &mut GrantBook, label: &str, version: u64, keys: &[&keys::bls::SecretKey]) {
    let rd = keys::provisional::registry_domain();
    let (ws, _) = wallet(label);
    let listed: Vec<(&keys::bls::SecretKey, u16)> = keys.iter().map(|k| (*k, 1)).collect();
    let g = validate_grant(&grant(&ws, version, 100 + version, &listed, &rd), &rd, true).unwrap();
    book.insert(g);
}

#[test]
fn a_statement_round_trips_in_129_bytes() {
    let k = bls("peer key a");
    let s = PeerKeyStatement::sign(&k, &nid(), PEER);
    let b = s.encode();
    assert_eq!(b.len(), PEER_KEY_STATEMENT_LEN);
    assert_eq!(b[0], 1);
    assert_eq!(&b[1..33], &k.public_key().key_id());
    assert_eq!(PeerKeyStatement::decode(&b).unwrap(), s);
    let mut v = b.clone();
    v[0] = 2;
    assert_eq!(PeerKeyStatement::decode(&v), Err(PeerKeyError::Malformed), "another version");
    assert_eq!(PeerKeyStatement::decode(&b[..128]), Err(PeerKeyError::Malformed), "cut");
    let mut long = b.clone();
    long.push(0);
    assert_eq!(PeerKeyStatement::decode(&long), Err(PeerKeyError::Malformed), "trailing");
    let mut bad = b;
    bad[33] ^= 0x80;
    assert_eq!(PeerKeyStatement::decode(&bad), Err(PeerKeyError::Malformed), "not a signature");
}

#[test]
fn a_valid_statement_names_the_wallet_that_authorized_the_key() {
    let k = bls("peer key a");
    let mut book = GrantBook::new();
    hold(&mut book, "peer wallet a", 1, &[&k]);
    let s = PeerKeyStatement::sign(&k, &nid(), PEER).encode();
    let (_, a) = wallet("peer wallet a");
    assert_eq!(account_of(PEER, &s, &book, &nid()), Ok(a));
    assert_eq!(accounts_of(PEER, &[s.clone(), s], &book, &nid()), vec![a], "each account once");
}

#[test]
fn a_revoked_key_names_no_account() {
    let (k, k2) = (bls("peer key a"), bls("peer key b"));
    let mut book = GrantBook::new();
    hold(&mut book, "peer wallet a", 1, &[&k]);
    let s = PeerKeyStatement::sign(&k, &nid(), PEER).encode();
    // The wallet's newer grant lists another key only.
    hold(&mut book, "peer wallet a", 2, &[&k2]);
    assert_eq!(account_of(PEER, &s, &book, &nid()), Err(PeerKeyError::NotAuthorized));
    // And a newer one that lists no key at all (the holder left).
    let mut book = GrantBook::new();
    hold(&mut book, "peer wallet a", 1, &[&k]);
    hold(&mut book, "peer wallet a", 2, &[]);
    assert_eq!(account_of(PEER, &s, &book, &nid()), Err(PeerKeyError::NotAuthorized));
    assert!(accounts_of(PEER, &[s], &book, &nid()).is_empty());
}

#[test]
fn the_account_is_the_wallet_whose_newest_grant_lists_the_key_not_an_old_one() {
    let (k, k2) = (bls("peer key a"), bls("peer key b"));
    let mut book = GrantBook::new();
    // Wallet B listed the key once and moved on; wallet A lists it now.
    hold(&mut book, "peer wallet b", 1, &[&k]);
    hold(&mut book, "peer wallet b", 2, &[&k2]);
    hold(&mut book, "peer wallet a", 1, &[&k]);
    let s = PeerKeyStatement::sign(&k, &nid(), PEER).encode();
    let ((_, a), (_, b)) = (wallet("peer wallet a"), wallet("peer wallet b"));
    assert_eq!(account_of(PEER, &s, &book, &nid()), Ok(a));
    assert_ne!(account_of(PEER, &s, &book, &nid()), Ok(b));
    // A key only an old grant lists names no one.
    let mut old = GrantBook::new();
    hold(&mut old, "peer wallet b", 1, &[&k]);
    hold(&mut old, "peer wallet b", 2, &[&k2]);
    assert_eq!(account_of(PEER, &s, &old, &nid()), Err(PeerKeyError::NotAuthorized));
    // Two wallets whose newest grants both list it: no one account.
    hold(&mut book, "peer wallet b", 3, &[&k]);
    assert_eq!(authorizing_wallet(&book, &k.public_key().key_id()), Err(PeerKeyError::Ambiguous));
}

#[test]
fn a_statement_for_another_machine_or_network_names_no_account() {
    let k = bls("peer key a");
    let mut book = GrantBook::new();
    hold(&mut book, "peer wallet a", 1, &[&k]);
    // Signed for another peer ID: a machine cannot pass off another's key.
    let other = PeerKeyStatement::sign(&k, &nid(), OTHER_PEER).encode();
    assert_eq!(account_of(PEER, &other, &book, &nid()), Err(PeerKeyError::BadSignature));
    // Signed on another network.
    let devnet = [0x5e; 32];
    let elsewhere = PeerKeyStatement::sign(&k, &devnet, PEER).encode();
    assert_eq!(account_of(PEER, &elsewhere, &book, &nid()), Err(PeerKeyError::BadSignature));
    // Another key's signature under this key's id.
    let mut forged = PeerKeyStatement::sign(&bls("peer key z"), &nid(), PEER);
    forged.key_id = k.public_key().key_id();
    assert_eq!(account_of(PEER, &forged.encode(), &book, &nid()), Err(PeerKeyError::BadSignature));
    // A key no grant here lists.
    let unknown = PeerKeyStatement::sign(&bls("peer key z"), &nid(), PEER).encode();
    assert_eq!(account_of(PEER, &unknown, &book, &nid()), Err(PeerKeyError::UnknownKey));
    assert_eq!(account_of(PEER, &[1, 2, 3], &book, &nid()), Err(PeerKeyError::Malformed));
    assert!(accounts_of(PEER, &[other, elsewhere, unknown], &book, &nid()).is_empty());
}
