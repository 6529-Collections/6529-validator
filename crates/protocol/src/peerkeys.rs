//! D156: which account runs a machine that served a node its history.
//!
//! A joining node may take its history from any machine: it checks what it
//! takes against its checkpoint ([`crate::checkpoint`]) and never counts
//! who served it. It still shows which machines served it, where they are,
//! and which account runs each where that is known, for transparency only.
//!
//! A machine knows its own libp2p peer ID, and a Signer's validator keys are
//! listed in its wallet's grant. Each such key signs one statement, "I run
//! on the machine with this peer ID": `peerKeyDigest(NETWORK_ID,
//! keccak256(peerId), keyId)` under the signature DST
//! (`keys::digests::peer_key_digest`). The peer ID is its base58 text, as
//! the network names it. A machine with no key authorized (a Sentry, a
//! Bootstrap, a Watcher) has nothing to sign and names no account: it only
//! relays.
//!
//! On the wire a statement is `uint8 version (1) || bytes32 keyId ||
//! bytes96 signature`, 129 bytes ([`PeerKeyStatement`]).
//!
//! [`account_of`] checks one for the peer ID the node asked: the key's
//! public key from a grant the node holds, the signature, and the wallet
//! whose newest grant lists the key. A key no newest grant lists (revoked),
//! a key the node knows no grant of, or a statement for another machine or
//! another network names no account.

use crate::grants::{GrantBook, WalletGrant};
use keys::bls::{Signature, SIGNATURE_LEN};
use keys::{Address, B32};
use std::collections::BTreeSet;
use std::fmt;

/// The statement's version byte.
pub const PEER_KEY_VERSION: u8 = 1;
/// A statement's length: the version, the keyId and the signature.
pub const PEER_KEY_STATEMENT_LEN: usize = 1 + 32 + SIGNATURE_LEN;
/// Statements one machine's answer holds at most (one per key it runs).
pub const PEER_KEYS_MAX: usize = 64;

/// One key's statement that it runs on a machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerKeyStatement {
    /// The key.
    pub key_id: B32,
    /// Its signature over `peerKeyDigest`.
    pub signature: Signature,
}

/// Why a statement names no account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKeyError {
    /// Not 129 bytes, another version, or not a signature.
    Malformed,
    /// No grant the node holds lists the key.
    UnknownKey,
    /// The signature does not verify for this peer ID on this network.
    BadSignature,
    /// No wallet's newest grant lists the key: it was revoked or replaced.
    NotAuthorized,
    /// More than one wallet's newest grant lists the key: no one account.
    Ambiguous,
}

impl fmt::Display for PeerKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PeerKeyError::Malformed => "the statement is malformed",
            PeerKeyError::UnknownKey => "no authorization this node holds lists the key",
            PeerKeyError::BadSignature => "the key did not sign it for this machine on this network",
            PeerKeyError::NotAuthorized => "no wallet's newest authorization lists the key",
            PeerKeyError::Ambiguous => "the newest authorizations of more than one wallet list the key",
        })
    }
}

impl std::error::Error for PeerKeyError {}

impl PeerKeyStatement {
    /// The statement `sk` makes for the machine `peer_id` on `network_id`.
    pub fn sign(sk: &keys::bls::SecretKey, network_id: &B32, peer_id: &[u8]) -> Self {
        PeerKeyStatement { key_id: sk.public_key().key_id(), signature: sk.sign_peer_key(network_id, peer_id) }
    }

    /// Its 129 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PEER_KEY_STATEMENT_LEN);
        out.push(PEER_KEY_VERSION);
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(self.signature.as_bytes());
        out
    }

    /// A statement from its bytes.
    ///
    /// # Errors
    ///
    /// [`PeerKeyError::Malformed`]: another length or version, or a
    /// signature that is not a canonical point.
    pub fn decode(bytes: &[u8]) -> Result<Self, PeerKeyError> {
        if bytes.len() != PEER_KEY_STATEMENT_LEN || bytes[0] != PEER_KEY_VERSION {
            return Err(PeerKeyError::Malformed);
        }
        let mut key_id = [0u8; 32];
        key_id.copy_from_slice(&bytes[1..33]);
        let signature = Signature::from_bytes(&bytes[33..]).map_err(|_| PeerKeyError::Malformed)?;
        Ok(PeerKeyStatement { key_id, signature })
    }
}

/// The wallet whose newest grant in `book` lists `key_id`: the account that
/// runs the key now, as far as `book` knows.
///
/// # Errors
///
/// [`PeerKeyError::NotAuthorized`] when no wallet's newest grant lists it
/// (or a wallet's newest grants conflict), [`PeerKeyError::Ambiguous`] when
/// more than one does.
pub fn authorizing_wallet(book: &GrantBook, key_id: &B32) -> Result<Address, PeerKeyError> {
    let wallets: BTreeSet<Address> = book.grants_listing(key_id).map(|g| g.wallet()).collect();
    let mut current = wallets.into_iter().filter(|w| match book.grant_for_wallet(w, u64::MAX) {
        WalletGrant::Grant(g) => g.key_ids().contains(key_id),
        WalletGrant::None | WalletGrant::Voided(_) => false,
    });
    match (current.next(), current.next()) {
        (Some(w), None) => Ok(w),
        (Some(_), Some(_)) => Err(PeerKeyError::Ambiguous),
        (None, _) => Err(PeerKeyError::NotAuthorized),
    }
}

/// The account (the wallet that authorized the key) that `statement` says
/// runs the machine `peer_id`, on the network `network_id`: the key's
/// public key from a grant in `book`, its signature for that peer ID, and
/// [`authorizing_wallet`].
///
/// # Errors
///
/// [`PeerKeyError`]: why it names no account.
pub fn account_of(
    peer_id: &[u8],
    statement: &[u8],
    book: &GrantBook,
    network_id: &B32,
) -> Result<Address, PeerKeyError> {
    let s = PeerKeyStatement::decode(statement)?;
    let pk = book.proven_key(&s.key_id).ok_or(PeerKeyError::UnknownKey)?;
    if !pk.verify_peer_key(network_id, peer_id, &s.signature) {
        return Err(PeerKeyError::BadSignature);
    }
    authorizing_wallet(book, &s.key_id)
}

/// Every account the statements of the machine `peer_id` name, each once,
/// in address order: empty for a machine that names none (it only relays,
/// or every statement failed [`account_of`]). At most [`PEER_KEYS_MAX`]
/// statements are read.
pub fn accounts_of(peer_id: &[u8], statements: &[Vec<u8>], book: &GrantBook, network_id: &B32) -> Vec<Address> {
    let found: BTreeSet<Address> =
        statements.iter().take(PEER_KEYS_MAX).filter_map(|s| account_of(peer_id, s, book, network_id).ok()).collect();
    found.into_iter().collect()
}
