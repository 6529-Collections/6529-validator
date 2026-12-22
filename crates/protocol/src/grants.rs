//! Grant validity (P53 §7.3) and resolution per identity (P53 §5.3).
//!
//! ```text
//! grant_N(w)  = the grant by wallet w with the greatest authVersion among
//!               its valid grants with refBlockNumber <= B_N; NONE if none,
//!               or if that authVersion is voided
//! resolve_N(c) =
//!   G = [grant_N(w) for w in wallets_(N-1)(c) if grant_N(w) is not NONE]
//!   if G is empty: NONE
//!   x = the grant in G with the greatest (refBlockNumber, authVersion);
//!       a tie between two wallets' grants: NONE (conflicting intents)
//!   if x.keys is empty: NONE        # revoked
//!   return x
//! ```
//!
//! No pools (D54): a keyId in the resolved grants of two accounts for one
//! cycle is invalid for both. The account keeps its other keys, and its
//! slices are divided over the keys that remain (P53 §6.4), so the account's
//! whole counted weight stays registered. A key is pooled only with its
//! holder's consent (each account's grant carries a possession proof the
//! key made for that account), so pooling moves weight only among the
//! account's own keys.
//!
//! Barred keys (VA8, D144): from the start of an exclusion, every key of the
//! grant that the fault's named cycle listed for the account is invalid for
//! that account for good, like a pooled key ([`resolve_cycle_with`];
//! `exclusion` module documentation). The account returns from exclusion
//! only with a new grant of keys never in the excluded grant.
//!
//! A [`ValidGrant`] exists only through [`validate_grant`],
//! [`validate_delegate_grant`] or, for a grant this node kept,
//! [`validate_kept_delegate_grant`]: its fields are private. A [`GrantBook`]
//! therefore holds only grants whose wallet signature and every possession
//! proof verified, which is what makes a grant found in it proof that a key
//! may be aggregated (P53 §3.2, §7.3, §7.6).
//!
//! A contract wallet's delegate signs the wallet's grant as a Grant of
//! schemaVersion 2 ([`DelegateGrant`]; P53 §5.2, proposed with P61 rule
//! version 19). Such a grant is valid for cycle N alone: its signer must
//! be the account's delegate, and the term it names the record's, in the
//! state of the 6529 chain for N ([`crate::delegates`]). It is tested again
//! for each cycle ([`ValidGrant::valid_for`]). A schemaVersion 1 grant is
//! valid for every cycle, as before.
//!
//! Resolution ranks only the grants that are valid for the cycle. The
//! forms whose names end in `_in` read the chain through a
//! [`DelegateView`], as [`resolve_cycle_with_in`]. The others are those of
//! a node with no chain, which counts no delegate's grant.

use crate::delegates::{delegate_test, delegate_test_in, ChainState, DelegateView, NoChain, NotDelegate};
use crate::exclusion::ExclusionBook;
use crate::messages::{DelegateGrant, Grant, Message};
use crate::votes::GossipAction;
use keys::bls::PublicKey;
use keys::digests::pop_digest;
use keys::eip712::RecoverError;
use keys::provisional::{Resolution as Rule, RESOLUTION};
use keys::{Address, B32};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The largest share (P53 §5.2).
pub const SHARE_MAX: u16 = 10_000;

/// Why a grant is invalid (P53 §7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// The wallet signature breaks P28 §7.8's encoding rules.
    WalletSignature(RecoverError),
    /// The signature recovers to another address than `account`.
    WrongSigner,
    TooManyKeys,
    /// A share outside 1 to 10,000, at this key index.
    BadShare(usize),
    /// A public key listed twice, at this key index.
    DuplicateKey(usize),
    /// A public key whose negation the grant also lists, at this key index:
    /// the two keys' votes for one root and class sum to the point at
    /// infinity, which no certificate can carry (the security review's H3).
    NegatedKey(usize),
    /// A possession proof that does not verify for this account.
    BadPop(usize),
    /// The referenced block is not canonical on mainnet by the receiver's
    /// own data source.
    RefBlockNotCanonical,
    /// A Grant of schemaVersion 2 whose signer is not the account's
    /// delegate, or whose term is not the record's, in any state tested
    /// (P53 §5.2). Gossip ignores such a grant and does not reject it: the
    /// test reads the chain's state, which a peer a block ahead or behind
    /// sees otherwise (P53 §7.3).
    NotDelegate(NotDelegate),
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrantError::WalletSignature(e) => write!(f, "wallet signature: {}", e),
            GrantError::WrongSigner => f.write_str("signature does not recover to account"),
            GrantError::TooManyKeys => f.write_str("more than 16 keys"),
            GrantError::BadShare(i) => write!(f, "key {}: share outside 1..=10000", i),
            GrantError::DuplicateKey(i) => write!(f, "key {}: listed twice", i),
            GrantError::NegatedKey(i) => write!(f, "key {}: the grant also lists its negation", i),
            GrantError::BadPop(i) => write!(f, "key {}: possession proof does not verify", i),
            GrantError::RefBlockNotCanonical => f.write_str("reference block not canonical"),
            GrantError::NotDelegate(e) => write!(f, "not the account's delegate's grant: {}", e),
        }
    }
}

impl std::error::Error for GrantError {}

impl GrantError {
    /// What gossip does with a grant that fails (P53 §7.3, §8.2). A
    /// delegate's grant that fails the delegate test is ignored: the test
    /// reads the chain's state, so a peer relays such a grant in good faith.
    /// It costs the peer no score, and a later copy is tested afresh. Every
    /// other failure is rejected: the encoding, a signature, a possession
    /// proof, or a referenced block that is not canonical.
    pub fn gossip_action(&self) -> GossipAction {
        match self {
            GrantError::NotDelegate(_) => GossipAction::Ignore,
            GrantError::WalletSignature(_)
            | GrantError::WrongSigner
            | GrantError::TooManyKeys
            | GrantError::BadShare(_)
            | GrantError::DuplicateKey(_)
            | GrantError::NegatedKey(_)
            | GrantError::BadPop(_)
            | GrantError::RefBlockNotCanonical => GossipAction::Reject,
        }
    }
}

/// Who signed a Grant of schemaVersion 2, and the term it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delegation {
    /// The address the delegate's signature recovers to.
    pub signer: Address,
    /// `delegateSeq`.
    pub seq: u64,
}

/// A grant that passed P53 §7.3, with its hash and key IDs. Only
/// [`validate_grant`], [`validate_delegate_grant`] and
/// [`validate_kept_delegate_grant`] make one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidGrant {
    grant: Grant,
    grant_hash: B32,
    key_ids: Vec<B32>,
    share_sum: u64,
    /// `Some` for a Grant of schemaVersion 2.
    delegation: Option<Delegation>,
}

impl ValidGrant {
    /// The grant's fields. For a Grant of schemaVersion 2, `account` is the
    /// contract wallet and `wallet_signature` its delegate's.
    pub fn grant(&self) -> &Grant {
        &self.grant
    }

    /// The delegate and term of a Grant of schemaVersion 2; `None` for the
    /// account's own grant.
    pub fn delegation(&self) -> Option<Delegation> {
        self.delegation
    }

    /// Whether the grant is valid for cycle `cycle_day` (P53 §5.2, §7.3):
    /// the account's own grant always; a delegate's only when the delegate
    /// test passes in the state of the 6529 chain for that cycle.
    pub fn valid_for(&self, view: &dyn DelegateView, cycle_day: u32) -> bool {
        let Some(d) = self.delegation else { return true };
        let facts = view.facts(ChainState::Cycle(cycle_day), &self.grant.account);
        delegate_test(facts, &d.signer, d.seq).is_ok()
    }

    /// Whether the grant is valid in one of `states`: the account's own
    /// grant always; a delegate's when the delegate test passes in one of
    /// them. Gossip reads it for the cycles whose window is open and the
    /// latest final state (P53 §7.3, §8.2).
    pub fn valid_in(&self, view: &dyn DelegateView, states: &[ChainState]) -> bool {
        let Some(d) = self.delegation else { return true };
        delegate_test_in(view, states, &self.grant.account, &d.signer, d.seq).is_ok()
    }

    /// The grant as it travels: a Grant of schemaVersion 1, or of 2 for a
    /// delegate's.
    pub fn to_message(&self) -> Message {
        match self.delegation {
            None => Message::Grant(self.grant.clone()),
            Some(d) => Message::DelegateGrant(DelegateGrant { grant: self.grant.clone(), delegate_seq: d.seq }),
        }
    }

    /// `grantHash` (P53 §5.2).
    pub fn grant_hash(&self) -> B32 {
        self.grant_hash
    }

    /// keyId of each key, in grant order.
    pub fn key_ids(&self) -> &[B32] {
        &self.key_ids
    }

    /// Sum of all the grant's shares.
    pub fn share_sum(&self) -> u64 {
        self.share_sum
    }

    pub fn wallet(&self) -> Address {
        self.grant.account
    }

    /// The public key of `key_id` if this grant lists it. Its possession
    /// proof for the grant's account verified when the grant was validated.
    pub fn proven_key(&self, key_id: &B32) -> Option<PublicKey> {
        self.key_ids.iter().position(|k| k == key_id).map(|i| self.grant.keys[i].pubkey)
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl ValidGrant {
    /// A grant made of the facts resolution reads (its hash, wallet,
    /// reference block, authVersion, and each key's ID and share), for the
    /// resolution vectors and tests. Nothing in it is signed: the public
    /// keys and proofs are stand-ins, and the hash and key IDs are taken as
    /// given.
    pub fn from_facts(
        grant_hash: B32,
        account: Address,
        ref_block_number: u64,
        auth_version: u64,
        listed: &[(B32, u16)],
    ) -> ValidGrant {
        use crate::messages::GrantKey;
        let keys = listed
            .iter()
            .map(|(kid, share)| {
                let sk = keys::bls::SecretKey::from_ikm(kid).expect("32 bytes of key material");
                GrantKey { pubkey: sk.public_key(), share: *share, pop: sk.sign_pop(&[0; 32], &account) }
            })
            .collect();
        let grant =
            Grant { account, auth_version, ref_block_number, ref_block_hash: [0; 32], keys, wallet_signature: [0; 65] };
        let share_sum = listed.iter().map(|(_, s)| u64::from(*s)).sum();
        let key_ids = listed.iter().map(|(k, _)| *k).collect();
        ValidGrant { grant, grant_hash, key_ids, share_sum, delegation: None }
    }
}

/// The compressed form of `-pk`, given `pk`'s: the same x with the other
/// y, which flips the sort bit (`0x20` of the first byte) of a compressed
/// point that is not the point at infinity, as no public key is.
pub fn negated_key_bytes(pk: &PublicKey) -> [u8; 48] {
    let mut b = pk.to_bytes();
    b[0] ^= 0x20;
    b
}

/// Check a grant (P53 §7.3). `ref_block_canonical` is the receiver's own
/// check of `(refBlockNumber, refBlockHash)` against its data source, which
/// this library cannot do.
///
/// Beyond §7.3, a grant that lists a key and its negation is refused
/// ([`GrantError::NegatedKey`]): both possession proofs verify, since one
/// holder knows both secrets, but the pair's votes cancel in every
/// aggregate (the security review's H3). Certificates tolerate keys that
/// cancel whatever the grants (`certificate`, "Signatures that cancel");
/// this refuses the plainest form early.
pub fn validate_grant(
    grant: &Grant,
    registry_domain: &B32,
    ref_block_canonical: bool,
) -> Result<ValidGrant, GrantError> {
    check_key_list(grant)?;
    let grant_hash = grant.grant_hash(registry_domain);
    let signer = keys::eip712::recover(&grant_hash, &grant.wallet_signature).map_err(GrantError::WalletSignature)?;
    if signer != grant.account {
        return Err(GrantError::WrongSigner);
    }
    let key_ids = check_pops(grant, registry_domain)?;
    if !ref_block_canonical {
        return Err(GrantError::RefBlockNotCanonical);
    }
    let share_sum = grant.keys.iter().map(|k| k.share as u64).sum();
    Ok(ValidGrant { grant: grant.clone(), grant_hash, key_ids, share_sum, delegation: None })
}

/// Check a Grant of schemaVersion 2, which a contract wallet's delegate
/// signs (P53 §5.2, §7.3). The key list is checked as for schemaVersion 1;
/// then the signature is recovered and the delegate test made, in each of
/// `states` in turn until it passes, before any `pop` is verified. A copy
/// of a real grant's keys and proofs under a stranger's signature so costs
/// one recovery and one record read for each state, not a BLS check for
/// each key. Then every `pop` and the referenced block, as for
/// schemaVersion 1.
///
/// `states` are the states of the 6529 chain the grant can pass in: for
/// gossip, the cycles whose window is open and the latest final state
/// (P53 §7.3). Passing in one does not make the grant valid for any cycle:
/// resolution tests it again for each ([`ValidGrant::valid_for`]).
///
/// A signature that breaks the encoding rules, or recovers to no address,
/// is [`GrantError::WalletSignature`]; one that recovers to an address that
/// is not the account's delegate, or names another term, is
/// [`GrantError::NotDelegate`].
pub fn validate_delegate_grant(
    grant: &DelegateGrant,
    registry_domain: &B32,
    view: &dyn DelegateView,
    states: &[ChainState],
    ref_block_canonical: bool,
) -> Result<ValidGrant, GrantError> {
    let g = &grant.grant;
    check_key_list(g)?;
    let grant_hash = grant.grant_hash(registry_domain);
    let signer = keys::eip712::recover(&grant_hash, &g.wallet_signature).map_err(GrantError::WalletSignature)?;
    delegate_test_in(view, states, &g.account, &signer, grant.delegate_seq).map_err(GrantError::NotDelegate)?;
    let key_ids = check_pops(g, registry_domain)?;
    if !ref_block_canonical {
        return Err(GrantError::RefBlockNotCanonical);
    }
    let share_sum = g.keys.iter().map(|k| k.share as u64).sum();
    let delegation = Some(Delegation { signer, seq: grant.delegate_seq });
    Ok(ValidGrant { grant: g.clone(), grant_hash, key_ids, share_sum, delegation })
}

/// Check again a Grant of schemaVersion 2 that this node kept, as it reads
/// its own saved grants back: the key list, the signature's form and every
/// `pop`, as [`validate_delegate_grant`] checked them. Its referenced block
/// was checked when the grant was first kept.
///
/// The delegate test is not made here. It reads the 6529 chain's state for
/// a cycle, so [`ValidGrant::valid_for`] and [`ValidGrant::valid_in`] make
/// it at each use. The grant counts for a cycle, and outranks or voids, only
/// where its signer is the account's delegate and its term the record's
/// (P53 §5.3), as before it was saved. A grant from a peer is checked by
/// [`validate_delegate_grant`], never by this.
///
/// # Errors
///
/// As [`validate_delegate_grant`], but never [`GrantError::NotDelegate`]
/// or [`GrantError::RefBlockNotCanonical`].
pub fn validate_kept_delegate_grant(grant: &DelegateGrant, registry_domain: &B32) -> Result<ValidGrant, GrantError> {
    let g = &grant.grant;
    check_key_list(g)?;
    let grant_hash = grant.grant_hash(registry_domain);
    let signer = keys::eip712::recover(&grant_hash, &g.wallet_signature).map_err(GrantError::WalletSignature)?;
    let key_ids = check_pops(g, registry_domain)?;
    let share_sum = g.keys.iter().map(|k| k.share as u64).sum();
    let delegation = Some(Delegation { signer, seq: grant.delegate_seq });
    Ok(ValidGrant { grant: g.clone(), grant_hash, key_ids, share_sum, delegation })
}

/// The key list's own rules: at most 16 keys, each share 1 to 10,000, no
/// key twice and none with its negation.
fn check_key_list(grant: &Grant) -> Result<(), GrantError> {
    if grant.keys.len() > crate::schema::GRANT_KEYS_MAX {
        return Err(GrantError::TooManyKeys);
    }
    let mut seen = BTreeSet::new();
    for (i, k) in grant.keys.iter().enumerate() {
        if k.share == 0 || k.share > SHARE_MAX {
            return Err(GrantError::BadShare(i));
        }
        if seen.contains(&negated_key_bytes(&k.pubkey)) {
            return Err(GrantError::NegatedKey(i));
        }
        if !seen.insert(k.pubkey.to_bytes()) {
            return Err(GrantError::DuplicateKey(i));
        }
    }
    Ok(())
}

/// Every key's possession proof for the grant's account, in grant order:
/// the key IDs.
fn check_pops(grant: &Grant, registry_domain: &B32) -> Result<Vec<B32>, GrantError> {
    let mut key_ids = Vec::with_capacity(grant.keys.len());
    for (i, k) in grant.keys.iter().enumerate() {
        let kid = k.pubkey.key_id();
        if !k.pubkey.verify_pop(&pop_digest(registry_domain, &kid, &grant.account), &k.pop) {
            return Err(GrantError::BadPop(i));
        }
        key_ids.push(kid);
    }
    Ok(key_ids)
}

/// Every valid grant this node holds, by signing wallet and by key.
#[derive(Clone, Debug, Default)]
pub struct GrantBook {
    by_wallet: BTreeMap<Address, BTreeMap<B32, ValidGrant>>,
    wallet_of: BTreeMap<B32, Address>,
    /// keyId to the hashes of the grants that list it.
    by_key: BTreeMap<B32, BTreeSet<B32>>,
}

/// A wallet's grant for a cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletGrant<'a> {
    Grant(&'a ValidGrant),
    /// No valid grant effective at B_N.
    None,
    /// The wallet's greatest effective `authVersion` has two different
    /// grants (P53 §5.2).
    Voided(u64),
}

impl GrantBook {
    pub fn new() -> Self {
        GrantBook::default()
    }

    /// Add a valid grant; false if it was already held.
    pub fn insert(&mut self, g: ValidGrant) -> bool {
        if self.wallet_of.contains_key(&g.grant_hash) {
            return false;
        }
        self.wallet_of.insert(g.grant_hash, g.wallet());
        for k in &g.key_ids {
            self.by_key.entry(*k).or_default().insert(g.grant_hash);
        }
        self.by_wallet.entry(g.wallet()).or_default().insert(g.grant_hash, g);
        true
    }

    pub fn get(&self, grant_hash: &B32) -> Option<&ValidGrant> {
        let w = self.wallet_of.get(grant_hash)?;
        self.by_wallet.get(w)?.get(grant_hash)
    }

    /// Every held grant that lists `key_id`, ascending grantHash.
    pub fn grants_listing<'a>(&'a self, key_id: &B32) -> impl Iterator<Item = &'a ValidGrant> + 'a {
        self.by_key.get(key_id).into_iter().flatten().filter_map(move |h| self.get(h))
    }

    /// The public key of `key_id`, from any held grant that lists it with a
    /// verified possession proof. A keyId names one key, so every such grant
    /// gives the same one.
    pub fn proven_key(&self, key_id: &B32) -> Option<PublicKey> {
        self.grants_listing(key_id).find_map(|g| g.proven_key(key_id))
    }

    pub fn len(&self) -> usize {
        self.wallet_of.len()
    }

    pub fn is_empty(&self) -> bool {
        self.wallet_of.is_empty()
    }

    /// The greatest `authVersion` held for a wallet (the gossip rule of P53
    /// §8.2 forwards nothing older).
    pub fn latest_auth_version(&self, wallet: &Address) -> Option<u64> {
        self.by_wallet.get(wallet)?.values().map(|g| g.grant.auth_version).max()
    }

    /// The greatest `authVersion` among `wallet`'s grants that are valid in
    /// one of `states` ([`ValidGrant::valid_in`]). Gossip forwards no grant
    /// older than this (P53 §8.2), so a replaced delegate's grant that names
    /// a higher `authVersion` holds back none of the next delegate's.
    pub fn latest_auth_version_in(
        &self,
        view: &dyn DelegateView,
        states: &[ChainState],
        wallet: &Address,
    ) -> Option<u64> {
        self.by_wallet.get(wallet)?.values().filter(|g| g.valid_in(view, states)).map(|g| g.grant.auth_version).max()
    }

    /// Whether two different grants by `wallet` share `auth_version`, on a
    /// node with no chain: the account's own grants alone
    /// ([`Self::is_voided_in`] with [`NoChain`]).
    pub fn is_voided(&self, wallet: &Address, auth_version: u64) -> bool {
        self.is_voided_in(&NoChain, NO_DAY, wallet, auth_version)
    }

    /// Whether two different grants by `wallet` that are valid for cycle
    /// `cycle_day` share `auth_version` (P53 §5.2). A grant that is not
    /// valid for the cycle voids nothing.
    pub fn is_voided_in(&self, view: &dyn DelegateView, cycle_day: u32, wallet: &Address, auth_version: u64) -> bool {
        let counts = |g: &&ValidGrant| g.grant.auth_version == auth_version && g.valid_for(view, cycle_day);
        self.by_wallet.get(wallet).is_some_and(|m| m.values().filter(counts).nth(1).is_some())
    }

    /// `grant_N(w)` for a cycle whose cutoff block is `b_n`, on a node with
    /// no chain: the account's own grants alone
    /// ([`Self::grant_for_wallet_in`] with [`NoChain`]).
    pub fn grant_for_wallet(&self, wallet: &Address, b_n: u64) -> WalletGrant<'_> {
        self.grant_for_wallet_in(&NoChain, NO_DAY, wallet, b_n)
    }

    /// `grant_N(w)` for cycle `cycle_day`, whose cutoff block is `b_n`
    /// (P53 §5.3). Only the grants that are valid for the cycle count: the
    /// account's own, and a delegate's that passes the delegate test in the
    /// state `view` holds for the cycle. Of those, the one with the greatest
    /// `authVersion` and a `refBlockNumber` at or below `b_n`, unless two
    /// different ones share that `authVersion`.
    ///
    /// The chain ranks a delegate's item against the `authVersion` that last
    /// applied for the account, whichever delegate signed it. Here a grant
    /// that is not valid for the cycle is not ranked at all, so a replaced
    /// delegate's grant neither outranks nor voids the next delegate's (P53
    /// §5.2). This differs from the chain on purpose; keep it.
    pub fn grant_for_wallet_in(
        &self,
        view: &dyn DelegateView,
        cycle_day: u32,
        wallet: &Address,
        b_n: u64,
    ) -> WalletGrant<'_> {
        let Some(m) = self.by_wallet.get(wallet) else { return WalletGrant::None };
        let best = m
            .values()
            .filter(|g| g.grant.ref_block_number <= b_n && g.valid_for(view, cycle_day))
            .max_by_key(|g| (g.grant.auth_version, g.grant_hash));
        match best {
            None => WalletGrant::None,
            Some(g) if self.is_voided_in(view, cycle_day, wallet, g.grant.auth_version) => {
                WalletGrant::Voided(g.grant.auth_version)
            }
            Some(g) => WalletGrant::Grant(g),
        }
    }
}

/// The cycle day the no-chain forms pass with [`NoChain`], which reads no
/// day: every account's own grant is valid for every cycle, and no
/// delegate's for any.
const NO_DAY: u32 = 0;

/// Why an identity has no grant for a cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoGrant {
    /// No member wallet has an effective, unvoided grant.
    None,
    /// Two wallets' latest grants tie on `(refBlockNumber, authVersion)`.
    Tie,
    /// The winning grant lists no keys.
    Revoked,
}

/// `resolve_N(c)` over the wallets of the identity's cycle N-1 cluster, on
/// a node with no chain ([`resolve_identity_in`] with [`NoChain`]).
pub fn resolve_identity<'a>(book: &'a GrantBook, wallets: &[Address], b_n: u64) -> Result<&'a ValidGrant, NoGrant> {
    resolve_identity_in(book, &NoChain, NO_DAY, wallets, b_n)
}

/// `resolve_N(c)` over the wallets of the identity's cycle N-1 cluster, for
/// cycle `cycle_day` (P53 §5.3). Each wallet's grant is
/// [`GrantBook::grant_for_wallet_in`]'s, so a delegate's grant enters as
/// its wallet's, for the cluster that holds the wallet and never for the
/// delegate's own.
pub fn resolve_identity_in<'a>(
    book: &'a GrantBook,
    view: &dyn DelegateView,
    cycle_day: u32,
    wallets: &[Address],
    b_n: u64,
) -> Result<&'a ValidGrant, NoGrant> {
    match RESOLUTION {
        Rule::AnyMemberLatest => {
            let g: Vec<&ValidGrant> = wallets
                .iter()
                .filter_map(|w| match book.grant_for_wallet_in(view, cycle_day, w, b_n) {
                    WalletGrant::Grant(g) => Some(g),
                    _ => None,
                })
                .collect();
            let key = |g: &ValidGrant| (g.grant.ref_block_number, g.grant.auth_version);
            let best = g.iter().map(|x| key(x)).max().ok_or(NoGrant::None)?;
            let winners: Vec<&&ValidGrant> = g.iter().filter(|x| key(x) == best).collect();
            if winners.len() > 1 {
                return Err(NoGrant::Tie);
            }
            let x = winners[0];
            if x.grant.keys.is_empty() {
                return Err(NoGrant::Revoked);
            }
            Ok(x)
        }
    }
}

/// One key as resolved for a cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedKey {
    pub key_id: B32,
    pub pubkey: PublicKey,
    pub share: u16,
}

/// An account's resolved grant for a cycle, after the no-pool rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAccount {
    pub cid: B32,
    /// The wallet that signed the grant.
    pub wallet: Address,
    pub grant_hash: B32,
    /// The grant's keys that remain valid, in grant order.
    pub keys: Vec<ResolvedKey>,
    /// Sum of the shares of the keys that remain valid: the denominator of
    /// the slices (P53 §6.4).
    pub share_sum: u64,
    /// The identity's member wallets (its cycle N-1 cluster): an exclusion
    /// or bar of an account it shares a wallet with carries to it (I5).
    pub wallets: Vec<Address>,
}

/// Every account's resolved grant for one cycle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolved {
    pub cycle_day: u32,
    pub cutoff_number: u64,
    pub accounts: BTreeMap<B32, ResolvedAccount>,
    /// keyId to cid, for valid keys only.
    pub by_key: BTreeMap<B32, B32>,
    /// keyIds found in two or more accounts' grants: invalid for all.
    pub pooled: BTreeSet<B32>,
    /// keyIds barred for the account whose grant lists them (VA8): keyId to
    /// that account. Invalid like a pooled key ([`resolve_cycle_with`]).
    pub barred: BTreeMap<B32, B32>,
    /// Identities with no grant, and why.
    pub unresolved: BTreeMap<B32, NoGrant>,
}

impl Resolved {
    /// The account and key a keyId resolves to.
    pub fn key(&self, key_id: &B32) -> Option<(&ResolvedAccount, &ResolvedKey)> {
        let cid = self.by_key.get(key_id)?;
        let acct = self.accounts.get(cid)?;
        let k = acct.keys.iter().find(|k| k.key_id == *key_id)?;
        Some((acct, k))
    }
}

/// Resolve every identity for cycle N, with the bars of `exclusions` (VA8,
/// D144): after the no-pool rule, a key barred for its account in cycle N
/// ([`ExclusionBook::is_barred`], which follows the account's wallets, I5)
/// is invalid for it like a pooled key. It leaves the account's keys and
/// `by_key` and is listed in `barred`; an account whose grant keeps no
/// valid key is not live (P53 §6.2). The account returns with a new grant
/// of fresh keys.
///
/// This is the form for a node with no chain ([`resolve_cycle_with_in`]
/// with [`NoChain`]): no delegate's grant counts.
pub fn resolve_cycle_with(
    book: &GrantBook,
    cycle_day: u32,
    identities: &BTreeMap<B32, Vec<Address>>,
    b_n: u64,
    exclusions: &ExclusionBook,
) -> Resolved {
    resolve_cycle_with_in(book, &NoChain, cycle_day, identities, b_n, exclusions)
}

/// [`resolve_cycle_with`], with the delegate test read from `view` for the
/// cycle (P53 §5.2, §5.3).
pub fn resolve_cycle_with_in(
    book: &GrantBook,
    view: &dyn DelegateView,
    cycle_day: u32,
    identities: &BTreeMap<B32, Vec<Address>>,
    b_n: u64,
    exclusions: &ExclusionBook,
) -> Resolved {
    resolve_cycle_barred_in(book, view, cycle_day, identities, b_n, |cid, wallets, key_id| {
        exclusions.is_barred(cid, wallets, key_id, cycle_day)
    })
}

/// [`resolve_cycle_with`], with the bars given as a function of the
/// account, its wallets and the key (the resolution vectors give them as a
/// list). On a node with no chain.
pub fn resolve_cycle_barred(
    book: &GrantBook,
    cycle_day: u32,
    identities: &BTreeMap<B32, Vec<Address>>,
    b_n: u64,
    is_barred: impl Fn(&B32, &[Address], &B32) -> bool,
) -> Resolved {
    resolve_cycle_barred_in(book, &NoChain, cycle_day, identities, b_n, is_barred)
}

/// [`resolve_cycle_barred`], with the delegate test read from `view` for
/// the cycle.
pub fn resolve_cycle_barred_in(
    book: &GrantBook,
    view: &dyn DelegateView,
    cycle_day: u32,
    identities: &BTreeMap<B32, Vec<Address>>,
    b_n: u64,
    is_barred: impl Fn(&B32, &[Address], &B32) -> bool,
) -> Resolved {
    let mut out = resolve_cycle_in(book, view, cycle_day, identities, b_n);
    let mut barred = BTreeMap::new();
    for acct in out.accounts.values_mut() {
        acct.keys.retain(|k| {
            let bar = is_barred(&acct.cid, &acct.wallets, &k.key_id);
            if bar {
                barred.insert(k.key_id, acct.cid);
            }
            !bar
        });
        acct.share_sum = acct.keys.iter().map(|k| k.share as u64).sum();
    }
    for k in barred.keys() {
        out.by_key.remove(k);
    }
    out.barred = barred;
    out
}

/// Resolve every identity for cycle N. `identities` maps each non-sink cid
/// of cycle N-1 to its wallets (P53 §5.3: the cluster of N-1); `b_n` is
/// B_N. No key is barred: [`resolve_cycle_with`] applies an exclusion
/// book's bars (VA8). On a node with no chain ([`resolve_cycle_in`] with
/// [`NoChain`]).
pub fn resolve_cycle(book: &GrantBook, cycle_day: u32, identities: &BTreeMap<B32, Vec<Address>>, b_n: u64) -> Resolved {
    resolve_cycle_in(book, &NoChain, cycle_day, identities, b_n)
}

/// [`resolve_cycle`], with the delegate test read from `view` for the
/// cycle: a delegate's grant counts for cycle N when it is valid for N
/// (P53 §5.2, §5.3).
pub fn resolve_cycle_in(
    book: &GrantBook,
    view: &dyn DelegateView,
    cycle_day: u32,
    identities: &BTreeMap<B32, Vec<Address>>,
    b_n: u64,
) -> Resolved {
    let mut out = Resolved { cycle_day, cutoff_number: b_n, ..Resolved::default() };
    let mut owners: BTreeMap<B32, BTreeSet<B32>> = BTreeMap::new();
    for (cid, wallets) in identities {
        match resolve_identity_in(book, view, cycle_day, wallets, b_n) {
            Err(why) => {
                out.unresolved.insert(*cid, why);
            }
            Ok(g) => {
                let keys: Vec<ResolvedKey> = g
                    .grant
                    .keys
                    .iter()
                    .zip(&g.key_ids)
                    .map(|(k, id)| ResolvedKey { key_id: *id, pubkey: k.pubkey, share: k.share })
                    .collect();
                for k in &keys {
                    owners.entry(k.key_id).or_default().insert(*cid);
                }
                out.accounts.insert(
                    *cid,
                    ResolvedAccount {
                        cid: *cid,
                        wallet: g.wallet(),
                        grant_hash: g.grant_hash,
                        keys,
                        share_sum: g.share_sum,
                        wallets: wallets.clone(),
                    },
                );
            }
        }
    }
    for (kid, cids) in &owners {
        if cids.len() > 1 {
            out.pooled.insert(*kid);
        } else if let Some(c) = cids.iter().next() {
            out.by_key.insert(*kid, *c);
        }
    }
    for acct in out.accounts.values_mut() {
        acct.keys.retain(|k| !out.pooled.contains(&k.key_id));
        acct.share_sum = acct.keys.iter().map(|k| k.share as u64).sum();
    }
    out
}
