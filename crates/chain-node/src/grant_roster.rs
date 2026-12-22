//! The first roster from the daily grants (CHAIN-SPEC 8.1 at the cut pin,
//! the reference on the reference): the grant side of
//! `chain_block::genesis::roster_from_grants`.
//!
//! Every validator the daily network has holds a daily grant (P53 §5.2),
//! and every node keeps them in its grants book (`grants.bin`). The first
//! chain seats exactly the grants the daily network honours for cycle
//! N = tdhDay + 1, whose votes the TDH day's weights count, each by its
//! grant, with no new signature. In order, as CHAIN-SPEC 8.1's passes at
//! draft A (`select_genesis_grants`):
//! 1. a wallet not on the TDH day's wallet list is left out, whatever its
//!    grants (`no_leaf`);
//! 2. each grant is checked as a node checks one it receives
//!    (`protocol::grants::validate_grant` under the daily network's
//!    `registryDomain`): the wallet's signature over the ValidatorGrant
//!    digest, each key's daily possession proof, shares of 1 to 10,000, no
//!    key twice. These are checks 4 and 5 under the daily domains. A grant
//!    that fails is listed and takes no further part; a wallet none of
//!    whose grants passes is left out (`invalid`);
//! 3. each wallet's `grant_N` is its valid grant with the greatest
//!    `authVersion` among those at or before B_N, the cutoff block of
//!    cycle N (`grant_for_wallet` over those grants alone, so a grant past
//!    the cutoff voids nothing). A wallet with none is left out
//!    (`no_grant`), and so is one whose `authVersion` two different grants
//!    share (`void`);
//! 4. per identity, the list's `cid` as 5.2 reads it
//!    (`chain_exec::tdh::as_read`: a leaf above 16 wallets is a cluster of
//!    its own, resolved alone, as at the cut pin the reference),
//!    P53 5.3's resolve
//!    (`resolve_identity`) over the identity's wallets on the TDH day,
//!    which is cycle N - 1's cluster, the one resolve_N reads. The
//!    greatest (refBlockNumber, authVersion) is the identity's pick, and
//!    only its wallet is seated; the identity's other wallets are `stale`.
//!    A tie seats none of the identity (`tie`), nor does a pick that names
//!    no key (`no_key`);
//! 5. a key that two or more picks name is pooled: every account naming
//!    it is left out (`pooled_key`), the coordinator's ruling B of 11 Nov.
//!    Pools count over every pick, before steps 6 and 7. The anchor
//!    refuses a shared key, so none reaches it;
//! 6. with the daily network's roster for cycle N given (Roster_N as its
//!    final certificate gives it, P53 6.2), a pick whose identity, the
//!    list's `cid` as the daily network knows it, is not on it is left out
//!    (`not_on_daily_roster`): the coordinator's option (a) of 11 Nov;
//! 7. the rest, in the Authorization form, go to `roster_from_grants`,
//!    which weighs each seat by 8.1's rule at the cut pin, its identity's
//!    TDH on the day (the owner's choice of 11 Nov), leaves an identity
//!    with no TDH out (`zero_weight`), and checks the rest.
//!
//! Every wallet a grant names that has no seat is listed once, with the
//! first of these that left it out ([`FromGrants::left_out_file`], the
//! genesis file `left-out`).

use std::collections::{BTreeMap, BTreeSet};

use chain_block::genesis::left_out::{LeftOutFile, Reason};
use chain_block::genesis::{self, GrantRoster, Refusal, WalletList, Weightless};
use chain_exec::consensus::Bls;
use chain_tx::consensus::{AuthKey, Authorization};
use chain_tx::hash::B32;
use protocol::ce::TopLevel;
use protocol::grants::{resolve_identity, validate_grant, GrantBook, GrantError, NoGrant, ValidGrant, WalletGrant};
use protocol::messages::{DelegateGrant, Grant};
use sha2::{Digest, Sha256};

/// `grants.bin`'s format byte (node/books.rs).
const BOOK_FORMAT: u8 = 1;

/// Why a wallet with a grant has no account in the file, before weight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Omitted {
    /// None of its grants passes P53's checks: the first one's failure.
    Invalid(GrantError),
    /// No grant of it is effective at the cutoff block.
    NotAtCutoff,
    /// Its latest `authVersion` at the cutoff has two different grants.
    Void(u64),
    /// Its identity's pick names no key: it revoked them.
    Revoked,
    /// Another wallet of its identity holds the identity's pick.
    Stale,
    /// Its identity's latest grants tie on (refBlockNumber, authVersion).
    Tie,
    /// A key it names is named by another pick.
    PooledKey,
    /// It has no leaf in the TDH day's wallet list.
    NotOnList,
    /// Its identity is not on the daily network's roster for the cycle.
    NotOnDailyRoster,
}

impl Omitted {
    /// Its reason in the genesis file `left-out`.
    pub fn reason(&self) -> Reason {
        match self {
            Omitted::Invalid(_) => Reason::Invalid,
            Omitted::NotAtCutoff => Reason::NoGrant,
            Omitted::Void(_) => Reason::Void,
            Omitted::Revoked => Reason::NoKey,
            Omitted::Stale => Reason::Stale,
            Omitted::Tie => Reason::Tie,
            Omitted::PooledKey => Reason::PooledKey,
            Omitted::NotOnList => Reason::NoLeaf,
            Omitted::NotOnDailyRoster => Reason::NotOnDailyRoster,
        }
    }
}

/// The first roster, every wallet a grant names that it doesn't seat, and
/// every grant that fails P53's checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FromGrants {
    pub roster: GrantRoster,
    /// Each wallet left out before weight, once, ascending.
    pub omitted: Vec<([u8; 20], Omitted)>,
    /// Each grant that fails P53's checks, by its wallet, in the book's
    /// order; its wallet may still be seated by another grant.
    pub invalid_grants: Vec<([u8; 20], GrantError)>,
}

impl FromGrants {
    /// The genesis file `left-out`: every wallet a grant names that has no
    /// seat, with why, the omitted and the weightless together.
    pub fn left_out_file(&self) -> LeftOutFile {
        let mut all: BTreeMap<[u8; 20], Reason> = self.omitted.iter().map(|(w, o)| (*w, o.reason())).collect();
        for l in &self.roster.left_out {
            let r = match l.why {
                Weightless::NoLeaf => Reason::NoLeaf,
                Weightless::NoTdh => Reason::ZeroWeight,
            };
            all.entry(l.wallet).or_insert(r);
        }
        LeftOutFile { tdh_day: self.roster.file.tdh_day, wallets: all.into_iter().collect() }
    }
}

/// The grants of a grants book as a node keeps it (`grants.bin`,
/// node/books.rs, sealed by node/store.rs): a format byte, a uint32 count,
/// each grant's CE bytes after its uint32 length, then the SHA-256 of all
/// of that. A book whose last 32 bytes are not that SHA-256 is refused, so
/// a book with no trailer is too: a node always writes one. Each grant is
/// decoded, not yet checked.
///
/// A delegate's grant (a Grant of schemaVersion 2, P53 §5.2) is passed
/// over, and the book's other grants are read. A genesis file's
/// authorizations are the wallets' own: the anchor (CHAIN-SPEC 4.7) has no
/// record to read a delegate from, and such an account joins by an AUTH
/// item. A node with no chain view counts a delegate's grant for no cycle
/// either. An entry that is neither schema version still refuses the book.
pub fn read_book(sealed: &[u8]) -> Result<Vec<Grant>, String> {
    let body = sealed
        .len()
        .checked_sub(32)
        .map(|n| sealed.split_at(n))
        .filter(|(body, sum)| Sha256::digest(body).as_slice() == *sum)
        .map(|(body, _)| body);
    let Some(bytes) = body else {
        return Err(match read_body(sealed) {
            Ok(_) => "the grants book has no SHA-256 trailer: a node's book ends in one".into(),
            Err(_) => "the grants book's SHA-256 trailer doesn't match its bytes".into(),
        });
    };
    read_body(bytes)
}

/// A book's grants, its trailer taken off, less any delegate's grant.
fn read_body(bytes: &[u8]) -> Result<Vec<Grant>, String> {
    let take = |at: &mut usize, n: usize| -> Result<&[u8], String> {
        let end = at.checked_add(n).filter(|e| *e <= bytes.len()).ok_or("the grants book ends inside a field")?;
        let s = &bytes[*at..end];
        *at = end;
        Ok(s)
    };
    let u32_at = |at: &mut usize| -> Result<u32, String> {
        let b = take(at, 4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut at = 0;
    if take(&mut at, 1)? != [BOOK_FORMAT] {
        return Err("the grants book: unknown format".into());
    }
    let n = u32_at(&mut at)?;
    let mut out = Vec::new();
    for i in 0..n {
        let len = u32_at(&mut at)? as usize;
        let ce = take(&mut at, len)?;
        match Grant::decode(ce) {
            Ok(g) => out.push(g),
            Err(_) if DelegateGrant::decode(ce).is_ok() => {}
            Err(e) => return Err(format!("grant {i} does not decode: {e:?}")),
        }
    }
    if at != bytes.len() {
        return Err("the grants book: bytes after its grants".into());
    }
    Ok(out)
}

/// A book's bytes as a node seals them: `body || SHA-256(body)`.
pub fn seal_book(body: &[u8]) -> Vec<u8> {
    let mut out = body.to_vec();
    out.extend_from_slice(&Sha256::digest(body));
    out
}

/// A grant in the Authorization form RosterFile v2 seats it by (8.1): its
/// account as `wallet`, its version, refBlock and keys with their daily
/// proofs, its wallet signature; principal and machineGroup zero, no
/// limited key.
pub fn authorization_of(g: &Grant) -> Authorization {
    Authorization {
        wallet: g.account.0,
        principal: [0; 32],
        auth_version: g.auth_version,
        ref_block_number: g.ref_block_number,
        ref_block_hash: g.ref_block_hash,
        machine_group: [0; 32],
        keys: g
            .keys
            .iter()
            .map(|k| AuthKey { pubkey: k.pubkey.to_bytes(), share: k.share, pop: k.pop.to_bytes() })
            .collect(),
        limited_key: None,
        wallet_signature: g.wallet_signature,
    }
}

/// The daily network's roster for a cycle, as the selection reads it:
/// the cycle, its rosterRoot and W, its key count, and each identity (cid)
/// on it with its weight, the sum of its keys' slices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DailyRoster {
    pub cycle_day: u32,
    pub root: B32,
    pub w: u64,
    pub keys: usize,
    pub identities: BTreeMap<B32, u64>,
}

/// A daily Roster object as a node keeps it (`node/rosters/<rosterRoot>.ce`,
/// sealed with its SHA-256 by node/store.rs): checked through its trailer
/// and decoded (P53 7.6).
pub fn read_daily_roster(sealed: &[u8]) -> Result<DailyRoster, String> {
    let n = sealed.len().checked_sub(32).ok_or("the daily roster file is shorter than its trailer")?;
    let (body, sum) = sealed.split_at(n);
    if Sha256::digest(body).as_slice() != sum {
        return Err("the daily roster file's SHA-256 trailer doesn't match its bytes".into());
    }
    let r = protocol::messages::Roster::decode(body).map_err(|e| format!("the daily roster does not decode: {e:?}"))?;
    let (root, w) = r.root()?;
    let mut identities: BTreeMap<B32, u64> = BTreeMap::new();
    for e in &r.entries {
        // Within W, which root() bounds by uint64.
        *identities.entry(e.cid).or_default() += e.weight;
    }
    Ok(DailyRoster { cycle_day: r.cycle_day, root, w, keys: r.entries.len(), identities })
}

/// The first roster of the chain `chain_nid` from `grants`, the daily
/// network's of `registry_domain`, at `cutoff_block`, B_N of the cycle
/// N = tdhDay + 1 whose roster is `daily`, by the module's seven steps.
/// `schedule` is the genesis file `schedule`; `bls` checks the keys as a
/// node's does. `daily` is `None` only for a network with no daily
/// network behind it, a devnet's.
#[allow(clippy::too_many_arguments)]
pub fn roster(
    chain_nid: &B32,
    schedule: &[u8],
    grants: &[Grant],
    cutoff_block: u64,
    wallets: &WalletList,
    daily: Option<&DailyRoster>,
    registry_domain: &B32,
    bls: &dyn Bls,
) -> Result<FromGrants, Refusal> {
    // Each wallet's identity as the list and the daily network give it, and
    // its cluster as 5.2 reads it for the resolve: a leaf above 16 wallets
    // is a cluster of its own.
    let cid_of: BTreeMap<[u8; 20], B32> = wallets.leaves.iter().map(|l| (l.wallet, l.cid)).collect();
    let cluster_of: BTreeMap<[u8; 20], B32> =
        wallets.leaves.iter().map(|l| (l.wallet, chain_exec::tdh::as_read(*l).cid)).collect();
    let mut omitted: BTreeMap<[u8; 20], Omitted> = BTreeMap::new();
    // 2. P53's checks, every grant's, so each failure is listed. The book
    // holds the valid grants at or before the cutoff: a later one is not
    // read, and voids nothing.
    let mut book = GrantBook::new();
    let mut invalid_grants = Vec::new();
    let (mut named, mut valid, mut later) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for g in grants {
        named.insert(g.account.0);
        match validate_grant(g, registry_domain, true) {
            Ok(v) if g.ref_block_number <= cutoff_block => {
                valid.insert(g.account.0);
                book.insert(v);
            }
            Ok(_) => {
                later.insert(g.account.0);
            }
            Err(e) => invalid_grants.push((g.account.0, e)),
        }
    }
    for w in &named {
        let why = if !cid_of.contains_key(w) {
            // 1. Off the list, whatever its grants.
            Omitted::NotOnList
        } else if valid.contains(w) {
            continue;
        } else if later.contains(w) {
            Omitted::NotAtCutoff
        } else {
            let first = invalid_grants.iter().find(|(x, _)| x == w).map(|(_, e)| e.clone());
            Omitted::Invalid(first.expect("a wallet with no valid grant has an invalid one"))
        };
        omitted.insert(*w, why);
    }
    // 3. Each listed wallet's grant_N.
    let mut picks: BTreeMap<[u8; 20], &ValidGrant> = BTreeMap::new();
    for w in valid.iter().filter(|w| cid_of.contains_key(*w)) {
        match book.grant_for_wallet(&keys::Address(*w), cutoff_block) {
            WalletGrant::None => unreachable!("the book holds a grant of every wallet in `valid`"),
            WalletGrant::Voided(v) => {
                omitted.insert(*w, Omitted::Void(v));
            }
            WalletGrant::Grant(g) => {
                picks.insert(*w, g);
            }
        }
    }
    // 4. Per identity, resolve_N's pick.
    let mut identities: BTreeMap<B32, Vec<[u8; 20]>> = BTreeMap::new();
    for w in picks.keys() {
        identities.entry(cluster_of[w]).or_default().push(*w);
    }
    let order = |g: &ValidGrant| (g.grant().ref_block_number, g.grant().auth_version);
    let mut seated: Vec<&ValidGrant> = Vec::new();
    for members in identities.values() {
        let addrs: Vec<keys::Address> = members.iter().map(|w| keys::Address(*w)).collect();
        let best = members.iter().map(|w| order(picks[w])).max().expect("an identity has a member");
        let top = |w: &[u8; 20]| order(picks[w]) == best;
        match resolve_identity(&book, &addrs, cutoff_block) {
            Ok(g) => {
                seated.push(g);
                for w in members.iter().filter(|w| **w != g.wallet().0) {
                    omitted.insert(*w, Omitted::Stale);
                }
            }
            Err(NoGrant::Tie) => {
                for w in members {
                    omitted.insert(*w, if top(w) { Omitted::Tie } else { Omitted::Stale });
                }
            }
            Err(NoGrant::Revoked) => {
                for w in members {
                    omitted.insert(*w, if top(w) { Omitted::Revoked } else { Omitted::Stale });
                }
            }
            Err(NoGrant::None) => unreachable!("every member has an effective, unvoided grant (step 3)"),
        }
    }
    // 5. Pooled keys: a key two or more picks name.
    let mut naming: BTreeMap<B32, usize> = BTreeMap::new();
    for g in &seated {
        for k in g.key_ids() {
            *naming.entry(*k).or_default() += 1;
        }
    }
    let mut accounts = Vec::new();
    for g in seated {
        let w = g.wallet().0;
        if g.key_ids().iter().any(|k| naming[k] > 1) {
            omitted.insert(w, Omitted::PooledKey);
        } else if daily.is_some_and(|d| !d.identities.contains_key(&cid_of[&w])) {
            // 6. The daily roster.
            omitted.insert(w, Omitted::NotOnDailyRoster);
        } else {
            accounts.push(authorization_of(g.grant()));
        }
    }
    accounts.sort_by_key(|a| a.wallet);
    // 7. Weight, and the builder's checks.
    let roster = genesis::roster_from_grants(chain_nid, schedule, &accounts, wallets, bls)?;
    Ok(FromGrants { roster, omitted: omitted.into_iter().collect(), invalid_grants })
}

#[cfg(test)]
mod tests;
