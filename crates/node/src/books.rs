//! The node-wide books and how they are kept on disk (ARCHITECTURE.md §4.3).
//!
//! | Book | In memory | On disk (`books/`) |
//! | --- | --- | --- |
//! | Grants | `protocol::grants::GrantBook` and the CE bytes of each grant | `grants.bin`: format byte 1, `uint32` count, each grant as `uint32` length and CE |
//! | Lease | `protocol::lease::LeaseBook` | `lease.bin`: format byte 1, `uint32` accounts, each `bytes32 cid, uint32 n, n x uint32 cycle` |
//! | Exclusions | `protocol::exclusion::ExclusionBook` | `exclusions.bin`: format byte 1 and the journal of what built the book (below) |
//! | Alerts | [`Alerts`] | `alerts.json` |
//! | Settings | [`Settings`] | `settings.json` |
//!
//! The store adds a SHA-256 to each file and checks it on reading.
//!
//! **The exclusion journal.** The protocol crate's book is a pure function
//! of the faults recorded (with their arrival cycles), the certificates a
//! joining node fetched, and the prunes, in order (its module documentation:
//! "Until a prune, ExclusionBook is a pure function of the faults it
//! holds"; a prune never recomputes a kept incident). The node keeps that
//! sequence and replays it on start, so the book after a restart is the
//! book before it, kept incidents' steps included. Consecutive prunes
//! collapse into the last; faults are rare, so the journal stays small.

use node_api::B32;
use protocol::delegates::{ChainState, DelegateView};
use protocol::exclusion::{CertificateTimeline, ExclusionBook, FaultAccount, Recorded};
use protocol::grants::{validate_grant, validate_kept_delegate_grant, GrantBook, ValidGrant};
use protocol::lease::LeaseBook;
use protocol::messages::{Grant, Message};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const FORMAT: u8 = 1;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("truncated".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, String> {
        let mut x = [0u8; 4];
        x.copy_from_slice(self.take(4)?);
        Ok(u32::from_be_bytes(x))
    }
    fn b32(&mut self) -> Result<B32, String> {
        let mut x = [0u8; 32];
        x.copy_from_slice(self.take(32)?);
        Ok(x)
    }
    fn count(&mut self, min_item: usize) -> Result<usize, String> {
        let n = self.u32()? as usize;
        if n.saturating_mul(min_item) > self.0.len() {
            return Err("count beyond the data".into());
        }
        Ok(n)
    }
    fn done(&self) -> Result<(), String> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("trailing bytes".into())
        }
    }
}

// ------------------------------------------------------------------ grants

/// A grant held: validated, with its bytes for sync answers and the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldGrant {
    /// The grant.
    pub grant: Grant,
    /// Its CE bytes.
    pub ce: Vec<u8>,
}

/// Every valid grant held, and the protocol crate's book over them.
#[derive(Clone, Debug, Default)]
pub struct Grants {
    /// The book (resolution, possession proofs).
    pub book: Arc<GrantBook>,
    /// By `grantHash`.
    pub held: BTreeMap<B32, HeldGrant>,
    /// The keys of grants held since the driver last looked: a vote of
    /// one may have been left out while its grant was not here.
    pub arrived: Vec<B32>,
}

impl Grants {
    /// Adds a validated grant. `false` if already held. Its bytes are those
    /// it travels as: a delegate's grant keeps schemaVersion 2.
    pub fn insert(&mut self, v: ValidGrant) -> bool {
        let hash = v.grant_hash();
        if self.held.contains_key(&hash) {
            return false;
        }
        self.arrived.extend(v.key_ids().iter().copied());
        let ce = match v.to_message().encode() {
            Ok(ce) => ce,
            Err(_) => return false,
        };
        self.held.insert(hash, HeldGrant { grant: v.grant().clone(), ce });
        Arc::make_mut(&mut self.book).insert(v)
    }

    /// The grants of `account` with `authVersion` at least `min`, ascending
    /// `authVersion`.
    pub fn of_account(&self, account: &node_api::types::Address, min: u64) -> Vec<&HeldGrant> {
        let mut v: Vec<&HeldGrant> =
            self.held.values().filter(|g| g.grant.account == *account && g.grant.auth_version >= min).collect();
        v.sort_by_key(|g| g.grant.auth_version);
        v
    }

    /// The grants of `account` that count in one of `states`, by
    /// `grantHash` ([`ValidGrant::valid_in`]): its own, and a delegate's
    /// where the 6529 chain names the signer the account's delegate in its
    /// term. A replaced delegate's grant is left out. It is not the
    /// account's latest and voids no `authVersion` (P53 §5.2), so a draft
    /// takes no version from it.
    pub fn of_account_in(
        &self,
        view: &dyn DelegateView,
        states: &[ChainState],
        account: &node_api::types::Address,
    ) -> BTreeMap<B32, &HeldGrant> {
        let counts = |h: &B32| self.book.get(h).is_some_and(|v| v.valid_in(view, states));
        self.held.iter().filter(|&(h, g)| g.grant.account == *account && counts(h)).map(|(h, g)| (*h, g)).collect()
    }

    /// `grants.bin`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![FORMAT];
        out.extend_from_slice(&(self.held.len() as u32).to_be_bytes());
        for g in self.held.values() {
            out.extend_from_slice(&(g.ce.len() as u32).to_be_bytes());
            out.extend_from_slice(&g.ce);
        }
        out
    }

    /// Reads `grants.bin`. Every grant is validated again (signatures and
    /// possession proofs); its refBlock was checked when it was first kept.
    /// A delegate's grant (schemaVersion 2) is read back as it travelled,
    /// with its signer and term. Whether it is valid for a cycle reads the
    /// 6529 chain, which this file does not hold, so that is tested at each
    /// use, as it was before the grant was saved
    /// ([`protocol::grants::validate_kept_delegate_grant`]).
    ///
    /// # Errors
    ///
    /// A malformed file. A grant that no longer validates is dropped, and
    /// counted in the second value.
    pub fn decode(bytes: &[u8], registry_domain: &B32) -> Result<(Self, usize), String> {
        let mut r = Reader(bytes);
        if r.u8()? != FORMAT {
            return Err("grants: unknown format".into());
        }
        let n = r.count(4)?;
        let mut out = Grants::default();
        let mut dropped = 0;
        for _ in 0..n {
            let len = r.u32()? as usize;
            let ce = r.take(len)?;
            let kept = match Message::decode(ce) {
                Ok(Message::Grant(g)) => validate_grant(&g, registry_domain, true).ok(),
                Ok(Message::DelegateGrant(d)) => validate_kept_delegate_grant(&d, registry_domain).ok(),
                _ => None,
            };
            match kept {
                Some(v) => {
                    out.insert(v);
                }
                None => dropped += 1,
            }
        }
        r.done()?;
        Ok((out, dropped))
    }
}

// ------------------------------------------------------------------- lease

/// `lease.bin`.
pub fn encode_lease(lease: &LeaseBook) -> Vec<u8> {
    let entries: Vec<(&B32, &BTreeSet<u32>)> = lease.iter().collect();
    let mut out = vec![FORMAT];
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (cid, cycles) in entries {
        out.extend_from_slice(cid);
        out.extend_from_slice(&(cycles.len() as u32).to_be_bytes());
        for c in cycles {
            out.extend_from_slice(&c.to_be_bytes());
        }
    }
    out
}

/// Reads `lease.bin`.
///
/// # Errors
///
/// A malformed file.
pub fn decode_lease(bytes: &[u8]) -> Result<LeaseBook, String> {
    let mut r = Reader(bytes);
    if r.u8()? != FORMAT {
        return Err("lease: unknown format".into());
    }
    let n = r.count(36)?;
    let mut lease = LeaseBook::new();
    for _ in 0..n {
        let cid = r.b32()?;
        let k = r.count(4)?;
        for _ in 0..k {
            lease.record(cid, r.u32()?);
        }
    }
    r.done()?;
    Ok(lease)
}

// -------------------------------------------------------------- exclusions

/// One step of what built the exclusion book.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum JournalEntry {
    /// The book was started for a node live from `first_live`, without
    /// certificates (`ExclusionBook::with_first_live_cycle`; 0 is `new`).
    Start {
        /// The first live cycle.
        first_live: u32,
    },
    /// The book was started for a joining node from the certificates it
    /// fetched (`ExclusionBook::joining`).
    Joining {
        /// The first live cycle.
        first_live: u32,
        /// The cycles asked for: `from..to`.
        asked: (u32, u32),
        /// Per peer: per cycle, the excluded accounts its certificate listed
        /// (pairs: map keys would not survive the tagged encoding).
        served: Vec<Vec<(u32, Vec<String>)>>,
    },
    /// A fault recorded.
    Record {
        /// The account, `0x` hex.
        cid: String,
        /// The key, `0x` hex.
        key_id: String,
        /// The cycle the fault names.
        cycle: u32,
        /// The cycle its evidence arrived in.
        arrival: u32,
        /// VA8: the keys of the grant the named cycle's roster lists for the
        /// account, `0x` hex, barred with the fault. Absent in journals
        /// written before 0.1.0's bar, which then bar nothing.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        grant_keys: Vec<String>,
        /// I5: the account's member wallets, `0x` hex.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        wallets: Vec<String>,
    },
    /// A prune at cycle `n`.
    Prune {
        /// The node's current cycle.
        n: u32,
    },
}

/// The exclusion book and the journal it was built from.
#[derive(Clone, Debug, Default)]
pub struct Exclusions {
    /// The book.
    pub book: Arc<ExclusionBook>,
    journal: Vec<JournalEntry>,
}

fn h32(b: &B32) -> String {
    node_api::hex::h32(b)
}

fn p32(s: &str) -> Result<B32, String> {
    node_api::hex::parse32(s)
}

impl Exclusions {
    /// A book for a node live from `first_live`.
    pub fn new(first_live: u32) -> Self {
        let book =
            if first_live == 0 { ExclusionBook::new() } else { ExclusionBook::with_first_live_cycle(first_live) };
        Exclusions { book: Arc::new(book), journal: vec![JournalEntry::Start { first_live }] }
    }

    /// A book for a joining node, from the certificates it fetched.
    pub fn joining(first_live: u32, asked: std::ops::Range<u32>, served: &[BTreeMap<u32, Vec<B32>>]) -> Self {
        let timeline = CertificateTimeline::new(asked.clone(), served);
        let served_s = served
            .iter()
            .map(|m| m.iter().map(|(c, v)| (*c, v.iter().map(h32).collect())).collect::<Vec<_>>())
            .collect();
        Exclusions {
            book: Arc::new(ExclusionBook::joining(first_live, timeline)),
            journal: vec![JournalEntry::Joining { first_live, asked: (asked.start, asked.end), served: served_s }],
        }
    }

    /// Records a fault; see `ExclusionBook::record`.
    pub fn record(&mut self, cid: B32, key_id: B32, cycle: u32, arrival: u32) -> Recorded {
        self.record_with(cid, key_id, cycle, arrival, &FaultAccount::default())
    }

    /// Records a fault with its account's grant keys and wallets (VA8, I5);
    /// see `ExclusionBook::record_with`.
    pub fn record_with(&mut self, cid: B32, key_id: B32, cycle: u32, arrival: u32, account: &FaultAccount) -> Recorded {
        let r = Arc::make_mut(&mut self.book).record_with(cid, key_id, cycle, arrival, account);
        if !matches!(r, Recorded::AfterCurrent | Recorded::TooOld) {
            self.journal.push(JournalEntry::Record {
                cid: h32(&cid),
                key_id: h32(&key_id),
                cycle,
                arrival,
                grant_keys: account.grant_keys.iter().map(h32).collect(),
                wallets: account.wallets.iter().map(|w| w.to_string()).collect(),
            });
        }
        r
    }

    /// Prunes at cycle `n`; see `ExclusionBook::prune`.
    pub fn prune(&mut self, n: u32) {
        Arc::make_mut(&mut self.book).prune(n);
        if let Some(JournalEntry::Prune { n: last }) = self.journal.last_mut() {
            *last = (*last).max(n);
        } else {
            self.journal.push(JournalEntry::Prune { n });
        }
    }

    /// The journal.
    pub fn journal(&self) -> &[JournalEntry] {
        &self.journal
    }

    /// Whether the book was built from any fault: a book without one can be
    /// started again for a joining node without losing anything.
    pub fn holds_faults(&self) -> bool {
        self.journal.iter().any(|e| matches!(e, JournalEntry::Record { .. }))
    }

    /// `exclusions.bin`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![FORMAT];
        out.extend_from_slice(&serde_json::to_vec(&self.journal).unwrap_or_default());
        out
    }

    /// Replays a journal.
    ///
    /// # Errors
    ///
    /// A malformed file or journal.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let (&f, rest) = bytes.split_first().ok_or("exclusions: empty")?;
        if f != FORMAT {
            return Err("exclusions: unknown format".into());
        }
        let journal: Vec<JournalEntry> = serde_json::from_slice(rest).map_err(|e| format!("exclusions: {e}"))?;
        let mut it = journal.into_iter();
        let mut out = match it.next() {
            Some(JournalEntry::Start { first_live }) => Exclusions::new(first_live),
            Some(JournalEntry::Joining { first_live, asked, served }) => {
                let mut parsed = Vec::with_capacity(served.len());
                for m in served {
                    let mut pm = BTreeMap::new();
                    for (c, v) in m {
                        pm.insert(c, v.iter().map(|s| p32(s)).collect::<Result<Vec<B32>, String>>()?);
                    }
                    parsed.push(pm);
                }
                Exclusions::joining(first_live, asked.0..asked.1, &parsed)
            }
            _ => return Err("exclusions: the journal does not start the book".into()),
        };
        for e in it {
            match e {
                JournalEntry::Record { cid, key_id, cycle, arrival, grant_keys, wallets } => {
                    let account = FaultAccount {
                        grant_keys: grant_keys.iter().map(|s| p32(s)).collect::<Result<_, _>>()?,
                        wallets: wallets
                            .iter()
                            .map(|s| node_api::types::Address::parse(s))
                            .collect::<Result<_, _>>()
                            .map_err(|e| format!("exclusions: a wallet: {e}"))?,
                    };
                    out.record_with(p32(&cid)?, p32(&key_id)?, cycle, arrival, &account);
                }
                JournalEntry::Prune { n } => out.prune(n),
                _ => return Err("exclusions: a second start in the journal".into()),
            }
        }
        Ok(out)
    }
}

// ------------------------------------------------------------------ alerts

/// The alerts raised, by id: the alerts machine's book
/// (`node_api::sm::alerts`). `Core::alert` and its siblings change it.
pub use node_api::sm::alerts::{Book as Alerts, ALERTS_KEPT};

// ---------------------------------------------------------------- settings

/// What the node keeps about itself between runs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// The operator paused signing.
    #[serde(default)]
    pub signing_paused: bool,
    /// The first cycle this data directory computed: earlier cycles are
    /// not this node's history.
    #[serde(default)]
    pub first_day: Option<u32>,
    /// The cycle of the last daily prune.
    #[serde(default)]
    pub pruned_day: Option<u32>,
    /// When this data directory first held its history, protocol time: a
    /// new node's full check done, or the network's agreed history (D130)
    /// reproduced. A cycle whose signing window closed before then was
    /// never this node's to sign (`BEFORE_HISTORY`), and never a missed day.
    /// `None` on a node that held its history before this field existed.
    #[serde(default)]
    pub history_from_unix: Option<u64>,
    /// Protocol time this data directory first ran: a window that closed
    /// before it was not one this validator could sign in (absent in an
    /// older data directory: then cycles up to `first_day` are those).
    #[serde(default)]
    pub started_unix: Option<u64>,
    /// The first cycle each grant of this node's accounts counts in, by
    /// `grantHash` (`0x` hex), once worked out ([`crate::standing`]): kept,
    /// so it does not move as cycles leave memory.
    #[serde(default)]
    pub grant_days: BTreeMap<String, GrantDay>,
    /// The earliest cycle this node has held a certificate of: the
    /// network's first day as far as it knows (`NetworkView.first_day`).
    #[serde(default)]
    pub first_certified_day: Option<u32>,
    /// When the operator paused signing, while paused.
    #[serde(default)]
    pub paused_unix: Option<u64>,
    /// The STRONG cycle whose agreed history this node took from the
    /// network (D130): it verified that cycle's certificates, so the network
    /// had certificates by then (`NetworkView.latest_certified_day`).
    #[serde(default)]
    pub agreed_day: Option<u32>,
    /// The first cycle each of this node's keys signed, by keyId (`0x`
    /// hex): kept, so "first signed" does not move as cycles leave memory.
    #[serde(default)]
    pub first_signed: BTreeMap<String, u32>,
    /// rc.26: each key's first signed day once this node was sure it is the
    /// key's first signature (`crate::members::first_signed_sure`), by keyId
    /// (`0x` hex): it stays sure while that day is the key's first, also
    /// once the days before it leave the record of who signed
    /// ([`Self::signers`]). A first day that moves earlier is judged again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub first_signed_sure: BTreeMap<String, u32>,
    /// rc.26: the record of who signed was checked once
    /// (`crate::members::check_signers`): rc.25 recorded any FINAL
    /// certificate's signers, a one-signer one too.
    #[serde(default)]
    pub signers_checked: bool,
    /// rc.26: the record's days before this one (the oldest held in memory
    /// at that check) are rc.25's, unchecked: they make no first signature
    /// sure.
    #[serde(default)]
    pub signers_trusted_from: Option<u32>,
    /// Grants submitted here, by `grantHash` (`0x` hex): when this node
    /// first held each, and how many peers it was sent to (0 until one
    /// had it: the node sends it again once a peer connects).
    #[serde(default)]
    pub own_grants: BTreeMap<String, OwnGrant>,
    /// The days whose final certificate holds each key's signature, by
    /// keyId (`0x` hex): this machine's record (`StatusSnapshot.record`),
    /// kept as cycles leave memory and after a key is replaced.
    #[serde(default)]
    pub certified: BTreeMap<String, std::collections::BTreeSet<u32>>,
    /// Keys the operator retired (`0x` keyId hex): kept on disk, never used
    /// to sign, report or draft again (`ControlCommand::RetireKey`).
    #[serde(default)]
    pub retired: std::collections::BTreeSet<String>,
    /// 0.31.7, the family pack: the wallets of the account each retired key
    /// served when it was retired (`crate::account::key_accounts`), by
    /// keyId (`0x` hex): its certificates stay in that account's record.
    /// A key retired before 0.31.7 is the first account's.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub retired_accounts: BTreeMap<String, Vec<String>>,
    /// The machines that served the history this node took from the
    /// network, with where each is and the account it named (D156): shown
    /// in the status for transparency, kept across restarts. `None` on a
    /// node that checked its history itself, or joined before this field.
    #[serde(default)]
    pub history_sources: Option<node_api::status::HistorySources>,
    /// rc.7: the keys this node stopped because it saw them sign on another
    /// machine, by keyId (`0x` hex), with why (`crate::elsewhere`); kept
    /// until the holder resumes the key. The signer's stop file is what
    /// refuses the votes; this says why.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub key_elsewhere: BTreeMap<String, node_api::status::KeyElsewhereView>,
    /// The days whose final certificate holds each roster key's signature
    /// (the heaviest result's), by keyId (`0x` hex), for every account's
    /// keys: the last [`SIGNERS_DAYS`] days only (`NetworkView.members`).
    #[serde(default)]
    pub signers: BTreeMap<String, std::collections::BTreeSet<u32>>,
    /// rc.27: the days [`Self::signers`] records whose roster held each key
    /// and whose final certificate lacks its signature, by keyId (`0x`
    /// hex), for every account's keys, over the same days. A recorded day
    /// in neither is one whose roster didn't hold the key, or one an older
    /// build recorded: never a miss. OTHER_KEY_STOPPED reads it
    /// (`crate::other_keys`), so a key's roster days outlast the cycles in
    /// memory.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signers_missed: BTreeMap<String, std::collections::BTreeSet<u32>>,
    /// The first day each key signed, as this node recorded it, kept when
    /// [`Self::signers`] drops old days.
    #[serde(default)]
    pub signers_first: BTreeMap<String, u32>,
    /// The first day this node recorded signers of: the days signed count
    /// from it.
    #[serde(default)]
    pub signers_from: Option<u32>,
    /// rc.8: the evidence held and not yet recorded in the exclusion book
    /// (`Core::evidence_sm`), by `0x<keyId>:<cycle>`, with the cycle it
    /// reached this node in: a restart puts it back with that arrival, so
    /// the exclusion is recorded as on a node that ran through.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_evidence: BTreeMap<String, u32>,
    /// The evidence held and not yet recorded that came on a clock this
    /// node did not trust: its arrival is the first cycle the clock is
    /// trusted again.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub pending_evidence_unknown: std::collections::BTreeSet<String>,
    /// rc.8: the lease came from peers' certificates in a join, and the
    /// exclusion timeline is still to walk (`Core::timeline`): kept
    /// so a restart before the walk ends walks it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timeline_owed: bool,
    /// The grants a join's agreed roster names that this node still
    /// lacks, each with when it was first wanted (`crate::sm::grantfetch`):
    /// a restart before they come keeps asking for them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grants_wanted: BTreeMap<String, u64>,
    /// The authorization that counted for each account of this node on the
    /// last signing day it watched (`crate::grant_watch`): a change this
    /// computer didn't submit raises GRANT_CHANGED.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_watches: Vec<crate::grant_watch::Watch>,
    /// rc.26: the wallets whose authorizations were submitted through this
    /// computer's page or CLI, or a join code made for (`0x` hex), each with
    /// when it last was (protocol time). With [`Self::own_grants`]' wallets
    /// they are the wallets this computer authorizes for
    /// (`crate::account::submitted_here`): a key of this computer that
    /// counts for an account holding none of them is said on Keys.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub authorizing: BTreeMap<String, u64>,
    /// rc.26: the wallets of this computer's account as last worked out
    /// ([`crate::account::remember`]): the account shown while no key of
    /// this computer counts anywhere. (rc.26's earlier `left_wallets`, if a
    /// book holds it, is ignored on read.)
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub own_wallets: std::collections::BTreeSet<String>,
}

impl Settings {
    /// What a node keeps when it first runs the next chain (the network
    /// D168): every day of the chain before goes away, as unsigned prior
    /// TDH. It keeps the holder's choices (pause, retired keys, its
    /// grants), when it held its Ethereum history and who served it, the
    /// keys stopped for running elsewhere (a copied key is still copied),
    /// the account's authorization it watches (`crate::grant_watch`), and
    /// the account's wallets and those whose authorizations were submitted
    /// here (`crate::account`). Every day field goes: the first day, the days certified and signed,
    /// the network's first day as known, the agreed day, pending evidence.
    /// `started_unix` goes too, so the next chain's windows that closed
    /// before this node ran it are BEFORE_START, never a missed day (D168:
    /// no penalty for a day a holder had no chance to sign).
    pub fn begin_chain(&mut self) {
        let kept = Settings {
            signing_paused: self.signing_paused,
            paused_unix: self.paused_unix,
            history_from_unix: self.history_from_unix,
            own_grants: std::mem::take(&mut self.own_grants),
            retired: std::mem::take(&mut self.retired),
            history_sources: self.history_sources.take(),
            key_elsewhere: std::mem::take(&mut self.key_elsewhere),
            grant_watches: std::mem::take(&mut self.grant_watches),
            authorizing: std::mem::take(&mut self.authorizing),
            own_wallets: std::mem::take(&mut self.own_wallets),
            ..Settings::default()
        };
        *self = kept;
    }
}

/// The [`Settings::pending_evidence`] key of evidence by `key_id` naming
/// `cycle`.
pub fn pending_evidence_key(key_id: &B32, cycle: u32) -> String {
    format!("{}:{cycle}", node_api::hex::h32(key_id))
}

/// Days of [`Settings::signers`] kept, back from the newest recorded: more
/// than the 41 days of records the page's Today counts, so the account's
/// record there knows which days its other computers signed (rc.25; it was
/// 31). Network's members count 7 and 30 days of it.
pub const SIGNERS_DAYS: u32 = 45;

impl Settings {
    /// Records the signers of `day`'s final certificate among the roster's
    /// `roster` keys: `signed` hold the day, the others don't (a superseded
    /// signature leaves), and the others are the day's misses
    /// ([`Self::signers_missed`]). Days older than [`SIGNERS_DAYS`] before
    /// `day` leave. Whether anything changed.
    pub fn record_signers(&mut self, day: u32, roster: &[B32], signed: &std::collections::BTreeSet<B32>) -> bool {
        let mut changed = false;
        if self.signers_from.is_none_or(|f| f > day) {
            self.signers_from = Some(day);
            changed = true;
        }
        for k in roster {
            let id = node_api::hex::h32(k);
            if signed.contains(k) {
                changed |= self.signers.entry(id.clone()).or_default().insert(day);
                if let Some(days) = self.signers_missed.get_mut(&id) {
                    changed |= days.remove(&day);
                }
                let first = self.signers_first.entry(id).or_insert(day);
                if *first > day {
                    *first = day;
                    changed = true;
                }
            } else {
                if let Some(days) = self.signers.get_mut(&id) {
                    changed |= days.remove(&day);
                }
                changed |= self.signers_missed.entry(id).or_default().insert(day);
            }
        }
        let floor = day.saturating_sub(SIGNERS_DAYS);
        for book in [&mut self.signers, &mut self.signers_missed] {
            for days in book.values_mut() {
                let before = days.len();
                days.retain(|d| *d >= floor);
                changed |= days.len() != before;
            }
            let before = book.len();
            book.retain(|_, d| !d.is_empty());
            changed |= book.len() != before;
        }
        changed
    }
}

/// A grant submitted on this node ([`Settings::own_grants`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnGrant {
    /// Protocol time this node first held it.
    pub held_unix: u64,
    /// Peers connected when it was last published; 0 while no peer had it.
    pub sent_to: u32,
    /// The keys authorized for the next day as this node counted them when
    /// it first held the grant (`GrantView::keys_when_held`).
    #[serde(default)]
    pub keys_then: Option<u32>,
    /// The accounts, likewise, when this node had weights to count them.
    #[serde(default)]
    pub accounts_then: Option<u32>,
}

/// The first cycle a grant counts in, as [`crate::standing`] worked it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantDay {
    /// The cycle.
    pub day: u32,
    /// The cutoff blocks around it are known, so it is settled. Otherwise it
    /// is the latest it can be, and an earlier day may replace it.
    pub certain: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::delegates::{DelegateFacts, DelegateRecord, NoChain};
    use protocol::grants::validate_delegate_grant;
    use protocol::messages::DelegateGrant;

    /// D168: a node's settings on the next chain keep the holder's choices
    /// and what it knows of its machine, and drop every day of the chain
    /// before, `started_unix` with them.
    #[test]
    fn settings_begin_a_chain_without_its_days() {
        let mut s = Settings {
            signing_paused: true,
            first_day: Some(20_757),
            pruned_day: Some(20_760),
            history_from_unix: Some(1_793_000_000),
            started_unix: Some(1_793_000_100),
            first_certified_day: Some(20_758),
            paused_unix: Some(1_793_500_000),
            agreed_day: Some(20_762),
            timeline_owed: true,
            ..Settings::default()
        };
        s.first_signed.insert("0x01".into(), 20_758);
        s.certified.insert("0x01".into(), [20_758, 20_759].into_iter().collect());
        s.signers.insert("0x02".into(), [20_760].into_iter().collect());
        s.signers_first.insert("0x02".into(), 20_760);
        s.signers_from = Some(20_758);
        s.pending_evidence.insert("0x03:20761".into(), 20_761);
        s.retired.insert("0x04".into());
        s.authorizing.insert("0x05".into(), 1_793_400_000);
        s.own_wallets.insert("0x05".into());
        s.begin_chain();
        assert!(s.signing_paused);
        assert_eq!(s.paused_unix, Some(1_793_500_000));
        assert_eq!(s.history_from_unix, Some(1_793_000_000));
        assert!(s.retired.contains("0x04"));
        assert_eq!(s.authorizing.get("0x05"), Some(&1_793_400_000));
        assert!(s.own_wallets.contains("0x05"));
        for none in [s.first_day, s.pruned_day, s.first_certified_day, s.agreed_day, s.signers_from] {
            assert_eq!(none, None);
        }
        assert_eq!(s.started_unix, None);
        assert!(s.first_signed.is_empty() && s.certified.is_empty() && s.signers.is_empty());
        assert!(s.signers_first.is_empty() && s.pending_evidence.is_empty() && s.grant_days.is_empty());
        assert!(!s.timeline_owed);
    }

    #[test]
    fn the_lease_round_trips() {
        let mut l = LeaseBook::new();
        l.record([1; 32], 10);
        l.record([1; 32], 12);
        l.record([2; 32], 3);
        let back = decode_lease(&encode_lease(&l)).unwrap();
        assert_eq!(back, l);
        assert!(decode_lease(&[1, 0, 0, 0, 9]).is_err(), "count beyond the data");
        let mut enc = encode_lease(&l);
        enc.push(0);
        assert!(decode_lease(&enc).is_err());
        assert!(decode_lease(&[2]).is_err());
    }

    #[test]
    fn the_exclusion_journal_replays_to_the_same_book() {
        let (a, b) = ([0xa; 32], [0xb; 32]);
        let mut x = Exclusions::new(0);
        x.record(a, [1; 32], 100, 100);
        x.record(a, [2; 32], 101, 140);
        x.record(b, [3; 32], 200, 205);
        x.prune(300);
        x.prune(400);
        // An ignored fault leaves no journal entry.
        assert_eq!(x.record(b, [3; 32], 900, 899), Recorded::AfterCurrent);
        let back = Exclusions::decode(&x.encode()).unwrap();
        assert_eq!(back.book, x.book);
        assert_eq!(back.journal(), x.journal());
        assert_eq!(x.journal().iter().filter(|e| matches!(e, JournalEntry::Prune { .. })).count(), 1);
        assert!(back.book.is_excluded(&b, 210));
        assert!(Exclusions::decode(b"\x01[]").is_err());
        assert!(Exclusions::decode(b"\x02[]").is_err());
    }

    #[test]
    fn the_journal_keeps_bars_and_wallets_and_reads_older_entries() {
        use node_api::types::Address;
        let (a, k1, k2) = ([0xa; 32], [1; 32], [2; 32]);
        let (w1, w2) = (Address([0x11; 20]), Address([0x22; 20]));
        let mut x = Exclusions::new(0);
        let account = FaultAccount { grant_keys: vec![k1, k2], wallets: vec![w1, w2] };
        assert!(x.record_with(a, k1, 100, 100, &account).belongs());
        // Pruned past the incident: the bars stay (VA8, for good).
        let kept = x.book.incidents(&a)[0].kept_until();
        x.prune(kept);
        let back = Exclusions::decode(&x.encode()).unwrap();
        assert_eq!(back.book, x.book);
        assert_eq!(back.journal(), x.journal());
        let c = [0xc; 32];
        // An identity holding w2 carries the bars (I5).
        assert!(back.book.is_barred(&c, &[w2], &k2, kept + 10));
        assert!(back.book.is_barred(&a, &[], &k1, 101) && !back.book.is_barred(&a, &[], &k1, 100));
        // A journal written before the bar reads, and bars nothing.
        let old = br#"[{"op":"start","first_live":0},{"op":"record","cid":"0x0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","key_id":"0x0101010101010101010101010101010101010101010101010101010101010101","cycle":100,"arrival":100}]"#;
        let old = Exclusions::decode(&[&[FORMAT][..], &old[..]].concat()).unwrap();
        assert!(old.book.is_excluded(&a, 101));
        assert!(!old.book.is_barred(&a, &[], &k1, 101));
        // Entries without bars keep the old form on disk.
        let text = String::from_utf8(old.encode()[1..].to_vec()).unwrap();
        assert!(!text.contains("grant_keys") && !text.contains("wallets"));
    }

    #[test]
    fn a_joining_book_replays_with_its_certificates() {
        let a = [0xa; 32];
        // Every peer served a certificate for every cycle asked; those of
        // 101-130 list the account: one whole run of 30 cycles.
        let served: Vec<BTreeMap<u32, Vec<B32>>> = (0..3)
            .map(|_| {
                (90..150)
                    .map(|c| (c, if (101..131).contains(&c) { vec![a] } else { vec![] }))
                    .collect::<BTreeMap<_, _>>()
            })
            .collect();
        let mut x = Exclusions::joining(150, 90..150, &served);
        // D162: the run alone excludes no one.
        assert!(!x.book.is_excluded(&a, 101) && x.book.incidents(&a).is_empty());
        assert_eq!(Exclusions::decode(&x.encode()).unwrap().book, x.book);
        // A double vote of the account, synced before the first live cycle:
        // the run is its incident, and a restart replays it.
        assert!(x.record(a, [1; 32], 95, 149).belongs());
        assert!(x.book.is_excluded(&a, 101) && !x.book.is_excluded(&a, 131));
        let back = Exclusions::decode(&x.encode()).unwrap();
        assert_eq!(back.book, x.book);
    }

    /// B96: every roster key's signed days, kept for the last
    /// SIGNERS_DAYS (45), the first day kept apart; a superseded signature
    /// leaves its day.
    #[test]
    fn the_network_record_of_signers_keeps_its_days() {
        let (a, b) = ([0xa; 32], [0xb; 32]);
        let mut st = Settings::default();
        let one = |k: B32| std::iter::once(k).collect::<BTreeSet<B32>>();
        assert!(st.record_signers(100, &[a, b], &one(a)));
        assert!(!st.record_signers(100, &[a, b], &one(a)), "the same again changes nothing");
        assert!(st.record_signers(101, &[a, b], &[a, b].into_iter().collect()));
        assert_eq!(st.signers_from, Some(100));
        assert_eq!(st.signers[&node_api::hex::h32(&a)], [100, 101].into_iter().collect());
        assert_eq!(st.signers_first[&node_api::hex::h32(&b)], 101);
        // Superseded: b's signature left day 101.
        assert!(st.record_signers(101, &[a, b], &one(a)));
        assert!(!st.signers.contains_key(&node_api::hex::h32(&b)), "no day left");
        assert_eq!(st.signers_first[&node_api::hex::h32(&b)], 101, "its first day stays");
        // SIGNERS_DAYS on, the old days leave; the first day stays.
        assert!(st.record_signers(100 + SIGNERS_DAYS + 2, &[a], &one(a)));
        assert_eq!(st.signers[&node_api::hex::h32(&a)], [100 + SIGNERS_DAYS + 2].into_iter().collect());
        assert_eq!(st.signers_first[&node_api::hex::h32(&a)], 100);
        // Round trip, and a settings file from before reads with none.
        let back: Settings = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(back, st);
        let old: Settings = serde_json::from_str(r#"{"signing_paused":false}"#).unwrap();
        assert!(old.signers.is_empty() && old.signers_first.is_empty() && old.signers_from.is_none());
    }

    /// 0.31.7's settings book (the family pack's field, the accounts' kept
    /// wallets) with a field of a later build added reads back, the fields
    /// this build knows kept, the later one ignored: an update across
    /// releases, or a go-back, reads the book. A book without 0.31.7's field
    /// writes none (one account's book unchanged) and reads with none.
    #[test]
    fn a_settings_book_with_rc28s_fields_and_a_later_builds_field_reads() {
        let mut s = Settings::default();
        s.retired.insert("0x04".into());
        s.retired_accounts.insert("0x04".into(), vec!["0x05".into(), "0x06".into()]);
        s.own_wallets.insert("0x07".into());
        s.authorizing.insert("0x05".into(), 1_793_400_000);
        let mut v = serde_json::to_value(&s).unwrap();
        v.as_object_mut().unwrap().insert("a_field_of_a_later_build".into(), serde_json::json!({ "accounts": [1, 2] }));
        let back: Settings = serde_json::from_str(&v.to_string()).unwrap();
        assert_eq!(back, s);
        s.retired_accounts.clear();
        let one = serde_json::to_string(&s).unwrap();
        assert!(!one.contains("retired_accounts"), "{one}");
        let back: Settings = serde_json::from_str(&one).unwrap();
        assert!(back.retired_accounts.is_empty() && back.own_wallets.contains("0x07"));
    }

    /// rc.27: a roster key's recorded days without its signature are its
    /// misses, over the same days as the signers; a signature that comes
    /// later (a superseding certificate) takes its day back, and a key the
    /// day's roster didn't hold has no miss that day.
    #[test]
    fn the_record_keeps_each_roster_keys_misses() {
        let (a, b, c) = ([0xa; 32], [0xb; 32], [0xc; 32]);
        let mut st = Settings::default();
        let set = |ks: &[B32]| ks.iter().copied().collect::<BTreeSet<B32>>();
        let missed =
            |st: &Settings, k: &B32| st.signers_missed.get(&node_api::hex::h32(k)).cloned().unwrap_or_default();
        assert!(st.record_signers(100, &[a, b], &set(&[a])));
        assert_eq!(missed(&st, &b), set_days(&[100]));
        assert!(missed(&st, &a).is_empty() && missed(&st, &c).is_empty(), "c wasn't on the roster");
        // Superseded the other way: b's signature reaches the day.
        assert!(st.record_signers(100, &[a, b], &set(&[a, b])));
        assert!(missed(&st, &b).is_empty() && !st.signers_missed.contains_key(&node_api::hex::h32(&b)));
        assert!(st.record_signers(101, &[a, b, c], &set(&[a])));
        assert_eq!((missed(&st, &b), missed(&st, &c)), (set_days(&[101]), set_days(&[101])));
        // SIGNERS_DAYS on, its old misses leave with the signers.
        assert!(st.record_signers(101 + SIGNERS_DAYS + 1, &[a, c], &set(&[a, c])));
        assert!(st.signers_missed.is_empty(), "{:?}", st.signers_missed);
        let back: Settings = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(back, st);
    }

    fn set_days(d: &[u32]) -> BTreeSet<u32> {
        d.iter().copied().collect()
    }

    /// A 6529 chain whose every state names one delegate record for every
    /// account.
    struct Names(DelegateRecord);

    impl DelegateView for Names {
        fn facts(&self, _: ChainState, _: &keys::Address) -> Option<DelegateFacts> {
            Some(DelegateFacts {
                rule_version: 19,
                eth_input_frozen: false,
                approvals_contract_set: true,
                record: Some(self.0),
                delegate_signs_by_approval: false,
            })
        }
    }

    /// A day the delegate tests below read.
    const DAY: u32 = 20_803;

    /// A book holding a wallet's own grant, `authVersion` 1, and its
    /// delegate's, `authVersion` `by_delegate_version` in term 3: the book,
    /// the two grants, the delegate's address and the registry domain.
    fn own_and_delegate_s(by_delegate_version: u64) -> (Grants, Grant, DelegateGrant, keys::Address, B32) {
        let rd = [7; 32];
        let wallet_sk = keys::keccak256(b"a contract wallet's stand-in key");
        let delegate_sk = keys::keccak256(b"its delegate");
        let wallet = keys::eip712::address_of_secret(&wallet_sk).unwrap();
        let delegate = keys::eip712::address_of_secret(&delegate_sk).unwrap();
        let mut own = Grant {
            account: wallet,
            auth_version: 1,
            ref_block_number: 5,
            ref_block_hash: [1; 32],
            keys: vec![],
            wallet_signature: [0; 65],
        };
        own.wallet_signature = keys::eip712::sign(&wallet_sk, &own.grant_hash(&rd)).unwrap();
        let grant = Grant { auth_version: by_delegate_version, ..own.clone() };
        let mut by_delegate = DelegateGrant { grant, delegate_seq: 3 };
        by_delegate.grant.wallet_signature = keys::eip712::sign(&delegate_sk, &by_delegate.grant_hash(&rd)).unwrap();
        let view = Names(DelegateRecord { delegate, seq: 3 });
        let mut grants = Grants::default();
        assert!(grants.insert(validate_grant(&own, &rd, true).unwrap()));
        let v = validate_delegate_grant(&by_delegate, &rd, &view, &[ChainState::LatestFinal], true).unwrap();
        assert!(grants.insert(v));
        (grants, own, by_delegate, delegate, rd)
    }

    /// A delegate's grant is kept in the form it travels in, schemaVersion
    /// 2, and served so. `grants.bin` reads it back so, beside the account's
    /// own grant. After the restart it counts for a cycle exactly where it
    /// counted before: where the 6529 chain names its signer the account's
    /// delegate in its term.
    #[test]
    fn a_delegate_s_grant_is_kept_as_it_travels_and_read_back() {
        let (grants, own, by_delegate, delegate, rd) = own_and_delegate_s(2);
        let hash = by_delegate.grant_hash(&rd);
        let held = &grants.held[&hash];
        assert_eq!(Message::decode(&held.ce).unwrap(), Message::DelegateGrant(by_delegate.clone()));
        assert_eq!(held.grant, by_delegate.grant);
        let (back, dropped) = Grants::decode(&grants.encode(), &rd).unwrap();
        assert_eq!(dropped, 0);
        assert_eq!(back.held.keys().collect::<Vec<_>>(), grants.held.keys().collect::<Vec<_>>());
        assert!(back.held.contains_key(&own.grant_hash(&rd)));
        assert_eq!(back.held[&hash].ce, held.ce);
        assert_eq!(back.encode(), grants.encode());
        let (before, after) = (grants.book.get(&hash).unwrap(), back.book.get(&hash).unwrap());
        assert_eq!(after, before);
        let names = Names(DelegateRecord { delegate, seq: 3 });
        let next_term = Names(DelegateRecord { delegate, seq: 4 });
        let another = Names(DelegateRecord { delegate: own.account, seq: 3 });
        let views: [(&dyn DelegateView, bool); 4] =
            [(&names, true), (&next_term, false), (&another, false), (&NoChain, false)];
        for (view, counts) in views {
            assert_eq!(before.valid_for(view, DAY), counts);
            assert_eq!(after.valid_for(view, DAY), counts);
            assert_eq!(after.valid_in(view, &[ChainState::LatestFinal]), counts);
        }
    }

    /// A delegate's grant at `authVersion` 2^64 - 1, the highest a uint64
    /// holds, which P53 allows. While the 6529 chain names its signer, it
    /// is the account's latest grant. Once the delegate is replaced, or with
    /// no chain, it counts for nothing (P53 §5.2): the account's own grant
    /// at 1 is the latest, and a draft takes no version from the other.
    #[test]
    fn a_replaced_delegate_s_grant_takes_no_version() {
        let (grants, own, by_delegate, delegate, rd) = own_and_delegate_s(u64::MAX);
        let (own_hash, top_hash) = (own.grant_hash(&rd), by_delegate.grant_hash(&rd));
        let wallet = own.account;
        let at = [ChainState::Cycle(DAY), ChainState::LatestFinal];
        assert_eq!(grants.of_account(&wallet, 0).len(), 2);
        assert_eq!(grants.book.latest_auth_version(&wallet), Some(u64::MAX));
        let names = Names(DelegateRecord { delegate, seq: 3 });
        let counted = grants.of_account_in(&names, &at, &wallet);
        assert!(counted.len() == 2 && counted.contains_key(&own_hash) && counted.contains_key(&top_hash));
        assert_eq!(grants.book.latest_auth_version_in(&names, &at, &wallet), Some(u64::MAX));
        let replaced = Names(DelegateRecord { delegate: keys::Address([9; 20]), seq: 4 });
        let views: [&dyn DelegateView; 2] = [&replaced, &NoChain];
        for view in views {
            let counted = grants.of_account_in(view, &at, &wallet);
            assert_eq!(counted.keys().collect::<Vec<_>>(), [&own_hash]);
            assert_eq!(counted[&own_hash].grant, own);
            assert_eq!(grants.book.latest_auth_version_in(view, &at, &wallet), Some(1));
        }
        assert!(grants.of_account_in(&names, &at, &keys::Address([9; 20])).is_empty());
    }
}
