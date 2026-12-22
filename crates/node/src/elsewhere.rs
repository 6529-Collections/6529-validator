//! rc.7, rc.6 known issue 15: a key of this node seen signing on another
//! machine (ARCHITECTURE.md §4.1, "A key that runs elsewhere"). One key on
//! two computers is a double vote sooner or later, and a double vote
//! excludes the account for 30 days: a copied data folder or a restored
//! disk image does it.
//!
//! **What counts as evidence**, for a key `K` of this node whose signer
//! record says cycle `c` (and the digest it signed there, or none for an
//! empty record). The record is written before any signature of this
//! machine leaves the keys crate, so every vote this machine made is for a
//! cycle at or below `c`, with the record's digest at `c`:
//!
//! - **VOTE**: a vote that verifies under `K` for a cycle above `c`. This
//!   machine never signed it, so another holder of `K` did (or this
//!   record was rolled back, which is as dangerous).
//! - **SECOND_VOTE**: a vote that verifies under `K` for `c` with another
//!   digest than the record's, or for a cycle below `c` with another digest
//!   than this machine's own stored vote of that cycle. Two votes of one
//!   cycle: the double vote happened.
//! - **CERTIFICATE**: a certificate that verifies, with `K` among its
//!   signers, for a cycle above `c` (an aggregate holds `K`'s signature).
//! - **PEER**: a connected peer, whose peer ID is not this machine's,
//!   serves `K`'s statement that `K` runs on it (D156; the statement is
//!   bound to the peer ID and the connection is authenticated).
//!
//! **What does not**: a vote, certificate or statement that does not
//! verify (anyone can make one); a copy of this machine's own vote (its
//! cycle is at or below `c` with the digest this machine signed: a replay
//! never stops it); a vote of a cycle below `c` that this machine holds no
//! vote of, or of the cycle of an empty record (the record moved from
//! another installation, `SignerState::import`, can't tell); a statement
//! for this machine's own peer ID.
//!
//! **The stop**: `Signer::stop_key`, durable before anything else, then
//! the settings (why, for the status), an AL1 `KEY_ELSEWHERE` alert, a log
//! line. The signer refuses every vote of the key from then on, across
//! restarts, until the holder resumes it (`ControlCommand::ResumeKey`),
//! which raises the record over the cycle seen first. The signer record
//! stays the authority: nothing here lowers it or signs.

use crate::core::Core;
use crate::node::Shared;
use keys::bls::PublicKey;
use node_api::hex::h32;
use node_api::types::AlertLevel;
use node_api::B32;
use protocol::messages::Vote;
use std::cmp::Ordering;

/// The alert's code.
pub const ALERT: &str = "KEY_ELSEWHERE";

/// What showed that a key runs elsewhere (`KeyElsewhereView::evidence`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// A vote of the key for a cycle this machine never signed.
    Vote,
    /// A second, different vote of a cycle the key signed.
    SecondVote,
    /// A certificate with the key's signature for a cycle this machine
    /// never signed.
    Certificate,
    /// Another machine's statement that the key runs on it.
    Peer,
}

impl Evidence {
    /// Its code in the status.
    pub fn code(self) -> &'static str {
        match self {
            Evidence::Vote => node_api::status::ELSEWHERE_VOTE,
            Evidence::SecondVote => node_api::status::ELSEWHERE_SECOND_VOTE,
            Evidence::Certificate => node_api::status::ELSEWHERE_CERTIFICATE,
            Evidence::Peer => node_api::status::ELSEWHERE_PEER,
        }
    }
}

/// A key's signer record as the signer holds it now: the highest cycle it
/// signed and that cycle's digest, or for an empty record the last cycle
/// it may not sign and none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub cycle: u32,
    pub digest: Option<B32>,
}

/// A vote of this node's key `pk` judged against its record; `held` is the
/// digest of this machine's own stored vote of the vote's cycle, when it
/// holds one.
pub fn judge_vote(v: &Vote, pk: &PublicKey, network_id: &B32, rec: Record, held: Option<B32>) -> Option<Evidence> {
    let digest = v.digest(network_id);
    if v.key_id != pk.key_id() || !pk.verify(&digest, &v.signature) {
        return None;
    }
    match v.cycle_day.cmp(&rec.cycle) {
        Ordering::Greater => Some(Evidence::Vote),
        Ordering::Equal => rec.digest.filter(|d| *d != digest).map(|_| Evidence::SecondVote),
        Ordering::Less => held.filter(|d| *d != digest).map(|_| Evidence::SecondVote),
    }
}

/// A verified certificate of `day` with this node's key among its signers.
pub fn judge_signed(day: u32, rec: Record) -> Option<Evidence> {
    (day > rec.cycle).then_some(Evidence::Certificate)
}

/// A statement `peer` served, judged for this node's key `pk`; `own` is
/// this machine's peer ID (`None` while not known: nothing counts).
pub fn judge_statement(
    statement: &[u8],
    pk: &PublicKey,
    network_id: &B32,
    peer: &str,
    own: Option<&str>,
) -> Option<Evidence> {
    if own.is_none_or(|o| o == peer) {
        return None;
    }
    let s = protocol::peerkeys::PeerKeyStatement::decode(statement).ok()?;
    (s.key_id == pk.key_id() && pk.verify_peer_key(network_id, peer.as_bytes(), &s.signature)).then_some(Evidence::Peer)
}

/// This node's public key of `key`, when it holds the key.
pub(crate) fn own_key(core: &Core, key: &B32) -> Option<PublicKey> {
    if !core.key_ids.contains(key) {
        return None;
    }
    let id = h32(key);
    let info = core.keys.iter().find(|k| k.key_id.eq_ignore_ascii_case(&id))?;
    let bytes = keys::hex::decode(&info.pubkey).ok()?;
    PublicKey::from_bytes(&bytes).ok()
}

/// The key's record from the signer, as it is on disk now.
pub(crate) fn record(shared: &Shared, key: &B32) -> Option<Record> {
    shared.signer.record(key).ok().map(|(cycle, digest)| Record { cycle, digest })
}

/// The digest of this machine's own stored vote of `day` by `key`.
pub(crate) fn held_digest(shared: &Shared, key: &B32, day: u32) -> Option<B32> {
    use protocol::ce::TopLevel;
    let nid = shared.network.network_id;
    let objects = shared.store.objects(day, node_api::ports::ObjectKind::Vote).ok()?;
    objects.iter().filter_map(|ce| Vote::decode(ce).ok()).find(|v| v.key_id == *key).map(|v| v.digest(&nid))
}

/// A vote of one of this node's keys, judged; the caller holds no lock on
/// the core (`pk` read from it before).
pub(crate) fn vote_seen(shared: &Shared, v: &Vote, pk: &PublicKey) -> Option<Evidence> {
    let rec = record(shared, &v.key_id)?;
    let held = (v.cycle_day < rec.cycle).then(|| held_digest(shared, &v.key_id, v.cycle_day)).flatten();
    judge_vote(v, pk, &shared.network.network_id, rec, held)
}

/// Whether a devnet node lets its keys sign whatever it sees (the
/// `--clone-key` nodes of S5, which must double-vote).
fn ignored(shared: &Shared) -> bool {
    shared.is_devnet() && shared.config.config.devnet.as_ref().is_some_and(|d| d.faults.ignore_key_elsewhere)
}

/// The keys whose stop's chain step is in flight, each with its signer:
/// one step a key at a time, however often the evidence comes again.
fn settling() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<(usize, B32)>> {
    static SETTLING: std::sync::Mutex<std::collections::BTreeSet<(usize, B32)>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    SETTLING.lock().unwrap_or_else(|p| p.into_inner())
}

/// The stop's second step, on a thread of its own, never the daily
/// driver: it waits until no chain signature of `key` is under way (a
/// stalled chain write holds it, never the driver), after which the
/// status reads the stop "stopped". One step a key is in flight at a
/// time: a stop that comes while one waits starts none, and the step,
/// once done, settles again if the stop it finds is a higher cycle than
/// the one it settled.
pub(crate) fn settle_off_driver(signer: &std::sync::Arc<dyn node_api::Signer>, key: B32, code: String) {
    let id = (std::sync::Arc::as_ptr(signer) as *const () as usize, key);
    if !settling().insert(id) {
        return;
    }
    let signer = signer.clone();
    let named = code.clone();
    let spawned = std::thread::Builder::new().name("key-stop".into()).spawn(move || loop {
        let settled = match signer.settle_stop(&key) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(
                    "key {named}: the stop's chain step failed: {e}; a chain signature may still be under way"
                );
                settling().remove(&id);
                return;
            }
        };
        settling().remove(&id);
        let raised = match signer.stop_state(&key) {
            Ok(Some(keys::signer::StopState::Stopping { seen_cycle })) => settled.is_none_or(|c| seen_cycle > c),
            _ => false,
        };
        if !raised || !settling().insert(id) {
            return;
        }
    });
    if let Err(e) = spawned {
        settling().remove(&id);
        tracing::warn!("key {code}: the stop's chain step didn't start: {e}");
    }
}

/// Stops `key`: it was seen signing `day` elsewhere, as `evidence` shows
/// (`peer`: the machine, for [`Evidence::Peer`]). Durable in the signer
/// first; a key stopped already keeps its first evidence and the higher
/// cycle.
pub(crate) fn stop(shared: &Shared, core: &mut Core, key: B32, day: u32, evidence: Evidence, peer: Option<String>) {
    if ignored(shared) {
        tracing::warn!(cycle = day, "devnet fault: key {} was seen signing elsewhere; signing on", core.key_code(&key));
        return;
    }
    let stored = shared.signer.stop_key(&key, day);
    match &stored {
        // The signer cannot stop it (no record): the driver still refuses.
        Err(e) => tracing::error!("key {}: the stop could not be written: {e}", core.key_code(&key)),
        Ok(()) => settle_off_driver(&shared.signer, key, core.key_code(&key)),
    }
    let id = h32(&key);
    let code = core.key_code(&key);
    let first = !core.settings.key_elsewhere.contains_key(&id);
    let now = core.now;
    let e = core.settings.key_elsewhere.entry(id).or_insert_with(|| node_api::status::KeyElsewhereView {
        evidence: evidence.code().to_string(),
        cycle_day: day,
        since_unix: now,
        peer_id: peer.clone(),
        stop: None,
    });
    e.cycle_day = e.cycle_day.max(day);
    core.dirty.settings = true;
    core.changed = true;
    if first {
        let how = match evidence {
            Evidence::Vote => format!("a vote of it for day {day}, which this computer never signed"),
            Evidence::SecondVote => format!("a second, different vote of it for day {day}"),
            Evidence::Certificate => {
                format!("its signature in day {day}'s certificate, which this computer never signed")
            }
            Evidence::Peer => format!("another computer ({}) says it runs this key", peer.as_deref().unwrap_or("?")),
        };
        tracing::warn!(
            cycle = day,
            evidence = evidence.code(),
            "key {code} runs on another computer too: {how}. This computer stopped signing with it"
        );
    }
    core.alert(
        AlertLevel::AL1,
        ALERT,
        None,
        format!(
            "Key {code} also signs on another computer, so this computer stopped signing with it. One key on two \
             computers is a double vote, and a double vote stops your account counting for 30 days. Stop the \
             validator on the other computer, or make a new key there."
        ),
    );
}

/// The holder's resume of `key` (`ControlCommand::ResumeKey`), its first
/// step: the signer raises the record over the cycle seen and removes the
/// stop file. Returns the cycle the record refuses through. The caller
/// holds no core lock: the chain's resume waits for the key's chain lock,
/// and the driver takes the core lock every pass.
pub(crate) fn resume(shared: &Shared, key: &B32) -> Result<Option<u32>, String> {
    let chain = shared.chain_resume.lock().unwrap_or_else(|p| p.into_inner()).clone();
    match chain {
        // The chain's record first, then the daily one (ENGINE.md 10).
        Some(resume) => resume(key),
        None => shared.signer.resume_key(key).map_err(|e| e.to_string()),
    }
}

/// The resume's second step, under the core lock once the signer resumed
/// `key` through `through`: the stop and the alert go.
pub(crate) fn resumed(core: &mut Core, key: &B32, through: Option<u32>) {
    let was = core.settings.key_elsewhere.remove(&h32(key)).is_some();
    if was || through.is_some() {
        core.dirty.settings = true;
        core.changed = true;
        let code = core.key_code(key);
        tracing::info!("key {code}: signing resumed by its holder; its record refuses every day through {through:?}");
    }
    if core.settings.key_elsewhere.is_empty() {
        core.clear_alert(ALERT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keys::bls::SecretKey;
    use keys::digests::SourceClass;

    const NID: B32 = [0x6a; 32];

    /// A vote of `sk` for `day` and root `[root; 32]`, signed the only way
    /// there is: through a signer state of its own.
    fn vote(sk: &SecretKey, day: u32, root: u8) -> Vote {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "node-elsewhere-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let st = keys::signer::SignerState::open(&dir, NID).unwrap();
        let key_id = sk.public_key().key_id();
        st.create_empty(&key_id, day - 1).unwrap();
        let signature = st.sign_vote(sk, day, &[root; 32], SourceClass::Verified).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        Vote {
            cycle_day: day,
            cycle_root: [root; 32],
            source_class: SourceClass::Verified,
            key_id,
            grant_hash: [3; 32],
            signature,
        }
    }

    /// A vote this machine made is never evidence; one it never made, or
    /// a second one of a cycle it signed, is; a forged one is not.
    #[test]
    fn only_a_vote_this_machine_never_made_stops_it() {
        let sk = SecretKey::from_ikm(&[7; 32]).unwrap();
        let pk = sk.public_key();
        let ours = vote(&sk, 10, 1);
        let rec = Record { cycle: 10, digest: Some(ours.digest(&NID)) };
        assert_eq!(judge_vote(&ours, &pk, &NID, rec, None), None, "its own vote, replayed");
        assert_eq!(judge_vote(&vote(&sk, 11, 1), &pk, &NID, rec, None), Some(Evidence::Vote), "a day it never signed");
        assert_eq!(judge_vote(&vote(&sk, 10, 2), &pk, &NID, rec, None), Some(Evidence::SecondVote));
        // A day below the record: only against a vote it holds.
        let old = vote(&sk, 8, 1);
        assert_eq!(judge_vote(&old, &pk, &NID, rec, None), None, "it holds no vote of day 8");
        assert_eq!(judge_vote(&old, &pk, &NID, rec, Some(old.digest(&NID))), None, "its own day-8 vote");
        assert_eq!(judge_vote(&old, &pk, &NID, rec, Some([9; 32])), Some(Evidence::SecondVote));
        // An empty record refuses its cycle and below: a vote there is no
        // evidence (the record may have been moved from another install).
        let empty = Record { cycle: 10, digest: None };
        assert_eq!(judge_vote(&vote(&sk, 10, 1), &pk, &NID, empty, None), None);
        assert_eq!(judge_vote(&vote(&sk, 11, 1), &pk, &NID, empty, None), Some(Evidence::Vote));
        // Forged: another key's signature, or another key's vote.
        let other = SecretKey::from_ikm(&[8; 32]).unwrap();
        let mut forged = vote(&other, 11, 1);
        forged.key_id = pk.key_id();
        assert_eq!(judge_vote(&forged, &pk, &NID, rec, None), None);
        assert_eq!(judge_vote(&vote(&other, 11, 1), &pk, &NID, rec, None), None);
    }

    #[test]
    fn a_certificate_counts_above_the_record_only() {
        let rec = Record { cycle: 10, digest: Some([1; 32]) };
        assert_eq!(judge_signed(10, rec), None);
        assert_eq!(judge_signed(9, rec), None);
        assert_eq!(judge_signed(11, rec), Some(Evidence::Certificate));
    }

    /// A statement for another machine's peer ID counts; one for this
    /// machine's own peer ID, a replay of this machine's statement by
    /// another peer, or one by another key does not.
    #[test]
    fn a_statement_counts_for_another_machine_only() {
        let sk = SecretKey::from_ikm(&[7; 32]).unwrap();
        let pk = sk.public_key();
        let them = protocol::peerkeys::PeerKeyStatement::sign(&sk, &NID, b"12D3KooWother").encode();
        let mine = protocol::peerkeys::PeerKeyStatement::sign(&sk, &NID, b"12D3KooWself").encode();
        let own = Some("12D3KooWself");
        assert_eq!(judge_statement(&them, &pk, &NID, "12D3KooWother", own), Some(Evidence::Peer));
        assert_eq!(judge_statement(&mine, &pk, &NID, "12D3KooWself", own), None, "this machine");
        assert_eq!(judge_statement(&mine, &pk, &NID, "12D3KooWother", own), None, "a replay of this machine's");
        assert_eq!(judge_statement(&them, &pk, &NID, "12D3KooWother", None), None, "own peer ID not known");
        let other = SecretKey::from_ikm(&[8; 32]).unwrap();
        let theirs = protocol::peerkeys::PeerKeyStatement::sign(&other, &NID, b"12D3KooWother").encode();
        assert_eq!(judge_statement(&theirs, &pk, &NID, "12D3KooWother", own), None);
    }

    /// keylock L1: the stop's chain step, however often the stop comes, is
    /// one in flight a key; once done, it settles again only for a stop
    /// raised meanwhile to a higher cycle.
    #[test]
    fn one_chain_step_a_key_in_flight_and_again_for_a_higher_stop() {
        use keys::signer::StopState;
        use node_api::ports::SignerError;
        use protocol::messages::{CompareReport, CompareReportBody, CycleReport, CycleReportBody};
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
        use std::sync::Arc;

        /// A stopped key whose chain step waits until `open`.
        #[derive(Default)]
        struct Held {
            cycle: AtomicU32,
            settled: AtomicU32,
            calls: AtomicU32,
            open: AtomicBool,
        }
        impl node_api::Signer for Held {
            fn keys(&self) -> Result<Vec<node_api::types::KeyInfo>, SignerError> {
                unimplemented!()
            }
            fn sign_vote(&self, _: &B32, _: &node_api::SignableRoot, _: &B32) -> Result<Vote, SignerError> {
                unimplemented!()
            }
            fn sign_cycle_report(&self, _: &B32, _: u32, _: CycleReportBody) -> Result<CycleReport, SignerError> {
                unimplemented!()
            }
            fn sign_compare_report(&self, _: &B32, _: u32, _: CompareReportBody) -> Result<CompareReport, SignerError> {
                unimplemented!()
            }
            fn generate(&self, _: Option<&str>) -> Result<node_api::types::KeyInfo, SignerError> {
                unimplemented!()
            }
            fn pop(&self, _: &B32, _: &node_api::types::Address) -> Result<keys::bls::Signature, SignerError> {
                unimplemented!()
            }
            fn sign_peer_key(&self, _: &B32, _: &[u8]) -> Result<keys::bls::Signature, SignerError> {
                unimplemented!()
            }
            fn last_signed(&self, _: &B32) -> Result<Option<u32>, SignerError> {
                unimplemented!()
            }
            fn key_stopped(&self, _: &B32) -> Result<Option<u32>, SignerError> {
                Ok(Some(self.cycle.load(SeqCst)))
            }
            fn settle_stop(&self, _: &B32) -> Result<Option<u32>, SignerError> {
                let c = self.cycle.load(SeqCst);
                self.calls.fetch_add(1, SeqCst);
                while !self.open.load(SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                self.settled.fetch_max(c, SeqCst);
                Ok(Some(c))
            }
            fn stop_state(&self, _: &B32) -> Result<Option<StopState>, SignerError> {
                let (c, s) = (self.cycle.load(SeqCst), self.settled.load(SeqCst));
                Ok(Some(if s >= c {
                    StopState::Stopped { seen_cycle: c }
                } else {
                    StopState::Stopping { seen_cycle: c }
                }))
            }
        }

        let held = Arc::new(Held { cycle: AtomicU32::new(9), ..Held::default() });
        let signer: Arc<dyn node_api::Signer> = held.clone();
        let key = [0x51; 32];
        for _ in 0..5 {
            settle_off_driver(&signer, key, "k".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(held.calls.load(SeqCst), 1, "one chain step in flight for the key");
        // A stop raised while it waits starts nothing; the step, once done,
        // settles again for it.
        held.cycle.store(12, SeqCst);
        settle_off_driver(&signer, key, "k".into());
        held.open.store(true, SeqCst);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !matches!(signer.stop_state(&key), Ok(Some(StopState::Stopped { seen_cycle: 12 }))) {
            assert!(std::time::Instant::now() < end, "the raised stop settles");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(held.calls.load(SeqCst), 2, "settled again once, for the raised stop");
        assert!(!settling().contains(&(Arc::as_ptr(&signer) as *const () as usize, key)), "none in flight after");
    }
}
