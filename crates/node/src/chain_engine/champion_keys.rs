//! A devnet's champion signing service (the champion-keys crate's
//! prototype) as a duty of the chain's driver. It is made only where the
//! devnet's genesis names a committee (`[champion_keys]`,
//! [`node_api::DevnetChampionKeys`]) on a devnet's network; the network
//! carries its topic, chain-champion-keys, only there too. No chain rule
//! reads anything it does.
//!
//! The duty does on the driver's thread only what needs the chain: each
//! pass it hands the topic's messages to the service, and a few times a
//! second it reads the chain and hands that over too:
//! - the draw's facts, at the newest finalized block once the committee's
//!   epoch is final there: the roster day of the epoch's first slot, its
//!   active entries with their weights and BLS keys (every entry while
//!   none is active, as on a devnet's first roster day, said in the log),
//!   the RANDAO mix kept for the epoch, and the start of the first slot
//!   after the epoch, which the floor of key creation counts from;
//! - the start of the slot the clock is in, the chain's time the floor
//!   reads, the same on every node in that slot;
//! - how many slots the head is behind the clock, and how many epochs the
//!   clock is past the finality the champion's facts are read at
//!   (`finalized_lag_epochs`);
//! - the champion's key, at the newest finalized block, which the reading
//!   names: once the service has made its key K, whether the chain
//!   installed K for the champion c (`champion_keys::checks`): a session
//!   key `SessionKey[(c, keyId(2, K))]`, ACTIVE, of key type 2 with public
//!   key K, and its grant, ACTIVE, by c, to that key, live at the block's
//!   slot start, with no flags and no scopes; with the grant's operations
//!   and what it has left to pay fees with, its FEE budget in the block's
//!   currency as the chain reads it, 0 with none; and, where a rule set
//!   opens the champions (P61's rule version 17), the champion's state
//!   at the same block, as the chain's step 9 reads it for c's
//!   transactions: frozen, by its record or by its live score (its REP
//!   total plus its cap on the current TDH cycle) below zero, and paused.
//!   The members refuse a frozen or paused champion's requests, but for
//!   its term switch. Anything else is NotInstalled, and so is a block
//!   that can't be read, one with no rule version in force, or a
//!   champion's state that doesn't read: the members refuse every
//!   request, and the duty says why once. No champion's wallet stands in
//!   for the key.
//! - the champion's CHAMPION_LIST records ([`super::champion_lists`]):
//!   those of the finalized blocks after the last one the service took,
//!   or from the first slot of the committee's epoch while it took none,
//!   as after a restart; and those landed above the finalized block
//!   through the head, all of them each time. Each read is of whole
//!   blocks and holds at most 256 records; why one stops short is said
//!   once for each new reason, but for the count. The finalized blocks'
//!   read is kept and given again until the finalized block, that first
//!   slot or the last block the service took moves, as no capture
//!   changes a finalized block.
//!
//! The service runs on a thread of its own, since key creation's checks
//! take seconds at 128 seats: it steps, and each step hands back to the
//! duty the messages it sends, for the duty to publish; the last
//! finalized block whose records it took, after which the next reading's
//! records start; and the lists it wants on the chain, which the duty
//! sends under the node's session key ([`Sends`]). Its folder is
//! `<data>/devnet/champion-keys/`:
//! - `requests/<name>.tx`: on the runner's node, a transaction's wire form
//!   with an empty signature list, in hex, for the committee to sign once
//!   the key exists; taken once (renamed `<name>.taken`);
//! - `signed/<name>.sig`: the signature it got, in hex;
//! - `group-key.txt`: the created key, in hex;
//! - `session-key.txt`: the node's session key, its public key in hex,
//!   made at the service's first start, for the identity to grant;
//! - `lists.bin`: the champion's CHAMPION_LIST records, kept as the chain
//!   finalizes their blocks, which outlive a restart
//!   ([`super::champion_lists`]); `lists.bin.aside`: a file of another
//!   form, chain or champion, or whose head doesn't read, set aside whole,
//!   the last one only;
//! - `pieces/`: this node's shares, encrypted under the password in
//!   `pieces.password`, made at the first start (a devnet's only), and
//!   the service's two keys under the same password, with the records that
//!   name them (`champion_keys::store`): each record is written with its
//!   keys before it is sent, and a restart reads the keys back, so the node
//!   sends the same record again and never another. A keys file that
//!   doesn't open, or one missing beside a record already written here or
//!   in `records/`, stops the service rather than make new keys. Its
//!   `<champion>/<term>/round1s-<network>.sent` holds the round 1s this
//!   node saved for the newest attempt it saved any for, written before
//!   any of them is sent, and not encrypted, as they are
//!   public. One that doesn't read back stops the service, which could
//!   otherwise send a second, different round 1 for an attempt it was in;
//! - `records/`: a copy of each of the node's records, also written before
//!   the record is sent. It holds no secret. It sits in the data folder,
//!   which backup tools skip on Linux and macOS, so it is not yet the
//!   copy kept with the validator's backed-up settings; that comes with
//!   the records' next version.
//!
//! Every line it logs starts `champion keys:`.
//!
//! How key creation deals its pieces, and to which seats, is the crate's
//! alone (`champion_keys::dkg` and the service's dealing step): the duty
//! hands the service messages and readings and publishes, logs and keeps
//! what it returns, so a change of dealing changes nothing here. The floor
//! of key creation is the crate's too (`champion_keys::floor::SCHEDULE`).
//!
//! The service gets the chain's slot schedule once, as it starts
//! (`NodeChainClock`): fork choice's own slot clock, on which the reading's
//! slot and the draw's start are read too, so all three read one schedule.
//! It gets the node's roster keys then too (`NodeRosterBls`), and takes the
//! chain's CHAMPION_LIST records only once it has both: the keystore signs
//! each endorsement of a list over the list's `listDigest`, which the keys
//! crate builds from the list's fields, and the engine's BLS checker checks
//! a list's aggregate, each endorser's roster key counted once.
//!
//! Not here yet: shares loaded again after a restart (a restarted node
//! takes part in no signing of the term), and keys added to the node after
//! the service started.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use chain_api::api_mode::draft::default_not_before;
use chain_api::fees::{champion_list_fees, champion_list_new_version, ListFees};
use chain_block::codec::SEC_TXS;
use chain_block::roots::TxResult;
use chain_exec::consensus::slot::Committed;
use chain_exec::consensus::{committees, Counted, RosterEntry, RosterLists};
use chain_exec::tdh::TdhInputs;
use chain_exec::typed::{self, Capability, Champion, ChampionListLast, Principal, SessionKey};
use chain_exec::ExecError;
use chain_node::driver::chain::Gossip;
use chain_node::driver::duties::{Duty, Shared};
use chain_node::driver::join::Reads;
use chain_node::driver::ports::{ChampionGate, Cx};
use chain_node::driver::ScheduleClock;
use chain_node::engine::NodeBls;
use chain_node::read::fee_rules_of;
use chain_node::shell::OwnTx;
use chain_node::sm::forkchoice::{self as fc, ChainCheckpoint, SlotClock};
use chain_state::keys::HolderKind;
use chain_state::State;
use chain_tx::champion_keys::{list_sent, list_window};
use chain_tx::champions::DAY_MS;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{hex, unhex, word_address, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_SIGNER};
use chain_tx::ops::{budget, code, Op, GRANTEE_KEY};
use chain_tx::rules::Rules;
use champion_keys::checks::{ChampionKey, Installed};
use champion_keys::gate::{GateView, Verdict};
use champion_keys::lists::{list_digest, ListBody, ListRecords};
use champion_keys::seats::RosterEntry as Seated;
use champion_keys::service::{
    ChainClock, CheckRecord, Committee, DrawFacts, Reading, RosterBls, SaveRecord, Service, SignRecord,
};
use champion_keys::store::{make_dir, write_record, ShareStore};
use rand_core::{OsRng, RngCore};

use super::champion_lists::{chain_list, list_body, reader, Captured, Extract, Given, Landed};
use super::run::DiskChain;
use crate::KeystoreSigner;

/// How often the duty reads the chain for the service.
const STEP_EVERY: Duration = Duration::from_millis(250);
/// How often the runner's service looks in its requests folder.
const REQUESTS_EVERY: Duration = Duration::from_secs(2);
/// What waits for the service's thread at most; past it a message is
/// dropped, as the topic's queue drops one.
const QUEUED: usize = 8_192;

/// What the duty is made from.
pub struct Setup {
    /// The devnet genesis's committee.
    pub committee: node_api::DevnetChampionKeys,
    /// The chain's NETWORK_ID, which the service's messages carry.
    pub network_id: B32,
    /// `<data>/devnet/champion-keys/`.
    pub dir: PathBuf,
    /// This computer's keystore: each own validator key signs its holder
    /// record and its endorsements of lists (`NodeRosterBls`).
    pub signer: Arc<KeystoreSigner>,
    /// The chain's scale, its milliseconds per real millisecond: the devnet
    /// genesis's `86,400 / cycle_seconds` (120 at 720 s).
    pub scale: u32,
    /// Whether the chain's genesis is a devnet's, as the node maps it:
    /// any scale but 1 is refused on a chain not known for a devnet's.
    pub kind: champion_keys::service::NetworkKind,
    /// The champion's CHAMPION_LIST records' file, which the engine's index
    /// port keeps as the chain finalizes ([`super::champion_lists`]).
    pub lists: Arc<Mutex<super::champion_lists::Lists>>,
    /// The engine's BLS checker, with which the node's roster keys check a
    /// list's aggregate against its endorsers' keys (`NodeRosterBls`). It
    /// must check real BLS signatures, as `chain_node::bls::KeysBls` does:
    /// under a test's stand-in, such as `chain_block::testing::Keyed`, every
    /// list record is refused for its signature.
    pub bls: Arc<dyn NodeBls + Send + Sync>,
}

/// The folder of a node's service under its data directory.
pub fn dir_of(data: &node_api::DataDir) -> PathBuf {
    data.root().join("devnet").join("champion-keys")
}

/// What the service's thread is handed.
enum In {
    Message(Vec<u8>),
    /// Boxed: a reading is many times the size of a message.
    Reading(Box<Reading>),
}

/// The service's thread, as the duty sees it.
struct Worker {
    to: SyncSender<In>,
    from: Receiver<Back>,
    /// The champion, whose installed key the reading looks up.
    champion: B32,
    /// The service's key once it has made it, set on the service's thread.
    key: Arc<OnceLock<B32>>,
    /// The champion's CHAMPION_LIST records' file, which the reading reads
    /// the finalized blocks' records from.
    lists: Arc<Mutex<super::champion_lists::Lists>>,
    /// The records landed above the finalized block, read from the
    /// engine's tree at each reading.
    landed: Landed,
    /// The last finalized block whose records the service took, as the
    /// newest step handed back names it: the next reading's finalized
    /// records start after it. `None` while it took none, as for a new
    /// thread, whose service starts with none taken.
    mark: Option<(u64, B32)>,
    /// The last read of the finalized blocks' records, with what it was
    /// of: given again, its reason too, while that stays ([`read_once`]).
    last_read: Option<(ReadKey, Given)>,
    /// The node's keystore, whose session key signs the node's lists.
    signer: Arc<KeystoreSigner>,
    /// The node's validator keys, ascending: the roster keys a list's
    /// sender is looked up by.
    own: Vec<B32>,
}

/// What a step of the service hands back to the duty ([`back_of`]).
struct Back {
    /// Messages for the topic.
    publish: Vec<Vec<u8>>,
    /// The last finalized block whose records the service has taken, its
    /// slot and root; `None` while it took none.
    final_lists_to: Option<(u64, B32)>,
    /// The lists the service wants on the chain, each with the last slot
    /// a copy that lands counts in, for the duty to send.
    lists_to_send: Vec<(ListBody, u64)>,
}

/// The duty.
pub struct ChampionKeys {
    /// Until the service starts.
    setup: Option<Setup>,
    /// The chain's NETWORK_ID and the committee's epoch.
    ids: (B32, u64),
    worker: Option<Worker>,
    next_step: Instant,
    /// The draw's facts, once read: fixed by the finalized state.
    draw: Option<DrawFacts>,
    /// Said once: why the draw isn't read yet.
    said: Option<String>,
    /// Said once: why the champion's key isn't read.
    key_said: Option<String>,
    /// Said once for each new reason: why the finalized blocks' records a
    /// reading gives stop short, and why the landed ones do.
    lists_said: Option<String>,
    landed_said: Option<String>,
    /// Said once for each new reason: why no list goes out.
    send_said: Option<String>,
    /// The lists the service last handed back, each with its last slot.
    listed: Vec<(ListBody, u64)>,
    /// The listDigests of the champion's final records the readings gave,
    /// each with its newest record's slot, while the service hasn't taken
    /// that block ([`drop_taken`]): none of these goes out ([`to_list`]).
    final_seen: BTreeMap<B32, u64>,
    /// The node's sending, from the first step that has a sender.
    sends: Option<Sends>,
    /// The session key's lists landed above the finalized block, read for
    /// the identity and key it names.
    own_landed: Option<((B32, B32), Landed)>,
    dropped: u64,
    /// The gate's view: the genesis's until the service gives one, and
    /// none if the genesis's committee doesn't read.
    view: Option<SharedView>,
    /// Whether the network has the gate ([`gate_of`]).
    gate_set: bool,
}

impl ChampionKeys {
    pub fn new(setup: Setup) -> ChampionKeys {
        let genesis = committee_of(&setup.committee).map(|cfg| GateView::genesis(setup.network_id, &cfg));
        if let Err(e) = &genesis {
            tracing::warn!("champion keys: {e}; the topic's messages are Ignored");
        }
        ChampionKeys {
            ids: (setup.network_id, setup.committee.epoch),
            setup: Some(setup),
            worker: None,
            next_step: Instant::now(),
            draw: None,
            said: None,
            key_said: None,
            lists_said: None,
            landed_said: None,
            send_said: None,
            listed: Vec::new(),
            final_seen: BTreeMap::new(),
            sends: None,
            own_landed: None,
            dropped: 0,
            view: genesis.ok().map(|v| Arc::new(RwLock::new(Arc::new(v)))),
            gate_set: false,
        }
    }

    /// Starts the service for the node's validator keys `own`: its folder
    /// and its thread, which reads the service's keys back from the folder
    /// (a scrypt run, so not on the driver's thread) or makes them the
    /// first time. The service reads the chain's slot schedule on `clock`,
    /// fork choice's own, and has the node's roster keys ([`set_up`]).
    fn start(setup: Setup, own: Vec<B32>, view: Option<SharedView>, clock: ScheduleClock) -> Result<Worker, String> {
        let cfg = committee_of(&setup.committee)?;
        // The chain's scale, checked before anything is made: one other
        // than 1 on a chain not known for a devnet's starts nothing.
        champion_keys::service::ChainScale::new(setup.scale, setup.kind)
            .map_err(|e| format!("the service doesn't start at the chain's scale {}: {e}", setup.scale))?;
        let files = Files::open(&setup.dir, cfg.champion_id, cfg.term)?;
        let (champion, key) = (cfg.champion_id, files.key.clone());
        let signer = setup.signer.clone();
        let roster_bls = NodeRosterBls { signer: setup.signer.clone(), bls: setup.bls.clone() };
        let sign_record: SignRecord = Box::new(move |network_id, key_id, message_key, enc_key| {
            signer.sign_champion_holder(key_id, network_id, message_key, enc_key).ok().map(|s| s.to_bytes())
        });
        let check_record: CheckRecord = Box::new(|pubkey, digest, sig| {
            let (Ok(pk), Ok(sig)) = (keys::bls::PublicKey::from_bytes(pubkey), keys::bls::Signature::from_bytes(sig))
            else {
                return false;
            };
            pk.verify(digest, &sig)
        });
        let held = own.len();
        let mut sorted = own.clone();
        sorted.sort_unstable();
        let session = Arc::clone(&setup.signer);
        let (network_id, dir) = (setup.network_id, setup.dir.clone());
        let (to, inbox) = mpsc::sync_channel(QUEUED);
        let (outbox, from) = mpsc::sync_channel(QUEUED);
        std::thread::Builder::new()
            .name("champion-keys".into())
            .spawn(move || {
                // The session key first: made here the first time, as its
                // keystore takes a scrypt run.
                files.session_key(&session);
                // Keys that don't open, or are missing beside a record,
                // stop the service: new ones would send a second record for
                // a validator key.
                let copies = files.dir.join("records");
                let keys = match files.store.open_service_keys(&network_id, &copies, &mut OsRng) {
                    Ok((keys, read_back)) => {
                        if read_back {
                            tracing::info!("champion keys: the service's keys read back from its folder");
                        }
                        keys
                    }
                    Err(e) => {
                        tracing::warn!("champion keys: the service's keys don't open, so it doesn't start: {e}");
                        return;
                    }
                };
                let store = files.store.clone();
                let save_record: SaveRecord = Box::new(move |record, keys| {
                    let bytes = record.encode();
                    store.save_service_keys(&record.network_id, keys, &mut OsRng)?;
                    store.save_record(&record.network_id, &record.key_id, &bytes)?;
                    write_record(&copies, &record.network_id, &record.key_id, &bytes)?;
                    Ok(())
                });
                // Round 1s that don't read back stop the service too: without
                // them it could sign a second round 1 for an attempt it was in.
                let (champion, term) = (cfg.champion_id, cfg.term);
                let saved = match files.store.load_round1s(&network_id, &champion, term, cfg.seats, cfg.threshold) {
                    Ok(saved) => saved,
                    Err(e) => {
                        let file = files.store.round1s_path(&network_id, &champion, term);
                        tracing::warn!(
                            "champion keys: the round 1s in {} don't read back, so the service doesn't start: {e}",
                            file.display()
                        );
                        return;
                    }
                };
                let round1s_store = files.store.clone();
                let save: champion_keys::service::SaveRound1s =
                    Box::new(move |round1s| round1s_store.save_round1s(round1s).map(|_| ()));
                let round1s = champion_keys::service::Round1s { saved, save };
                match Service::new(cfg, own, keys, sign_record, check_record, save_record, round1s) {
                    Ok(service) => {
                        tracing::info!(
                            "champion keys: the service runs for {held} validator keys, in {}",
                            dir.display()
                        );
                        let mut service = service;
                        set_up(&mut service, clock, roster_bls);
                        serve(service, inbox, outbox, files, view);
                    }
                    Err(e) => tracing::warn!("champion keys: the service couldn't start: {e}"),
                }
            })
            .map_err(|e| format!("the service's thread didn't start: {e}"))?;
        let landed = Landed::new(reader(champion));
        let (signer, own) = (setup.signer, sorted);
        Ok(Worker { to, from, champion, key, lists: setup.lists, landed, mark: None, last_read: None, signer, own })
    }

    /// The chain as the service reads it now. The draw is read until it is
    /// there, then kept. The champion's key is read at each reading, at
    /// the newest finalized block, and a block that can't be read is said
    /// once for each new reason.
    fn reading(&mut self, cx: &Cx<'_, DiskChain>, network_id: B32, epoch: u64) -> Reading {
        let clock = cx.choice.clock();
        let tree = cx.chain.tree();
        let head_slot = tree.slot_of(&tree.head()).unwrap_or(0);
        let base = tree.base();
        if self.draw.is_none() {
            match draw_facts(cx, epoch) {
                Ok(d) => {
                    if !d.1 {
                        tracing::warn!(
                            "champion keys: roster day {} has no active entry; the draw takes every entry",
                            d.0.roster_day
                        );
                    }
                    self.draw = Some(d.0);
                }
                Err(why) => {
                    if self.said.as_deref() != Some(&why) {
                        tracing::info!("champion keys: no draw yet: {why}");
                        self.said = Some(why);
                    }
                }
            }
        }
        let champion_block = (base.slot, base.root);
        let read = match &self.worker {
            Some(w) => champion_at(cx, &w.champion, w.key.get(), champion_block),
            None => Ok(ChampionKey::NotInstalled),
        };
        let champion_key = match read {
            Ok(k) => {
                self.key_said = None;
                k
            }
            Err(why) => {
                if self.key_said.as_deref() != Some(&why) {
                    tracing::warn!(
                        "champion keys: the chain's key for the champion can't be read at finalized slot {}, block \
                         {}: {why}",
                        base.slot,
                        hex(&base.root)
                    );
                    self.key_said = Some(why);
                }
                ChampionKey::NotInstalled
            }
        };
        let (final_lists, landed_lists) = self.lists_read(cx.chain, clock.first_slot(epoch), champion_block);
        Reading {
            network_id,
            // The service's thread puts its own monotonic clock here.
            now_ms: 0,
            head_lag_slots: cx.now.slot.saturating_sub(head_slot),
            finalized_lag_epochs: finalized_lag_of(cx.choice.fc(), clock, cx.now.slot, champion_block),
            draw: self.draw.clone(),
            champion_key,
            champion_block,
            slot: cx.now.slot,
            final_lists,
            landed_lists,
        }
    }

    /// The champion's CHAMPION_LIST records a reading gives: those of the
    /// finalized blocks after the last one the service took, or from `s0`,
    /// the first slot of the committee's epoch, while it took none, through
    /// `champion_block`, the finalized block
    /// ([`super::champion_lists::Lists::final_lists`]), read again only
    /// when one of the three moves ([`read_once`]); and those landed above
    /// it through the head ([`Landed::snapshot`]). None before the service
    /// starts. Why either stops short is said once for each new reason.
    fn lists_read(&mut self, chain: &DiskChain, s0: u64, champion_block: (u64, B32)) -> (ListRecords, ListRecords) {
        let Some(w) = &mut self.worker else { return Default::default() };
        let (lists, mark) = (&w.lists, w.mark);
        let read = || lists.lock().unwrap_or_else(|e| e.into_inner()).final_lists(champion_block, s0, mark);
        let (done, why) = read_once(&mut w.last_read, (champion_block, s0, mark), read);
        say_new(&mut self.lists_said, why, "the finalized blocks' CHAMPION_LIST records stop short");
        let (landed, why) = w.landed.snapshot(chain, &chain.tree().head());
        say_new(&mut self.landed_said, why, "the landed CHAMPION_LIST records stop short of the head");
        (done, landed)
    }

    fn send(&mut self, i: In) {
        if let Some(w) = &self.worker {
            if let Err(TrySendError::Full(_)) = w.to.try_send(i) {
                self.dropped += 1;
                if self.dropped.is_power_of_two() {
                    tracing::warn!("champion keys: {} messages dropped: the service is behind", self.dropped);
                }
            }
        }
    }

    /// Sends the lists the service wants on the chain, but those with a
    /// final record the service hasn't taken ([`to_list`]), under the
    /// node's session key at the head's facts ([`Sends`]), which start from
    /// what the pool holds of the key's lists. Why none can go out is said
    /// once for each new reason, and a tick's line is logged.
    fn send_step(&mut self, cx: &mut Cx<'_, DiskChain>, network_id: B32) {
        const WHAT: &str = "no CHAMPION_LIST goes out";
        let Some(w) = &self.worker else { return };
        let listed = to_list(&network_id, &self.listed, &self.final_seen);
        if listed.is_empty() {
            return;
        }
        let Some(public) = w.signer.session_key() else {
            return say_new(&mut self.send_said, Some(NO_SEND_SESSION.into()), WHAT);
        };
        let mut h = match head_read(cx, &w.champion, &w.own, &public) {
            Ok(h) => h,
            Err(why) => return say_new(&mut self.send_said, Some(why), WHAT),
        };
        // The key's lists landed above the finalized block, each block
        // read once while it stays in the head's branch.
        let who = (h.s.p, h.s.key_id);
        if self.own_landed.as_ref().is_none_or(|(k, _)| *k != who) {
            self.own_landed = Some((who, Landed::new(own_reader(who))));
        }
        let Some((_, landed)) = &mut self.own_landed else { return };
        let (chain, choice) = (cx.chain, cx.choice);
        let clock = choice.clock();
        let (given, why) = landed.snapshot(chain, &chain.tree().head());
        if why.is_some() {
            return say_new(&mut self.send_said, Some(NO_SEND_LANDED.into()), WHAT);
        }
        h.facts.landed = given.records.iter().map(|r| (list_digest(&network_id, &r.body), 0)).collect();
        say_new(&mut self.send_said, None, WHAT);
        let next = h.facts.next_slot;
        let sends = self.sends.get_or_insert_with(|| {
            let own = cx.pool().map(|p| p.own_all()).unwrap_or_default();
            Sends::rebuilt(sent_of(&own, &h.s, &network_id, clock, next))
        });
        let held: Vec<B32> = match cx.pool() {
            Some(pool) => sends.sent_ids().filter(|id| pool.holds(id)).collect(),
            None => Vec::new(),
        };
        let Some(fee_rules) = fee_rules_of(&h.rules) else { return };
        let bodies = &self.listed;
        let body_of = |d: &B32| bodies.iter().find(|(b, _)| list_digest(&network_id, b) == *d);
        let op_of = |body: &ListBody| Op::ChampionList(Box::new(chain_list(body, h.s.day, h.s.index)));
        // chain-api's figures, at the length the signed transaction has
        // whatever its figures, as every header field is of fixed width.
        let price = |d: &B32, last: Option<&ListFees>| -> Option<Priced> {
            let op = op_of(&body_of(d)?.0);
            let zero = ListFees { max_fee: 0, max_work: 0, tip_per_ru: 0 };
            let probe = list_tx(network_id, h.rules.version, &h.s, &op, 0, zero, (0, 0));
            let len = signed_tx(probe, |_| Some([0; 64]))?.1.len() as u64;
            let (rules, base_fees, policy) = (&h.rules, h.base_fees.as_slice(), h.facts.policy);
            let fees = match last {
                None => champion_list_fees(rules, &fee_rules, base_fees, len, &op, policy)?,
                Some(last) => champion_list_new_version(rules, &fee_rules, base_fees, len, &op, policy, last)?,
            };
            Some(Priced { fees, len })
        };
        let (signer, now_ms) = (&w.signer, cx.now.ms);
        let send = |t: &ToSend| -> Result<Version, String> {
            let p = match t {
                ToSend::Again(_, _, v) => return pool_add(cx, v.bytes.clone()).map(|()| v.clone()),
                ToSend::First(_, _, p) | ToSend::New(_, _, p) => *p,
            };
            let (d, nonce) = t.body_and_nonce();
            let (body, last) = body_of(&d).ok_or(SEND_UNLISTED)?;
            let window = window_of(clock, h.s.day, *last, now_ms, h.head_ms, h.rules.max_validity_ms);
            let tx = list_tx(network_id, h.rules.version, &h.s, &op_of(body), nonce, p.fees, window);
            let (tx_id, bytes) = signed_tx(tx, |id| signer.sign_session(id).ok()).ok_or(SEND_UNSIGNED)?;
            if bytes.len() as u64 != p.len {
                return Err(SEND_LENGTH.into());
            }
            pool_add(cx, bytes.clone())?;
            tracing::info!("champion keys: a CHAMPION_LIST sent on nonce {nonce}, txId {}", hex(&tx_id));
            let last_slot = clock.slot_at(window.1.saturating_sub(1));
            Ok(Version { tx_id, bytes, fees: p.fees, day: h.s.day, last_slot })
        };
        if let Some(line) = sends.tick(&listed, |id| held.contains(id), &h.facts, price, send) {
            tracing::info!("champion keys: {line}");
        }
    }
}

impl Duty<DiskChain> for ChampionKeys {
    fn due(&self, _now_ms: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, DiskChain>, shared: &mut Shared) {
        // The network's gate, set at the first pass with a network: on a
        // node with no validator key too, on the genesis's view.
        if let (false, Some(view), Some(net)) = (self.gate_set, &self.view, cx.net()) {
            net.set_champion_gate(gate_of(Arc::clone(view)));
            self.gate_set = true;
        }
        if self.worker.is_none() {
            // The service starts with the keys the signer holds at the
            // first pass that has any.
            let own: Vec<B32> = shared.signer.key_ids().copied().collect();
            if own.is_empty() {
                return;
            }
            let Some(setup) = self.setup.take() else { return };
            match ChampionKeys::start(setup, own, self.view.clone(), cx.choice.clock().clone()) {
                Ok(w) => self.worker = Some(w),
                Err(e) => {
                    tracing::warn!("champion keys: {e}");
                    return;
                }
            }
        }
        let messages = cx.net().map(|n| n.take_champion_keys()).unwrap_or_default();
        for m in messages {
            self.send(In::Message(m));
        }
        // What the service handed back first, so the reading starts after
        // the newest block it took.
        let (mut publish, mut stopped) = (Vec::new(), false);
        if let Some(w) = &mut self.worker {
            let got = drain(&w.from);
            (publish, stopped) = (got.publish, got.stopped);
            if let Some(mark) = got.mark {
                w.mark = mark;
                drop_taken(&mut self.final_seen, mark);
            }
            if let Some(lists) = got.lists {
                self.listed = lists;
            }
        }
        if stopped {
            tracing::warn!("champion keys: the service's thread stopped");
            self.worker = None;
        }
        if Instant::now() >= self.next_step {
            self.next_step = Instant::now() + STEP_EVERY;
            let (network_id, epoch) = self.ids;
            let r = self.reading(cx, network_id, epoch);
            let digests = r.final_lists.records.iter().map(|l| (list_digest(&network_id, &l.body), l.slot));
            self.final_seen.extend(digests);
            self.send(In::Reading(Box::new(r)));
            self.send_step(cx, network_id);
        }
        if let Some(net) = cx.net() {
            for m in publish {
                net.publish_champion_keys(m);
            }
        }
    }
}

/// The draw's facts at the newest finalized block, and whether the day
/// had active entries; `Err` says what isn't there yet.
fn draw_facts(cx: &Cx<'_, DiskChain>, epoch: u64) -> Result<(DrawFacts, bool), String> {
    let clock = cx.choice.clock();
    let base = cx.chain.tree().base();
    let first = clock.first_slot(epoch);
    let (after, drawn) = (epoch_after(epoch, 1)?, epoch_after(epoch, 2)?);
    if base.slot < clock.first_slot(after) {
        return Err(format!("epoch {epoch} isn't final (the finalized block is at slot {})", base.slot));
    }
    let day = u32::try_from(clock.cycle_day(first)).map_err(|_| format!("slot {first}'s day is past 32 bits"))?;
    let read = cx.chain.at(&base.root, |parent, inp| -> Result<(B32, Vec<RosterEntry>), String> {
        let st = chain_state::randao::state(parent.state).map_err(|e| format!("the RANDAO state: {e:?}"))?;
        if st.last_epoch < epoch {
            return Err(format!("epoch {epoch}'s mix isn't kept yet (the newest is epoch {}'s)", st.last_epoch));
        }
        // The mix kept at the end of `epoch` is the one the chain's own
        // draw of epoch + 2 reads.
        let mix = committees::seed_mix(parent.state, drawn).map_err(|e| format!("epoch {epoch}'s mix: {e}"))?;
        let lists = Committed::new(parent.state, inp.rosters);
        let n = lists.len(day).map_err(|e| format!("roster day {day}: {e}"))?;
        let mut entries = Vec::with_capacity(n as usize);
        for i in 0..n {
            entries.push(lists.entry(day, i).map_err(|e| format!("roster day {day}'s entry {i}: {e}"))?);
        }
        Ok((mix, entries))
    });
    let (mix, all) = match read {
        Ok(Some(r)) => r?,
        Ok(None) => return Err("the finalized block isn't in the engine's tree".into()),
        Err(e) => return Err(format!("the engine: {e}")),
    };
    let (entries, active) = draw_entries(&all);
    if entries.is_empty() {
        return Err(format!("roster day {day} has no entry"));
    }
    let start_ms = clock.slot_start(clock.first_slot(after));
    let start_slot = first_attempt_slot(clock, epoch)?;
    Ok((DrawFacts { roster_day: u64::from(day), mix, start_ms, start_slot, entries }, active))
}

/// The epoch `n` epochs after `epoch`; `Err` past u64, where a genesis
/// epoch at u64's end has no draw.
fn epoch_after(epoch: u64, n: u64) -> Result<u64, String> {
    epoch.checked_add(n).ok_or_else(|| format!("epoch {epoch} has no epoch {n} after it"))
}

/// The draw's first attempt's start, `A`: `next(lastSlot(m))`, the first
/// slot of the third epoch after m. The committee's epoch `epoch` is m,
/// the epoch whose mix draws the seats. `Err` where that slot is past
/// u64: the clock's first slot then saturates at `u64::MAX`, which is no
/// start.
fn first_attempt_slot(clock: &impl SlotClock, epoch: u64) -> Result<u64, String> {
    let third = epoch_after(epoch, 3)?;
    let slot = clock.first_slot(third);
    if slot == u64::MAX {
        return Err(format!("epoch {third}'s first slot is past u64"));
    }
    Ok(slot)
}

/// The chain's slot schedule as key creation reads it, over the slot
/// clock `C`: fork choice's own on a running node, on which the reading's
/// slot and the draw's start are read too.
struct NodeChainClock<C>(C);

impl<C: SlotClock> ChainClock for NodeChainClock<C> {
    /// `next(slot)`: the first slot of the third epoch after `slot`'s,
    /// each epoch counted by the schedule entry that holds it, as the
    /// clock counts them. Past u64 the clock saturates, and so does this:
    /// a `u64::MAX` is no start.
    fn next(&self, slot: u64) -> u64 {
        self.0.first_slot(self.0.epoch(slot).saturating_add(3))
    }

    /// `slotStart(slot)`, `u64::MAX` past u64: no time.
    fn start_ms(&self, slot: u64) -> u64 {
        self.0.slot_start(slot)
    }
}

/// The service's list `body` as the keys crate's list fields, those its
/// `listDigest` covers ([`keys::digests::champion_list`]); the endorsers
/// and the signature are outside them. The one mapping: [`NodeRosterBls`]
/// signs over it.
fn keys_list(body: &ListBody) -> keys::digests::ChampionList<'_> {
    keys::digests::ChampionList {
        champion: body.champion,
        term: body.term,
        seat_table: body.seat_table,
        attempt: body.attempt,
        step: body.step.code(),
        turn: body.turn,
        digest: body.digest,
        mark: body.mark,
        seats: &body.seats,
        out: &body.out,
    }
}

/// The node's roster keys and their BLS arithmetic, set on its service
/// ([`set_up`]): the keystore signs each endorsement of a list over the
/// `listDigest` the keys crate builds from the list's fields
/// ([`KeystoreSigner::sign_champion_list`]), so a roster key signs nothing
/// else through it; and the engine's BLS checker checks an aggregate with
/// the counted check the chain gives a vote's aggregate, each endorser's
/// roster key counted once.
struct NodeRosterBls {
    signer: Arc<KeystoreSigner>,
    bls: Arc<dyn NodeBls + Send + Sync>,
}

impl RosterBls for NodeRosterBls {
    /// `None` for a key the keystore doesn't hold.
    fn sign_list(&self, key_id: &B32, network_id: &B32, body: &ListBody) -> Option<[u8; 96]> {
        self.signer.sign_champion_list(key_id, network_id, &keys_list(body)).ok().map(|s| s.to_bytes())
    }

    /// The keys crate's sum, which it decodes again as a received signature
    /// is: `None` for no endorsement, for one that doesn't decode, and for a
    /// sum at infinity.
    fn aggregate(&self, sigs: &[[u8; 96]]) -> Option<[u8; 96]> {
        let mut decoded = Vec::with_capacity(sigs.len());
        for s in sigs {
            decoded.push(keys::bls::Signature::from_bytes(s).ok()?);
        }
        let refs: Vec<&keys::bls::Signature> = decoded.iter().collect();
        keys::bls::aggregate(&refs).ok().map(|s| s.to_bytes())
    }

    /// The engine's counted check, each key at count 1: true only where it
    /// verifies.
    fn verify_counted(&self, digest: &B32, keys: &[[u8; 48]], sig: &[u8; 96]) -> bool {
        let counted: Vec<(&[u8; 48], u16)> = keys.iter().map(|k| (k, 1)).collect();
        chain_exec::consensus::Bls::verify_counted(&*self.bls, digest, &counted, sig) == Counted::Verifies
    }
}

/// What the duty sets on its service before the first step: the chain's
/// slot schedule on `clock` ([`NodeChainClock`]) and the node's roster
/// keys, `roster_bls`.
fn set_up(service: &mut Service, clock: ScheduleClock, roster_bls: NodeRosterBls) {
    service.set_chain_clock(Box::new(NodeChainClock(clock)));
    service.set_roster_bls(Box::new(roster_bls));
}

/// A reading's finality lag: [`finalized_lag_epochs`] of fork choice's
/// finalized checkpoint, against `base`, the engine's finalized block,
/// which the champion's facts are read at.
fn finalized_lag_of(choice: &fc::Store, clock: &impl SlotClock, now_slot: u64, base: (u64, B32)) -> u64 {
    finalized_lag_epochs(clock, now_slot, choice.finalized(), base)
}

/// Epochs between the finality the champion's facts stand on and
/// `now_slot`, the slot the clock is in, for check 1. The facts are read at
/// `base`, the engine's finalized block, its slot and root. While that is
/// the block of `fin`, fork choice's finalized checkpoint, the lag counts
/// from the checkpoint's epoch, not that of the block's slot, which is
/// earlier where the checkpoint's first slot is empty. Else it counts from
/// the epoch of the base's slot, or the checkpoint's where that is earlier:
/// a block's slot is never in an epoch after a checkpoint's it is the block
/// of, so the lag is never a later block's. The driver holds a finalize
/// back until its duties have run, so in normal running the pass at each
/// epoch's first slot has the previous checkpoint's block as its base and
/// reads 3, or more where that block is in an earlier epoch than its
/// checkpoint's, which refuses until the next reading, at most STEP_EVERY
/// later. An epoch the schedule can't read gives u64::MAX, which refuses.
fn finalized_lag_epochs(clock: &impl SlotClock, now_slot: u64, fin: ChainCheckpoint, base: (u64, B32)) -> u64 {
    let now = clock.epoch(now_slot);
    let from = if base.1 == fin.root { fin.epoch } else { clock.epoch(base.0) };
    if now == u64::MAX || from == u64::MAX {
        return u64::MAX;
    }
    now.saturating_sub(from.min(fin.epoch))
}

/// The service's committee, from the devnet genesis's.
fn committee_of(c: &node_api::DevnetChampionKeys) -> Result<Committee, String> {
    let id = |name: &str, v: &str| {
        node_api::hex::parse32(v).map_err(|e| format!("the devnet genesis's champion_keys.{name}: {e}"))
    };
    Ok(Committee {
        champion_id: id("champion_id", &c.champion_id)?,
        term: c.term,
        seats: c.seats,
        threshold: c.threshold(),
        epoch: c.epoch,
        runner: id("runner", &c.runner)?,
        ops: c.ops.clone(),
        wait_ms: c.wait_ms,
        max_per_hour: c.max_per_hour,
    })
}

/// The gate's view: the service's thread writes it, the network's gate
/// reads it.
type SharedView = Arc<RwLock<Arc<GateView>>>;

/// The network's gate (`NetPort::set_champion_gate`): the crate's check
/// against the newest view.
struct Gate {
    view: SharedView,
    /// Said once: the view can't be read.
    said: AtomicBool,
}

impl Gate {
    /// A message's verdict (`champion_keys::gate::check`). A poisoned lock
    /// is said once and changes nothing else: the service's thread puts a
    /// new view in with one store, so the view the lock holds is whole, and
    /// the gate goes on with it.
    fn verdict(&self, bytes: &[u8]) -> Gossip {
        let held = self.view.read();
        if held.is_err() && !self.said.swap(true, Ordering::Relaxed) {
            tracing::warn!("champion keys: the gate's view lock is poisoned; the gate goes on with the view it holds");
        }
        let view = Arc::clone(&held.unwrap_or_else(std::sync::PoisonError::into_inner));
        match champion_keys::gate::check(&view, bytes) {
            Verdict::Accept => Gossip::Accept,
            Verdict::Ignore => Gossip::Ignore,
            Verdict::Reject => Gossip::Reject,
        }
    }
}

fn gate_of(view: SharedView) -> ChampionGate {
    let gate = Gate { view, said: AtomicBool::new(false) };
    Arc::new(move |bytes: &[u8]| gate.verdict(bytes))
}

/// The draw's entries from a roster day's, ascending by keyId as the
/// roster keeps them: the active ones, or every one while none is active,
/// and whether they were the active ones.
fn draw_entries(all: &[RosterEntry]) -> (Vec<(Seated, [u8; 48])>, bool) {
    let active = all.iter().any(|e| e.active);
    let entries = all
        .iter()
        .filter(|e| e.active || !active)
        .map(|e| (Seated { key_id: e.key_id, weight: u128::from(e.weight) }, e.pubkey))
        .collect();
    (entries, active)
}

/// The champion `c`'s key at the finalized block `(slot, root)`, every
/// fact read at that one block: NotInstalled until the service has its key
/// `k`, then [`installed`] under the block's rule set, in its currency and
/// with the TDH lists the node keeps ([`champion_under`]). An error, which
/// the reading takes as NotInstalled, where the block can't be read.
fn champion_at(
    cx: &Cx<'_, DiskChain>,
    c: &B32,
    k: Option<&B32>,
    (slot, root): (u64, B32),
) -> Result<ChampionKey, String> {
    let Some(k) = k else { return Ok(ChampionKey::NotInstalled) };
    let t_ms = cx.choice.clock().slot_start(slot);
    let read = cx.chain.at(&root, |parent, inp| {
        let rules = inp.sched.rules_at(parent.slot).map(|r| (r.champions(), &r.currency_asset));
        champion_under(rules, |champions, cur| installed(parent.state, inp.tdh, c, k, t_ms, cur, champions))
    });
    match read {
        Ok(Some(r)) => r,
        Ok(None) => Err("the block isn't in the engine's tree, so this node refuses every request".into()),
        Err(e) => Err(format!("the engine: {e}, so this node refuses every request")),
    }
}

/// What the checks read of the champion under the rule set in force at
/// the block, `rules`: whether it runs the champions, and its currency.
/// With one in force, the key as `read` finds it in that currency, with
/// the champion's state where the rule set runs the champions; with none,
/// an error, since this node can't tell what state the block holds.
fn champion_under(
    rules: Option<(bool, &B32)>,
    read: impl FnOnce(bool, &B32) -> Result<ChampionKey, ExecError>,
) -> Result<ChampionKey, String> {
    match rules {
        Some((champions, cur)) => {
            read(champions, cur).map_err(|e| format!("its state: {e}, so this node refuses every request"))
        }
        None => Err("no rule version is in force there, so this node refuses every request".into()),
    }
}

/// Whether K = `k` is installed for the champion `c` in `state` at `t_ms`:
/// `SessionKey[(c, keyId(2, K))]` ACTIVE, of key type 2, with public key
/// K; its grant `Capability[grantId]` ACTIVE, by c, to that key (grantee
/// kind 1), live at `t_ms`, with no flags and no scopes. All of it:
/// Installed, with the grant's operations and what it has left to pay fees
/// with as the chain covers a session key's fee: its FEE budget in the
/// currency `cur`, by the chain's own reading (0 with none), and no more
/// than any FEE_CYCLE budget has left; and, where the rule set runs the
/// champions (`champions`), whether the champion is frozen or paused at
/// `t_ms` ([`standing`], with the TDH lists `tdh`), else neither, as no
/// such state is there. Anything else, an absent session key or grant too
/// (it reads as all zero): NotInstalled.
fn installed(
    state: &State,
    tdh: &dyn TdhInputs,
    c: &B32,
    k: &B32,
    t_ms: u64,
    cur: &B32,
    champions: bool,
) -> Result<ChampionKey, ExecError> {
    let key_id = chain_tx::ids::key_id(2, k);
    let sk = typed::get::<SessionKey, _>(state, &chain_state::keys::session_key(c, &key_id))?;
    if sk.key_type != 2 || sk.public_key != k.as_slice() || sk.status != SessionKey::ACTIVE {
        return Ok(ChampionKey::NotInstalled);
    }
    let g = typed::get::<Capability, _>(state, &chain_state::keys::capability(&sk.grant_id))?;
    let ours = g.grantee_kind == GRANTEE_KEY && g.grantee == key_id && g.grantor == *c;
    if !ours || !g.live_at(t_ms) || g.flags != 0 || !g.scopes.is_empty() {
        return Ok(ChampionKey::NotInstalled);
    }
    let in_currency = chain_exec::fees::fee_budget_left(state, &sk.grant_id, cur)?;
    let fee_left = g
        .budgets
        .iter()
        .filter(|b| b.kind == budget::FEE_CYCLE)
        .map(|b| b.limit.saturating_sub(b.spent))
        .fold(in_currency, u128::min);
    let (frozen, paused) = if champions { standing(state, tdh, c, t_ms)? } else { (false, false) };
    Ok(ChampionKey::Installed(Installed { key: *k, grant_id: sk.grant_id, ops: g.ops, fee_left, frozen, paused }))
}

/// Whether the champion `c` is frozen, and whether it is paused, at `t_ms`
/// in `state`, as step 9 reads them for c's transactions
/// (`chain_exec::champions::check`), the live score's TDH from the lists
/// `tdh`:
/// - an identity without the champion's mark, its Principal's flag, has
///   no such state: neither;
/// - a marked one with no Champion record, which CHAMPION_CREATE never
///   leaves: frozen, as step 9 refuses it;
/// - else frozen by its record at `t_ms`, `frozenSinceMs` set and
///   `clearAtMs` 0 or after `t_ms`, or by its live score, its REP total
///   plus its cap on the current TDH cycle, below zero, which can come
///   before any record says frozen; and paused while `paused` isn't 0.
///
/// A record that doesn't read, such as a Principal at schemaVersion 2
/// with a flag no rule defines, is an error.
fn standing(state: &State, tdh: &dyn TdhInputs, c: &B32, t_ms: u64) -> Result<(bool, bool), ExecError> {
    if !typed::get::<Principal, _>(state, &chain_state::keys::principal(c))?.is_champion() {
        return Ok((false, false));
    }
    let key = chain_state::keys::champion(c);
    if !chain_state::records::exists(state, &key)? {
        return Ok((true, false));
    }
    let rec = typed::get::<Champion, _>(state, &key)?;
    let live = chain_exec::levels::inputs_now(state, tdh, c)?;
    let frozen = rec.frozen_at(t_ms) || chain_tx::champions::score_negative(live.rep, live.tdh);
    Ok((frozen, rec.paused != 0))
}

/// What a read of the finalized blocks' records is of: the finalized
/// block, the first slot of the committee's epoch and the last block the
/// service took.
type ReadKey = ((u64, B32), u64, Option<(u64, B32)>);

/// What `read` gives, kept in `memo` with `key`; or, when `key` is the one
/// kept, the kept read again, its reason too, with no read made. A read
/// depends only on the blocks at or below the finalized block, and no
/// capture changes those, as each starts at the child of the finalized
/// block of its time.
fn read_once(memo: &mut Option<(ReadKey, Given)>, key: ReadKey, read: impl FnOnce() -> Given) -> Given {
    if let Some((_, kept)) = memo.as_ref().filter(|(k, _)| *k == key) {
        return kept.clone();
    }
    let given = read();
    *memo = Some((key, given.clone()));
    given
}

/// Says `what` and `why` once for each new reason `why`, the last kept in
/// `said`; no reason clears it, so one that comes back is said again.
fn say_new(said: &mut Option<String>, why: Option<String>, what: &str) {
    match why {
        Some(why) if said.as_deref() != Some(why.as_str()) => {
            tracing::warn!("champion keys: {what}: {why}");
            *said = Some(why);
        }
        Some(_) => {}
        None => *said = None,
    }
}

/// What the service's thread handed back since the duty's last pass
/// ([`drain`]).
struct Drained {
    /// Every back's messages, in the order they came.
    publish: Vec<Vec<u8>>,
    /// The newest back's last block taken, where any back came: the
    /// duty's mark from then on.
    mark: Option<Option<(u64, B32)>>,
    /// The newest back's lists, where any back came: all the service wants
    /// sent.
    lists: Option<Vec<(ListBody, u64)>>,
    /// Whether the thread stopped.
    stopped: bool,
}

/// Takes all that `from` holds: every back's messages, and the newest
/// back's mark and lists, as each back holds the service's latest mark
/// and all the lists it wants sent.
fn drain(from: &Receiver<Back>) -> Drained {
    let mut d = Drained { publish: Vec::new(), mark: None, lists: None, stopped: false };
    loop {
        match from.try_recv() {
            Ok(back) => {
                d.publish.extend(back.publish);
                d.mark = Some(back.final_lists_to);
                d.lists = Some(back.lists_to_send);
            }
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => {
                d.stopped = true;
                break;
            }
        }
    }
    d
}

/// What the step `out` hands back to the duty, taken out of it: its
/// messages, the last block the service took and the lists it wants sent;
/// none when it holds none of them, but once when its lists went empty
/// (`listing` says whether the last back held some), so the duty stops
/// sending them. A step that only took records hands back its mark too,
/// so the duty's next reading starts after it.
fn back_of(out: &mut champion_keys::service::Out, listing: &mut bool) -> Option<Back> {
    let lists = !out.lists_to_send.is_empty();
    if out.publish.is_empty() && !lists && !*listing && out.final_lists_to.is_none() {
        return None;
    }
    *listing = lists;
    let (publish, lists_to_send) = (std::mem::take(&mut out.publish), std::mem::take(&mut out.lists_to_send));
    Some(Back { publish, final_lists_to: out.final_lists_to, lists_to_send })
}

/// The service's loop: the messages and readings the duty sends, a step for
/// each batch that holds a reading, and what the step gives back: a new
/// view goes to the gate's `view` at once, and the rest back to the duty
/// ([`back_of`]).
fn serve(mut service: Service, inbox: Receiver<In>, outbox: SyncSender<Back>, files: Files, view: Option<SharedView>) {
    let started = Instant::now();
    let mut next_scan = Instant::now();
    let mut listing = false;
    while let Ok(first) = inbox.recv() {
        let mut reading = None;
        for i in std::iter::once(first).chain(inbox.try_iter()) {
            match i {
                In::Message(m) => service.on_message(&m),
                In::Reading(r) => reading = Some(*r),
            }
        }
        let Some(mut reading) = reading else { continue };
        reading.now_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if service.is_runner() && service.group_key().is_some() && Instant::now() >= next_scan {
            next_scan = Instant::now() + REQUESTS_EVERY;
            for (name, tx) in files.take_requests() {
                tracing::info!("champion keys: request {name} ({} bytes) taken", tx.len());
                service.request(name, tx);
            }
        }
        let mut out = service.step(&reading, &mut OsRng);
        if let (Some(new), Some(view)) = (out.gate.take(), &view) {
            // A poisoned lock keeps the view it had, and the gate goes on
            // with it.
            if let Ok(mut held) = view.write() {
                *held = Arc::new(new);
            }
        }
        for line in &out.log {
            tracing::info!("champion keys: {line}");
        }
        if out.created {
            files.created(&service);
        }
        for (name, sig) in &out.signed {
            files.signed(name, sig);
        }
        if back_of(&mut out, &mut listing).is_some_and(|back| outbox.send(back).is_err()) {
            return;
        }
    }
}

/// How many slots apart a list goes out again while its version can land
/// (the draft's "Sent again").
const SEND_AGAIN_SLOTS: u64 = 4;

/// Why nothing goes out while the identity holds an account policy: step 9
/// refuses a session key's tip above 0 under one (0x0213 TIP_NEEDS_MONEY),
/// and a list always tips.
const HELD_POLICY: &str = "the identity holds an account policy, under which its session key can't tip";
/// Why nothing goes out where chain-api gives a version no figures.
const HELD_UNPRICED: &str = "chain-api gives it no figures";
/// Why nothing goes out while the identity's own balance is short of a
/// version's reserve: its anchor wallet would pay, and a session key's
/// transaction the anchor pays can't tip (0x0305).
const HELD_BALANCE: &str = "the identity's own balance doesn't cover its reserve";
/// Why nothing goes out while the grant's FEE budget left is short of a
/// version's reserve: step 9 refuses it (0x0305, naming header field 5).
const HELD_FEE_BUDGET: &str = "the grant's FEE budget left doesn't cover its reserve";
/// Why no list goes out while the signer holds no session key.
const NO_SEND_SESSION: &str = "this node holds no session key yet";
/// Why no list goes out while none of the node's roster entries of the
/// next slot's day is active and bound to an identity (check 4).
const NO_SEND_ENTRY: &str = "no roster entry of this node's is active and bound to an identity";
/// Why no list goes out for an identity that is a champion: chain-api's
/// figures are for one that isn't.
const NO_SEND_CHAMPION: &str = "the identity is a champion";
/// Why no list goes out while the identity holds no ACTIVE session key of
/// key type 2 with the node's public key.
const NO_SEND_KEY: &str = "the identity holds no ACTIVE session key of this node's";
/// Why no list goes out while the session key's grant isn't the
/// identity's to it, or isn't live.
const NO_SEND_GRANT: &str = "the session key's grant isn't a live one from the identity to it";
/// Why no list goes out while the grant doesn't name CHAMPION_LIST.
const NO_SEND_OP: &str = "the session key's grant doesn't name CHAMPION_LIST";
/// Why no list goes out while the head's blocks above the finalized one,
/// where the key's lists landed, can't all be read.
const NO_SEND_LANDED: &str = "the head's blocks above the finalized one can't all be read";
/// Why a send failed: the session key gave no signature.
const SEND_UNSIGNED: &str = "the session key didn't sign it";
/// Why a send failed: the signed transaction isn't the length its figures
/// price.
const SEND_LENGTH: &str = "it isn't the length its figures price";
/// Why a send failed: its body isn't listed.
const SEND_UNLISTED: &str = "its body isn't listed";
/// The fee mode in which the signer's identity pays, with no sponsor.
const FEE_MODE_SIGNER: u8 = 3;

/// What a tick of [`Sends`] reads of the chain at the head. It is read
/// afresh for each tick and never kept, so what it holds back holds after
/// a restart and follows a reorg.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The next slot, the one the pool checks a transaction at.
    pub next_slot: u64,
    /// The next slot's cycle day: the senderDay of a version built now.
    pub day: u32,
    /// The next slot's TXS base fees, the bytes' and the RU's.
    pub base_fees: (u128, u128),
    /// Whether the identity holds an AccountPolicy record: then no list
    /// goes out, the same bytes again neither.
    pub policy: bool,
    /// The identity's own balance, `Balance[PRINCIPAL p]` in the currency,
    /// which pays a version's fee only when it covers the version's reserve
    /// (chain-exec's `fees::wallet_payer`).
    pub balance: u128,
    /// What the grant's FEE budget has left in the currency, and no more
    /// than any FEE_CYCLE budget has left.
    pub fee_left: u128,
    /// Whether the champion's `ChampionListLast` at the head holds the
    /// sender's roster index for the next slot's window and `day`
    /// (chain-tx's `champion_keys::list_sent`): check 5 refuses a list
    /// sent now (0x315A LIST_SENT).
    pub window_held: bool,
    /// The listDigests of the session key's CHAMPION_LISTs in the blocks of
    /// the head's branch above the finalized block, each with its result
    /// code. The node reads those that ran with code 0, the only ones that
    /// hold a body back ([`own_lists`]).
    pub landed: Vec<(B32, u16)>,
    /// The session key's next nonce at the head.
    pub next_nonce: u64,
}

/// A version's figures and the length they price: the signed
/// transaction's TXS length, signatures included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priced {
    pub fees: ListFees,
    pub len: u64,
}

impl Priced {
    /// 6.3's `worst` at the base fees `(b1, b2)`: the length times b1 plus
    /// maxWork times b2, none past u128, which no maxFee covers.
    fn worst(&self, (b1, b2): (u128, u128)) -> Option<u128> {
        u128::from(self.len).checked_mul(b1)?.checked_add(u128::from(self.fees.max_work).checked_mul(b2)?)
    }

    /// Step 9's `reserve` at the base fees `base_fees`: the least of maxFee
    /// and `worst` plus maxWork times tipPerRU, and maxFee past u128
    /// (chain-econ's `FeeRules::fee`). The payer must hold it, and a
    /// session key's grant must have it left in its FEE budget.
    fn reserve(&self, base_fees: (u128, u128)) -> u128 {
        let ListFees { max_fee, max_work, tip_per_ru } = self.fees;
        let tips = u128::from(max_work).checked_mul(tip_per_ru);
        let most = self.worst(base_fees).zip(tips).and_then(|(w, t)| w.checked_add(t));
        most.map_or(max_fee, |m| m.min(max_fee))
    }
}

/// A version of a list's transaction, as the node built it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// The signed transaction's txId.
    pub tx_id: B32,
    /// The signed transaction.
    pub bytes: Vec<u8>,
    /// Its figures (chain-api's `fees::champion_list_fees` or
    /// `fees::champion_list_new_version`).
    pub fees: ListFees,
    /// The cycle day its senderDay names.
    pub day: u32,
    /// The last slot it can land in, the one before its expiresAt.
    pub last_slot: u64,
}

impl Version {
    /// Its figures and its length.
    pub fn priced(&self) -> Priced {
        Priced { fees: self.fees, len: self.bytes.len() as u64 }
    }
}

/// What a tick sends for the body whose listDigest it names, on the nonce
/// it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToSend {
    /// The version kept for the body, on its nonce: the same bytes again.
    Again(B32, u64, Version),
    /// A first version on the nonce, at chain-api's figures for one
    /// (`fees::champion_list_fees`).
    First(B32, u64, Priced),
    /// A new version on the nonce of the body's last version, at chain-api's
    /// figures from that version's (`fees::champion_list_new_version`), so
    /// it beats the last in every pool that still holds it.
    New(B32, u64, Priced),
}

impl ToSend {
    /// The listDigest of its body and the nonce it goes out on.
    pub fn body_and_nonce(&self) -> (B32, u64) {
        match self {
            ToSend::Again(d, n, _) | ToSend::First(d, n, _) | ToSend::New(d, n, _) => (*d, *n),
        }
    }

    /// Its figures and the length they price.
    pub fn priced(&self) -> Priced {
        match self {
            ToSend::Again(_, _, v) => v.priced(),
            ToSend::First(_, _, p) | ToSend::New(_, _, p) => *p,
        }
    }
}

/// What went out for a body: the nonce, the last version on it and the
/// next slot when it last went out.
#[derive(Debug)]
struct Kept {
    nonce: u64,
    version: Version,
    sent_at: u64,
}

impl Kept {
    /// Whether its version can still land at the next slot: its nonce
    /// unused at the head, and that slot no later than its last.
    fn flies(&self, facts: &Facts) -> bool {
        self.nonce >= facts.next_nonce && facts.next_slot <= self.version.last_slot
    }
}

/// The node's sending of the CHAMPION_LISTs the service wants on the chain,
/// under its identity's session key (the draft's "Who sends it", "Fee
/// and tip" and "Sent again"): at each tick, what goes out, from the bodies
/// listed, the pool's word and the head's [`Facts`]. It reads no engine,
/// keeps no file and prices nothing: a version's figures are chain-api's.
/// - A body goes out on the head's next nonce at a first version's figures,
///   and again every 4 slots while its version can land: the same bytes
///   while the pool holds them, their maxFee covers `worst` at the next
///   slot's base fees and their senderDay is the next slot's day; else a
///   new version on the same nonce, at figures from the last one's. A
///   version whose expiresAt has passed, as at its day's end, is followed
///   by a new version on its nonce while that is unused. Once the nonce is
///   used, the body goes out on the next one while listed.
/// - One list at a time under the key: while a version can land, only its
///   body goes on, and only while listed; listed again, it resumes on its
///   nonce. Nothing goes out while the head's `ChampionListLast` holds the
///   key's index for the next slot's window and day, as check 5 refuses
///   it.
/// - A body whose list landed with code 0 in the head's branch goes out no
///   more while that block is there, whatever the service lists. One that
///   landed with another code used its nonce, and the body goes out on the
///   next.
/// - Nothing goes out for a body after its last slot.
/// - Nothing goes out, the same bytes again neither, while the identity
///   holds an account policy, where chain-api gives a version no figures,
///   or while the identity's own balance or the grant's FEE budget left is
///   short of the version's reserve at the next slot's base fees (step
///   9's).
/// - A list held or a send that fails is tried again at the next tick, and
///   why is said once until one goes out.
///
/// One Sends serves one session key and one champion: [`Facts`] holds that
/// champion's window, and the key's nonces are one line. A node sending
/// for two champions under one key would need a window hold for each over
/// that one line.
///
/// It can start from what the pool holds of the key's lists
/// ([`Sends::rebuilt`]); what it holds back comes from the head, so it
/// holds after a restart too.
#[derive(Debug, Default)]
pub struct Sends {
    /// What went out for each body, by its listDigest: kept while the body
    /// is listed or its version can land.
    kept: BTreeMap<B32, Kept>,
    /// Why lists were held or sends failed since the last that went out.
    said: BTreeSet<String>,
}

impl Sends {
    /// Sends that start from what went out, oldest first, each as its
    /// body's listDigest, the nonce, the version and the next slot when it
    /// went out: the key's lists in the pool's `own_all`.
    pub fn rebuilt(sent: impl IntoIterator<Item = (B32, u64, Version, u64)>) -> Sends {
        let mut s = Sends::default();
        for (digest, nonce, version, at) in sent {
            s.keep(digest, nonce, version, at);
        }
        s
    }

    /// The txIds of the versions it keeps: those a tick may ask the pool
    /// whether it holds.
    pub fn sent_ids(&self) -> impl Iterator<Item = B32> + '_ {
        self.kept.values().map(|k| k.version.tx_id)
    }

    /// One tick at `facts`. `listed` holds the bodies the service wants on
    /// the chain, by listDigest, each with the last slot a copy that lands
    /// counts in; `held` says whether the pool holds a txId; `price` gives
    /// chain-api's figures for a body's first version, or for a new one from
    /// the last one's, with the length they price, and none where chain-api
    /// gives none; `send` builds, signs and adds what goes out, on the nonce
    /// and at the figures it names, and gives its version or why it didn't
    /// go. The line to log, once for each reason a list was held or a send
    /// failed for.
    pub fn tick(
        &mut self,
        listed: &[(B32, u64)],
        held: impl Fn(&B32) -> bool,
        facts: &Facts,
        price: impl Fn(&B32, Option<&ListFees>) -> Option<Priced>,
        send: impl FnOnce(&ToSend) -> Result<Version, String>,
    ) -> Option<String> {
        self.kept.retain(|d, k| listed.iter().any(|(l, _)| l == d) || k.flies(facts));
        let to_send = match self.pick(listed, held, facts, price)? {
            Ok(to_send) => to_send,
            Err(why) => return self.say(why),
        };
        match send(&to_send) {
            Ok(version) => {
                let (digest, nonce) = to_send.body_and_nonce();
                self.keep(digest, nonce, version, facts.next_slot);
                self.said.clear();
                None
            }
            Err(why) => self.say(why),
        }
    }

    /// The line to log for `why`, the first time since the last send.
    fn say(&mut self, why: String) -> Option<String> {
        self.said.insert(why.clone()).then(|| format!("a CHAMPION_LIST not sent: {why}"))
    }

    /// Keeps `version` as what went out for `digest` on `nonce` at the next
    /// slot `at`. The nonce is the body's from then on: no other body's
    /// version on it or a later one is kept.
    fn keep(&mut self, digest: B32, nonce: u64, version: Version, at: u64) {
        self.kept.retain(|d, k| *d == digest || k.nonce < nonce);
        self.kept.insert(digest, Kept { nonce, version, sent_at: at });
    }

    /// What goes out at this tick, if anything: `Err` says why the version
    /// that would go out is held.
    fn pick(
        &self,
        listed: &[(B32, u64)],
        held: impl Fn(&B32) -> bool,
        facts: &Facts,
        price: impl Fn(&B32, Option<&ListFees>) -> Option<Priced>,
    ) -> Option<Result<ToSend, String>> {
        // Check 5 refuses a second list of a window and day under the key.
        if facts.window_held {
            return None;
        }
        let next = facts.next_slot;
        // One list at a time: while a version can land, only its body goes
        // on, while listed, every SEND_AGAIN_SLOTS slots.
        let flying = self.kept.iter().filter(|(_, k)| k.flies(facts)).min_by_key(|(_, k)| k.nonce);
        let (digest, nonce, last) = if let Some((&digest, k)) = flying {
            let &(_, last_slot) = listed.iter().find(|&&(d, _)| d == digest)?;
            if next > last_slot || next < k.sent_at.saturating_add(SEND_AGAIN_SLOTS) {
                return None;
            }
            let v = &k.version;
            let covers = v.priced().worst(facts.base_fees).is_some_and(|w| v.fees.max_fee >= w);
            if held(&v.tx_id) && covers && v.day == facts.day {
                return Some(funded(ToSend::Again(digest, k.nonce, v.clone()), facts));
            }
            (digest, k.nonce, Some(&v.fees))
        } else {
            // None can land: the first body listed whose last slot hasn't
            // passed and whose list hasn't landed with code 0.
            let &(digest, _) = listed.iter().find(|&&(d, last)| next <= last && !has_landed(facts, &d))?;
            match self.kept.get(&digest) {
                // Its nonce still unused: a new version on it.
                Some(k) if k.nonce == facts.next_nonce => (digest, k.nonce, Some(&k.version.fees)),
                _ => (digest, facts.next_nonce, None),
            }
        };
        // chain-api prices no version under an account policy, which holds
        // every one.
        if facts.policy {
            return Some(Err(HELD_POLICY.into()));
        }
        let Some(priced) = price(&digest, last) else { return Some(Err(HELD_UNPRICED.into())) };
        let to_send = match last {
            Some(_) => ToSend::New(digest, nonce, priced),
            None => ToSend::First(digest, nonce, priced),
        };
        Some(funded(to_send, facts))
    }
}

/// `to_send`, unless the head holds it back: an account policy at the
/// identity, or the identity's own balance or the grant's FEE budget left
/// short of its reserve at the next slot's base fees.
fn funded(to_send: ToSend, facts: &Facts) -> Result<ToSend, String> {
    if facts.policy {
        return Err(HELD_POLICY.into());
    }
    let reserve = to_send.priced().reserve(facts.base_fees);
    if facts.balance < reserve {
        return Err(HELD_BALANCE.into());
    }
    if facts.fee_left < reserve {
        return Err(HELD_FEE_BUDGET.into());
    }
    Ok(to_send)
}

/// Whether a list of the body `digest` landed with code 0 in the head's
/// branch, as `facts` read it.
fn has_landed(facts: &Facts, digest: &B32) -> bool {
    facts.landed.iter().any(|(d, code)| d == digest && *code == 0)
}

/// Who sends the node's lists at the next slot (the draft's "Who sends
/// it"): the identity `p`, its session key's keyId and grant, the roster
/// day, the next slot's, and the sender's index in it, and what the
/// grant's FEE budget has left in the currency, as `installed` reckons it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sender {
    p: B32,
    key_id: B32,
    grant: B32,
    day: u32,
    index: u32,
    fee_left: u128,
}

/// What a send step reads at the head: the sender, the facts but the
/// landed lists, the next slot's rule set and base fees, and the head's
/// slot start.
struct HeadRead {
    s: Sender,
    facts: Facts,
    rules: Rules,
    base_fees: Vec<(u8, u128)>,
    head_ms: u64,
}

/// The head's [`HeadRead`] for the champion `c`'s lists, from the node's
/// validator keys `own`, ascending, and its session key's public key
/// `public`; `Err` says why no list can go out.
fn head_read(cx: &Cx<'_, DiskChain>, c: &B32, own: &[B32], public: &[u8; 32]) -> Result<HeadRead, String> {
    let clock = cx.choice.clock();
    let tree = cx.chain.tree();
    let head_slot = tree.slot_of(&tree.head()).unwrap_or(0);
    let (next, day) = next_slot_of(clock, cx.now.slot, head_slot);
    let day = day.ok_or("the next slot's day is past 32 bits")?;
    let (t_ms, head_ms) = (clock.slot_start(next), clock.slot_start(head_slot));
    let read = cx.chain.at_head(|parent, inp| -> Result<HeadRead, String> {
        let state_err = |e: ExecError| format!("the head's state: {e}");
        let rules = inp.sched.rules_at(next).ok_or("no rule set at the next slot")?;
        let fee_rules = fee_rules_of(rules).ok_or("the rule set has no fee rules")?;
        let base_fees = chain_exec::fees::base_fees_of(parent.state, &fee_rules).map_err(state_err)?;
        let txs = fee_rules.txs_base_fees(&base_fees).map_err(|_| "the rule set has no TXS base fees")?;
        let (lists, cur) = (Committed::new(parent.state, inp.rosters), &rules.currency_asset);
        let s = sender_at(parent.state, &lists, own, public, day, t_ms, cur).map_err(state_err)??;
        let facts = facts_of(parent.state, c, &s, next, txs, cur).map_err(state_err)?;
        Ok(HeadRead { s, facts, rules: rules.clone(), base_fees, head_ms })
    });
    read.map_err(|e| format!("the engine: {e}"))?
}

/// The next slot, the one the pool checks a transaction at: fork choice's
/// slot `now`, but after the head's slot `head`; and its cycle day, the
/// senderDay of a list built now, none past 32 bits.
fn next_slot_of(clock: &impl SlotClock, now: u64, head: u64) -> (u64, Option<u32>) {
    let next = now.max(head.saturating_add(1));
    (next, u32::try_from(clock.slot_start(next) / DAY_MS).ok())
}

/// The first slot of cycle day `d`: the first whose start is at or after
/// `d` x DAY_MS.
fn day_first_slot(clock: &impl SlotClock, d: u64) -> u64 {
    let t = d.saturating_mul(DAY_MS);
    let s = clock.slot_at(t);
    if clock.slot_start(s) < t {
        s.saturating_add(1)
    } else {
        s
    }
}

/// A version's window, `(notBefore, expiresAt)`, built now for roster day
/// `day` and a body that counts through slot `last_slot`. expiresAt is the
/// least of the start of the slot after the body's last, the start of day
/// `day + 1`'s first slot, and notBefore plus `most`, the rule set's
/// maxValidityMs: a copy lands in no slot after the body's last, where it
/// counts for nothing, nor after the day its senderDay names. notBefore is
/// chain-api's default for that end at the node's time `now_ms` and the
/// head's slot start `head_ms`, but no earlier than day `day`'s first slot.
fn window_of(clock: &impl SlotClock, day: u32, last_slot: u64, now_ms: u64, head_ms: u64, most: u64) -> (u64, u64) {
    let day_start = |d: u64| clock.slot_start(day_first_slot(clock, d));
    let end = clock.slot_start(last_slot.saturating_add(1));
    let end = end.min(day_start(u64::from(day).saturating_add(1)));
    let not_before = default_not_before(now_ms, head_ms, end, most, 0).max(day_start(u64::from(day)));
    (not_before, end.min(not_before.saturating_add(most)))
}

/// The index and entry of the key `key_id` in day `day`'s roster `lists`,
/// whose entries ascend by keyId: a binary search, as
/// `RosterLists::find`'s, that keeps the index.
fn roster_index(lists: &dyn RosterLists, day: u32, key_id: &B32) -> Result<Option<(u32, RosterEntry)>, ExecError> {
    let (mut lo, mut hi) = (0u32, lists.len(day)?);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let e = lists.entry(day, mid)?;
        match e.key_id.cmp(key_id) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return Ok(Some((mid, e))),
        }
    }
    Ok(None)
}

/// The identity the roster account `account` signs for, as check 4 reads
/// it at an identity: an address word whose address an AddressBinding
/// binds to an identity other than zero. None for any other account.
fn bound_to(state: &State, account: &B32) -> Result<Option<B32>, ExecError> {
    let Some(address) = word_address(account) else { return Ok(None) };
    let p = chain_exec::bindings::binding_of(state, &address)?.map(|b| b.principal_id);
    Ok(p.filter(|p| *p != ZERO32))
}

/// The session key of the public key `public` at the identity `p`, with
/// its grant, as step 9 takes a list it signs at `t_ms`, and what the
/// grant's FEE budget has left in the currency `cur`, as `installed`
/// reckons it: the key ACTIVE and of key type 2; its grant p's, to the
/// key, live and naming CHAMPION_LIST; and p no champion. `Err` says what
/// fails.
fn key_of(
    state: &State,
    p: &B32,
    public: &[u8; 32],
    t_ms: u64,
    cur: &B32,
) -> Result<Result<(B32, B32, u128), &'static str>, ExecError> {
    if typed::get::<Principal, _>(state, &chain_state::keys::principal(p))?.is_champion() {
        return Ok(Err(NO_SEND_CHAMPION));
    }
    let key_id = chain_tx::ids::key_id(2, public);
    let sk = typed::get::<SessionKey, _>(state, &chain_state::keys::session_key(p, &key_id))?;
    if sk.key_type != 2 || sk.public_key != public.as_slice() || sk.status != SessionKey::ACTIVE {
        return Ok(Err(NO_SEND_KEY));
    }
    let g = typed::get::<Capability, _>(state, &chain_state::keys::capability(&sk.grant_id))?;
    if g.grantee_kind != GRANTEE_KEY || g.grantee != key_id || g.grantor != *p || !g.live_at(t_ms) {
        return Ok(Err(NO_SEND_GRANT));
    }
    if !g.ops.contains(&code::CHAMPION_LIST) {
        return Ok(Err(NO_SEND_OP));
    }
    let in_currency = chain_exec::fees::fee_budget_left(state, &sk.grant_id, cur)?;
    let cycles = g.budgets.iter().filter(|b| b.kind == budget::FEE_CYCLE);
    let fee_left = cycles.map(|b| b.limit.saturating_sub(b.spent)).fold(in_currency, u128::min);
    Ok(Ok((key_id, sk.grant_id, fee_left)))
}

/// The sender of the node's lists on roster day `day` at `t_ms`: of the
/// node's validator keys `own`, ascending, the first whose entry that day
/// is active with an account bound to an identity p ([`bound_to`]), and
/// p's session key of the public key `public` sends ([`key_of`]). `Err`
/// says why none does: the last reason a key gave.
fn sender_at(
    state: &State,
    lists: &dyn RosterLists,
    own: &[B32],
    public: &[u8; 32],
    day: u32,
    t_ms: u64,
    cur: &B32,
) -> Result<Result<Sender, &'static str>, ExecError> {
    let mut why = NO_SEND_ENTRY;
    for own_key in own {
        let Some((index, e)) = roster_index(lists, day, own_key)? else { continue };
        let Some(p) = bound_to(state, &e.account)?.filter(|_| e.active) else { continue };
        match key_of(state, &p, public, t_ms, cur)? {
            Ok((key_id, grant, fee_left)) => return Ok(Ok(Sender { p, key_id, grant, day, index, fee_left })),
            Err(w) => why = w,
        }
    }
    Ok(Err(why))
}

/// The head's [`Facts`] of `s`'s lists of the champion `c` in `state`, for
/// the next slot `next` at its TXS base fees `base_fees`, in the currency
/// `cur`; the landed lists are left for the caller.
fn facts_of(
    state: &State,
    c: &B32,
    s: &Sender,
    next: u64,
    base_fees: (u128, u128),
    cur: &B32,
) -> Result<Facts, ExecError> {
    let last = typed::get::<ChampionListLast, _>(state, &chain_state::keys::champion_list_last(c))?;
    let held = Some((last.window, last.day, last.sent.as_slice()));
    Ok(Facts {
        next_slot: next,
        day: s.day,
        base_fees,
        policy: chain_exec::tx::policy_read_bytes(state, &s.p)?.is_some(),
        balance: chain_exec::money::balance(state, HolderKind::Principal, &s.p, cur)?,
        fee_left: s.fee_left,
        window_held: list_sent(held, list_window(next), s.day, s.index),
        landed: Vec::new(),
        next_nonce: chain_exec::nonce::expected(state, &s.p, &s.key_id, 0)?,
    })
}

/// The CHAMPION_LIST `op` as `s`'s session key sends it under rule version
/// `version`, on nonce lane 0 and `nonce`, at the figures `fees` and in
/// the window `(not_before, expires_at)`, the identity paying with no
/// sponsor; unsigned.
fn list_tx(
    network_id: B32,
    version: u32,
    s: &Sender,
    op: &Op,
    nonce: u64,
    fees: ListFees,
    (not_before, expires_at): (u64, u64),
) -> SignedTx {
    let header = TxHeader {
        rule_version: version,
        principal: s.p,
        key_type: 2,
        key_id: s.key_id,
        auth_ref: s.grant,
        nonce_lane: 0,
        nonce,
        not_before,
        expires_at,
        eth_ref_number: 0,
        eth_ref_hash: ZERO32,
        fee_mode: FEE_MODE_SIGNER,
        sponsor_ref: ZERO32,
        max_fee: fees.max_fee,
        max_work: fees.max_work,
        tip_per_ru: fees.tip_per_ru,
    };
    let (op_type, body) = (code::CHAMPION_LIST, op.to_value());
    SignedTx { network_id, header, op_type, op_version: 1, body, signatures: Vec::new() }
}

/// `tx` with the signature `sign` gives over its txId, as a session key
/// signs (role 0, key type 2, no proof): its txId and its wire form. None
/// where `sign` gives none, or either can't be had.
fn signed_tx(mut tx: SignedTx, sign: impl FnOnce(&B32) -> Option<[u8; 64]>) -> Option<(B32, Vec<u8>)> {
    let tx_id = tx.tx_id().ok()?;
    let sig = sign(&tx_id)?.to_vec();
    tx.signatures = vec![SigEntry { role: ROLE_SIGNER, key_type: 2, sig, proof: Vec::new() }];
    Some((tx_id, tx.encode().ok()?))
}

/// `bytes` into the pool as the node's own transaction; `Err` says why
/// not, by the pool's code.
fn pool_add(cx: &mut Cx<'_, DiskChain>, bytes: Vec<u8>) -> Result<(), String> {
    match cx.add_own(bytes) {
        Some(Ok(_)) => Ok(()),
        Some(Err(r)) => Err(format!("the pool refused it: 0x{:04X}", r.reject.code)),
        None => Err("this node has no pool".into()),
    }
}

/// The lists `s`'s session key sent for its identity, of the pool's own
/// transactions `own`, oldest sent first, as [`Sends::rebuilt`] takes
/// them: each body's listDigest, the nonce, the version, and the next slot
/// of its send time, but no later than `next`, the head's next slot. Any
/// other transaction, and one that doesn't read, is passed over.
fn sent_of(
    own: &[OwnTx],
    s: &Sender,
    network_id: &B32,
    clock: &impl SlotClock,
    next: u64,
) -> Vec<(B32, u64, Version, u64)> {
    let read = |o: &OwnTx| -> Option<(B32, u64, Version, u64)> {
        let tx = SignedTx::decode(&o.bytes).ok()?;
        let h = &tx.header;
        if tx.op_type != code::CHAMPION_LIST || h.principal != s.p || h.key_id != s.key_id {
            return None;
        }
        let Some(Op::ChampionList(list)) = Op::from_value(tx.op_type, &tx.body) else { return None };
        let body = list_body(&tx.body_bytes().ok()?).ok()?;
        let fees = ListFees { max_fee: h.max_fee, max_work: h.max_work, tip_per_ru: h.tip_per_ru };
        let last_slot = clock.slot_at(h.expires_at.saturating_sub(1));
        let version = Version { tx_id: o.tx_id, bytes: o.bytes.clone(), fees, day: list.sender_day, last_slot };
        let at = clock.slot_at(o.sent_ms).saturating_add(1).min(next);
        Some((list_digest(network_id, &body), h.nonce, version, at))
    };
    own.iter().filter_map(read).collect()
}

/// The record reader of the lists the session key `key_id` sent for the
/// identity `p` ([`own_lists`]).
fn own_reader((p, key_id): (B32, B32)) -> Extract {
    Box::new(move |_, _, bytes, results| own_lists(&p, &key_id, bytes, results))
}

/// Of a block's bytes and results, each CHAMPION_LIST whose header names
/// the identity `p` and the key `key_id` and that ran with code 0: its
/// place among the block's TXS items and its body's bytes, as [`Landed`]
/// takes records. Every other transaction is passed over; `Err` says why
/// the block can't be read.
fn own_lists(p: &B32, key_id: &B32, bytes: &[u8], results: &[TxResult]) -> Result<Vec<Captured>, String> {
    let block = chain_block::codec::Block::decode(bytes).map_err(|e| format!("its bytes aren't a block: {e:?}"))?;
    let items = block.body.section(SEC_TXS).map(|s| s.items.as_slice()).unwrap_or_default();
    if items.len() != results.len() {
        return Err(format!("{} transactions and {} results", items.len(), results.len()));
    }
    let mut out = Vec::new();
    for (i, (item, result)) in items.iter().zip(results).enumerate() {
        let tx = SignedTx::decode(item).map_err(|e| format!("transaction {i} doesn't decode: {e}"))?;
        let h = &tx.header;
        if tx.op_type != code::CHAMPION_LIST || h.principal != *p || h.key_id != *key_id || result.code != 0 {
            continue;
        }
        let body = tx.body_bytes().map_err(|e| format!("transaction {i}'s body: {e}"))?;
        let index = u32::try_from(i).map_err(|_| format!("transaction {i} is past u32"))?;
        out.push(Captured { index, body });
    }
    Ok(out)
}

/// The bodies the service lists, by listDigest, each with its last slot,
/// but those with a final record the service hasn't taken (`final_seen`):
/// a tick's landed lists are only the head's blocks above the finalized
/// one, so such a body would go out again before the service could stop
/// it. Once the service took the record, its lists alone decide.
fn to_list(network_id: &B32, lists: &[(ListBody, u64)], final_seen: &BTreeMap<B32, u64>) -> Vec<(B32, u64)> {
    let digests = lists.iter().map(|(body, last)| (list_digest(network_id, body), *last));
    digests.filter(|(d, _)| !final_seen.contains_key(d)).collect()
}

/// Drops from `final_seen` the records of the blocks through `mark`, the
/// last the service took. The service ran the record checks on those, and
/// the lists it handed back with that mark leave out each step a record
/// decided, so a record that counts for nothing stops no send.
fn drop_taken(final_seen: &mut BTreeMap<B32, u64>, mark: Option<(u64, B32)>) {
    if let Some((through, _)) = mark {
        final_seen.retain(|_, slot| *slot > through);
    }
}

/// The service's folder.
struct Files {
    dir: PathBuf,
    store: Arc<ShareStore>,
    champion: B32,
    term: u64,
    /// The created key, for the duty's reading of the chain.
    key: Arc<OnceLock<B32>>,
}

impl Files {
    /// The folder, its parts and the pieces' password, made where missing;
    /// each new folder is synced into its parent (`champion_keys::store::make_dir`).
    fn open(dir: &Path, champion: B32, term: u64) -> Result<Files, String> {
        for d in [dir.to_path_buf(), dir.join("requests"), dir.join("signed"), dir.join("pieces"), dir.join("records")]
        {
            make_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        let file = dir.join("pieces.password");
        let password = match std::fs::read_to_string(&file) {
            Ok(p) => p.trim().to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut b = [0u8; 32];
                OsRng.fill_bytes(&mut b);
                let p = hex(&b);
                std::fs::write(&file, &p).map_err(|e| format!("{}: {e}", file.display()))?;
                p
            }
            Err(e) => return Err(format!("{}: {e}", file.display())),
        };
        let store = Arc::new(ShareStore::new(dir.join("pieces"), password.as_bytes()));
        Ok(Files { dir: dir.to_path_buf(), store, champion, term, key: Arc::default() })
    }

    /// The requests waiting, each renamed so it is taken once. A file that
    /// isn't hex is renamed too, and said.
    fn take_requests(&self) -> Vec<(String, Vec<u8>)> {
        let Ok(list) = std::fs::read_dir(self.dir.join("requests")) else { return Vec::new() };
        let mut paths: Vec<PathBuf> =
            list.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "tx")).collect();
        paths.sort();
        let mut out = Vec::new();
        for p in paths {
            let name = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let read = std::fs::read_to_string(&p);
            if let Err(e) = std::fs::rename(&p, p.with_extension("taken")) {
                tracing::warn!("champion keys: request {name} not taken: {e}");
                continue;
            }
            match read.ok().and_then(|t| unhex(t.trim())) {
                Some(tx) => out.push((name, tx)),
                None => tracing::warn!("champion keys: request {name} isn't hex; left out"),
            }
        }
        out
    }

    fn signed(&self, name: &str, sig: &[u8; 64]) {
        let file = self.dir.join("signed").join(format!("{name}.sig"));
        match std::fs::write(&file, hex(sig)) {
            Ok(()) => tracing::info!("champion keys: request {name} signed: {}", file.display()),
            Err(e) => tracing::warn!("champion keys: {}: {e}", file.display()),
        }
    }

    /// The created key in its file and for the duty, and each own share in
    /// the store.
    fn created(&self, service: &Service) {
        if let Some(k) = service.group_key() {
            // Set once: a service makes one key.
            let _ = self.key.set(k);
            let file = self.dir.join("group-key.txt");
            if let Err(e) = std::fs::write(&file, hex(&k)) {
                tracing::warn!("champion keys: {}: {e}", file.display());
            }
            tracing::info!("champion keys: the group key is {}", hex(&k));
        }
        for share in service.shares() {
            if let Err(e) = self.store.save(&self.champion, self.term, share, &mut OsRng) {
                tracing::warn!("champion keys: seat {}'s piece not saved: {e}", share.seat());
            }
        }
    }

    /// The node's session key, made here the first time, as its keystore
    /// takes a scrypt run: its public key and keyId are logged, and the
    /// public key is written to `session-key.txt` in hex, for the identity
    /// to grant. One that can't be made is said, and no list goes out.
    fn session_key(&self, signer: &KeystoreSigner) {
        let made = match signer.session_key() {
            Some(public) => Ok(public),
            None => signer.make_session_key(),
        };
        let public = match made {
            Ok(public) => public,
            Err(e) => {
                tracing::warn!("champion keys: no session key was made, so no CHAMPION_LIST goes out: {e}");
                return;
            }
        };
        let file = self.dir.join("session-key.txt");
        if let Err(e) = std::fs::write(&file, hex(&public)) {
            tracing::warn!("champion keys: {}: {e}", file.display());
        }
        let key_id = chain_tx::ids::key_id(2, &public);
        tracing::info!("champion keys: the session key is {}, its keyId {}", hex(&public), hex(&key_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_exec::tdh::HeldLists;
    use chain_node::bls::KeysBls;
    use champion_keys::lists::Step;
    use champion_keys::service::Out;

    /// The keys crate's statement is over the digest the service checks.
    #[test]
    fn the_holder_statement_is_over_the_services_record_digest() {
        let (nid, kid, mk, ek) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        assert_eq!(
            keys::digests::champion_holder_digest(&nid, &kid, &mk, &ek),
            champion_keys::service::Record::digest(&nid, &kid, &mk, &ek)
        );
    }

    /// Fixed 30-second slots, 32 to an epoch.
    fn clock_of_32() -> chain_node::sm::forkchoice::FixedClock {
        use chain_node::sm::forkchoice::{FixedClock, Values};
        let values = Values {
            vote_deadline_ms: 17_000,
            proposer_boost_window_bps: 10_000,
            proposer_boost_pct: 40,
            restart_age_bound_ms: None,
            backup_delay_ms: 0,
            block_send_ms: 0,
        };
        FixedClock { genesis_ms: 0, slot_ms: 30_000, slots_per_epoch: 32, values }
    }

    /// The draw of epoch 1 starts its first attempt at the first slot of
    /// epoch 4.
    #[test]
    fn the_first_attempt_starts_three_epochs_after_the_draws() {
        assert_eq!(first_attempt_slot(&clock_of_32(), 1), Ok(128));
        assert_eq!(first_attempt_slot(&clock_of_32(), 0), Ok(96));
    }

    /// An epoch with no third epoch after it starts no attempt, nor does
    /// one whose third epoch's first slot is past u64, where the clock
    /// saturates.
    #[test]
    fn an_epoch_at_u64s_end_starts_no_attempt() {
        let epoch = u64::MAX - 2;
        assert_eq!(first_attempt_slot(&clock_of_32(), epoch), Err(format!("epoch {epoch} has no epoch 3 after it")));
        let past = |third: u64| -> Result<u64, String> { Err(format!("epoch {third}'s first slot is past u64")) };
        assert_eq!(first_attempt_slot(&clock_of_32(), u64::MAX - 3), past(u64::MAX));
        let last = u64::MAX / 32;
        assert_eq!(first_attempt_slot(&clock_of_32(), last - 3), Ok(last * 32));
        assert_eq!(first_attempt_slot(&clock_of_32(), last - 2), past(last + 1));
    }

    /// The node's chain clock at 32 slots an epoch: what follows a step
    /// that ends at any slot of epoch e, its last included, starts at the
    /// first slot of epoch e + 3, so the draw's first attempt starts at
    /// `next(lastSlot(m))`. The chain's time at a slot is its start.
    #[test]
    fn the_chain_clock_starts_what_follows_three_epochs_on() {
        let clock = NodeChainClock(clock_of_32());
        assert_eq!((clock.next(0), clock.next(31), clock.next(32), clock.next(63)), (96, 96, 128, 128));
        for m in [0, 1, 40] {
            let last = clock_of_32().first_slot(m + 1) - 1;
            assert_eq!(Ok(clock.next(last)), first_attempt_slot(&clock_of_32(), m), "epoch {m}");
        }
        assert_eq!((clock.start_ms(0), clock.start_ms(97)), (0, 2_910_000));
    }

    /// Where the third epoch's first slot is past u64 the clock gives
    /// `u64::MAX`, no start, and where a slot's start is, no time.
    #[test]
    fn past_u64_the_chain_clock_gives_no_start_and_no_time() {
        let clock = NodeChainClock(clock_of_32());
        let last = u64::MAX / 32;
        assert_eq!(clock.next((last - 3) * 32), last * 32);
        assert_eq!((clock.next((last - 2) * 32), clock.next(u64::MAX)), (u64::MAX, u64::MAX));
        assert_eq!((clock.start_ms(u64::MAX / 30_000 + 1), clock.start_ms(u64::MAX)), (u64::MAX, u64::MAX));
    }

    /// At one slot an epoch a slot's epoch is the slot itself, so the
    /// clock's own `epoch + 3` passes u64 before any slot does: from slot
    /// u64::MAX - 2 on it gives `u64::MAX`, no start, where a plain sum
    /// would overflow.
    #[test]
    fn at_one_slot_an_epoch_the_chain_clock_gives_no_start_past_u64() {
        let one = chain_node::sm::forkchoice::FixedClock { slots_per_epoch: 1, ..clock_of_32() };
        let clock = NodeChainClock(one);
        assert_eq!((clock.next(u64::MAX - 4), clock.next(u64::MAX - 3)), (u64::MAX - 1, u64::MAX));
        assert_eq!((clock.next(u64::MAX - 2), clock.next(u64::MAX)), (u64::MAX, u64::MAX));
    }

    /// A schedule whose day 1 halves the slot and doubles the slots an
    /// epoch, from slot 4: two 6-hour slots an epoch in epochs 0 and 1,
    /// then four 3-hour slots an epoch from epoch 2. The node's chain clock
    /// counts each epoch by the entry that holds it, and the chain's time
    /// at a slot of day 1 is on its 3-hour slots.
    #[test]
    fn the_chain_clock_counts_each_entrys_slots_an_epoch() {
        use chain_block::testing::{sched, T0};
        use chain_tx::rules::DAY_MS;

        let day_1 = vec![(0x0101, 10_800_000u32.to_be_bytes().to_vec()), (0x0102, 4u16.to_be_bytes().to_vec())];
        let s = sched(vec![chain_tx::schedule::Entry::new(1, day_1, 4, T0 + DAY_MS)]);
        let clock = NodeChainClock(ScheduleClock::new(Arc::new(s)).unwrap());
        assert_eq!((clock.next(0), clock.next(3), clock.next(4), clock.next(8)), (8, 12, 16, 20));
        assert_eq!((clock.start_ms(4), clock.start_ms(5)), (T0 + DAY_MS, T0 + DAY_MS + 10_800_000));
    }

    /// The service the duty starts has the chain's slot schedule and the
    /// node's roster keys before its first step: `set_up` sets both, and the
    /// service takes the chain's CHAMPION_LIST records only with both.
    /// Must-fail: leave the roster keys out of `set_up`, and the service has
    /// none.
    #[test]
    fn the_service_has_the_chain_clock_before_its_first_step() {
        let cfg = Committee {
            champion_id: [0xc1; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 40,
            runner: [0x22; 32],
            ops: vec![34],
            wait_ms: 20_000,
            max_per_hour: 60,
        };
        let round1s = champion_keys::service::Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) };
        let mut service = Service::new(
            cfg,
            vec![[7; 32]],
            champion_keys::msgkey::ServiceKeys::generate(&mut OsRng),
            Box::new(|_, _, _, _| None),
            Box::new(|_, _, _| false),
            Box::new(|_, _| Ok(())),
            round1s,
        )
        .unwrap();
        assert!(!service.has_chain_clock() && !service.has_roster_bls());
        let clock = ScheduleClock::new(Arc::new(chain_block::testing::sched(vec![]))).unwrap();
        let (signer, _, dir) = keystore("set-up", &[1]);
        set_up(&mut service, clock, roster_bls_of(signer));
        assert!(service.has_chain_clock(), "the chain's slot schedule");
        assert!(service.has_roster_bls(), "the node's roster keys");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Finalized checkpoint 2, whose block is at slot 63 in epoch 1, as
    /// slot 64 is empty.
    fn checkpoint_2() -> ChainCheckpoint {
        ChainCheckpoint { epoch: 2, root: [7; 32] }
    }

    /// While the base is the checkpoint's block, the lag counts from the
    /// checkpoint's epoch: from slot 159, in epoch 4, it is 2, where the
    /// epoch of the block's slot would read 3. A block further back, at
    /// slot 20 with all of epoch 1 empty too, still reads 2, not 4. A clock
    /// in an epoch before the checkpoint's reads 0, never an overflow.
    #[test]
    fn the_lag_counts_from_the_checkpoint_while_the_base_is_its_block() {
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 159, checkpoint_2(), (63, [7; 32])), 2);
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 159, checkpoint_2(), (20, [7; 32])), 2);
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 127, checkpoint_2(), (63, [7; 32])), 1);
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 40, checkpoint_2(), (63, [7; 32])), 0);
    }

    /// A base behind the checkpoint, as when the driver holds a finalize
    /// back after a stall, counts from the epoch of its own slot.
    #[test]
    fn a_base_behind_the_checkpoint_counts_from_its_own_epoch() {
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 159, checkpoint_2(), (40, [6; 32])), 3);
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 159, checkpoint_2(), (0, [5; 32])), 4);
    }

    /// A base on another block whose slot is in a later epoch than the
    /// checkpoint's counts from the checkpoint's epoch, the larger lag.
    #[test]
    fn a_base_past_the_checkpoint_counts_from_the_checkpoint() {
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 159, checkpoint_2(), (100, [6; 32])), 2);
    }

    /// At genesis the lag counts from epoch 0: fork choice's finalized
    /// checkpoint is then epoch 0 at the anchor, the base's root. Fork
    /// choice never gives a zero root, as it reads (0, zero) as
    /// (0, anchor); the first three asserts show one would read the same.
    #[test]
    fn at_genesis_the_lag_counts_from_epoch_0() {
        let (zero, anchor) = (ChainCheckpoint { epoch: 0, root: [0; 32] }, ChainCheckpoint { epoch: 0, root: [1; 32] });
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 0, zero, (0, [1; 32])), 0);
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 31, zero, (0, [1; 32])), 0);
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 70, zero, (0, [1; 32])), 2);
        assert_eq!(finalized_lag_epochs(&clock_of_32(), 70, anchor, (0, [1; 32])), 2);
    }

    /// `clock_of_32`, but with no epoch for one slot, as a schedule's clock
    /// gives u64::MAX for a slot it can't read.
    struct Unread(u64);

    impl SlotClock for Unread {
        fn slot_at(&self, t_ms: u64) -> u64 {
            clock_of_32().slot_at(t_ms)
        }

        fn slot_start(&self, slot: u64) -> u64 {
            clock_of_32().slot_start(slot)
        }

        fn epoch(&self, slot: u64) -> u64 {
            if slot == self.0 {
                u64::MAX
            } else {
                clock_of_32().epoch(slot)
            }
        }

        fn first_slot(&self, epoch: u64) -> u64 {
            clock_of_32().first_slot(epoch)
        }

        fn values(&self, slot: u64) -> fc::Values {
            clock_of_32().values(slot)
        }
    }

    /// An epoch the schedule can't read, the clock's or a base's on another
    /// block, refuses with u64::MAX. The checkpoint's own block needs no
    /// read of its slot's epoch.
    #[test]
    fn an_epoch_the_schedule_cant_read_refuses() {
        assert_eq!(finalized_lag_epochs(&Unread(159), 159, checkpoint_2(), (63, [7; 32])), u64::MAX);
        assert_eq!(finalized_lag_epochs(&Unread(40), 159, checkpoint_2(), (40, [6; 32])), u64::MAX);
        assert_eq!(finalized_lag_epochs(&Unread(63), 159, checkpoint_2(), (63, [7; 32])), 2);
    }

    /// The reading counts from fork choice's finalized checkpoint, not its
    /// justified one nor its unrealized finalized one: a store restored
    /// with checkpoint 2 finalized, its block at slot 63 the base, and
    /// epoch 3, on a block at slot 96, justified and unrealized finalized.
    /// From slot 159 the lag is 2; either of the others would read 3.
    #[test]
    fn the_reading_counts_from_fork_choices_finalized_checkpoint() {
        use chain_node::sm::forkchoice::{restore, Disk, NewBlock, Options, Saved};
        let (fin, justified) = (checkpoint_2(), ChainCheckpoint { epoch: 3, root: [8; 32] });
        let now_ms = clock_of_32().slot_start(159);
        let saved = Saved {
            justified,
            finalized: fin,
            unrealized_justified: justified,
            unrealized_finalized: justified,
            time_ms: now_ms,
            marks: None,
        };
        let blocks = vec![
            NewBlock { root: [7; 32], slot: 63, parent: [6; 32], ..NewBlock::default() },
            NewBlock { root: [8; 32], slot: 96, parent: [7; 32], ..NewBlock::default() },
        ];
        let disk = Disk::new(saved, blocks);
        let (store, _) = restore([1; 32], disk, now_ms, None, Options::default(), &clock_of_32()).unwrap();
        assert_eq!((store.finalized(), store.justified(), store.unrealized_finalized()), (fin, justified, justified));
        assert_eq!(finalized_lag_of(&store, &clock_of_32(), 159, (63, [7; 32])), 2);
    }

    fn entry(k: u8, weight: u64, active: bool) -> RosterEntry {
        RosterEntry { key_id: [k; 32], pubkey: [k; 48], account: [k; 32], weight, first: !active, active }
    }

    /// The active entries, in the roster's order; every entry while none
    /// is active.
    #[test]
    fn the_draw_takes_the_active_entries_or_every_one() {
        let (e, active) = draw_entries(&[entry(1, 5, true), entry(2, 7, false), entry(3, 9, true)]);
        assert!(active);
        assert_eq!(e.iter().map(|(s, _)| (s.key_id[0], s.weight)).collect::<Vec<_>>(), [(1, 5), (3, 9)]);
        assert_eq!(e[1].1, [3; 48]);
        let (e, active) = draw_entries(&[entry(1, 5, false), entry(2, 7, false)]);
        assert!(!active);
        assert_eq!(e.len(), 2);
        assert_eq!(draw_entries(&[]).0.len(), 0);
    }

    /// Requests are taken once, a file that isn't hex is left out, and a
    /// signature lands in its file.
    #[test]
    fn requests_are_taken_once_and_signatures_written() {
        let dir = std::env::temp_dir().join(format!("champion-keys-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let f = Files::open(&dir, [7; 32], 1).unwrap();
        let password = std::fs::read_to_string(dir.join("pieces.password")).unwrap();
        assert_eq!(Files::open(&dir, [7; 32], 1).map(|_| ()), Ok(()));
        assert_eq!(std::fs::read_to_string(dir.join("pieces.password")).unwrap(), password, "kept");
        std::fs::write(dir.join("requests").join("a.tx"), "0x0102ff\n").unwrap();
        std::fs::write(dir.join("requests").join("b.tx"), "not hex").unwrap();
        std::fs::write(dir.join("requests").join("c.txt"), "0x01").unwrap();
        assert_eq!(f.take_requests(), [("a".to_string(), vec![1u8, 2, 0xff])]);
        assert!(f.take_requests().is_empty());
        assert!(dir.join("requests").join("a.taken").exists() && dir.join("requests").join("b.taken").exists());
        f.signed("a", &[0xab; 64]);
        assert_eq!(std::fs::read_to_string(dir.join("signed").join("a.sig")).unwrap(), hex(&[0xab; 64]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The committee's key, the champion, the key's grant, a time the grant
    /// is live at, and the chain's currency.
    const K: B32 = [7; 32];
    const C: B32 = [0xc1; 32];
    const GRANT: B32 = [0x6a; 32];
    const T: u64 = 1_000_000;
    const CUR: B32 = [0xcc; 32];

    /// K's session key under the champion, ACTIVE, of key type 2.
    fn session_key() -> SessionKey {
        SessionKey {
            key_type: 2,
            public_key: K.to_vec(),
            grant_id: GRANT,
            status: SessionKey::ACTIVE,
            ..SessionKey::default()
        }
    }

    /// A budget of `kind` in `asset`, with `limit` and `spent`.
    fn budget_in(kind: u8, asset_id: B32, limit: u128, spent: u128) -> chain_exec::typed::GrantBudget {
        chain_exec::typed::GrantBudget { kind, asset_id, limit, spent }
    }

    /// The champion's grant to K, ACTIVE, live from 0 until 2,000,000,
    /// listing PROFILE_REPLACE, with a FEE budget in the currency of 300
    /// left, a FEE_CYCLE budget of 100 left and an ASSET budget, which no
    /// fee draws on.
    fn grant() -> Capability {
        Capability {
            grantor: C,
            grantee_kind: GRANTEE_KEY,
            grantee: chain_tx::ids::key_id(2, &K),
            ops: vec![chain_tx::ops::code::PROFILE_REPLACE],
            budgets: vec![
                budget_in(budget::FEE, CUR, 500, 200),
                budget_in(budget::FEE_CYCLE, CUR, 1_000, 900),
                budget_in(budget::ASSET, [0xa5; 32], 10, 0),
            ],
            not_before: 0,
            expires_at: 2_000_000,
            status: Capability::ACTIVE,
            ..Capability::default()
        }
    }

    /// A state with the session key and the grant, where given.
    fn state(key: Option<SessionKey>, grant: Option<Capability>) -> State {
        let mut s = State::new();
        if let Some(k) = key {
            typed::put(&mut s, &chain_state::keys::session_key(&C, &chain_tx::ids::key_id(2, &K)), &k).unwrap();
        }
        if let Some(g) = grant {
            typed::put(&mut s, &chain_state::keys::capability(&GRANT), &g).unwrap();
        }
        s
    }

    /// K with its grant, as the reading takes it, the champion neither
    /// frozen nor paused.
    fn installed_k() -> ChampionKey {
        installed_as(false, false)
    }

    /// K with its grant, the champion read `frozen` and `paused`.
    fn installed_as(frozen: bool, paused: bool) -> ChampionKey {
        let ops = vec![chain_tx::ops::code::PROFILE_REPLACE];
        ChampionKey::Installed(Installed { key: K, grant_id: GRANT, ops, fee_left: 100, frozen, paused })
    }

    /// K as [`installed`] reads it in `s` at T in the currency, under a
    /// rule set that runs the champions where `champions`, with no TDH
    /// lists: where `s` has no TDH day, none is read and a live score's
    /// cap is 0.
    fn read_in(s: &State, champions: bool) -> Result<ChampionKey, ExecError> {
        read_with(s, &HeldLists::default(), champions)
    }

    /// K as [`read_in`] reads it, with the TDH lists `lists`.
    fn read_with(s: &State, lists: &HeldLists, champions: bool) -> Result<ChampionKey, ExecError> {
        installed(s, lists, &C, &K, T, &CUR, champions)
    }

    /// A session key of the champion with its live grant is installed, with
    /// the grant's operations and what it has left to pay fees with: its
    /// FEE budget's 300 in the currency, but no more than its FEE_CYCLE
    /// budget's 100.
    #[test]
    fn a_session_key_with_its_live_grant_is_installed() {
        assert_eq!(read_in(&state(Some(session_key()), Some(grant())), false).unwrap(), installed_k());
    }

    /// What the grant has left to pay fees with is what the chain would
    /// cover a fee from: its FEE budget in the currency, alone where it has
    /// no FEE_CYCLE budget; 0 where its FEE budget is in another asset, or
    /// where it has none.
    #[test]
    fn the_fee_left_is_the_fee_budget_in_the_currency() {
        let fee_left = |budgets| {
            let g = Capability { budgets, ..grant() };
            read_in(&state(Some(session_key()), Some(g)), false).unwrap().installed().map(|i| i.fee_left)
        };
        assert_eq!(fee_left(vec![budget_in(budget::FEE, CUR, 500, 200)]), Some(300), "FEE alone");
        assert_eq!(fee_left(vec![budget_in(budget::FEE, [0xdd; 32], 500, 200)]), Some(0), "FEE in another asset");
        assert_eq!(fee_left(vec![budget_in(budget::ASSET, CUR, 500, 0)]), Some(0), "no FEE budget");
        assert_eq!(fee_left(Vec::new()), Some(0), "no budget");
    }

    /// A missing record, or one failing any condition, reads NotInstalled:
    /// no session key, key type 1, another public key, a REVOKED key, no
    /// grant, a grant not ACTIVE, one to another kind of grantee or another
    /// key, one by another identity, one not live yet or no longer live, and
    /// one with flags or a scope.
    #[test]
    fn a_missing_or_failing_record_is_not_installed() {
        type Change<R> = (&'static str, fn(&mut R));
        let read = |k, g| read_in(&state(k, g), false).unwrap();
        assert_eq!(read(None, Some(grant())), ChampionKey::NotInstalled, "no session key");
        assert_eq!(read(Some(session_key()), None), ChampionKey::NotInstalled, "no grant");
        let keys: [Change<SessionKey>; 3] = [
            ("key type 1", |k| k.key_type = 1),
            ("another public key", |k| k.public_key = vec![8; 32]),
            ("REVOKED", |k| k.status = SessionKey::REVOKED),
        ];
        for (what, change) in keys {
            let mut k = session_key();
            change(&mut k);
            assert_eq!(read(Some(k), Some(grant())), ChampionKey::NotInstalled, "{what}");
        }
        let grants: [Change<Capability>; 8] = [
            ("REVOKED", |g| g.status = Capability::REVOKED),
            ("grantee kind 2", |g| g.grantee_kind = 2),
            ("another grantee", |g| g.grantee = chain_tx::ids::key_id(2, &[8; 32])),
            ("another grantor", |g| g.grantor = [0xc2; 32]),
            ("not live yet", |g| g.not_before = T + 1),
            ("no longer live", |g| g.expires_at = T),
            ("flags", |g| g.flags = 1),
            ("a scope", |g| g.scopes = vec![chain_tx::ops::Scope { object_kind: 1, object_id: [1; 32] }]),
        ];
        for (what, change) in grants {
            let mut g = grant();
            change(&mut g);
            assert_eq!(read(Some(session_key()), Some(g)), ChampionKey::NotInstalled, "{what}");
        }
    }

    /// C marked a champion, its Principal at schemaVersion 2 with the
    /// champion's flag, beside K's session key and grant, with `rec` as its
    /// Champion record where given.
    fn champion_state(rec: Option<Champion>) -> State {
        let mut s = state(Some(session_key()), Some(grant()));
        let flags = chain_tx::champions::PRINCIPAL_CHAMPION;
        let p = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, flags, ..Principal::default() };
        typed::put(&mut s, &chain_state::keys::principal(&C), &p).unwrap();
        if let Some(rec) = rec {
            typed::put(&mut s, &chain_state::keys::champion(&C), &rec).unwrap();
        }
        s
    }

    /// C's Champion record, neither frozen nor paused.
    fn record() -> Champion {
        Champion { founder: [0xf0; 32], daily_out_cap: 1_000, ..Champion::default() }
    }

    /// What step 9 refuses a transaction of C's with at T
    /// (`chain_exec::champions::check`), with no TDH lists: its code, or
    /// `None` where it lets the transaction through.
    fn step_9(s: &State) -> Option<u16> {
        step_9_with(s, &HeldLists::default())
    }

    /// What [`step_9`] refuses, with the TDH lists `lists`.
    fn step_9_with(s: &State, lists: &HeldLists) -> Option<u16> {
        let whose = chain_exec::champions::Whose { champion: C, wallet: [0xa1; 20], via_wallet: false };
        match chain_exec::champions::check(s, lists, &whose, T) {
            Ok(_) => None,
            Err(chain_exec::Fail::Rule(r)) => Some(r.code),
            Err(chain_exec::Fail::Stop(e)) => panic!("step 9 stops: {e}"),
        }
    }

    /// Under a rule set that doesn't run the champions, as before one opens
    /// them (P61's rule version 17), the key is read in the rule set's
    /// currency with no champion state, since none is there: a frozen and
    /// paused record is not read. Under one that runs them, it is.
    #[test]
    fn a_rule_set_without_the_champions_reads_no_champion_state() {
        let s = champion_state(Some(Champion { frozen_since_ms: T - 10, paused: 1, ..record() }));
        let read = |champions, cur: &B32| installed(&s, &HeldLists::default(), &C, &K, T, cur, champions);
        assert_eq!(champion_under(Some((false, &CUR)), read), Ok(installed_k()));
        assert_eq!(champion_under(Some((true, &CUR)), read), Ok(installed_as(true, true)));
    }

    /// With no rule version in force at the block, the key is not read.
    #[test]
    fn no_rule_version_in_force_is_not_read() {
        let why = "no rule version is in force there, so this node refuses every request";
        assert_eq!(champion_under(None, |_, _| Ok(installed_k())), Err(why.to_string()));
    }

    /// Under a rule set that runs the champions, a champion frozen by its
    /// record at the block's time reads frozen, which the members' check 2
    /// refuses, and step 9 refuses its transactions: frozen with no
    /// `clearAtMs`, or until a `clearAtMs` after T, but not once
    /// `clearAtMs` is T, its wait passed. A champion's mark with no record
    /// reads frozen, as step 9 refuses it.
    #[test]
    fn a_frozen_champion_reads_frozen() {
        let since = T - 10;
        let cases = [
            ("no clearAtMs", Some(Champion { frozen_since_ms: since, ..record() }), true),
            ("clearAtMs after T", Some(Champion { frozen_since_ms: since, clear_at_ms: T + 1, ..record() }), true),
            ("its wait passed at T", Some(Champion { frozen_since_ms: since, clear_at_ms: T, ..record() }), false),
            ("a mark with no record", None, true),
        ];
        for (what, rec, frozen) in cases {
            let s = champion_state(rec);
            assert_eq!(read_in(&s, true).unwrap(), installed_as(frozen, false), "{what}");
            assert_eq!(step_9(&s), frozen.then_some(chain_tx::codes::CHAMPION_FROZEN), "{what}: step 9");
        }
    }

    /// A paused champion reads paused, not frozen, which the members' check
    /// 2 refuses, and step 9 refuses its transactions. One neither frozen
    /// nor paused reads neither, and step 9 lets its transactions through.
    /// An identity without the champion's mark has no such state, and reads
    /// neither too.
    #[test]
    fn a_paused_champion_reads_paused() {
        let paused = champion_state(Some(Champion { paused: 1, ..record() }));
        assert_eq!(read_in(&paused, true).unwrap(), installed_as(false, true));
        assert_eq!(step_9(&paused), Some(chain_tx::codes::CHAMPION_PAUSED));
        let neither = champion_state(Some(record()));
        assert_eq!(read_in(&neither, true).unwrap(), installed_k());
        assert_eq!(step_9(&neither), None);
        assert_eq!(read_in(&state(Some(session_key()), Some(grant())), true).unwrap(), installed_k(), "no mark");
    }

    /// A champion whose live score, its REP total plus its cap on the
    /// current TDH cycle, is below zero reads frozen before any record says
    /// so, and step 9 refuses its transactions; at zero it doesn't. With no
    /// TDH day applied the cap is 0, so the score is the REP total.
    #[test]
    fn a_negative_live_score_reads_frozen() {
        use chain_exec::ratings::lists::ALL;
        use chain_tx::ops::{MATTER_REP, TARGET_PRINCIPAL};
        let rep = |sum: i128| {
            let mut s = champion_state(Some(record()));
            let k = chain_state::keys::rating_total(TARGET_PRINCIPAL, &C, MATTER_REP, &ALL);
            typed::put(&mut s, &k, &typed::RatingTotal { sum, raters: 1 }).unwrap();
            s
        };
        let below = rep(-1);
        assert_eq!(read_in(&below, true).unwrap(), installed_as(true, false), "REP -1");
        assert_eq!(step_9(&below), Some(chain_tx::codes::CHAMPION_FROZEN));
        let zero = rep(0);
        assert_eq!(read_in(&zero, true).unwrap(), installed_k(), "REP 0");
        assert_eq!(step_9(&zero), None);
    }

    /// C as [`champion_state`] holds it with its record and the REP total
    /// `rep`, and one bound wallet W, a cluster of its own with 5 TDH on
    /// day 3, the TDH cycle Meta names; with that day's lists. Its cap on
    /// the current cycle is 5, so its live score is `rep` plus 5.
    fn tdh_state(rep: i128) -> (State, HeldLists) {
        use chain_exec::ratings::lists::ALL;
        use chain_exec::tdh::{Lists, TdhLeaf};
        use chain_exec::typed::{AddressBinding, BoundAt, Meta, RatingTotal};
        use chain_tx::ops::{MATTER_REP, TARGET_PRINCIPAL};
        const W: [u8; 20] = [0xa1; 20];
        let cid = [0xc9; 32];
        let mut s = champion_state(Some(record()));
        let key = chain_state::keys::principal(&C);
        let p = typed::get::<Principal, _>(&s, &key).unwrap();
        typed::put(&mut s, &key, &Principal { wallets: 1, ..p }).unwrap();
        typed::put(&mut s, &chain_state::keys::bound_at(&C, 0), &BoundAt { address: W }).unwrap();
        let binding = AddressBinding { principal_id: C, via: AddressBinding::ANCHOR, cid, ..Default::default() };
        typed::put(&mut s, &chain_state::keys::address_binding(&W), &binding).unwrap();
        let total = chain_state::keys::rating_total(TARGET_PRINCIPAL, &C, MATTER_REP, &ALL);
        typed::put(&mut s, &total, &RatingTotal { sum: rep, raters: 1 }).unwrap();
        let mut lists = HeldLists::new();
        let leaves = vec![TdhLeaf { wallet: W, cid, identity_tdh: 5, wallet_tdh: 5, wallet_count: 1 }];
        let day = lists.insert_lists(3, Lists { leaves, ..Lists::default() }).unwrap();
        typed::put(&mut s, &chain_state::keys::tdh_day(3), &day.tdh_day()).unwrap();
        typed::put(&mut s, &chain_state::keys::meta(), &Meta { tdh_cycle_current: 3 }).unwrap();
        (s, lists)
    }

    /// A champion's live score is its REP total plus its cap on the current
    /// TDH cycle. With a cap of 5, REP -5 is a score of 0: neither frozen
    /// nor paused, and step 9 lets its transactions through. REP -6 is a
    /// score of -1: frozen, and step 9 refuses them.
    #[test]
    fn a_live_score_counts_the_cap_on_the_current_tdh_cycle() {
        let (s, lists) = tdh_state(-5);
        assert_eq!(read_with(&s, &lists, true).unwrap(), installed_k(), "REP -5");
        assert_eq!(step_9_with(&s, &lists), None, "REP -5: step 9");
        let (s, lists) = tdh_state(-6);
        assert_eq!(read_with(&s, &lists, true).unwrap(), installed_as(true, false), "REP -6");
        assert_eq!(step_9_with(&s, &lists), Some(chain_tx::codes::CHAMPION_FROZEN), "REP -6: step 9");
    }

    /// Under a rule set that runs the champions, a champion's state that
    /// doesn't read refuses every request: C's Principal at schemaVersion 2
    /// with a flag no rule defines, which is malformed; a Champion record
    /// that doesn't decode; and a live score read with no TDH lists for the
    /// current day, as when this node's lists fall behind or drop a day.
    /// Under a rule set that doesn't run them, none of it is read, and the
    /// key reads as before.
    #[test]
    fn a_champion_state_that_doesnt_read_refuses() {
        use chain_state::state::{StateView, StateWrite};
        let mut principal = champion_state(Some(record()));
        let key = chain_state::keys::principal(&C);
        let mut v = StateView::get(&principal, &key).unwrap().unwrap();
        // The value's last byte is `flags`: 0x80 sets a bit no rule defines.
        *v.last_mut().unwrap() = 0x80;
        StateWrite::set(&mut principal, &key, v).unwrap();
        assert!(typed::get::<Principal, _>(&principal, &key).is_err(), "malformed");
        let mut champion = champion_state(Some(record()));
        let key = chain_state::keys::champion(&C);
        let mut v = StateView::get(&champion, &key).unwrap().unwrap();
        // The record's value, one byte short.
        v.pop();
        StateWrite::set(&mut champion, &key, v).unwrap();
        assert!(typed::get::<Champion, _>(&champion, &key).is_err(), "doesn't decode");
        let (no_lists, _) = tdh_state(-5);
        let none = HeldLists::default();
        let cases = [
            ("a malformed Principal", &principal),
            ("a Champion record that doesn't decode", &champion),
            ("no TDH lists for the current day", &no_lists),
        ];
        for (what, s) in cases {
            let read = |champions, cur: &B32| installed(s, &none, &C, &K, T, cur, champions);
            let e = champion_under(Some((true, &CUR)), read).expect_err(what);
            assert!(e.starts_with("its state: ") && e.ends_with(", so this node refuses every request"), "{what}: {e}");
            assert_eq!(champion_under(Some((false, &CUR)), read), Ok(installed_k()), "{what}");
        }
    }

    /// The gate gives the crate's verdict on the view it reads. A poisoned
    /// lock changes none of them: the gate goes on with the view the lock
    /// holds, with no panic, and says so once.
    #[test]
    fn a_gate_whose_view_lock_is_poisoned_goes_on_with_its_view_and_says_so_once() {
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: [7; 32],
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let genesis = GateView::genesis([1; 32], &cfg);
        let view: SharedView = Arc::new(RwLock::new(Arc::new(genesis.clone())));
        let gate = Gate { view: Arc::clone(&view), said: AtomicBool::new(false) };
        // A round 1 of the genesis committee's seat 0 with an empty body,
        // well formed (151 bytes, the wire's fields in order), and one of
        // the same kind cut short.
        let mut well_formed: Vec<u8> = vec![1]; // kind: Round1
        well_formed.extend_from_slice(&[1u8; 32]); // network_id
        well_formed.extend_from_slice(&[2u8; 32]); // champion_id
        well_formed.extend_from_slice(&1u64.to_be_bytes()); // term
        well_formed.extend_from_slice(&0u32.to_be_bytes()); // attempt
        well_formed.extend_from_slice(&0u16.to_be_bytes()); // seat
        well_formed.extend_from_slice(&0u32.to_be_bytes()); // body length, no body
        well_formed.extend_from_slice(&[0u8; 64]); // signature
        well_formed.extend_from_slice(&0u32.to_be_bytes()); // counter
        assert_eq!(well_formed.len(), 151);
        let messages: [Vec<u8>; 2] = [well_formed, vec![1, 2, 3]];
        let want: Vec<Gossip> = messages
            .iter()
            .map(|m| match champion_keys::gate::check(&genesis, m) {
                Verdict::Accept => Gossip::Accept,
                Verdict::Ignore => Gossip::Ignore,
                Verdict::Reject => Gossip::Reject,
            })
            .collect();
        assert_eq!(want, [Gossip::Accept, Gossip::Reject]);
        let verdicts = |gate: &Gate| messages.iter().map(|m| gate.verdict(m)).collect::<Vec<Gossip>>();
        assert_eq!(verdicts(&gate), want, "read: the crate's check");
        assert!(!gate.said.load(Ordering::Relaxed));
        let poison = Arc::clone(&view);
        let _ = std::thread::spawn(move || {
            let _held = poison.write();
            panic!("the view's lock poisoned on purpose");
        })
        .join();
        assert!(view.is_poisoned());
        for _ in 0..3 {
            assert_eq!(verdicts(&gate), want, "the view the lock holds");
            assert!(gate.said.load(Ordering::Relaxed), "said");
        }
    }

    /// A step whose only news is the last block the service took hands it
    /// back, so the duty's next reading starts after it; one with messages
    /// hands them back, taken out of the step; one with nothing hands back
    /// nothing. Must-fail: hand back only a step with messages, and the
    /// block taken never comes back.
    #[test]
    fn a_step_that_only_took_records_hands_back_its_mark() {
        let mut took = Out { final_lists_to: Some((20, [8; 32])), ..Out::default() };
        let back = back_of(&mut took, &mut false).map(|b| (b.publish, b.final_lists_to, b.lists_to_send.len()));
        assert_eq!(back, Some((Vec::new(), Some((20, [8; 32])), 0)));
        let mut sent = Out { publish: vec![vec![1]], ..Out::default() };
        assert_eq!(back_of(&mut sent, &mut false).map(|b| (b.publish, b.final_lists_to)), Some((vec![vec![1]], None)));
        assert!(sent.publish.is_empty(), "taken out of the step");
        assert!(back_of(&mut Out::default(), &mut false).is_none(), "nothing to hand back");
    }

    /// A back of the message `m` that names the block at `slot` taken.
    fn back_at(m: u8, slot: u64) -> Back {
        Back { publish: vec![vec![m]], final_lists_to: Some((slot, [m; 32])), lists_to_send: Vec::new() }
    }

    /// The duty's mark is the one the newest back since its last pass
    /// names, and every back's messages are published in order; with none
    /// back the mark stays, and a stopped thread is told. Must-fail: take
    /// the first back's mark, and the next reading starts from a block the
    /// service took before.
    #[test]
    fn the_duty_takes_the_newest_mark_the_service_hands_back() {
        let (tx, rx) = mpsc::sync_channel(4);
        tx.send(back_at(1, 10)).unwrap();
        tx.send(back_at(2, 20)).unwrap();
        let got = drain(&rx);
        assert_eq!(got.publish, vec![vec![1], vec![2]]);
        assert_eq!((got.mark, got.lists.map(|l| l.len()), got.stopped), (Some(Some((20, [2; 32]))), Some(0), false));
        let got = drain(&rx);
        assert_eq!((got.publish.len(), got.mark, got.stopped), (0, None, false), "none back, so the mark stays");
        drop(tx);
        assert!(drain(&rx).stopped, "the thread stopped");
    }

    /// The finalized blocks' read is made again only when the finalized
    /// block, the first slot or the mark moves; with all three as before,
    /// the kept read is given again, its reason too, and no read is made.
    /// Must-fail: leave the mark out of the key, and a moved mark gives the
    /// old read.
    #[test]
    fn the_finalized_read_is_made_again_only_when_its_key_moves() {
        let at = |slot: u64| (ListRecords { through: Some((slot, [1; 32])), ..Default::default() }, None::<String>);
        let (base, next, mark, mut memo) = ((30, [3; 32]), (40, [4; 32]), Some((20, [2; 32])), None);
        assert_eq!(read_once(&mut memo, (base, 5, None), || at(10)), at(10));
        assert_eq!(read_once(&mut memo, (base, 5, None), || at(11)), at(10), "the same key: no read");
        assert_eq!(read_once(&mut memo, (base, 5, mark), || at(20)), at(20), "a moved mark");
        assert_eq!(read_once(&mut memo, (next, 5, mark), || at(30)), at(30), "a new finalized block");
        assert_eq!(read_once(&mut memo, (next, 6, mark), || at(31)), at(31), "another first slot");
        let gap = || (ListRecords::default(), Some("a gap".to_string()));
        assert_eq!(read_once(&mut memo, (base, 5, None), gap), gap());
        assert_eq!(read_once(&mut memo, (base, 5, None), || at(12)), gap(), "the reason is kept with the read");
    }

    /// An in-memory keystore of the test keys `from_ikm([i; 32])`, one for
    /// each `i` of `ikms`, its data folder `name` under the temp folder,
    /// made afresh: the keystore, its keys in that order, and the folder.
    fn keystore(name: &str, ikms: &[u8]) -> (Arc<KeystoreSigner>, Vec<keys::bls::SecretKey>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("node-champion-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let network = node_api::NetworkParams::devnet("local").unwrap();
        let sks: Vec<_> = ikms.iter().map(|i| keys::bls::SecretKey::from_ikm(&[*i; 32]).unwrap()).collect();
        let signer = KeystoreSigner::in_memory(&node_api::DataDir::new(dir.clone()), &network, sks.clone()).unwrap();
        (Arc::new(signer), sks, dir)
    }

    /// The roster keys `signer` holds, checked by a BLS checker of the
    /// engine's kind.
    fn roster_bls_of(signer: Arc<KeystoreSigner>) -> NodeRosterBls {
        NodeRosterBls { signer, bls: Arc::new(KeysBls::new()) }
    }

    /// A list of the spec's reference fields (champion 0x11.., term 2,
    /// seat table 0x22.., attempt 1, turn 3, digest 0x33..) at `step`,
    /// marked `mark`, with the bitmaps `seats` and `out`, its endorsers and
    /// signature made of `e`.
    fn a_list(step: Step, mark: u8, seats: &[u8], out: &[u8], e: u8) -> ListBody {
        ListBody {
            champion: [0x11; 32],
            term: 2,
            seat_table: [0x22; 32],
            attempt: 1,
            step,
            turn: 3,
            digest: [0x33; 32],
            mark,
            seats: seats.to_vec(),
            out: out.to_vec(),
            endorsers: vec![e],
            signature: [e; 96],
        }
    }

    /// A list's endorsement by a key the keystore holds verifies, as a
    /// record's partial is checked, under that key over the list's digest
    /// on the network it was made for, the digest a record's check reads;
    /// not under another key, not over another network's digest, not as a
    /// holder record and not as a possession proof. Must-fail: sign for
    /// NETWORK_ID 0 in `sign_list`, and the endorsement doesn't verify over
    /// its own network's digest.
    #[test]
    fn a_list_partial_verifies_under_its_roster_key_only() {
        let (signer, sks, dir) = keystore("partial", &[1, 2]);
        let (bls, nid, b) = (roster_bls_of(signer), [7; 32], a_list(Step::First, 0, &[0xef, 0xf7], &[0, 2], 1));
        let (kid, pk) = (sks[0].public_key().key_id(), sks[0].public_key());
        let sig = bls.sign_list(&kid, &nid, &b).expect("a key the keystore holds");
        let s = keys::bls::Signature::from_bytes(&sig).unwrap();
        let d = keys::digests::champion_list(&nid, &keys_list(&b));
        assert!(pk.verify(&d, &s), "over its own network's digest");
        assert_eq!(d, champion_keys::lists::list_digest(&nid, &b), "the digest a record's check reads");
        assert!(!sks[1].public_key().verify(&d, &s), "under another key");
        assert!(!pk.verify(&keys::digests::champion_list(&[8; 32], &keys_list(&b)), &s), "another network's");
        let holder = keys::digests::champion_holder_digest(&nid, &kid, &[3; 32], &[4; 32]);
        assert!(!pk.verify(&holder, &s), "as a holder record");
        assert!(!pk.verify_pop(&d, &s), "as a possession proof");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `sign_list` signs the list's fields alone, so two lists that differ
    /// only in their endorsers and signature are signed alike; for a key
    /// the keystore doesn't hold it gives none.
    #[test]
    fn sign_list_signs_the_lists_fields_for_a_key_held_only() {
        let (signer, sks, dir) = keystore("fields", &[1]);
        let (bls, kid) = (roster_bls_of(signer), sks[0].public_key().key_id());
        let (one, two) = (a_list(Step::Second, 1, &[0xef], &[], 1), a_list(Step::Second, 1, &[0xef], &[], 2));
        assert!(bls.sign_list(&kid, &[7; 32], &one).is_some(), "a key held");
        assert_eq!(bls.sign_list(&kid, &[7; 32], &one), bls.sign_list(&kid, &[7; 32], &two), "alike");
        assert_eq!(bls.sign_list(&[9; 32], &[7; 32], &one), None, "a key not held");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Three keys' endorsements of one list, summed, pass `verify_counted`
    /// with the three keys, each once, over the list's digest; not with a
    /// key missing, a key added or a key twice, not over another list's
    /// digest, and not with no key. Must-fail: count each key twice, and
    /// the sum fails with its own keys.
    #[test]
    fn an_aggregate_passes_verify_counted_each_key_once() {
        let (signer, sks, dir) = keystore("aggregate", &[1, 2, 3, 4]);
        let (bls, nid, b) = (roster_bls_of(signer), [7; 32], a_list(Step::First, 0, &[0xef, 0xf7], &[0, 2], 0));
        let pks: Vec<[u8; 48]> = sks.iter().map(|k| k.public_key().to_bytes()).collect();
        let sign = |k: &keys::bls::SecretKey| bls.sign_list(&k.public_key().key_id(), &nid, &b).unwrap();
        let partials: Vec<[u8; 96]> = sks[..3].iter().map(sign).collect();
        let sum = bls.aggregate(&partials).expect("three endorsements");
        let d = champion_keys::lists::list_digest(&nid, &b);
        assert!(bls.verify_counted(&d, &pks[..3], &sum), "the three keys, each once");
        assert!(!bls.verify_counted(&d, &pks[..2], &sum), "a key missing");
        assert!(!bls.verify_counted(&d, &pks, &sum), "a key added");
        assert!(!bls.verify_counted(&d, &[pks[0], pks[1], pks[2], pks[2]], &sum), "a key twice");
        let other = champion_keys::lists::list_digest(&nid, &a_list(Step::First, 0, &[0xef, 0xf6], &[0, 2], 0));
        assert!(!bls.verify_counted(&other, &pks[..3], &sum), "another list's digest");
        assert!(!bls.verify_counted(&d, &[], &sum), "no key");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An aggregate of no endorsement, with one that doesn't decode, or of
    /// an endorsement and its negation (its sign bit flipped), whose sum is
    /// at infinity, is none; of one alone, that one.
    #[test]
    fn an_aggregate_of_none_or_with_an_undecodable_signature_is_none() {
        let (signer, sks, dir) = keystore("aggregate-none", &[1]);
        let bls = roster_bls_of(signer);
        let one = bls.sign_list(&sks[0].public_key().key_id(), &[7; 32], &a_list(Step::First, 0, &[1], &[2], 0));
        let one = one.expect("a key held");
        assert_eq!(bls.aggregate(&[]), None, "none");
        assert_eq!(bls.aggregate(&[one, [0; 96]]), None, "one that doesn't decode");
        let mut neg = one;
        neg[0] ^= 0x20;
        assert_eq!(bls.aggregate(&[one, neg]), None, "a sum at infinity");
        assert_eq!(bls.aggregate(&[one]), Some(one), "one alone");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The three `listDigest`s agree: the keys crate's, over `keys_list`'s
    /// fields as `sign_list` signs them; the service's, which a record's
    /// check reads; and the chain's. Each on the spec's two reference
    /// vectors, 16 and 128 seats (a first list), and on a second list
    /// marked short of each size. Must-fail: read the seats from the out
    /// bitmap in `keys_list`, and the keys crate's leaves the others.
    #[test]
    fn the_three_list_digests_agree() {
        let nid = chain_tx::hash::unhex32(&"6529".repeat(16)).unwrap();
        let cases = [
            ("eff7", "0002", "0x730f7146fb8b44b58b87250537f18e9b46cde707c72f445de4cba06892a963b0"),
            (
                "fff9ffe3fffffffffcffffffffffffff",
                "80000000000004000000000000",
                "0x568c401720a314b69107e02064b0d0759bcaa7d53e54f2a2b4ac289bbfefc4c3",
            ),
        ];
        for (seats, out, vector) in cases {
            let (seats, out) = (unhex(seats).unwrap(), unhex(out).unwrap());
            let first = a_list(Step::First, 0, &seats, &out, 0);
            let short = a_list(Step::Second, 1, &seats, &[], 0);
            for b in [&first, &short] {
                let chain = crate::chain_engine::champion_lists::chain_list(b, 0, 0);
                let ours = keys::digests::champion_list(&nid, &keys_list(b));
                assert_eq!(ours, champion_keys::lists::list_digest(&nid, b), "the service's");
                assert_eq!(ours, chain_tx::champion_keys::list_digest(&nid, &chain), "the chain's");
            }
            assert_eq!(hex(&keys::digests::champion_list(&nid, &keys_list(&first))), vector);
        }
    }

    const A: B32 = [0xa1; 32];
    const B: B32 = [0xb2; 32];

    /// The figures of a version tipping `tip`, and its length, 540 bytes.
    fn priced(tip: u128) -> Priced {
        Priced { fees: ListFees { max_fee: 1_000_000, max_work: 1_000, tip_per_ru: tip }, len: 540 }
    }

    /// The stand-in for chain-api's figures: a first version tips 10, and a
    /// new one 10 more than the last.
    fn figures(_: &B32, last: Option<&ListFees>) -> Option<Priced> {
        Some(priced(last.map_or(10, |l| l.tip_per_ru + 10)))
    }

    /// A first version of body `d`'s list on `nonce`.
    fn first(d: B32, nonce: u64) -> ToSend {
        ToSend::First(d, nonce, priced(10))
    }

    /// A version of body `d`'s list on `nonce`, tipping `tip`, of day `day`
    /// and landing through `until`: its txId names the body, the nonce and
    /// the tip.
    fn version(d: B32, nonce: u64, tip: u128, day: u32, until: u64) -> Version {
        let mut tx_id = d;
        tx_id[..8].copy_from_slice(&nonce.to_be_bytes());
        tx_id[8..24].copy_from_slice(&tip.to_be_bytes());
        Version { tx_id, bytes: vec![0x36; 540], fees: priced(tip).fees, day, last_slot: until }
    }

    /// The version a send builds for `t` at day `day`, landing through
    /// `until`, at the figures `t` names.
    fn built(t: &ToSend, day: u32, until: u64) -> Version {
        let (d, nonce) = t.body_and_nonce();
        match t {
            ToSend::Again(_, _, v) => v.clone(),
            ToSend::First(_, _, p) | ToSend::New(_, _, p) => version(d, nonce, p.fees.tip_per_ru, day, until),
        }
    }

    /// [`Sends`] under test: the head's facts, the bodies listed, the txIds
    /// the pool holds, the last slot a version built now lands in, the
    /// reason sends fail with while one is set, the lines said, and the
    /// figures chain-api gives, [`figures`] unless a test sets others.
    struct Run {
        s: Sends,
        f: Facts,
        listed: Vec<(B32, u64)>,
        held: Vec<B32>,
        until: u64,
        fail: Option<String>,
        said: Vec<String>,
        price: fn(&B32, Option<&ListFees>) -> Option<Priced>,
    }

    impl Run {
        /// Nothing sent yet, at day 7, base fees of 1, the next nonce 5, and
        /// a balance and a FEE budget that cover any version.
        fn new(listed: &[(B32, u64)]) -> Run {
            let f = Facts {
                day: 7,
                base_fees: (1, 1),
                balance: u128::MAX,
                fee_left: u128::MAX,
                next_nonce: 5,
                ..Facts::default()
            };
            Run {
                s: Sends::default(),
                f,
                listed: listed.to_vec(),
                held: Vec::new(),
                until: 1_000,
                fail: None,
                said: Vec::new(),
                price: figures,
            }
        }

        /// A tick whose next slot is `next`: what went out, if anything.
        /// From then on the pool holds what went out.
        fn at(&mut self, next: u64) -> Option<ToSend> {
            self.f.next_slot = next;
            let (f, held, until, fail) = (&self.f, &self.held, self.until, self.fail.clone());
            let mut went = None;
            let send = |t: &ToSend| {
                went = Some(t.clone());
                match fail {
                    Some(why) => Err(why),
                    None => Ok(built(t, f.day, until)),
                }
            };
            let said = self.s.tick(&self.listed, |id| held.contains(id), f, self.price, send);
            self.said.extend(said);
            if let (Some(t), None) = (&went, &self.fail) {
                self.held.push(built(t, self.f.day, self.until).tx_id);
            }
            went
        }
    }

    /// Nothing for 4 slots; then the same bytes while the pool holds them,
    /// their maxFee covers and their day is the next slot's; a new version
    /// on the nonce, from the last one's figures, once the pool dropped it
    /// or it stops covering; and the next nonce once the nonce is used.
    #[test]
    fn a_list_goes_out_again_every_4_slots_and_as_a_new_version_when_it_must() {
        let mut r = Run::new(&[(A, 300)]);
        assert_eq!(r.at(100), Some(first(A, 5)));
        for next in 101..104 {
            assert_eq!(r.at(next), None, "{next}");
        }
        assert_eq!(r.at(104), Some(ToSend::Again(A, 5, version(A, 5, 10, 7, 1_000))));
        assert_eq!(r.at(107), None);
        r.held.clear();
        assert_eq!(r.at(108), Some(ToSend::New(A, 5, priced(20))), "dropped");
        r.f.base_fees = (1_000, 1_000);
        assert_eq!(r.at(112), Some(ToSend::New(A, 5, priced(30))), "short");
        r.f.next_nonce = 6;
        assert_eq!(r.at(113), Some(first(A, 6)), "the nonce used, no list of the body landed");
    }

    /// A body that leaves the set goes out no more; listed again while its
    /// version can land, the same bytes go out on its nonce; and nothing
    /// after its last slot.
    #[test]
    fn a_list_stops_when_its_body_leaves_the_set_and_resumes_on_its_nonce() {
        let mut r = Run::new(&[(A, 300)]);
        assert_eq!(r.at(100), Some(first(A, 5)));
        r.listed.clear();
        for next in 104..112 {
            assert_eq!(r.at(next), None, "{next}");
        }
        r.listed = vec![(A, 300)];
        assert_eq!(r.at(112), Some(ToSend::Again(A, 5, version(A, 5, 10, 7, 1_000))));
        r.listed = vec![(A, 115)];
        for next in 116..124 {
            assert_eq!(r.at(next), None, "{next}");
        }
    }

    #[test]
    fn a_send_that_fails_is_tried_again_and_its_reason_said_once() {
        let said = |code: &str| format!("a CHAMPION_LIST not sent: the pool refused it: {code}");
        let mut r = Run::new(&[(A, 300)]);
        for (next, code) in [(100, "0x0382"), (101, "0x0382"), (102, "0x0383"), (103, "0x0382")] {
            r.fail = Some(format!("the pool refused it: {code}"));
            assert_eq!(r.at(next), Some(first(A, 5)), "{next}");
        }
        assert_eq!(r.said, [said("0x0382"), said("0x0383")]);
        r.fail = None;
        assert_eq!(r.at(104), Some(first(A, 5)));
        r.fail = Some("the pool refused it: 0x0382".into());
        assert_eq!(r.at(108), Some(ToSend::Again(A, 5, version(A, 5, 10, 7, 1_000))));
        assert_eq!(r.said.len(), 3, "said again after one went out");
    }

    /// G4: one list at a time under the key. A second body waits while the
    /// first's version can land; the same bytes again are no second list;
    /// and once the first landed, the head holds the window, and the
    /// second goes out at the next window's first slot, on the next nonce.
    #[test]
    fn two_bodies_listed_at_once_go_out_in_different_windows() {
        let mut r = Run::new(&[(A, 300)]);
        assert_eq!(r.at(100), Some(first(A, 5)));
        r.listed = vec![(B, 300), (A, 300)];
        for next in 101..104 {
            assert_eq!(r.at(next), None, "{next}: B waits while A can land");
        }
        assert_eq!(r.at(104), Some(ToSend::Again(A, 5, version(A, 5, 10, 7, 1_000))));
        r.f.next_nonce = 6;
        r.f.landed = vec![(A, 0)];
        r.f.window_held = true;
        for next in 105..120 {
            assert_eq!(r.at(next), None, "{next}: the window is held");
        }
        r.f.window_held = false;
        assert_eq!(r.at(120), Some(first(B, 6)));
    }

    /// F5: a list that landed with code 0 holds its body while its block is
    /// in the head's branch, though the service still lists it; and goes on
    /// on its nonce once the block leaves the branch. One that landed with
    /// 0x3159, a handler's refusal, goes out again on the next nonce.
    #[test]
    fn an_included_list_is_not_sent_again_while_listed() {
        let mut r = Run::new(&[(A, 300)]);
        assert_eq!(r.at(100), Some(first(A, 5)));
        r.f.next_nonce = 6;
        r.f.landed = vec![(A, 0)];
        for next in 101..140 {
            assert_eq!(r.at(next), None, "{next}");
        }
        r.f.next_nonce = 5;
        r.f.landed.clear();
        assert_eq!(r.at(140), Some(ToSend::Again(A, 5, version(A, 5, 10, 7, 1_000))), "the block left");
        let mut r = Run::new(&[(A, 300)]);
        assert_eq!(r.at(100), Some(first(A, 5)));
        r.f.next_nonce = 6;
        r.f.landed = vec![(A, 0x3159)];
        assert_eq!(r.at(101), Some(first(A, 6)));
    }

    /// M3: after a restart Sends holds nothing, and the head says the key's
    /// list landed in the next slot's window: a second body waits for the
    /// next window's first slot.
    #[test]
    fn a_restart_in_the_landing_window_sends_nothing_until_the_next_window() {
        let mut r = Run::new(&[(B, 300)]);
        r.f.next_nonce = 6;
        r.f.landed = vec![(A, 0)];
        r.f.window_held = true;
        for next in 105..120 {
            assert_eq!(r.at(next), None, "{next}");
        }
        r.f.window_held = false;
        assert_eq!(r.at(120), Some(first(B, 6)));
    }

    /// M3: after a restart Sends holds nothing, and the head holds the
    /// key's list of the body, landed with code 0: nothing goes out for it.
    #[test]
    fn a_restart_with_a_landed_own_list_holds_it() {
        let mut r = Run::new(&[(A, 300)]);
        r.f.next_nonce = 6;
        r.f.landed = vec![(A, 0)];
        for next in 130..160 {
            assert_eq!(r.at(next), None, "{next}");
        }
    }

    /// M2: a version of day 7 lands through the day's last slot, 149. At the
    /// tick whose next slot is day 8's first, a version of day 8 goes out at
    /// once on the same nonce, priced from day 7's figures, so it beats it.
    #[test]
    fn the_next_days_version_goes_out_on_the_same_nonce() {
        let mut r = Run::new(&[(A, 300)]);
        r.until = 149;
        assert_eq!(r.at(148), Some(first(A, 5)));
        assert_eq!(r.at(149), None);
        r.f.day = 8;
        r.until = 300;
        assert_eq!(r.at(150), Some(ToSend::New(A, 5, priced(20))));
        assert_eq!(r.at(154), Some(ToSend::Again(A, 5, version(A, 5, 20, 8, 300))));
    }

    /// A version still flying, held and covering, but of a day other than
    /// the next slot's, goes out as a new version on its nonce, not as the
    /// same bytes.
    #[test]
    fn a_held_version_of_another_day_goes_out_as_a_new_one() {
        let mut r = Run::new(&[(A, 300)]);
        assert_eq!(r.at(100), Some(first(A, 5)));
        r.f.day = 8;
        assert_eq!(r.at(104), Some(ToSend::New(A, 5, priced(20))));
    }

    /// Sends rebuilt from the pool's own lists keep the nonce and the bytes
    /// the pool holds: the same bytes go out again on it, not a first
    /// version.
    #[test]
    fn sends_rebuilt_from_own_all_keep_the_held_nonce() {
        let b = version(B, 4, 10, 7, 1_000);
        let a_1 = version(A, 5, 10, 7, 1_000);
        let a_2 = version(A, 5, 20, 7, 1_000);
        let mut r = Run::new(&[(A, 300), (B, 300)]);
        r.s = Sends::rebuilt([(B, 4, b, 90), (A, 5, a_1, 96), (A, 5, a_2.clone(), 100)]);
        r.held = vec![a_2.tx_id];
        assert_eq!(r.at(103), None);
        assert_eq!(r.at(104), Some(ToSend::Again(A, 5, a_2)));
    }

    /// M1: while the identity holds an account policy nothing goes out: not
    /// the same bytes again, a new version or a first one. chain-api gives
    /// no figures under one, and the policy is what's said, once until a
    /// list goes out.
    #[test]
    fn an_account_policy_holds_every_list_the_same_bytes_too() {
        let mut r = Run::new(&[(A, 300)]);
        assert_eq!(r.at(100), Some(first(A, 5)));
        r.price = |_, _| None;
        r.f.policy = true;
        assert_eq!(r.at(104), None, "the same bytes");
        r.held.clear();
        assert_eq!(r.at(108), None, "a new version");
        r.f.next_nonce = 6;
        assert_eq!(r.at(109), None, "a first version");
        assert_eq!(r.said, [format!("a CHAMPION_LIST not sent: {HELD_POLICY}")]);
    }

    /// Q2: a version goes out only while the identity's own balance covers
    /// its reserve, 11,540 for these figures at base fees of 1 (the reserve
    /// test): one short holds a first version and the same bytes again.
    #[test]
    fn the_identitys_own_balance_must_cover_the_reserve() {
        let mut r = Run::new(&[(A, 300)]);
        r.f.balance = 11_539;
        assert_eq!(r.at(100), None, "a first version");
        r.f.balance = 11_540;
        assert_eq!(r.at(101), Some(first(A, 5)));
        r.f.balance = 11_539;
        assert_eq!(r.at(105), None, "the same bytes");
        assert_eq!(r.said, vec![format!("a CHAMPION_LIST not sent: {HELD_BALANCE}"); 2]);
    }

    /// Q2: a version goes out only while the grant's FEE budget left covers
    /// its reserve, 11,540 here: one short holds a first version and the
    /// same bytes again.
    #[test]
    fn the_grants_fee_budget_left_must_cover_the_reserve() {
        let mut r = Run::new(&[(A, 300)]);
        r.f.fee_left = 11_539;
        assert_eq!(r.at(100), None, "a first version");
        r.f.fee_left = 11_540;
        assert_eq!(r.at(101), Some(first(A, 5)));
        r.f.fee_left = 11_539;
        assert_eq!(r.at(105), None, "the same bytes");
        assert_eq!(r.said, vec![format!("a CHAMPION_LIST not sent: {HELD_FEE_BUDGET}"); 2]);
    }

    /// Step 9's reserve, as chain-econ's `FeeRules::fee` reckons it, which
    /// the node's tests can't reach: worst = 540 x b1 + 1,000 x b2, then
    /// the least of maxFee and worst + 1,000 x tipPerRU, and maxFee where
    /// either sum passes u128.
    #[test]
    fn the_reserve_is_step_9s() {
        // 540 x 1 + 1,000 x 1 = 1,540; + 1,000 x 10 = 11,540, under maxFee.
        assert_eq!(priced(10).reserve((1, 1)), 11_540);
        // 540 x 1,000 + 1,000 x 1,000 = 1,540,000; + 10,000 is past maxFee.
        assert_eq!(priced(10).reserve((1_000, 1_000)), 1_000_000);
        // worst past u128.
        assert_eq!(priced(10).reserve((u128::MAX, 1)), 1_000_000);
        // maxWork x tipPerRU past u128.
        let tips_past = Priced { fees: ListFees { max_fee: 7, max_work: 1_000, tip_per_ru: u128::MAX }, len: 540 };
        assert_eq!(tips_past.reserve((1, 1)), 7);
    }

    /// A version chain-api gives no figures goes out in no form, and why is
    /// said once.
    #[test]
    fn a_version_chain_api_gives_no_figures_isnt_sent() {
        let (mut s, mut said) = (Sends::default(), Vec::new());
        let f = Facts { next_slot: 100, balance: u128::MAX, fee_left: u128::MAX, ..Facts::default() };
        for _ in 0..3 {
            said.extend(s.tick(&[(A, 300)], |_| false, &f, |_, _| None, |_| panic!("nothing goes out")));
        }
        assert_eq!(said, [format!("a CHAMPION_LIST not sent: {HELD_UNPRICED}")]);
    }

    /// The sender these tests send as: C, by K's session key under GRANT,
    /// at index 2 of roster day 3, with 100 of the FEE budget left.
    fn sender() -> Sender {
        Sender { p: C, key_id: chain_tx::ids::key_id(2, &K), grant: GRANT, day: 3, index: 2, fee_left: 100 }
    }

    /// GRANT, naming CHAMPION_LIST.
    fn list_grant() -> Capability {
        Capability { ops: vec![code::CHAMPION_LIST], ..grant() }
    }

    /// A list's transaction is C's, under K's session key and its grant,
    /// on lane 0 and the nonce given, C paying with no sponsor, at the
    /// figures and in the window given, under the rule version given; its
    /// body the chain's list of the sender's day and index. Signed, it
    /// reads back with one signature, of role 0 and key type 2 with no
    /// proof, over its txId. It is as long as the probe a send is priced
    /// at: nonce 0, zero figures and window, and a zero signature.
    #[test]
    fn a_list_tx_names_its_sender_nonce_window_and_figures() {
        let op = Op::ChampionList(Box::new(chain_list(&a_list(Step::First, 0, &[0xef], &[], 1), 3, 2)));
        let tx = list_tx([7; 32], 18, &sender(), &op, 9, priced(10).fees, (60_000, 90_000));
        let zero = ListFees { max_fee: 0, max_work: 0, tip_per_ru: 0 };
        let probe = list_tx([7; 32], 18, &sender(), &op, 0, zero, (0, 0));
        let h = tx.header.clone();
        assert_eq!((h.rule_version, h.principal, h.key_type, h.key_id, h.auth_ref), (18, C, 2, sender().key_id, GRANT));
        assert_eq!((h.nonce_lane, h.nonce, h.not_before, h.expires_at), (0, 9, 60_000, 90_000));
        assert_eq!((h.fee_mode, h.sponsor_ref, h.max_fee, h.max_work, h.tip_per_ru), (3, ZERO32, 1_000_000, 1_000, 10));
        assert_eq!((tx.op_type, tx.op_version), (code::CHAMPION_LIST, 1));
        assert_eq!(Op::from_value(tx.op_type, &tx.body), Some(op));
        let (tx_id, bytes) = signed_tx(tx, |id| Some([id[0]; 64])).unwrap();
        assert_eq!(signed_tx(probe, |_| Some([0; 64])).unwrap().1.len(), bytes.len(), "the probe's length");
        let back = SignedTx::decode(&bytes).unwrap();
        assert_eq!((back.tx_id().unwrap(), back.header.clone(), back.signatures.len()), (tx_id, h, 1));
        let sig = &back.signatures[0];
        assert_eq!((sig.role, sig.key_type, &sig.sig[..], sig.proof.len()), (0, 2, &[tx_id[0]; 64][..], 0));
    }

    /// What step 7 says of the window `w` at slot `slot`'s start, 30-second
    /// slots from 0: its code, or none where it passes.
    fn window_at(w: (u64, u64), slot: u64) -> Option<u16> {
        let h = TxHeader { not_before: w.0, expires_at: w.1, ..TxHeader::default() };
        chain_tx::envelope::check_window(&h, clock_of_32().slot_start(slot)).err().map(|r| r.code)
    }

    /// S1: a version built at slot 2,991 of day 1 (slots 2,880 to 5,759)
    /// for a body whose last slot L is 3,000 lands from that slot through
    /// L and not after, and its last slot is L.
    #[test]
    fn a_list_built_for_its_last_slot_passes_the_window_there_and_not_after() {
        let clock = clock_of_32();
        let w = window_of(&clock, 1, 3_000, clock.slot_start(2_991), clock.slot_start(2_990), 3_600_000);
        assert_eq!((window_at(w, 2_991), window_at(w, 3_000)), (None, None), "at the next slot and at L");
        assert_eq!(window_at(w, 3_001), Some(chain_tx::codes::EXPIRED), "after L");
        assert_eq!(clock.slot_at(w.1 - 1), 3_000, "its last slot");
    }

    /// M2: a version built at day 1's last slot, 5,759, for a body that
    /// counts through slot 9,000, names day 1 and can't land after it: it
    /// passes at 5,759 and is EXPIRED at day 2's first slot. One built a
    /// slot later names day 2 and is NOT_YET_VALID at 5,759.
    #[test]
    fn a_list_built_late_in_a_day_cant_land_after_it() {
        use chain_tx::codes::{EXPIRED, NOT_YET_VALID};
        let (clock, most) = (clock_of_32(), 3_600_000);
        let at = |day, next| window_of(&clock, day, 9_000, clock.slot_start(next), clock.slot_start(next - 1), most);
        let late = at(1, 5_759);
        assert_eq!((window_at(late, 5_759), window_at(late, 5_760)), (None, Some(EXPIRED)), "day 1's");
        let next_day = at(2, 5_760);
        assert_eq!((window_at(next_day, 5_759), window_at(next_day, 5_760)), (Some(NOT_YET_VALID), None), "day 2's");
    }

    /// The sender day is the next slot's: at day 1's last slot, 5,759,
    /// with the head a slot behind, it is day 1; with the head at it, the
    /// next slot is day 2's first, and the day is 2.
    #[test]
    fn the_sender_day_is_the_next_slots_across_a_days_last_slot() {
        let clock = clock_of_32();
        assert_eq!(next_slot_of(&clock, 5_759, 5_758), (5_759, Some(1)), "the head a slot behind");
        assert_eq!(next_slot_of(&clock, 5_759, 5_759), (5_760, Some(2)), "the head at the slot");
    }

    /// A day's roster of the entries given, ascending by keyId.
    struct OneDay(Vec<RosterEntry>);

    impl RosterLists for OneDay {
        fn len(&self, _: u32) -> Result<u32, ExecError> {
            Ok(self.0.len() as u32)
        }

        fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
            self.0.get(i as usize).copied().ok_or(ExecError::Invariant("no such entry"))
        }
    }

    /// The bound address: the sender is the lowest of the node's keys whose
    /// entry is active and whose account is an address bound to C, at its
    /// index in the day's roster. An inactive entry, an address bound to
    /// none and an account that is C's own ID are passed over, and an
    /// address bound to another identity sends nothing for C.
    #[test]
    fn the_sender_is_the_lowest_own_key_bound_to_the_identity() {
        let (mine, other, none) = ([0xa1; 20], [0xa2; 20], [0xa3; 20]);
        let mut s = state(Some(session_key()), Some(list_grant()));
        for (address, p) in [(mine, C), (other, [0xd4; 32])] {
            let binding = chain_exec::typed::AddressBinding { principal_id: p, ..Default::default() };
            typed::put(&mut s, &chain_state::keys::address_binding(&address), &binding).unwrap();
        }
        let word = chain_tx::hash::address_word;
        let roster = OneDay(vec![
            RosterEntry { account: word(&mine), ..entry(1, 1, true) },
            RosterEntry { account: word(&mine), ..entry(2, 1, false) },
            RosterEntry { account: word(&other), ..entry(3, 1, true) },
            RosterEntry { account: word(&none), ..entry(4, 1, true) },
            RosterEntry { account: C, ..entry(5, 1, true) },
            RosterEntry { account: word(&mine), ..entry(6, 1, true) },
        ]);
        let at = |own: &[u8]| {
            let own: Vec<B32> = own.iter().map(|&k| [k; 32]).collect();
            sender_at(&s, &roster, &own, &K, 3, T, &CUR).unwrap().map(|x| x.index)
        };
        assert_eq!(at(&[1, 6]), Ok(0), "the lowest that passes");
        assert_eq!(at(&[2, 6]), Ok(5), "an inactive entry passed over");
        assert_eq!(at(&[5]), Err(NO_SEND_ENTRY), "C's own ID");
        assert_eq!(at(&[4]), Err(NO_SEND_ENTRY), "an address bound to none");
        assert_eq!(at(&[3]), Err(NO_SEND_KEY), "an address bound to another identity, with no key of ours");
        assert_eq!(sender_at(&s, &roster, &[[6; 32]], &K, 3, T, &CUR).unwrap(), Ok(Sender { index: 5, ..sender() }));
    }

    /// No send without K's ACTIVE session key at C, a live grant by C to
    /// it that names CHAMPION_LIST, or for C a champion; else the key, its
    /// grant and its FEE left, as `installed` reckons it.
    #[test]
    fn no_key_grant_or_op_or_a_champion_sends_nothing() {
        let key = |s: &State| key_of(s, &C, &K, T, &CUR).unwrap();
        assert_eq!(key(&state(Some(session_key()), Some(list_grant()))), Ok((sender().key_id, GRANT, 100)));
        assert_eq!(key(&state(None, Some(list_grant()))), Err(NO_SEND_KEY), "no key");
        let other = Capability { grantor: [0xd4; 32], ..list_grant() };
        assert_eq!(key(&state(Some(session_key()), Some(other))), Err(NO_SEND_GRANT), "another's grant");
        let ended = Capability { expires_at: T, ..list_grant() };
        assert_eq!(key(&state(Some(session_key()), Some(ended))), Err(NO_SEND_GRANT), "a grant not live");
        assert_eq!(key(&state(Some(session_key()), Some(grant()))), Err(NO_SEND_OP), "no CHAMPION_LIST");
        let mut champion = state(Some(session_key()), Some(list_grant()));
        let flags = chain_tx::champions::PRINCIPAL_CHAMPION;
        let p = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, flags, ..Principal::default() };
        typed::put(&mut champion, &chain_state::keys::principal(&C), &p).unwrap();
        assert_eq!(key(&champion), Err(NO_SEND_CHAMPION), "C a champion");
    }

    /// M3: the window hold is read from the head's state: C's
    /// ChampionListLast, as the handler writes it after the sender's list
    /// in window 3 (slots 90 to 119) of day 3, holds the sender's index
    /// for that window and day, and not for the next window, another day
    /// or another index. The rest of the facts are the state's: no policy,
    /// no balance and the nonce floor, 0.
    #[test]
    fn window_held_is_read_from_the_heads_state() {
        let mut s = State::new();
        let sent = chain_tx::champion_keys::list_sent_after(None, 3, 3, 2, 16).unwrap();
        let last = ChampionListLast { window: 3, day: 3, sent };
        typed::put(&mut s, &chain_state::keys::champion_list_last(&C), &last).unwrap();
        let held = |next: u64, day: u32, index: u32| {
            facts_of(&s, &C, &Sender { day, index, ..sender() }, next, (0, 0), &CUR).unwrap().window_held
        };
        assert_eq!((held(95, 3, 2), held(90, 3, 2), held(119, 3, 2)), (true, true, true), "window 3, day 3, index 2");
        assert_eq!((held(120, 3, 2), held(95, 4, 2), held(95, 3, 3)), (false, false, false));
        let at_95 = Facts { next_slot: 95, day: 3, fee_left: 100, window_held: true, ..Facts::default() };
        assert_eq!(facts_of(&s, &C, &sender(), 95, (0, 0), &CUR).unwrap(), at_95);
    }

    /// A body with a final record the service hasn't taken isn't listed to
    /// send, as a tick's landed lists are only the blocks above the
    /// finalized one; the rest are, each with its last slot. Once the
    /// service's mark reaches the record, its lists alone decide.
    #[test]
    fn a_body_is_held_until_the_service_takes_its_final_record() {
        let nid = [7; 32];
        let (a, b) = (a_list(Step::First, 0, &[0xef], &[], 1), a_list(Step::First, 0, &[0xf7], &[], 1));
        let (da, db) = (list_digest(&nid, &a), list_digest(&nid, &b));
        let listed = [(a, 300), (b, 310)];
        assert_eq!(to_list(&nid, &listed, &BTreeMap::new()), [(da, 300), (db, 310)]);
        let mut seen = BTreeMap::from([(da, 40)]);
        drop_taken(&mut seen, None);
        assert_eq!(to_list(&nid, &listed, &seen), [(db, 310)], "a's record is final, the service took none");
        drop_taken(&mut seen, Some((39, [1; 32])));
        assert_eq!(to_list(&nid, &listed, &seen), [(db, 310)], "the service took through 39");
        drop_taken(&mut seen, Some((40, [2; 32])));
        assert_eq!(to_list(&nid, &listed, &seen), [(da, 300), (db, 310)], "the service took a's record");
    }

    /// A step whose lists went empty hands that back once, though it holds
    /// nothing else, so the duty stops sending them; with none listed, an
    /// empty step hands back nothing.
    #[test]
    fn a_step_whose_lists_went_empty_hands_that_back_once() {
        let (mut listing, body) = (false, a_list(Step::First, 0, &[0xef], &[], 1));
        let mut lists = Out { lists_to_send: vec![(body, 300)], ..Out::default() };
        assert_eq!(back_of(&mut lists, &mut listing).map(|b| b.lists_to_send.len()), Some(1), "listed");
        let gone = back_of(&mut Out::default(), &mut listing).map(|b| b.lists_to_send.len());
        assert_eq!(gone, Some(0), "gone empty");
        assert!(back_of(&mut Out::default(), &mut listing).is_none(), "said once");
    }

    /// F7: the lists read back from the pool's own transactions are the
    /// session key's for the identity, oldest sent first: each body's
    /// listDigest, the nonce, the version as built and the next slot of
    /// its send time, but no later than the head's next. A list of another
    /// key and bytes that don't read are passed over.
    #[test]
    fn the_sent_lists_are_read_back_from_own_all() {
        use chain_node::shell::OwnState;
        let (clock, nid, me) = (clock_of_32(), [7; 32], sender());
        let body = a_list(Step::First, 0, &[0xef], &[], 1);
        let op = Op::ChampionList(Box::new(chain_list(&body, me.day, me.index)));
        let made = |s: &Sender, nonce: u64| {
            let tx = list_tx(nid, 18, s, &op, nonce, priced(10).fees, (0, clock.slot_start(301)));
            signed_tx(tx, |_| Some([1; 64])).unwrap()
        };
        let own = |(tx_id, bytes): (B32, Vec<u8>), slot: u64| OwnTx {
            tx_id,
            bytes,
            sent_ms: clock.slot_start(slot) + 1,
            state: OwnState::Held,
        };
        let (mine, other) = (made(&me, 5), made(&Sender { key_id: [9; 32], ..me }, 5));
        let all = [own(mine.clone(), 100), own(other, 100), own((K, vec![1, 2]), 100), own(mine.clone(), 900)];
        let version = Version { tx_id: mine.0, bytes: mine.1, fees: priced(10).fees, day: 3, last_slot: 300 };
        let digest = list_digest(&nid, &body);
        let want = [(digest, 5, version.clone(), 101), (digest, 5, version, 500)];
        assert_eq!(sent_of(&all, &me, &nid, &clock, 500), want);
    }

    /// Step `step`'s list of turn 1 of `t`'s running attempt, every seat
    /// dealing and no holder out, endorsed by every holder through `bls`,
    /// as the node sends it to land from slot `from`: the version built at
    /// `from` for the last slot the list counts in, C's by K's session key
    /// on day 1 (a stand-in signature), in a block of the test chain after
    /// another champion's list, with a result of code 0, and a new version
    /// after it that the chain refused (LIST_SENT). Its window passes from
    /// `from` through that last slot and is EXPIRED after it. The block's
    /// reader gives the champion's one record back as the body itself, at
    /// its place, and the session key's reader its listDigest alone, the
    /// list the head's facts hold as landed with code 0. Gives the body and
    /// its last slot.
    fn node_list(t: &champion_keys::decide::Timeline, bls: &NodeRosterBls, step: Step, from: u64) -> (ListBody, u64) {
        use champion_keys::lists::{attempt_first_turn, max_turns};
        let (draw, clock, me) = (t.draw(), clock_of_32(), Sender { day: 1, ..sender() });
        let nid = draw.network_id;
        let second = if step == Step::Second { max_turns(16) } else { 0 };
        let unsigned = ListBody {
            champion: draw.champion,
            term: 2,
            seat_table: draw.seat_table,
            attempt: 0,
            step,
            turn: attempt_first_turn(0, 16) + second + 1,
            digest: [0x33; 32],
            mark: 0,
            seats: champion_keys::decide::bits(16, 0..16),
            out: if step == Step::First { t.out_bits() } else { Vec::new() },
            endorsers: Vec::new(),
            signature: [0; 96],
        };
        let sign = |k: &B32| bls.sign_list(k, &nid, &unsigned).map(|p| (*k, p));
        let partials: BTreeMap<B32, [u8; 96]> = t.keys().iter().filter_map(sign).collect();
        let body = t.sign(&unsigned, &partials, bls).expect("every holder's endorsement");
        let last = t.passes_at(&body, from).expect("it counts from its first slot");
        let w = window_of(&clock, 1, last, clock.slot_start(from), clock.slot_start(from - 1), 3_600_000);
        let ends = (window_at(w, from), window_at(w, last), window_at(w, last + 1));
        assert_eq!(ends, (None, None, Some(chain_tx::codes::EXPIRED)), "{step:?}: its window");
        let op = Op::ChampionList(Box::new(chain_list(&body, me.day, me.index)));
        let version = |nonce| signed_tx(list_tx(nid, 18, &me, &op, nonce, priced(10).fees, w), |_| Some([1; 64]));
        let ((tx_id, bytes), (again_id, again)) = (version(0).unwrap(), version(1).unwrap());
        let (mut chain, wallet) = chain_block::testing::Chain::listing(2);
        let other = chain_block::testing::list_tx(&wallet, 2, 4);
        let mut b = chain.build(4, chain_block::testing::Body { txs: vec![other], ..Default::default() });
        let mut results = chain.apply(&b).results.clone();
        let result = |tx_id, code| TxResult { tx_id, code, ..TxResult::default() };
        b.section(SEC_TXS).extend([bytes.clone(), again]);
        results.extend([result(tx_id, 0), result(again_id, chain_tx::codes::LIST_SENT)]);
        let block = b.block.encode();
        let kept = crate::chain_engine::champion_lists::records_of(&draw.champion, &block, &results).unwrap();
        let sent = SignedTx::decode(&bytes).unwrap().body_bytes().unwrap();
        assert_eq!(kept, [Captured { index: 1, body: sent }], "{step:?}: the champion's one record");
        assert_eq!(list_body(&kept[0].body), Ok(body.clone()), "{step:?}: the body itself");
        let own = own_lists(&C, &me.key_id, &block, &results).unwrap();
        let landed: Vec<B32> = own.iter().map(|c| list_digest(&nid, &list_body(&c.body).unwrap())).collect();
        assert_eq!(landed, [list_digest(&nid, &body)], "{step:?}: the session key's landed list");
        (body, last)
    }

    /// G5: a list the node sends lands at the chain's turn and becomes the
    /// record. A draw of 16 seats over 12 roster keys the keystore holds,
    /// threshold 11, runs attempt 0 from A = 2,944, epoch 92's first slot,
    /// in day 1 of the 32-slot clock, where next(X) is the first slot of
    /// the third epoch after X's. Step 1's list of turn 1, as the node
    /// builds and sends it (`node_list`), counts from turn_start(A, 1) =
    /// A + 90 = 3,034 through 3,093, the slot before turn 3's: landed there
    /// it decides step 1, and a slot before or after it counts for nothing
    /// (Turn). Its record at R1 = 3,034 starts round 2 at B = next(R1) =
    /// 3,104, and step 2's list of turn 1 counts from turn_start(B, 1) =
    /// 3,194 through 3,253 alike; its record at R2 = 3,194 decides step 2,
    /// and the results go out from C = next(R2) = 3,264. Must-fail: end a
    /// version's window at its last slot's own start (`window_of`), and
    /// step 1's version is EXPIRED at 3,093.
    #[test]
    fn a_node_sent_list_lands_at_the_chains_turn_and_becomes_the_record() {
        use champion_keys::decide::{Draw, Refused, Timeline};
        use champion_keys::lists::ListRecord;
        let (signer, sks, dir) = keystore("landing", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        let (bls, clock) = (roster_bls_of(signer), NodeChainClock(clock_of_32()));
        let draw = Draw {
            network_id: [7; 32],
            champion: [0x11; 32],
            term: 2,
            seat_table: [0x22; 32],
            holders: (0..16).map(|s| sks[5 * s % 12].public_key().key_id()).collect(),
            bls: sks.iter().map(|k| (k.public_key().key_id(), k.public_key().to_bytes())).collect(),
            threshold: 11,
            began_ms: 0,
        };
        let mut t = Timeline::new(draw, 0, 2_944, BTreeSet::new(), &clock).unwrap();
        let at = |slot: u64, body: &ListBody| ListRecord { slot, index: 1, body: body.clone() };
        let (first, last) = node_list(&t, &bls, Step::First, 3_034);
        assert_eq!(last, 3_093, "step 1's last slot");
        for (slot, read) in [(3_033, Err(Refused::Turn)), (3_093, Ok(Step::First)), (3_094, Err(Refused::Turn))] {
            assert_eq!(t.clone().read(&at(slot, &first), &clock, &bls), read, "step 1 landed at {slot}");
        }
        assert_eq!(t.read(&at(3_034, &first), &clock, &bls), Ok(Step::First), "step 1 landed at 3,034");
        let r1 = t.running().map(|a| (a.first.clone(), a.round2));
        assert_eq!(r1, Some((Some(at(3_034, &first)), Some(3_104))), "the record, and B = next(R1)");
        let (second, last) = node_list(&t, &bls, Step::Second, 3_194);
        assert_eq!(last, 3_253, "step 2's last slot");
        for (slot, read) in [(3_193, Err(Refused::Turn)), (3_253, Ok(Step::Second)), (3_254, Err(Refused::Turn))] {
            assert_eq!(t.clone().read(&at(slot, &second), &clock, &bls), read, "step 2 landed at {slot}");
        }
        assert_eq!(t.read(&at(3_194, &second), &clock, &bls), Ok(Step::Second), "step 2 landed at 3,194");
        let r2 = t.last().map(|a| (a.second.clone(), a.results));
        assert_eq!(r2, Some((Some(at(3_194, &second)), Some(3_264))), "the record, and C = next(R2)");
        let _ = std::fs::remove_dir_all(dir);
    }
}
