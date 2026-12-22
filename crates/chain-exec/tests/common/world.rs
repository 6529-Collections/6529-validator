//! A section 8 world for the spec's outcome vectors: the reference's
//! `vectors_consensus.World` and `Fork` over
//! chain-exec's entry points, in the frame's order (2.8, 5.1).
//!
//! The spec makes many of section 8's vectors by running a chain and
//! giving only what came out: which blocks a fork made, what it
//! justified and finalized, a roster's W, X and F, a fault's records. This
//! module builds the same chains here, from the same inputs:
//! - the test validator keys, `keccak256("P61 test validator key i")` as
//!   `::keys::bls::SecretKey::from_ikm`;
//! - the test wallets, `keccak256("P61 consensus wallet " + label)`;
//! - block roots, the labelled stand-ins `keccak256("P61 consensus block "
//!   + label)`;
//! - honest voters, who vote from the state at their slot for the chain's
//!   head, the epoch's checkpoint and the justified source.
//!
//! A test then compares the outcome with the vector's. Votes and reveals
//! are signed with blst directly, through keys' `test-utils`, as
//! protocol's tests do.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use chain_econ::fees::{FeeResource, FeeRules};
use chain_exec::consensus::faults::Faulted;
use chain_exec::consensus::ffg::Finality;
use chain_exec::consensus::naming::Named;
use chain_exec::consensus::roster::Fixed;
use chain_exec::consensus::slot::{self, Committed, WithFixed};
use chain_exec::consensus::votes::{self, FfgCount, First};
use chain_exec::consensus::{auth, committees, faults, randao, Cx8, Refused, RosterEntry, RosterLists};
use chain_exec::end::{self, EndOfBlock};
use chain_exec::params::{Block, Env, Params};
use chain_exec::settle::{EveryHolder, Names};
use chain_exec::system::{self, SystemRun};
use chain_exec::tdh::{HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{self, BindingScan, Meta, Principal, Roster};
use chain_exec::{fees, ExecError};
use chain_state::{keys, State};
use chain_tx::consensus::{
    validator_key_id, AuthItem, AuthKey, Authorization, ChainCheckpoint, ChainVote, Evidence, EvidenceVote,
    GenesisAccount, RosterFile, VoteItem,
};
use chain_tx::hash::{address_word, keccak256, B32, ZERO32};
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::testing::Wallet;

pub const N0: u32 = 20_769;
pub const DAY: u64 = 86_400_000;
pub const T0: u64 = N0 as u64 * DAY;

fn tagged(tag: &str, label: &str) -> B32 {
    let mut b = tag.as_bytes().to_vec();
    b.extend_from_slice(label.as_bytes());
    keccak256(&b)
}

/// A block's labelled root.
pub fn root(label: &str) -> B32 {
    tagged("P61 consensus block ", label)
}

/// The reference's `_id`.
pub fn id(label: &str) -> B32 {
    tagged("P61 consensus ", label)
}

pub fn wallet_key(label: &str) -> Wallet {
    Wallet::from_seed(format!("P61 consensus wallet {label}").as_bytes())
}

pub fn wallet(label: &str) -> [u8; 20] {
    wallet_key(label).address()
}

/// A wallet's address account.
pub fn account(label: &str) -> B32 {
    address_word(&wallet(label))
}

/// The cluster id the reference's TDH days give a wallet alone.
pub fn cid_of(w: &[u8; 20]) -> B32 {
    let mut c = b"cid".to_vec();
    c.extend_from_slice(w);
    keccak256(&c)
}

/// A test validator key.
pub struct TestKey {
    sk: blst::min_pk::SecretKey,
    pub pubkey: [u8; 48],
    pub key_id: B32,
}

impl TestKey {
    fn new(i: usize) -> TestKey {
        let ikm = keccak256(format!("P61 test validator key {i}").as_bytes());
        let k = ::keys::bls::SecretKey::from_ikm(&ikm).unwrap();
        let pubkey = k.public_key().to_bytes();
        let sk = blst::min_pk::SecretKey::from_bytes(::keys::test_utils::secret_bytes(&k).as_ref()).unwrap();
        TestKey { sk, pubkey, key_id: validator_key_id(&pubkey) }
    }

    pub fn sign(&self, digest: &B32) -> blst::min_pk::Signature {
        self.sk.sign(digest, ::keys::bls::SIG_DST, &[])
    }

    pub fn sign_pop(&self, digest: &B32) -> [u8; 96] {
        self.sk.sign(digest, ::keys::bls::POP_DST, &[]).compress()
    }
}

/// The 24 test keys.
pub fn test_keys() -> Rc<Vec<TestKey>> {
    Rc::new((0..24).map(TestKey::new).collect())
}

/// A block's TXS in the world (`World::try_block_with`): the world, the
/// proposer `(account, keyId)` from the block's one naming, and the day.
pub type Txs<'a> = dyn FnMut(&mut World, (B32, B32), u32) + 'a;

/// The roster lists a world holds beside its state.
#[derive(Clone, Default)]
pub struct Rosters(pub BTreeMap<u32, Vec<RosterEntry>>);

impl RosterLists for Rosters {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        self.0.get(&day).map(|l| l.len() as u32).ok_or(ExecError::Invariant("no list of the day"))
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("no entry"))
    }
}

/// An anchor account: its wallet's label, its test keys `(index, share)`
/// and its weight.
pub type GenesisAt<'a> = (&'a str, Vec<(usize, u16)>, u64);

/// The section's rule sets: the logs' clock (four 6-hour slots a day, two
/// an epoch, committees of 3 up to 4 a slot, 24 roster keys, the fix at
/// 12:00), its 1-hour variant, and the launch clock. Rule set L, at rule
/// version 1, as the reference's `RULES`.
pub fn launch_rules(nid: B32) -> Rules {
    Rules::with_later_ops(nid)
}

pub fn log_rules(nid: B32) -> Rules {
    let mut r = launch_rules(nid);
    r.slot_ms = 21_600_000;
    r.slots_per_epoch = 2;
    r.committee_cap = 3;
    r.max_committees_per_slot = 4;
    r.max_roster_keys = 24;
    r.roster_fix_ms = 43_200_000;
    r
}

pub fn hour_rules(nid: B32) -> Rules {
    let mut r = log_rules(nid);
    r.slot_ms = 3_600_000;
    r.slots_per_epoch = 2;
    r
}

/// The fee rules of a rule set, as chain-exec's fee step reads them.
pub fn fee_rules_of(rules: &Rules) -> FeeRules {
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            let res = FeeResource {
                kind: r.kind,
                section_id: r.section_id,
                target_per_slot: r.target_per_slot,
                max_per_block: r.max_per_block,
                min_base_fee: r.min_base_fee,
                change_denominator: r.change_denominator,
            };
            (*id, res)
        })
        .collect();
    FeeRules::new(resources).unwrap()
}

/// What a block did, as the reference's `World.block` reports it.
#[derive(Clone, Debug)]
pub struct BlockOut {
    pub slot: u64,
    pub label: String,
    pub root: B32,
    /// Its height, and its parent's slot.
    pub height: u64,
    pub parent_slot: u64,
    /// The epochs whose checkpoints slot processing wrote.
    pub checkpoints: Vec<u64>,
    pub epochs: Vec<(u64, Finality)>,
    pub fixes: Vec<Fixed>,
    pub weights: Vec<(u64, u64)>,
    pub whole: Vec<(u64, u64)>,
    /// The draws behind `weights`, and the switch step, as slot
    /// processing gave them (the awards archive's `SlotRan` parts).
    pub draws: Vec<committees::EpochDraw>,
    pub switch: Option<(u64, chain_exec::switch::Switched)>,
    /// Rule version 2's activation, when the block ran it (8.1).
    pub seat_refs: Option<slot::SeatRefs>,
    pub proposer: RosterEntry,
    pub proposer_index: u32,
    pub system: SystemRun,
    pub first: Vec<First>,
    pub ffg: Vec<FfgCount>,
    pub auth: Vec<auth::Applied>,
    /// The records the block's renewals read, VOTES' and AUTH's together
    /// (8.1's renewal rule): block state work.
    pub renewals: chain_exec::consensus::lapse::Renewals,
    pub faults: Vec<Faulted>,
    /// FAULTS' whole section: every item, kinds 3 and 4 too, and the
    /// staged records its expiry walk deleted.
    pub section: chain_exec::consensus::faults::Section,
    pub credits: Vec<(B32, u128)>,
    /// What each award weight earned at the block's end (7.3).
    pub earned: chain_exec::awards::Earned,
    pub finality: Finality,
    /// 7.5's best-effort walk's units in the block (`off_roster::Walk`).
    pub off_roster: Vec<chain_exec::off_roster::OffRan<(chain_exec::settle::Unit, Vec<chain_exec::settle::Credit>)>>,
}

/// The two trees of one chain, its schedule and roster lists, the TDH
/// day's lists and the test keys; `head` is the (slot, root) of the last
/// block. A clone copies its state whole (`State::copy_full`), O(keys):
/// a test's world is small.
pub struct World {
    pub s: State,
    pub nid: B32,
    pub sched: Rc<Schedule>,
    pub rosters: Rosters,
    pub held: HeldLists,
    pub head: (u64, B32),
    pub height: u64,
    pub keys: Rc<Vec<TestKey>>,
    /// A system budget for the next block in place of the rule set's,
    /// with the reference's three steps alone: the settle's chunks, the
    /// class-S raise and the roster scan (vector `sharedBudget`).
    pub budget: Option<u64>,
    /// The next block's slot processing, run ahead on this world's state
    /// from its head alone (`slot::run_with` before the block comes): the
    /// block then starts at its proposer (vector `gapAdvanceIncremental`'s
    /// `fixSlot`).
    pub cached: Option<slot::SlotRan>,
    /// The BLS the blocks check with: the tests' `KeysBls`, or a node's
    /// kept points (`KeptBls`).
    pub bls: Rc<dyn chain_exec::consensus::Bls>,
    /// The registry domain the world's release configures (8.1): the main
    /// family's, unless an anchor in another family's set it. The world's
    /// chain authorizations are signed in it (`auth`).
    pub registry_domain: B32,
    /// The start check's token for it (`auth::verify_genesis_grants`): the
    /// world's AUTH checks 4 and 5 take it.
    pub domain: auth::VerifiedRegistryDomain,
    /// The same start check's genesis seats, which the world's slot
    /// processing takes (rule version 2's activation, 8.1).
    pub seats: auth::GenesisSeats,
}

impl Clone for World {
    fn clone(&self) -> World {
        World {
            s: self.s.copy_full(),
            nid: self.nid,
            sched: self.sched.clone(),
            rosters: self.rosters.clone(),
            held: self.held.clone(),
            head: self.head,
            height: self.height,
            keys: self.keys.clone(),
            budget: self.budget,
            cached: self.cached.clone(),
            bls: self.bls.clone(),
            registry_domain: self.registry_domain,
            domain: self.domain,
            seats: self.seats.clone(),
        }
    }
}

/// A node's start check (`auth::verify_genesis_grants`, the token's
/// maker) on a release whose genesis files are `file` alone, pinned by
/// their own root: the tests' release.
pub fn start_check(
    file: &RosterFile,
    nid: &B32,
    domain: &B32,
) -> Result<auth::VerifiedRegistryDomain, auth::AnchorRefused> {
    start_check_genesis(file, nid, domain).map(|g| g.domain)
}

/// `start_check`'s whole outcome: the token and the genesis seats.
pub fn start_check_genesis(
    file: &RosterFile,
    nid: &B32,
    domain: &B32,
) -> Result<auth::VerifiedGenesis, auth::AnchorRefused> {
    let bytes = file.encode().expect("a roster file of version 1 or 2");
    let files = [("roster", &bytes[..])];
    let root = chain_state::anchor::genesis_files_root(&files).unwrap();
    auth::verify_genesis_grants(&files, nid, domain, auth::GenesisPin::FilesRoot(root))
}

/// The start check on network `nid` of a world before an anchor of its
/// own, in `domain`: its release's genesis roster is one account, wallet
/// "start check"'s chain authorization signed in that domain.
pub fn own_genesis(nid: &B32, domain: &B32) -> auth::VerifiedGenesis {
    let w = wallet_key("start check");
    let mut it = Authorization {
        wallet: w.address(),
        principal: ZERO32,
        auth_version: 1,
        ref_block_number: 0,
        ref_block_hash: ZERO32,
        machine_group: ZERO32,
        keys: vec![],
        limited_key: None,
        wallet_signature: [0; 65],
    };
    it.wallet_signature = w.sign(&it.digest(nid, domain));
    let accounts = vec![GenesisAccount { auth: it, weight: 1 }];
    let file = RosterFile { version: chain_tx::consensus::ROSTER_AUTHORIZATIONS, tdh_day: 0, accounts };
    start_check_genesis(&file, nid, domain).expect("a file signed in the domain")
}

impl World {
    pub fn new(rules: &Rules, keys: Rc<Vec<TestKey>>) -> World {
        World::with_entries(rules, vec![Entry::new(1, rules.params(), 0, T0)], keys)
    }

    /// A world on the schedule of `entries`, entry 0 `rules`' (rule set
    /// L's registered keys), its network `rules`'.
    pub fn with_entries(rules: &Rules, entries: Vec<Entry>, keys: Rc<Vec<TestKey>>) -> World {
        let nid = rules.network_id;
        let sched = Schedule::new_l(entries, nid);
        assert_eq!(sched.check(), Vec::<String>::new());
        let mut s = State::new();
        let fake = chain_tx::ids::asset_fake6529();
        let asset = typed::Asset {
            kind: 1,
            decimals: 18,
            cap: chain_econ::SUPPLY_CAP,
            issued: 0,
            burned: 0,
            controller: ZERO32,
            symbol: "$fake6529".into(),
        };
        typed::put(&mut s, &keys::asset(&fake), &asset).unwrap();
        let mix = randao::anchor_mix(&nid, &keccak256(b"P61 consensus genesis"));
        chain_state::randao::anchor(&mut s, &mix).unwrap();
        let start = own_genesis(&nid, &chain_tx::consensus::registry_domain());
        World {
            s,
            nid,
            sched: Rc::new(sched),
            rosters: Rosters::default(),
            held: HeldLists::new(),
            head: (0, root("anchor")),
            height: 0,
            keys,
            budget: None,
            cached: None,
            bls: Rc::new(crate::common::bls::KeysBls),
            registry_domain: chain_tx::consensus::registry_domain(),
            domain: start.domain,
            seats: start.seats,
        }
    }

    pub fn rules_at(&self, slot: u64) -> Rules {
        self.sched.rules_at(slot).unwrap().clone()
    }

    pub fn day(&self, slot: u64) -> u32 {
        self.sched.cycle_day(slot).unwrap() as u32
    }

    pub fn epoch(&self, slot: u64) -> u64 {
        self.sched.epoch(slot).unwrap()
    }

    pub fn epoch_first_slot(&self, e: u64) -> u64 {
        let mut x = e * u64::from(self.rules_at(0).slots_per_epoch);
        while self.epoch(x) < e {
            x += 1;
        }
        while x > 0 && self.epoch(x - 1) == e {
            x -= 1;
        }
        x
    }

    /// The test key of a keyId.
    pub fn tk(&self, kid: &B32) -> usize {
        self.keys.iter().position(|k| k.key_id == *kid).expect("a test key")
    }

    pub fn params(&self, slot: u64) -> Params {
        Params { activation_day: N0, ..Params::new(self.rules_at(slot)) }
    }

    /// A Cx8 at `slot` after the head, over `lists` and `names`.
    pub fn cx<'a>(&'a self, slot: u64, lists: &'a dyn RosterLists, names: &'a dyn Names) -> Cx8<'a> {
        Cx8 {
            slot,
            parent_slot: self.head.0,
            parent_root: self.head.1,
            sched: &self.sched,
            names,
            bls: &*self.bls,
            rosters: lists,
        }
    }

    // ------------------------------------------------------------- TDH

    /// TDH day `day` applied and its binding pass done: each wallet a
    /// cluster of its own with its TDH.
    pub fn tdh_day(&mut self, day: u32, weights: &[([u8; 20], u64)]) {
        let mut leaves: Vec<TdhLeaf> = weights
            .iter()
            .map(|(w, x)| TdhLeaf { wallet: *w, cid: cid_of(w), identity_tdh: *x, wallet_tdh: *x, wallet_count: 1 })
            .collect();
        leaves.sort_by_key(|l| l.wallet);
        let mut held = HeldLists::new();
        let d = held.insert_lists(day, Lists { leaves, changes: vec![], pairs: vec![], actors: vec![] }).unwrap();
        self.held = held;
        typed::put(&mut self.s, &keys::tdh_day(day), &d.tdh_day()).unwrap();
        typed::put(&mut self.s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
        let bs = typed::get::<BindingScan, _>(&self.s, &keys::binding_scan()).unwrap();
        typed::put(&mut self.s, &keys::binding_scan(), &BindingScan { finished_day: day, ..bs }).unwrap();
    }

    /// TDH day `day` applied from its leaves, ascending by wallet, and
    /// its binding pass done.
    pub fn tdh_leaves(&mut self, day: u32, leaves: Vec<TdhLeaf>) {
        let mut held = HeldLists::new();
        let d = held.insert_lists(day, Lists { leaves, changes: vec![], pairs: vec![], actors: vec![] }).unwrap();
        self.held = held;
        typed::put(&mut self.s, &keys::tdh_day(day), &d.tdh_day()).unwrap();
        typed::put(&mut self.s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
        let bs = typed::get::<BindingScan, _>(&self.s, &keys::binding_scan()).unwrap();
        typed::put(&mut self.s, &keys::binding_scan(), &BindingScan { finished_day: day, ..bs }).unwrap();
    }

    /// An identity bound to `wallets`, ACTIVE unless `status` says.
    pub fn principal(&mut self, label: &str, wallets: &[[u8; 20]], status: u8, merged_into: B32) -> B32 {
        let pid = id(&format!("principal {label}"));
        let pr = Principal { kind: 1, status: 1, created_height: 1, anchor: wallets[0], ..Principal::default() };
        typed::put(&mut self.s, &keys::principal(&pid), &pr).unwrap();
        for w in wallets {
            chain_exec::bindings::bind(
                &mut self.s,
                &pid,
                w,
                1,
                cid_of(&wallets[0]),
                N0,
                1,
                &chain_tx::ids::asset_fake6529(),
            )
            .unwrap();
        }
        let pr = typed::get::<Principal, _>(&self.s, &keys::principal(&pid)).unwrap();
        typed::put(&mut self.s, &keys::principal(&pid), &Principal { status, merged_into, ..pr }).unwrap();
        pid
    }

    // -------------------------------------------------- authorizations

    /// An authorization by wallet `label` naming test keys `(i, share)`,
    /// their PoPs and the wallet's signature, in the world's configured
    /// family (`registry_domain`).
    pub fn auth(&self, label: &str, ks: &[(usize, u16)], principal: B32, version: u64) -> Authorization {
        self.auth_in(label, ks, principal, version, &self.registry_domain)
    }

    /// `auth`, its wallet's signature in the family of `domain`: the
    /// "6529 Validator" domain's salt (8.1). Its
    /// proofs bind the NETWORK_ID alone.
    pub fn auth_in(
        &self,
        label: &str,
        ks: &[(usize, u16)],
        principal: B32,
        version: u64,
        domain: &B32,
    ) -> Authorization {
        let w = wallet_key(label);
        let keys = ks
            .iter()
            .map(|&(i, share)| {
                let k = &self.keys[i];
                let d = chain_tx::consensus::pop_digest(&self.nid, &k.key_id, &w.address());
                AuthKey { pubkey: k.pubkey, share, pop: k.sign_pop(&d) }
            })
            .collect();
        let mut it = Authorization {
            wallet: w.address(),
            principal,
            auth_version: version,
            ref_block_number: 24_000_000,
            ref_block_hash: keccak256(b"P61 consensus ref block"),
            machine_group: ZERO32,
            keys,
            limited_key: None,
            wallet_signature: [0; 65],
        };
        it.wallet_signature = w.sign(&it.digest(&self.nid, domain));
        it
    }

    /// `label`'s daily grant (P53 §5.2) as RosterFile v2 seats it (8.1):
    /// of principal zero, its keys `ks` with their daily possession proofs
    /// over P53 §5.1's `popDigest` under the main registryDomain, its
    /// wallet's signature over the ValidatorGrant digest. No NETWORK_ID is
    /// in it.
    pub fn grant(&self, label: &str, ks: &[(usize, u16)], version: u64) -> Authorization {
        self.grant_in(label, ks, version, &chain_tx::consensus::registry_domain())
    }

    /// `grant`, signed and proven in the daily family of `domain`: its
    /// proofs' popDigest and its signature's "6529 Validator" salt.
    /// Its digests are the keys crate's, P53's own (`keys::eip712`'s
    /// ValidatorGrant and `keys::digests`' popDigest), not chain-tx's,
    /// which the anchor checks it by: a domain chain-tx drops or swaps
    /// fails here.
    pub fn grant_in(&self, label: &str, ks: &[(usize, u16)], version: u64, domain: &B32) -> Authorization {
        let w = wallet_key(label);
        let account = ::keys::Address(w.address());
        let keys = ks
            .iter()
            .map(|&(i, share)| {
                let k = &self.keys[i];
                let d = ::keys::digests::pop_digest(domain, &k.key_id, &account);
                AuthKey { pubkey: k.pubkey, share, pop: k.sign_pop(&d) }
            })
            .collect();
        let mut it = Authorization {
            wallet: w.address(),
            principal: ZERO32,
            auth_version: version,
            ref_block_number: 24_000_000,
            ref_block_hash: keccak256(b"P61 consensus ref block"),
            machine_group: ZERO32,
            keys,
            limited_key: None,
            wallet_signature: [0; 65],
        };
        let grant = ::keys::eip712::ValidatorGrant {
            account,
            auth_version: it.auth_version,
            ref_block_number: it.ref_block_number,
            ref_block_hash: it.ref_block_hash,
            keys: it.keys.iter().map(|k| ::keys::eip712::GrantKey { pubkey: k.pubkey, share: k.share }).collect(),
        };
        it.wallet_signature = w.sign(&grant.digest(domain));
        it
    }

    /// The anchor of a genesis roster file as given, at slot 0 (8.1, 4.7),
    /// on the main network: its roster, its lists then held, or the
    /// anchor's refusal.
    pub fn anchor_file(&mut self, file: &RosterFile) -> Result<Fixed, auth::AnchorRefused> {
        self.anchor_file_in(file, &chain_tx::consensus::registry_domain())
    }

    /// `anchor_file` on a network whose release configures
    /// `registry_domain`: every account's signature verified in its
    /// family. Anchored, the world takes that domain, and the start
    /// check's token for it.
    pub fn anchor_file_in(&mut self, file: &RosterFile, registry_domain: &B32) -> Result<Fixed, auth::AnchorRefused> {
        let empty = Rosters::default();
        let (sched, held) = (self.sched.clone(), self.held.clone());
        let bls = self.bls.clone();
        let params = self.params(0);
        let env = Env {
            block: Block { height: 0, time_ms: T0 },
            params: &params,
            tdh: &held,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let cx = Cx8 {
            slot: 0,
            parent_slot: 0,
            parent_root: ZERO32,
            sched: &sched,
            names: &EveryHolder,
            bls: &*bls,
            rosters: &empty,
        };
        let fixed = auth::anchor(&mut self.s, &cx, &env, file, &[], registry_domain).unwrap()?;
        self.rosters.0.insert(fixed.day, fixed.entries.clone());
        // A node's start check, which the anchor runs too: its token and
        // the genesis seats.
        let start = start_check_genesis(file, &self.nid, registry_domain).expect("the anchor's start check");
        (self.domain, self.seats) = (start.domain, start.seats);
        self.registry_domain = *registry_domain;
        Ok(fixed)
    }

    /// The anchor: the genesis roster file of `accounts` (wallet label,
    /// keys, weight), its TDH day N0 - 1, fixed at slot 0 (8.1, 4.7).
    pub fn anchor(&mut self, accounts: &[GenesisAt<'_>]) -> Fixed {
        let mut accts: Vec<GenesisAccount> = accounts
            .iter()
            .map(|(lab, ks, weight)| GenesisAccount { auth: self.auth(lab, ks, ZERO32, 1), weight: *weight })
            .collect();
        accts.sort_by_key(|a| a.auth.wallet);
        let file = RosterFile { version: chain_tx::consensus::ROSTER_AUTHORIZATIONS, tdh_day: N0 - 1, accounts: accts };
        let empty = Rosters::default();
        let (sched, held) = (self.sched.clone(), self.held.clone());
        let bls = self.bls.clone();
        let params = self.params(0);
        let env = Env {
            block: Block { height: 0, time_ms: T0 },
            params: &params,
            tdh: &held,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let cx = Cx8 {
            slot: 0,
            parent_slot: 0,
            parent_root: ZERO32,
            sched: &sched,
            names: &EveryHolder,
            bls: &*bls,
            rosters: &empty,
        };
        let rd = self.registry_domain;
        let fixed = auth::anchor(&mut self.s, &cx, &env, &file, &[], &rd).unwrap().unwrap();
        self.rosters.0.insert(fixed.day, fixed.entries.clone());
        let start = start_check_genesis(&file, &self.nid, &rd).expect("the anchor's start check");
        (self.domain, self.seats) = (start.domain, start.seats);
        fixed
    }

    // ----------------------------------------------------------- votes

    /// A vote for `slot`, its target the epoch of `slot` at `target_root`,
    /// its rosterRoot the Roster record's of the slot's day.
    pub fn vote(&self, slot: u64, head: B32, source: ChainCheckpoint, target_root: B32) -> ChainVote {
        let k = keys::roster(self.day(slot));
        let rr = if chain_state::records::exists(&self.s, &k).unwrap() {
            typed::get::<Roster, _>(&self.s, &k).unwrap().roster_root
        } else {
            ZERO32
        };
        ChainVote {
            slot,
            head,
            source,
            target: ChainCheckpoint { epoch: self.epoch(slot), root: target_root },
            roster_root: rr,
        }
    }

    /// A VOTES item: `vote`, and `signers` {roster index: count} over the
    /// committees it covers, every one holding a signer by default.
    pub fn item(&self, vote: ChainVote, signers: &BTreeMap<u32, u16>, cover: Option<&[u32]>) -> VoteItem {
        let c = {
            let cx = self.cx(vote.slot + 1, &self.rosters, &EveryHolder);
            committees::of_slot(&self.s, &cx, vote.slot).unwrap()
        };
        let roster = &self.rosters.0[&self.day(vote.slot)];
        let cover: Vec<u32> = match cover {
            Some(c) => c.to_vec(),
            None => (0..c.k).filter(|i| c.members[*i as usize].iter().any(|r| signers.contains_key(r))).collect(),
        };
        let (mut bits, mut counts, mut sigs) = (0u16, Vec::new(), Vec::new());
        let d = vote.digest(&self.nid);
        for q in &cover {
            bits |= 1 << q;
            for r in &c.members[*q as usize] {
                let n = signers.get(r).copied().unwrap_or(0);
                counts.push(n);
                if n > 0 {
                    let k = &self.keys[self.tk(&roster[*r as usize].key_id)];
                    let s = k.sign(&d);
                    sigs.extend(std::iter::repeat_n(s, usize::from(n)));
                }
            }
        }
        let refs: Vec<&blst::min_pk::Signature> = sigs.iter().collect();
        let signature = blst::min_pk::AggregateSignature::aggregate(&refs, false).unwrap().to_signature().compress();
        VoteItem { vote, committees: bits, counts, signature }
    }

    // ---------------------------------------------------------- blocks

    /// `try_block`, its block made.
    pub fn block(
        &mut self,
        slot: u64,
        items: &[VoteItem],
        auths: &[Authorization],
        evidence: &[Evidence],
        label: &str,
    ) -> BlockOut {
        self.try_block(slot, items, auths, evidence, label).unwrap_or_else(|r| panic!("{label}: refused {r:?}"))
    }

    /// `block`, with `txs` as its TXS (`try_block_with`).
    pub fn block_with(
        &mut self,
        slot: u64,
        items: &[VoteItem],
        auths: &[Authorization],
        evidence: &[Evidence],
        label: &str,
        txs: &mut Txs<'_>,
    ) -> BlockOut {
        self.try_block_with(slot, items, auths, evidence, label, txs)
            .unwrap_or_else(|r| panic!("{label}: refused {r:?}"))
    }

    /// One block at `slot` in 5.1's order: slot processing; the proposer
    /// and its reveal; system work, its settle units naming through the
    /// state; VOTES, AUTH and FAULTS; the naming once; the block's end.
    /// A section that refuses the block gives its refusal, the world then
    /// part way through the block.
    pub fn try_block(
        &mut self,
        slot: u64,
        items: &[VoteItem],
        auths: &[Authorization],
        evidence: &[Evidence],
        label: &str,
    ) -> Result<BlockOut, Refused> {
        self.try_block_with(slot, items, auths, evidence, label, &mut |_, _, _| {})
    }

    /// `try_block`, with `txs(world, proposer, day)` as the block's TXS,
    /// run after the naming is read and before the block's end (5.1 step
    /// 3). `proposer` is `(account, keyId)`, the account from that one
    /// reading. That reading holds for every tip `txs` pays and for the
    /// end, whatever `txs` writes (vector `tipAtBinding`).
    pub fn try_block_with(
        &mut self,
        slot: u64,
        items: &[VoteItem],
        auths: &[Authorization],
        evidence: &[Evidence],
        label: &str,
        txs: &mut Txs<'_>,
    ) -> Result<BlockOut, Refused> {
        let auths: Vec<AuthItem> = auths.iter().map(|a| AuthItem::Authorization(Box::new(a.clone()))).collect();
        self.try_block_items(slot, items, &auths, evidence, label, txs)
    }

    /// A block of AUTH items of every kind (8.1, `auth::apply_items`):
    /// kind 1, and under the join rules kinds 2 and 3.
    pub fn block_items(&mut self, slot: u64, auths: &[AuthItem], label: &str) -> BlockOut {
        self.try_block_items(slot, &[], auths, &[], label, &mut |_, _, _| {})
            .unwrap_or_else(|r| panic!("{label}: refused {r:?}"))
    }

    /// `try_block_with`, its AUTH items of every kind.
    pub fn try_block_items(
        &mut self,
        slot: u64,
        items: &[VoteItem],
        auths: &[AuthItem],
        evidence: &[Evidence],
        label: &str,
        txs: &mut Txs<'_>,
    ) -> Result<BlockOut, Refused> {
        let (parent_slot, parent_root) = self.head;
        let sched = self.sched.clone();
        let params = self.params(slot);
        let rules = params.rules.clone();
        let time = sched.slot_start_ms(slot).unwrap();
        let day = self.day(slot);
        let env_block = Block { height: self.height + 1, time_ms: time };
        let (base_rosters, parent) = (self.rosters.clone(), self.s.copy_full());
        let bls = self.bls.clone();
        let store = crate::common::OneFork::new(&base_rosters, &parent);
        let committed = Committed::new(&parent, &store);
        let held = self.held.clone();
        let env =
            Env { block: env_block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        // 1. Slot processing, or the one run ahead.
        let sp = if let Some(sp) = self.cached.take() {
            sp
        } else {
            let cx = Cx8 {
                slot,
                parent_slot,
                parent_root,
                sched: &sched,
                names: &EveryHolder,
                bls: &*bls,
                rosters: &committed,
            };
            slot::run_with(
                &mut self.s,
                &cx,
                &committed,
                &self.held,
                &self.seats,
                &[],
                slot::Later::FAST,
                self.height + 1,
            )
            .unwrap()
        };
        let lists = WithFixed::new(&committed, &sp.fixes);
        // 2. The proposer and its reveal.
        let proposer = committees::proposer(
            &self.s,
            &ctx_with(slot, (parent_slot, parent_root), &sched, &lists, &EveryHolder, &*bls),
            slot,
        )
        .unwrap();
        let proposer_index =
            (0..lists.len(day).unwrap()).find(|i| lists.entry(day, *i).unwrap().key_id == proposer.key_id).unwrap();
        let reveal = self.keys[self.tk(&proposer.key_id)].sign(&randao::digest(&self.nid, self.epoch(slot))).compress();
        let mix = randao::check_header(
            &self.s,
            &ctx_with(slot, (parent_slot, parent_root), &sched, &lists, &EveryHolder, &*bls),
            &proposer.key_id,
            &reveal,
        )
        .unwrap()
        .unwrap()
        .mix;
        // 3. System work, the settle's units naming through the state.
        let off_roster;
        let system = {
            let view = self.s.copy_full();
            let named = Named { view: &view, rosters: &lists, day, through_bindings: true };
            let cx = ctx_with(slot, (parent_slot, parent_root), &sched, &lists, &named, &*bls);
            // 5.1's system work in its order, at the rule set's budget or at
            // a test's in its place. The best-effort walk is the world's own,
            // so the block keeps its units.
            //
            // Assumption: chain-exec runs the rating scan whenever the rule
            // set accepts RATING_SET, as the logs' later-ops rules do; the
            // reference's World.block runs every other
            // step but the switch's deletion, which no world here starts, and
            // not the rating scan. With no rating to scan it changes nothing
            // the vectors hold.
            let budget = self.budget.take().unwrap_or(params.system_work_ru());
            let mut walk = chain_exec::off_roster::Walk::new();
            let r = system::run_with(&mut self.s, &env, &cx, budget, &mut walk).unwrap();
            off_roster = walk.units;
            r
        };
        // 4. VOTES, AUTH, FAULTS, the block's renewals read once across
        // VOTES and AUTH (8.1).
        let mut renewals = chain_exec::consensus::lapse::Renewals::for_block(&self.rules_at(slot));
        let domain = self.domain;
        let ran = votes::apply(
            &mut self.s,
            &ctx_with(slot, (parent_slot, parent_root), &sched, &lists, &EveryHolder, &*bls),
            items,
            &mut renewals,
        )
        .unwrap()?;
        let auth = auth::apply_items(
            &mut self.s,
            &ctx_with(slot, (parent_slot, parent_root), &sched, &lists, &EveryHolder, &*bls),
            &env,
            &domain,
            auths,
            &mut renewals,
        )
        .unwrap()?;
        // A proposer's FAULTS, built item by item, are this block's.
        built_as_applied(
            &self.s,
            &ctx_with(slot, (parent_slot, parent_root), &sched, &lists, &EveryHolder, &*bls),
            evidence,
        );
        let section = faults::apply(
            &mut self.s,
            &ctx_with(slot, (parent_slot, parent_root), &sched, &lists, &EveryHolder, &*bls),
            evidence,
        )
        .unwrap()?;
        let faults = section.faults();
        // 5. The naming once, for the block's TXS and its end.
        let view = self.s.copy_full();
        let named = Named { view: &view, rosters: &lists, day, through_bindings: true };
        // 6. TXS, the proposer's account from that reading.
        let account = named.namer(&proposer.key_id).unwrap().unwrap_or(ZERO32);
        txs(self, (account, proposer.key_id), day);
        let fee_rules = fee_rules_of(&rules);
        let base = fees::base_fees_of(&view, &fee_rules).unwrap();
        let used = fee_rules.block_use(&[], 0);
        let parent_resources: Vec<u8> =
            sched.rules_at(parent_slot).unwrap().fee_resources.iter().map(|r| r.0).collect();
        let own = sp.weights.last().filter(|w| w.0 == slot).map_or(0, |w| w.1);
        let end = EndOfBlock {
            proposer_key: proposer.key_id,
            first: &ran.first,
            slot_weight: own,
            fee_rules: &fee_rules,
            parent_resources: &parent_resources,
            base: &base,
            used: &used,
            mix,
        };
        let ended = end::end_of_block(
            &mut self.s,
            &ctx_with(slot, (parent_slot, parent_root), &sched, &lists, &named, &*bls),
            &end,
        )
        .unwrap()
        .unwrap();
        for f in &sp.fixes {
            self.rosters.0.insert(f.day, f.entries.clone());
        }
        // 8.1's invariant after every block, as a node debug-asserts it,
        // and the list-bound check.
        chain_exec::consensus::invariant::check(&self.s).unwrap();
        chain_exec::consensus::invariant::check_list_bound(&self.s, &rules).unwrap();
        let r = root(label);
        self.head = (slot, r);
        self.height += 1;
        let finality = typed::get::<Finality, _>(&self.s, &keys::finality()).unwrap();
        Ok(BlockOut {
            slot,
            label: label.to_string(),
            root: r,
            height: self.height,
            parent_slot,
            checkpoints: sp.checkpoints,
            epochs: sp.epochs,
            fixes: sp.fixes,
            weights: sp.weights,
            whole: sp.whole,
            draws: sp.draws,
            switch: sp.switch,
            seat_refs: sp.seat_refs,
            proposer,
            proposer_index,
            system,
            first: ran.first,
            ffg: ran.ffg,
            auth,
            renewals,
            faults,
            section,
            credits: ended.credits,
            earned: ended.earned,
            finality,
            off_roster,
        })
    }

    /// Slot processing alone to `slot`, as a voter sees the chain when no
    /// block has come since the head: its fixes join the lists.
    pub fn advance(&mut self, slot: u64) {
        let (base, parent) = (self.rosters.clone(), self.s.copy_full());
        let bls = self.bls.clone();
        let sched = self.sched.clone();
        let store = crate::common::OneFork::new(&base, &parent);
        let committed = Committed::new(&parent, &store);
        let cx = Cx8 {
            slot,
            parent_slot: self.head.0,
            parent_root: self.head.1,
            sched: &sched,
            names: &EveryHolder,
            bls: &*bls,
            rosters: &committed,
        };
        let sp = slot::run_with(
            &mut self.s,
            &cx,
            &committed,
            &self.held,
            &self.seats,
            &[],
            slot::Later::FAST,
            self.height + 1,
        )
        .unwrap();
        for f in &sp.fixes {
            self.rosters.0.insert(f.day, f.entries.clone());
        }
    }

    pub fn finality(&self) -> Finality {
        typed::get::<Finality, _>(&self.s, &keys::finality()).unwrap()
    }

    /// The committees of `slot`, drawn as the next block would.
    pub fn committees(&self, slot: u64) -> committees::SlotCommittees {
        let cx = self.cx(slot + 1, &self.rosters, &EveryHolder);
        committees::of_slot(&self.s, &cx, slot).unwrap()
    }

    /// The roster index of test key `key` on `slot`'s day.
    pub fn index_of(&self, slot: u64, key: usize) -> u32 {
        let kid = self.keys[key].key_id;
        self.rosters.0[&self.day(slot)].iter().position(|e| e.key_id == kid).expect("on the roster") as u32
    }

    /// The slot of epoch `e` whose committees hold test key `key`.
    pub fn slot_of(&self, e: u64, key: usize) -> Option<u64> {
        let first = self.epoch_first_slot(e);
        let kid = self.keys[key].key_id;
        (first..first + 2).find(|s| {
            let Some(r) = self.rosters.0[&self.day(*s)].iter().position(|x| x.key_id == kid) else { return false };
            self.committees(*s).members.iter().any(|c| c.contains(&(r as u32)))
        })
    }

    /// An item as an inline EvidenceVote (8.5, the reference's
    /// `evidence_vote`): its members with a positive count, a member's
    /// counts summed, under this chain's committees, described over the
    /// roster list of the vote's day.
    pub fn evidence_vote(&self, item: &VoteItem) -> EvidenceVote {
        let c = self.committees(item.vote.slot);
        let members: Vec<u32> =
            (0..c.k).filter(|q| item.committees >> q & 1 == 1).flat_map(|q| c.members[q as usize].clone()).collect();
        let mut pairs: BTreeMap<u32, u16> = BTreeMap::new();
        for (r, n) in members.into_iter().zip(item.counts.iter().copied()) {
            if n > 0 {
                *pairs.entry(r).or_insert(0) += n;
            }
        }
        let n = self.rosters.0[&self.day(item.vote.slot)].len() as u32;
        let signers: Vec<(u32, u16)> = pairs.into_iter().collect();
        EvidenceVote {
            vote: item.vote,
            signature: item.signature,
            parts: Vec::new(),
            desc: chain_tx::consensus::Description::of(n, &signers, &[]).unwrap(),
        }
    }

    /// Test key `key`'s votes for `slot`, one an entry of `heads`, alone in
    /// its committee, as EvidenceVotes: the reference's `_double_votes`.
    pub fn double_votes(
        &self,
        slot: u64,
        key: usize,
        heads: &[&str],
        source: Option<ChainCheckpoint>,
        target: Option<B32>,
    ) -> Vec<EvidenceVote> {
        let r = self.index_of(slot, key);
        let c = self.committees(slot);
        let q = c.members.iter().position(|m| m.contains(&r)).expect("in a committee") as u32;
        heads
            .iter()
            .map(|h| {
                let v = self.vote(slot, root(h), source.unwrap_or_default(), target.unwrap_or(root("anchor")));
                self.evidence_vote(&self.item(v, &BTreeMap::from([(r, 1)]), Some(&[q])))
            })
            .collect()
    }

    /// One AUTH item at `slot` after the head, outside a block: the
    /// reference's `apply_auth` at `ctx(slot)`.
    pub fn apply_auth(&mut self, slot: u64, it: &Authorization) -> Result<auth::Applied, chain_tx::codes::Reject> {
        self.apply_item(slot, &AuthItem::Authorization(Box::new(it.clone())))
    }

    /// One AUTH item of any kind at `slot` after the head, outside a block
    /// (`auth::apply_items`): the reference's `apply_auth_raw`.
    pub fn apply_item(&mut self, slot: u64, it: &AuthItem) -> Result<auth::Applied, chain_tx::codes::Reject> {
        let (sched, held, lists) = (self.sched.clone(), self.held.clone(), self.rosters.clone());
        let bls = self.bls.clone();
        let params = self.params(slot);
        let env = Env {
            block: Block { height: self.height + 1, time_ms: sched.slot_start_ms(slot).unwrap() },
            params: &params,
            tdh: &held,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let cx = ctx_with(slot, self.head, &sched, &lists, &EveryHolder, &*bls);
        let domain = self.domain;
        auth::apply_items(&mut self.s, &cx, &env, &domain, std::slice::from_ref(it), &mut Default::default())
            .unwrap()
            .map(|mut a| a.remove(0))
            .map_err(|r| r.reject)
    }

    /// A pool's checks 6 to 10 of one AUTH item at `slot` after the head
    /// (`auth::check_account`), and whether the state's roots stayed as
    /// they were.
    pub fn check_account(&self, slot: u64, it: &Authorization) -> (Result<(), chain_tx::codes::Reject>, bool) {
        let params = self.params(slot);
        let env = Env {
            block: Block { height: self.height + 1, time_ms: self.sched.slot_start_ms(slot).unwrap() },
            params: &params,
            tdh: &self.held,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let cx = ctx_with(slot, self.head, &self.sched, &self.rosters, &EveryHolder, &*self.bls);
        let before = self.s.roots();
        let got = auth::check_account(&self.s, &cx, &env, it).unwrap();
        (got, self.s.roots() == before)
    }

    /// Checks 1 to 5 of one AUTH item at `slot` after the head: the block
    /// path's (`auth::check_signatures`) with no memo, else a pool's
    /// through `memo` (`auth::check_signatures_memo`).
    pub fn check_signatures(
        &self,
        slot: u64,
        it: &Authorization,
        memo: Option<&mut dyn auth::SigMemo>,
    ) -> Result<(), chain_tx::codes::Reject> {
        let cx = ctx_with(slot, self.head, &self.sched, &self.rosters, &EveryHolder, &*self.bls);
        match memo {
            None => auth::check_signatures(&self.s, &cx, &self.domain, it),
            Some(m) => auth::check_signatures_memo(&self.s, &cx, &self.domain, it, m),
        }
        .unwrap()
    }

    /// Day `day`'s roster fix at `slot`, outside a block: the reference's
    /// `fix_roster`.
    pub fn fix_roster(&mut self, slot: u64, day: u32) -> Fixed {
        let (sched, lists) = (self.sched.clone(), self.rosters.clone());
        let cx = ctx(slot, self.head, &sched, &lists, &EveryHolder);
        let at = chain_exec::consensus::roster::FixAt::alone(&sched, day, slot).unwrap();
        let f = chain_exec::consensus::roster::fix(&mut self.s, &cx, &self.held, at, &[]).unwrap();
        self.rosters.0.insert(f.day, f.entries.clone());
        f
    }

    /// A fix as `fix_roster` runs it at `at`, by entries or, with
    /// `by_records`, by records, and how many records of family `fam`
    /// (ValidatorAuth 0x0C12, AuthSource 0x0C24) it read, each key once: a
    /// typed read of a present record looks at its key twice
    /// (`typed::get_present`).
    pub fn fix_counting_reads(
        &mut self,
        at: chain_exec::consensus::roster::FixAt,
        by_records: bool,
        fam: u16,
    ) -> (Fixed, u64) {
        use chain_exec::consensus::roster;
        use chain_state::{Entries, StateError, StateView, StateWrite};
        struct Counting<'a> {
            s: &'a mut State,
            fam: u16,
            read: std::cell::RefCell<BTreeSet<Vec<u8>>>,
        }
        impl Counting<'_> {
            fn note(&self, key: &[u8]) {
                if keys::family_of(key) == Some(self.fam) {
                    self.read.borrow_mut().insert(key.to_vec());
                }
            }
        }
        impl StateView for Counting<'_> {
            fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
                self.note(key);
                self.s.get(key)
            }
            fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
                self.note(prefix);
                self.s.range_counted(prefix, count)
            }
        }
        impl StateWrite for Counting<'_> {
            fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
                self.s.set(key, value)
            }
            fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
                self.s.delete(key)
            }
        }
        let (sched, lists) = (self.sched.clone(), self.rosters.clone());
        let cx = ctx(at.slot, self.head, &sched, &lists, &EveryHolder);
        let mut c = Counting { s: &mut self.s, fam, read: Default::default() };
        let f = if by_records {
            roster::fix_by_records(&mut c, &cx, &self.held, at, &[])
        } else {
            roster::fix(&mut c, &cx, &self.held, at, &[])
        }
        .unwrap();
        let reads = c.read.borrow().len() as u64;
        self.rosters.0.insert(f.day, f.entries.clone());
        (f, reads)
    }

    /// `fix_roster`, its leases run against `lease_ms`: the time of the
    /// last block before the fix (8.1 step 1), the reference's
    /// `lease_slot`.
    pub fn fix_roster_leased(&mut self, slot: u64, day: u32, lease_ms: u64) -> Fixed {
        let (sched, lists) = (self.sched.clone(), self.rosters.clone());
        let cx = ctx(slot, self.head, &sched, &lists, &EveryHolder);
        let at = chain_exec::consensus::roster::FixAt { day, slot, lease_ms, anchor: false };
        let f = chain_exec::consensus::roster::fix(&mut self.s, &cx, &self.held, at, &[]).unwrap();
        self.rosters.0.insert(f.day, f.entries.clone());
        f
    }

    /// `fix_roster` under the designated groups `groups`.
    pub fn fix_roster_grouped(&mut self, slot: u64, day: u32, groups: &[chain_exec::consensus::cap::Group]) -> Fixed {
        let (sched, lists) = (self.sched.clone(), self.rosters.clone());
        let cx = ctx(slot, self.head, &sched, &lists, &EveryHolder);
        let at = chain_exec::consensus::roster::FixAt::alone(&sched, day, slot).unwrap();
        let f = chain_exec::consensus::roster::fix(&mut self.s, &cx, &self.held, at, groups).unwrap();
        self.rosters.0.insert(f.day, f.entries.clone());
        f
    }

    /// A fix outside a block runs its leases against its own time: the
    /// time a vector gives as its `leaseAtMs`.
    pub fn lease_at(&self, slot: u64) -> u64 {
        self.sched.slot_start_ms(slot).unwrap()
    }

    /// The hooks' stand-in for a vector that writes their inputs directly
    /// to set up a case (the reference's `refresh`): each account's
    /// CandidateAt entry and AccountKeys from its inputs. No step of the
    /// chain calls it.
    pub fn refresh(&mut self, accounts: &[B32]) {
        chain_exec::consensus::entries::refresh(&mut self.s, accounts).unwrap();
    }

    /// The roster scan's step at `slot` under `budget`, outside a block, at
    /// the prices of the rule set in force at the head.
    pub fn roster_scan(&mut self, budget: u64) -> chain_exec::consensus::roster::Scanned {
        let held = self.held.clone();
        let rules = self.sched.rules_at(self.head.0).unwrap().clone();
        let prices = chain_exec::prices::Prices::of(&rules);
        chain_exec::consensus::roster::scan_step(&mut self.s, &held, &prices, budget).unwrap()
    }

    /// The account the roster of `day` carries `kid` under.
    pub fn roster_account(&self, day: u32, kid: &B32) -> Option<B32> {
        self.rosters.0.get(&day)?.iter().find(|e| e.key_id == *kid).map(|e| e.account)
    }

    /// The account that names `kid` at a block of `day` (7.2).
    pub fn naming_account(&self, day: u32, kid: &B32) -> Option<B32> {
        Named { view: &self.s, rosters: &self.rosters, day, through_bindings: true }.namer(kid).unwrap()
    }

    /// `x` of the currency issued, as the settle's records count it.
    pub fn add_issued(&mut self, x: u128) {
        let k = keys::asset(&chain_tx::ids::asset_fake6529());
        let a = typed::get::<typed::Asset, _>(&self.s, &k).unwrap();
        typed::put(&mut self.s, &k, &typed::Asset { issued: a.issued + x, ..a }).unwrap();
    }
}

/// A Cx8 at `slot` after `parent`, checking with the tests' `KeysBls`.
pub fn ctx<'a>(
    slot: u64,
    parent: (u64, B32),
    sched: &'a Schedule,
    rosters: &'a dyn RosterLists,
    names: &'a dyn Names,
) -> Cx8<'a> {
    ctx_with(slot, parent, sched, rosters, names, &crate::common::bls::KeysBls)
}

/// `ctx`, checking with `bls`: a world's own blocks check with its BLS.
pub fn ctx_with<'a>(
    slot: u64,
    parent: (u64, B32),
    sched: &'a Schedule,
    rosters: &'a dyn RosterLists,
    names: &'a dyn Names,
    bls: &'a dyn chain_exec::consensus::Bls,
) -> Cx8<'a> {
    Cx8 { slot, parent_slot: parent.0, parent_root: parent.1, sched, names, bls, rosters }
}

/// FAULTS as a proposer builds them (`faults::try_item` over `evidence`
/// in order, then `FaultsBlock::end`) against `faults::apply`, each on an
/// overlay over `s`. A block apply takes is the one try_item builds: each
/// item's outcome and work, the expiry, and the writes. When apply refuses
/// the block at an item, try_item takes the items before it alike, then
/// refuses that one the same way and leaves its block as it was.
fn built_as_applied(s: &State, cx: &Cx8<'_>, evidence: &[Evidence]) {
    let mut applied = chain_state::Overlay::new(s);
    let want = faults::apply(&mut applied, cx, evidence).unwrap();
    let mut built = chain_state::Overlay::new(s);
    let mut block = faults::FaultsBlock::new(cx).unwrap();
    let taken = want.as_ref().map_or_else(|r| usize::from(r.item), |_| evidence.len());
    let mut got = Vec::with_capacity(taken);
    for ev in &evidence[..taken] {
        got.push(faults::try_item(&mut built, cx, &mut block, ev).unwrap().expect("an item apply takes"));
    }
    match want {
        Ok(section) => {
            let e = block.end(&mut built, cx).unwrap();
            assert_eq!(
                (&got, e.entries, e.work),
                (&section.items, section.expired, section.expiry_work),
                "try_item's FAULTS are apply's"
            );
            assert_eq!(built.diff(), applied.diff(), "try_item's FAULTS write what apply writes");
        }
        Err(r) => {
            let before = built.diff().clone();
            let refused = faults::try_item(&mut built, cx, &mut block, &evidence[taken]).unwrap();
            assert_eq!(refused, Err(r.reject), "try_item refuses the item apply refuses");
            assert_eq!(built.diff(), &before, "a refused item leaves the block as it was");
        }
    }
}

/// A world whose anchor holds `accounts`.
pub fn anchor_world(rules: &Rules, keys: Rc<Vec<TestKey>>, accounts: &[GenesisAt<'_>]) -> World {
    let mut w = World::new(rules, keys);
    w.anchor(accounts);
    w
}

/// `anchor_world` checking with `bls` from the anchor on, so a BLS that
/// keeps points (`KeptBls`) sees the anchor's checks and its fix's notice.
pub fn anchor_world_with(
    rules: &Rules,
    keys: Rc<Vec<TestKey>>,
    accounts: &[GenesisAt<'_>],
    bls: Rc<dyn chain_exec::consensus::Bls>,
) -> World {
    let mut w = World::new(rules, keys);
    w.bls = bls;
    w.anchor(accounts);
    w
}

/// The address accounts of `labels`.
pub fn accounts(labels: &[&str]) -> BTreeSet<B32> {
    labels.iter().map(|l| account(l)).collect()
}

/// One chain of blocks in a world: `blocks` maps a slot to its block. A
/// block is made only at a slot whose proposer is an account of
/// `proposers` (all, when `None`), and it carries the votes `voters`' keys
/// cast for every slot since the chain's last block within the inclusion
/// window, as honest voters cast them.
#[derive(Clone)]
pub struct Fork {
    pub w: World,
    pub blocks: BTreeMap<u64, BlockOut>,
    pub tag: String,
    pub items_at: BTreeMap<u64, Vec<VoteItem>>,
    /// Each day's Roster record as its fix wrote it, kept past retention.
    pub fixed: BTreeMap<u32, Roster>,
}

/// A fork's outcome, as the reference's `Fork.summary` gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub blocks: Vec<u64>,
    pub finalized_at: Vec<(u64, u64)>,
    pub rosters: BTreeMap<u32, (u64, u64, u64, u8)>,
    pub justified: Vec<u64>,
    pub finality: Finality,
}

impl Fork {
    pub fn new(w: World, tag: &str) -> Fork {
        let mut fixed = BTreeMap::new();
        for d in w.rosters.0.keys() {
            let k = keys::roster(*d);
            if chain_state::records::exists(&w.s, &k).unwrap() {
                fixed.insert(*d, typed::get::<Roster, _>(&w.s, &k).unwrap());
            }
        }
        Fork { w, blocks: BTreeMap::new(), tag: tag.into(), items_at: BTreeMap::new(), fixed }
    }

    pub fn copy(&self, tag: &str) -> Fork {
        Fork { tag: tag.into(), ..self.clone() }
    }

    pub fn last(&self) -> u64 {
        self.blocks.keys().next_back().copied().unwrap_or(0)
    }

    pub fn root_at(&self, s: u64) -> B32 {
        self.blocks.range(..=s).next_back().map_or(root("anchor"), |(_, b)| b.root)
    }

    fn state_at(&self, v: u64) -> World {
        let mut wv = self.w.clone();
        if v != self.last() {
            wv.advance(v);
        }
        wv
    }

    /// The votes `voters` cast for the slots from the chain's last block to
    /// `s`, within the window of a block at `s`.
    pub fn items(&self, s: u64, voters: Option<&BTreeSet<B32>>) -> Vec<VoteItem> {
        let w = &self.w;
        let inclusion = u64::from(w.rules_at(s).vote_inclusion_epochs);
        let mut out = Vec::new();
        for v in self.last().max(1)..s {
            if w.epoch(v) + inclusion <= w.epoch(s) {
                continue;
            }
            let wv = self.state_at(v);
            let e = wv.epoch(v);
            let fin = wv.finality();
            let vote = wv.vote(v, self.root_at(v), fin.curr_justified, self.root_at(wv.epoch_first_slot(e)));
            let c = {
                let cx = wv.cx(v + 1, &wv.rosters, &EveryHolder);
                committees::of_slot(&wv.s, &cx, v).unwrap()
            };
            let roster = &wv.rosters.0[&wv.day(v)];
            let signers: BTreeMap<u32, u16> = c
                .members
                .iter()
                .flatten()
                .filter(|r| voters.is_none_or(|vs| vs.contains(&roster[**r as usize].account)))
                .map(|r| (*r, 1))
                .collect();
            if !signers.is_empty() {
                out.push(wv.item(vote, &signers, None));
            }
        }
        out
    }

    /// Blocks at each slot of `slots` whose proposer is in `proposers`;
    /// `auths` go in the block of their slot, which then must be made.
    pub fn run(
        &mut self,
        slots: impl IntoIterator<Item = u64>,
        voters: Option<&BTreeSet<B32>>,
        proposers: Option<&BTreeSet<B32>>,
        auths: &BTreeMap<u64, Vec<Authorization>>,
    ) -> &mut Fork {
        for s in slots {
            let items = self.items(s, voters);
            let mut wc = self.w.clone();
            let no = Vec::new();
            let b = wc.block(s, &items, auths.get(&s).unwrap_or(&no), &[], &format!("{}{s}", self.tag));
            let acct = b.proposer.account;
            if proposers.is_none_or(|p| p.contains(&acct)) {
                for x in &b.fixes {
                    self.fixed.insert(x.day, x.record.clone());
                }
                self.w = wc;
                self.blocks.insert(s, b);
                self.items_at.insert(s, items);
            } else {
                assert!(!auths.contains_key(&s), "the auths' block is made");
            }
        }
        self
    }

    /// The epochs epoch processing justified on this chain: bit 1 at the
    /// processing for E justifies E - 2, bit 0 E - 1.
    pub fn justified(&self) -> Vec<u64> {
        let mut out = BTreeSet::new();
        for b in self.blocks.values() {
            for (e, f) in &b.epochs {
                if f.bits & 2 != 0 && *e >= 2 {
                    out.insert(e - 2);
                }
                if f.bits & 1 != 0 && *e >= 1 {
                    out.insert(e - 1);
                }
            }
        }
        out.into_iter().collect()
    }

    pub fn summary(&self, days: impl IntoIterator<Item = u32>) -> Summary {
        let (mut fin, mut at) = (0, Vec::new());
        for (s, b) in &self.blocks {
            let e = b.finality.finalized.epoch;
            if e != fin {
                fin = e;
                at.push((*s, e));
            }
        }
        Summary {
            blocks: self.blocks.keys().copied().collect(),
            finalized_at: at,
            rosters: days
                .into_iter()
                .filter_map(|d| self.fixed.get(&d).map(|r| (d, (r.w, r.x, r.f, r.flags))))
                .collect(),
            justified: self.justified(),
            finality: self.w.finality(),
        }
    }
}
