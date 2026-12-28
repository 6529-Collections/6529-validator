//! The test chain: genesis files, a chain built block by block as its
//! proposers build them, and the stand-ins it runs on, for this crate's
//! tests and the engine's (the `test-chain` feature, which only
//! dev-dependencies turn on). A chain starts from the anchor
//! `anchor::build` builds from genesis files: six address accounts of two
//! keys each, their authorizations signed by test wallets, under the spec
//! logs' clock (6-hour slots, two an epoch, the roster fix at 12:00). BLS
//! is a stand-in (`Keyed`): a signature is its digest and a sum over the
//! counted keys, so another key, digest or count fails.
//!
//! Each block is built as its proposer builds it (`build_block`, then
//! fields 8, 10 and 13 and the signature), encoded, and judged from its
//! bytes as any node judges it: `copy::match_bytes`, then `apply_block`
//! with the node's clock at the block's slot. The roster lists each fix
//! makes are kept beside the state, as a node keeps them.

use std::collections::BTreeMap;

use chain_exec::attest::{self, TdhAttest};
use chain_exec::consensus::auth::VerifiedGenesis;
use chain_exec::consensus::roster::Fixed;
use chain_exec::consensus::slot::Committed;
use chain_exec::consensus::{committees, randao, Bls, Counted, Cx8, RosterEntry, RosterLists, RosterStore};
use chain_exec::daily::TdhDailyApply;
use chain_exec::settle::EveryHolder;
use chain_exec::tdh::{HeldLists, Lists as TdhLists, TdhLeaf};
use chain_exec::typed::{self, Checkpoint, KeyDay, Roster};
use chain_exec::ExecError;
use chain_state::{keys, records, State};
use chain_tx::consensus::{
    encode_auth_item, encode_fault_item, pop_digest, validator_key_id, AuthKey, Authorization, ChainCheckpoint,
    ChainVote, Description, Evidence, EvidenceVote, GenesisAccount, RosterFile, VoteItem,
};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, keccak256, B32, ZERO32};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{encode_schedule_file, Entry, Schedule};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;

use crate::anchor::{self, Anchor, GenesisFiles};
use crate::codec::{
    Block, BlockBody, BlockContext, ResourceUse, Section, SignedBlockHeader, SEC_AUTH, SEC_CONTEXT, SEC_FAULTS,
    SEC_SYSTEM, SEC_TXS, SEC_VOTES,
};
use crate::copy::match_bytes;
use crate::frame::{apply_block, build_block, process_slots, Applied, Beside, Gate, Inputs, Invalid, Parent, Verdict};
use crate::roots::{block_root, body_roots, proposal_digest, BodyRoots};

/// The activation day, whose start is slot 0's.
pub const N0: u32 = 20_769;
/// Slot 0's start.
pub const T0: u64 = N0 as u64 * DAY_MS;
/// The test network's NETWORK_ID.
pub const NID: B32 = [7; 32];
/// The logs' slot: 6 hours.
pub const SLOT_MS: u64 = 21_600_000;

// ---------------------------------------------------------------- BLS

pub fn key_sum(keys: &[(&[u8; 48], u16)]) -> u128 {
    keys.iter().fold(0u128, |acc, (pk, c)| {
        let k = u128::from_be_bytes(keccak256(&pk[..])[..16].try_into().unwrap());
        acc.wrapping_add(k.wrapping_mul(u128::from(*c)))
    })
}

/// The stand-in's signature over `digest` by the counted keys.
pub fn sign(digest: &B32, keys: &[(&[u8; 48], u16)]) -> [u8; 96] {
    let mut s = [0u8; 96];
    s[..32].copy_from_slice(digest);
    s[32..48].copy_from_slice(&key_sum(keys).to_be_bytes());
    s
}

/// A stand-in BLS: a signature or possession proof verifies when it is
/// `sign` of the digest and the counted keys; one ending in 0xFF does not
/// decode.
pub struct Keyed;

impl Bls for Keyed {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        *pubkey != [0xFF; 48]
    }
    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        sig[95] != 0xFF
    }
    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
        *pop == sign(digest, &[(pubkey, 1)])
    }
    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        if sig[95] == 0xFF {
            Counted::Undecodable
        } else if !keys.is_empty() && *sig == sign(digest, keys) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    /// The stand-in's sum: `key_sum`'s value in the first 16 bytes, and
    /// byte 47 set once a key is in it, so the sum of no key is the
    /// stand-in's point at infinity.
    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        if keys.iter().any(|(k, _)| !self.decodes_pubkey(k)) {
            return None;
        }
        let (so_far, any) = match start {
            Some(s) => (u128::from_be_bytes(s[..16].try_into().unwrap()), s[47] == 1),
            None => (0, false),
        };
        let mut out = [0u8; 48];
        out[..16].copy_from_slice(&so_far.wrapping_add(key_sum(keys)).to_be_bytes());
        out[47] = u8::from(any || !keys.is_empty());
        Some(out)
    }

    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted {
        if sig[95] == 0xFF {
            return Counted::Undecodable;
        }
        let mut want = [0u8; 96];
        want[..32].copy_from_slice(digest);
        want[32..48].copy_from_slice(&sum[..16]);
        if sum[47] == 1 && *sig == want {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    /// This stand-in keeps no points: the duty does nothing.
    fn keep_roster(&self, _: &[[u8; 48]]) {}

    /// This stand-in keeps no points: the duty does nothing.
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

// ------------------------------------------------------------ genesis

/// Genesis validator `i`'s wallet; its address account holds keys
/// `[0x10 + 2i; 48]` and `[0x11 + 2i; 48]`.
pub fn validator(i: u8) -> Wallet {
    Wallet::from_seed(&[b'g', i])
}

/// `w`'s authorization at `version` of the keys `pubkeys`, signed in the
/// main family's registry domain, the test chain's.
pub fn authorization(w: &Wallet, version: u64, pubkeys: &[[u8; 48]]) -> Authorization {
    authorization_in(&chain_tx::consensus::registry_domain(), w, version, pubkeys)
}

/// [`authorization`] signed in registry domain `domain`: a chain's
/// authorization binds its NETWORK_ID and, from rc.18, its family's
/// registry domain (8.1).
pub fn authorization_in(domain: &B32, w: &Wallet, version: u64, pubkeys: &[[u8; 48]]) -> Authorization {
    authorization_on(&NID, domain, w, version, pubkeys)
}

fn authorization_on(network: &B32, domain: &B32, w: &Wallet, version: u64, pubkeys: &[[u8; 48]]) -> Authorization {
    let keys = pubkeys
        .iter()
        .map(|pk| AuthKey {
            pubkey: *pk,
            share: 1,
            pop: sign(&pop_digest(network, &validator_key_id(pk), &w.address()), &[(pk, 1)]),
        })
        .collect();
    let mut it = Authorization {
        wallet: w.address(),
        principal: ZERO32,
        auth_version: version,
        ref_block_number: 0,
        ref_block_hash: ZERO32,
        machine_group: ZERO32,
        keys,
        limited_key: None,
        wallet_signature: [0; 65],
    };
    it.wallet_signature = w.sign(&it.digest(network, domain));
    it
}

/// `w`'s daily grant at `version` of the keys `pubkeys`, as RosterFile v2
/// carries it (8.1, the first chain's genesis): its keys' proofs under
/// P53 §5.1's daily digest and `registryDomain`, its wallet signature over
/// §5.2's ValidatorGrant, neither naming a NETWORK_ID.
pub fn grant(w: &Wallet, version: u64, pubkeys: &[[u8; 48]]) -> Authorization {
    let domain = chain_tx::consensus::registry_domain();
    let keys = pubkeys
        .iter()
        .map(|pk| AuthKey {
            pubkey: *pk,
            share: 1,
            pop: sign(&chain_tx::consensus::daily_pop_digest(&domain, &validator_key_id(pk), &w.address()), &[(pk, 1)]),
        })
        .collect();
    let mut it = Authorization {
        wallet: w.address(),
        principal: ZERO32,
        auth_version: version,
        ref_block_number: 0,
        ref_block_hash: ZERO32,
        machine_group: ZERO32,
        keys,
        limited_key: None,
        wallet_signature: [0; 65],
    };
    it.wallet_signature = w.sign(&it.grant_digest(&domain).unwrap());
    it
}

/// The genesis roster file seated by daily grant (RosterFile v2), at
/// `tdh_day`: the six accounts of [`roster_file`], each by its grant at
/// authVersion 0.
pub fn grant_roster_file(tdh_day: u32) -> RosterFile {
    let mut accounts: Vec<GenesisAccount> = (0..6u8)
        .map(|i| GenesisAccount {
            auth: grant(&validator(i), 0, &[[0x10 + 2 * i; 48], [0x11 + 2 * i; 48]]),
            weight: 100 + 10 * u64::from(i),
        })
        .collect();
    accounts.sort_by_key(|a| a.auth.wallet);
    RosterFile { version: chain_tx::consensus::ROSTER_GRANTS, tdh_day, accounts }
}

/// The genesis roster file: six accounts of two keys, weights 100 to 150.
pub fn roster_file() -> Vec<u8> {
    roster_file_in(&chain_tx::consensus::registry_domain())
}

/// [`roster_file`], its chain authorizations signed in registry domain
/// `domain`.
pub fn roster_file_in(domain: &B32) -> Vec<u8> {
    roster_file_on(&NID, domain)
}

fn roster_file_on(network: &B32, domain: &B32) -> Vec<u8> {
    let mut accounts: Vec<GenesisAccount> = (0..6u8)
        .map(|i| GenesisAccount {
            auth: authorization_on(network, domain, &validator(i), 1, &[[0x10 + 2 * i; 48], [0x11 + 2 * i; 48]]),
            weight: 100 + 10 * u64::from(i),
        })
        .collect();
    accounts.sort_by_key(|a| a.auth.wallet);
    RosterFile { version: chain_tx::consensus::ROSTER_AUTHORIZATIONS, tdh_day: N0 - 1, accounts }.encode().unwrap()
}

/// The genesis validator whose account holds `key`.
pub fn holder_of(key: &RosterEntry) -> Wallet {
    (0..6).map(validator).find(|w| address_word(&w.address()) == key.account).unwrap()
}

/// The roster lists the node keeps beside its state, by day and the
/// rosterRoot of the record each was made under: the anchor's and each
/// fix's.
#[derive(Clone, Default)]
pub struct Held(pub BTreeMap<(u32, B32), Vec<RosterEntry>>);

impl Held {
    /// Keeps each fix's list. The chain here has one head, so no other
    /// head holds a record its retention deleted, and the lists of a
    /// dropped day go under every root; a node keeping more than one head
    /// drops a (day, root) list only once none of them holds that record.
    pub fn keep(&mut self, fixes: &[Fixed]) {
        for f in fixes {
            self.0.retain(|(day, _), _| !f.dropped.contains(day));
            self.0.insert((f.day, f.record.roster_root), f.entries.clone());
        }
    }

    pub fn holds(&self, day: u32) -> bool {
        self.0.keys().any(|(d, _)| *d == day)
    }
}

impl RosterStore for Held {
    fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, ExecError> {
        Ok(self.0.get(&(day, *root)).map(|l| l.len() as u32))
    }
    fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        let l = self.0.get(&(day, *root)).ok_or(ExecError::Input("no roster list under the root"))?;
        l.get(i as usize).copied().ok_or(ExecError::Invariant("a roster index past the list"))
    }
}

// --------------------------------------------------------- the chain

/// A block's sections besides its BlockContext, as a test gives them.
#[derive(Clone, Default)]
pub struct Body {
    pub system: Vec<Vec<u8>>,
    pub votes: Vec<VoteItem>,
    pub auth: Vec<Authorization>,
    pub faults: Vec<Vec<u8>>,
    pub txs: Vec<Vec<u8>>,
}

/// A block as its proposer made it, and the proposer's key, which signs
/// it again after a test changes it.
#[derive(Clone)]
pub struct Owned {
    pub block: Block,
    pub signer: [u8; 48],
}

impl Owned {
    pub fn header(&mut self) -> &mut SignedBlockHeader {
        &mut self.block.header
    }

    /// The BlockContext item, CONTEXT being the first section.
    pub fn context(&mut self) -> &mut Vec<u8> {
        &mut self.block.body.sections[0].items[0]
    }

    pub fn section(&mut self, id: u16) -> &mut Vec<Vec<u8>> {
        &mut self.block.body.sections.iter_mut().find(|s| s.id == id).unwrap().items
    }

    pub fn root(&self) -> B32 {
        block_root(&self.block.header)
    }

    /// Decode with the ordinary registry for standalone fixtures.
    pub fn body_roots(&self) -> BodyRoots {
        self.body_roots_at(None)
    }

    /// Only a test chain's scheduled rehearsal can select additional schemas.
    /// A transaction's header alone never enables them. Keep the ordinary
    /// path for historic and deliberately invalid fixtures.
    fn body_roots_at(&self, rules: Option<&Rules>) -> BodyRoots {
        let rehearsal = rules.filter(|r| r.private_base_19() || r.private_full_19() || chain_tx::actions::active(r));
        body_roots(&self.block.body, |index, item| -> Result<B32, ()> {
            let tx = match rehearsal {
                Some(active) => SignedTx::decode_admitted(item, active),
                None => SignedTx::decode(item),
            }
            .unwrap_or_else(|e| panic!("cannot decode test transaction {index}: {e:?}"));
            Ok(tx.tx_leaf(&tx.tx_id().map_err(|_| ())?))
        })
        .unwrap()
    }

    /// Fields 9 and 11 from the body, and field 14 by the signer over the
    /// block as it stands: what its proposer signs.
    pub fn seal(&mut self) {
        self.seal_at(None);
    }

    fn seal_at(&mut self, rules: Option<&Rules>) {
        self.block.header.body_root = self.body_roots_at(rules).body_root;
        self.block.header.body_bytes = self.block.body.encoded_len() as u32;
        let digest = proposal_digest(&self.block.header.network_id, self.block.header.slot, &self.root());
        self.block.header.signature = sign(&digest, &[(&self.signer, 1)]);
    }

    /// The block changed by `f`, then signed again.
    pub fn with(&self, f: impl FnOnce(&mut Owned)) -> Owned {
        let mut x = self.clone();
        f(&mut x);
        x.seal();
        x
    }
}

pub struct Chain {
    pub sched: Schedule,
    pub lists: Held,
    pub tdh: HeldLists,
    pub state: State,
    pub root: B32,
    pub slot: u64,
    pub height: u64,
    pub beside: Beside,
    /// The anchor's RANDAO mix.
    pub anchor_mix: B32,
    /// The start check's outcome on the genesis files (`Anchor::start`):
    /// the registry domain the blocks' AUTH checks take, and the genesis
    /// seats slot processing takes.
    pub start: VerifiedGenesis,
}

pub fn rules() -> Rules {
    logs_clock(Rules::v1(NID))
}

/// Rule set L (CHAIN-SPEC appendix A), rule version 1's later operations
/// among it, on the logs' clock.
pub fn rules_l() -> Rules {
    logs_clock(Rules::with_later_ops(NID))
}

/// `r` on the logs' clock: 6-hour slots, two an epoch, the roster fix at
/// 12:00, and small committees. Four blocks a day give a small day's
/// system budget, so a block's share is 15% of TXS's maximum: 3.2's worst
/// day, 6,076,200 RU with 8.1's lapse sweep, is then 51% of the day's
/// 12,000,000, where 10% would give 76% of 8,000,000, past the rule's 70%.
pub fn logs_clock(mut r: Rules) -> Rules {
    r.slot_ms = SLOT_MS as u32;
    r.system_work_bps = 1_500;
    r.slots_per_epoch = 2;
    r.committee_cap = 3;
    r.max_committees_per_slot = 4;
    r.max_roster_keys = 24;
    r.roster_fix_ms = 43_200_000;
    r
}

/// The logs' clock from T0, and any later entries.
pub fn sched(later: Vec<Entry>) -> Schedule {
    let mut entries = vec![Entry::new(1, rules().params(), 0, T0)];
    entries.extend(later);
    let s = Schedule::new(entries, NID);
    assert!(s.check().is_empty(), "{:?}", s.check());
    s
}

/// The logs' clock with an entry 1 at slot 4, the start of N0 + 1, whose
/// system budget is `bps` basis points of TXS's maximum: a test clock, so a
/// raise or a block's system work can meet its budget on this small chain.
/// 3.2's system-budget rule refuses so small a budget in any node's
/// schedule, and the check reports that alone; the
/// entry is otherwise valid, by `faults_test_only`, the check of a
/// vector's own clock (chain-tx's `test-clock` feature, a dev-dependency
/// here). Entry 0, which the anchor's genesis file carries, is valid.
pub fn test_clock(bps: u16) -> Schedule {
    let mut r1 = rules();
    r1.system_work_bps = bps;
    assert_eq!(r1.faults_test_only(), Vec::<String>::new(), "entry 1 as a vector's own clock");
    let s =
        Schedule::new(vec![Entry::new(1, rules().params(), 0, T0), Entry::new(1, r1.params(), 4, T0 + DAY_MS)], NID);
    let check = s.check();
    assert!(check.len() == 1 && check[0].starts_with("entry 1: systemWorkBps holds the worst day's"), "{check:?}");
    s
}

/// The anchor `anchor::build` builds from the genesis files, entry 0 of
/// `sched` among them: what a node starts from.
pub fn genesis(sched: &Schedule) -> Anchor {
    genesis_in(sched, &chain_tx::consensus::registry_domain())
}

/// [`genesis`] on a network whose family's registry domain is `domain`,
/// its roster's authorizations signed there, as a node of that network
/// builds it.
pub fn genesis_in(sched: &Schedule, domain: &B32) -> Anchor {
    let schedule = encode_schedule_file(&sched.entries()[..1]).unwrap();
    let network = &sched.rules(0).unwrap().network_id;
    let roster = roster_file_on(network, domain);
    let files = GenesisFiles { reservations: None, roster: &roster, schedule: &schedule };
    anchor::build(network, domain, &files, &Keyed).unwrap()
}

impl Chain {
    /// The anchor from the genesis files, on the node's schedule `sched`.
    pub fn new(sched: Schedule) -> Chain {
        let a = genesis(&sched);
        Chain::anchored(sched, a)
    }

    /// [`Chain::new`] on a network whose registry domain is `domain`.
    pub fn new_in(sched: Schedule, domain: &B32) -> Chain {
        let a = genesis_in(&sched, domain);
        Chain::anchored(sched, a)
    }

    /// The anchor on rule set L (CHAIN-SPEC appendix A), the logs' clock
    /// over rule version 1's later operations: the genesis files of `new`,
    /// assembled as `anchor::build` assembles them, which reads rule
    /// version 1's schedule files alone.
    pub fn new_l() -> Chain {
        let sched = Schedule::new_l(vec![Entry::new(1, rules_l().params(), 0, T0)], NID);
        assert!(sched.check().is_empty(), "{:?}", sched.check());
        let schedule = encode_schedule_file(&sched.entries()[..1]).unwrap();
        let roster = roster_file();
        let files = GenesisFiles { reservations: None, roster: &roster, schedule: &schedule };
        let file = RosterFile::decode(&roster).unwrap();
        let start = anchor::start_of(&NID, &file);
        let a = anchor::assemble(&sched, &[], &file, &files.root().unwrap(), start, &Keyed).unwrap();
        Chain::anchored(sched, a)
    }

    pub fn anchored(sched: Schedule, a: anchor::Anchor) -> Chain {
        let mut lists = Held::default();
        lists.keep(std::slice::from_ref(&a.roster));
        Chain {
            sched,
            lists,
            tdh: HeldLists::new(),
            state: a.state,
            root: a.root,
            slot: 0,
            height: 0,
            beside: a.beside,
            anchor_mix: a.mix,
            start: a.start,
        }
    }

    pub fn logs() -> Chain {
        Chain::new(sched(vec![]))
    }

    pub fn parent(&self) -> Parent<'_> {
        Parent::new(&self.state, self.root, self.slot, self.height, &self.beside)
    }

    pub fn inputs(&self) -> Inputs<'_, Native> {
        Inputs {
            sched: &self.sched,
            tdh: &self.tdh,
            rosters: &self.lists,
            bls: &Keyed,
            secp: &Native,
            start: &self.start,
        }
    }

    /// The lists the chain's head reads: the node's, by its Roster records.
    pub fn committed(&self) -> Committed<'_> {
        Committed::new(&self.state, &self.lists)
    }

    /// Day `day`'s list, the one under the head's Roster record of the day.
    pub fn list(&self, day: u32) -> &[RosterEntry] {
        &self.lists.0[&(day, self.roster_root(day))]
    }

    pub fn cx<'a>(&'a self, slot: u64, rosters: &'a dyn RosterLists) -> Cx8<'a> {
        Cx8 {
            slot,
            parent_slot: self.slot,
            parent_root: self.root,
            sched: &self.sched,
            names: &EveryHolder,
            bls: &Keyed,
            rosters,
        }
    }

    /// The slot step of `slot` on the chain's head, which every block at
    /// that slot shares.
    pub fn slot_step(&self, slot: u64) -> Gate {
        process_slots(&self.parent(), &bare(slot), slot, &self.inputs()).unwrap()
    }

    /// The slot's proposer, as `process_slots` finds it.
    pub fn proposer(&self, slot: u64) -> RosterEntry {
        match self.slot_step(slot) {
            Gate::Ready(step) => *step.proposer(),
            other => panic!("slot {slot}: {other:?}"),
        }
    }

    /// The slot's backup (8.2 from rule version 4), as `process_slots`
    /// finds it.
    pub fn backup(&self, slot: u64) -> Option<RosterEntry> {
        match self.slot_step(slot) {
            Gate::Ready(step) => step.backup().copied(),
            other => panic!("slot {slot}: {other:?}"),
        }
    }

    /// A block at `slot` with `body`, before execution: its reveal and
    /// BlockContext by the slot's proposer, its body's fields, and fields
    /// 8, 10 and 13 not yet filled.
    pub fn draft(&self, slot: u64, body: Body) -> Owned {
        self.draft_by(slot, body, self.proposer(slot))
    }

    /// `draft` by the key `p`: field 6, the reveal and the signature its,
    /// whoever the slot's makers are (8.2's backup, or a key that is
    /// neither).
    pub fn draft_by(&self, slot: u64, body: Body, p: RosterEntry) -> Owned {
        let rules = self.sched.rules_at(slot).unwrap();
        let epoch = self.sched.epoch(slot).unwrap();
        let reveal = sign(&randao::digest(&rules.network_id, epoch), &[(&p.pubkey, 1)]);
        let mix = randao::next_mix(&chain_state::randao::state(&self.state).unwrap().mix, &reveal);
        let time = self.sched.slot_start_ms(slot).unwrap();
        let context = BlockContext {
            slot,
            time_ms: time,
            epoch,
            cycle_day: (time / DAY_MS) as u32,
            rule_version: rules.version,
            parent_root: self.root,
            proposer_key_id: p.key_id,
            randao_mix: mix,
        };
        let mut sections = vec![Section { id: SEC_CONTEXT, items: vec![context.encode().to_vec()] }];
        let mut add = |id: u16, items: Vec<Vec<u8>>| {
            if !items.is_empty() {
                sections.push(Section { id, items });
            }
        };
        add(SEC_SYSTEM, body.system);
        add(SEC_VOTES, body.votes.iter().map(|v| v.encode().unwrap()).collect());
        add(SEC_AUTH, body.auth.iter().map(|a| encode_auth_item(a).unwrap()).collect());
        add(SEC_FAULTS, body.faults);
        add(SEC_TXS, body.txs);
        let resources =
            rules.fee_resources.iter().map(|(id, _)| ResourceUse { resource: *id, ..ResourceUse::default() }).collect();
        let header = SignedBlockHeader {
            network_id: rules.network_id,
            rule_version: rules.version,
            slot,
            height: self.height + 1,
            parent_root: self.root,
            proposer_key_id: p.key_id,
            randao_reveal: reveal,
            state_commitment: ZERO32,
            body_root: ZERO32,
            results_root: ZERO32,
            body_bytes: 0,
            body_encoding: 1,
            resources,
            signature: [0; 96],
        };
        let mut b = Owned { block: Block { header, body: BlockBody { sections } }, signer: p.pubkey };
        b.seal_at(Some(rules));
        b
    }

    /// The draft's run as its proposer runs it (`build_block`).
    pub fn run_draft(&self, b: &Owned) -> Verdict {
        let roots = b.body_roots_at(self.sched.rules_at(b.block.header.slot));
        build_block(&self.parent(), &b.block, &roots, &self.inputs()).unwrap()
    }

    /// The draft with fields 8, 10 and 13 from its proposer's run, signed.
    pub fn build(&self, slot: u64, body: Body) -> Owned {
        self.build_by(slot, body, self.proposer(slot))
    }

    /// `build` by the key `p` (`draft_by`), which must be one of the slot's
    /// makers for the run to pass.
    pub fn build_by(&self, slot: u64, body: Body, p: RosterEntry) -> Owned {
        let mut b = self.draft_by(slot, body, p);
        let a = verdict(self.run_draft(&b));
        let h = b.header();
        h.state_commitment = a.commitment.hash();
        h.results_root = a.results_root;
        h.resources = a.field13.clone();
        b.seal_at(self.sched.rules_at(slot));
        b
    }

    /// A block's bytes as a node receives them at the block's slot: the
    /// copy check's first three steps, then `apply_block`.
    pub fn judge(&self, b: &Owned) -> Verdict {
        self.judge_at(b, b.block.header.slot)
    }

    pub fn judge_at(&self, b: &Owned, now_slot: u64) -> Verdict {
        match match_bytes(&b.block.encode(), &self.sched.rules(0).unwrap().network_id, &self.sched, &Keyed) {
            Ok(m) => apply_block(&self.parent(), &m, now_slot, &self.inputs()).unwrap(),
            Err(bad) => Verdict::BadCopy(bad),
        }
    }

    /// Judges a block and commits it when valid, keeping the rosters it
    /// fixed.
    pub fn apply(&mut self, b: &Owned) -> Applied {
        let a = *verdict(self.judge(b));
        self.state.commit(a.prepared.clone()).unwrap();
        self.lists.keep(&a.fixes);
        self.root = b.root();
        self.slot = b.block.header.slot;
        self.height += 1;
        self.beside = a.beside.clone();
        a
    }

    pub fn roster_root(&self, day: u32) -> B32 {
        typed::get::<Roster, _>(&self.state, &keys::roster(day)).unwrap().roster_root
    }

    /// A vote of committee `c` of `slot`'s for head `head`, each member
    /// counted once, on the chain as it stands.
    pub fn vote(&self, slot: u64, c: usize, head: B32) -> VoteItem {
        let committed = self.committed();
        let cx = self.cx(self.slot + 1, &committed);
        let members = committees::of_slot(&self.state, &cx, slot).unwrap().members[c].clone();
        let epoch = self.sched.epoch(slot).unwrap();
        let day = (self.sched.slot_start_ms(slot).unwrap() / DAY_MS) as u32;
        // The epoch's checkpoint is written by the slot processing of the
        // first block past its first slot (8.4), as that block's parent.
        // Until one runs, the checkpoint is this chain's last block, at or
        // before the epoch's first slot.
        let ck = keys::checkpoint(epoch);
        let target = if records::exists(&self.state, &ck).unwrap() {
            typed::get::<Checkpoint, _>(&self.state, &ck).unwrap().root
        } else {
            self.root
        };
        let vote = ChainVote {
            slot,
            head,
            source: ChainCheckpoint { epoch: 0, root: ZERO32 },
            target: ChainCheckpoint { epoch, root: target },
            roster_root: self.roster_root(day),
        };
        let entries: Vec<RosterEntry> = members.iter().map(|&i| self.list(day)[i as usize]).collect();
        let counted: Vec<(&[u8; 48], u16)> = entries.iter().map(|e| (&e.pubkey, 1)).collect();
        VoteItem {
            vote,
            committees: 1 << c,
            counts: vec![1; members.len()],
            signature: sign(&vote.digest(&self.sched.rules_at(slot).unwrap().network_id), &counted),
        }
    }
}

/// A header with only its slot set: what `process_slots` reads.
pub fn bare(slot: u64) -> SignedBlockHeader {
    SignedBlockHeader {
        network_id: NID,
        rule_version: 1,
        slot,
        height: 0,
        parent_root: ZERO32,
        proposer_key_id: ZERO32,
        randao_reveal: [0; 96],
        state_commitment: ZERO32,
        body_root: ZERO32,
        results_root: ZERO32,
        body_bytes: 0,
        body_encoding: 1,
        resources: vec![],
        signature: [0; 96],
    }
}

pub fn verdict(v: Verdict) -> Box<Applied> {
    match v {
        Verdict::Valid(a) => a,
        other => panic!("not valid: {other:?}"),
    }
}

pub fn invalid_of(v: Verdict) -> Invalid {
    match v {
        Verdict::Invalid(why) => why,
        other => panic!("not invalid: {other:?}"),
    }
}

pub fn key_day(s: &State, day: u32, key: &B32) -> Option<KeyDay> {
    let k = keys::key_day(day, key);
    records::exists(s, &k).unwrap().then(|| typed::get::<KeyDay, _>(s, &k).unwrap())
}

/// A TDH day's lists: one wallet.
pub fn tdh_lists() -> TdhLists {
    let leaf = TdhLeaf { wallet: [0xA0; 20], cid: [0xC1; 32], identity_tdh: 100, wallet_tdh: 100, wallet_count: 1 };
    TdhLists { leaves: vec![leaf], ..TdhLists::default() }
}

/// A TDH day's lists: each of `wallets` a cluster of its own with `tdh`.
pub fn tdh_lists_of(wallets: &[[u8; 20]], tdh: u64) -> TdhLists {
    let mut leaves: Vec<TdhLeaf> = wallets
        .iter()
        .map(|w| TdhLeaf { wallet: *w, cid: keccak256(w), identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    TdhLists { leaves, ..TdhLists::default() }
}

/// TDH day `day` of `tdh_lists`, held by `c`: its TDH_DAILY_APPLY item.
pub fn tdh_day_of(c: &mut Chain, day: u32) -> TdhDailyApply {
    tdh_day_with(c, day, tdh_lists())
}

/// TDH day `day` of `lists`, held by `c`: its TDH_DAILY_APPLY item, its
/// total the leaves' wallet TDH.
pub fn tdh_day_with(c: &mut Chain, day: u32, lists: TdhLists) -> TdhDailyApply {
    let total_tdh = lists.leaves.iter().map(|l| l.wallet_tdh).sum();
    let d = c.tdh.insert_lists(day, lists).unwrap();
    TdhDailyApply {
        cycle_day: day,
        wallet_root: d.wallet_root,
        wallet_count: d.wallet_count,
        changes_root: d.changes_root,
        pairs_root: d.pairs_root,
        actors_root: d.actors_root,
        total_tdh,
        ..TdhDailyApply::default()
    }
}

// ------------------------------------------- TDH attestations (rule version 5)

/// The first day of rule version 5 on [`v5_sched`], N0 + 4, from slot 16.
pub const V5_DAY: u32 = N0 + 4;
/// Its first slot.
pub const V5_SLOT: u64 = 16;

/// The logs' clock with rule versions 2, 3, 4 and 5 from N0 + 1, N0 + 2,
/// N0 + 3 and N0 + 4 (slots 4, 8, 12 and 16): rule version 3's
/// proposerWindowEpochs 1, vestRule 2 and voteInclusionEpochs 1, rule
/// version 4's backupDelayMs 15,000, and rule version 5's entry
/// (`schedule::rule_v5_params`: tdhApplyFromMs 0, tdhAgreeMode 1, the
/// window, two attestation items a block and the bar's floor of 3/4).
pub fn v5_sched() -> Schedule {
    let e =
        |version: u32, day: u64, params: Vec<(u16, Vec<u8>)>| Entry::new(version, params, 4 * day, T0 + day * DAY_MS);
    let v3 = vec![(0x0404, vec![0, 1]), (0x040C, vec![0, 0]), (0x090C, vec![0, 1])];
    let v4 = vec![(0x0105, 15_000u32.to_be_bytes().to_vec())];
    let v5 = chain_tx::schedule::rule_v5_params();
    sched(vec![e(2, 1, vec![]), e(3, 2, v3), e(4, 3, v4), e(5, 4, v5)])
}

impl Chain {
    /// [`v5_sched`]'s chain, built to rule version 5's first slot: TDH days
    /// N0 to N0 + 3 applied as rule versions 1 to 4 apply them, each at its
    /// day's second slot; every committee's vote for slots 10 and 12 in the
    /// blocks at 11 and 13 (voteInclusionEpochs 1: within the vote's
    /// epoch), so their accounts are active (in X) at day N0 + 3's roster
    /// fix; then blocks at slots 15 (past that fix, so the head holds
    /// Roster(V5_DAY)) and 16, the first of rule version 5. Day V5_DAY is
    /// then the next day to apply, its lists not yet held, and the active
    /// weight of Roster(V5_DAY) passes the bar, so attestations by all its
    /// keys pass it.
    pub fn v5() -> Chain {
        let mut c = Chain::new(v5_sched());
        let day = |c: &mut Chain, d: u32| vec![tdh_day_of(c, N0 + d).system_item()];
        for d in 0..3u32 {
            let system = day(&mut c, d);
            c.apply(&c.build(4 * u64::from(d) + 1, Body { system, ..Body::default() }));
        }
        let votes = vec![c.vote_all(10, c.root)];
        c.apply(&c.build(11, Body { votes, ..Body::default() }));
        let (system, votes) = (day(&mut c, 3), vec![c.vote_all(12, c.root)]);
        c.apply(&c.build(13, Body { system, votes, ..Body::default() }));
        for slot in [15, V5_SLOT] {
            c.apply(&c.build(slot, Body::default()));
        }
        assert_eq!(c.sched.rules_at(c.slot).unwrap().version, chain_tx::rules::TDH_AGREE_RULE_VERSION);
        let active: u64 = c.list(V5_DAY).iter().filter(|e| e.active).map(|e| e.weight).sum();
        let bar = attest::bar(&c.state, V5_DAY, c.sched.rules_at(c.slot).unwrap()).unwrap().unwrap();
        assert!(bar.passes(active), "Roster(V5_DAY)'s active weight passes the bar");
        c
    }

    /// One vote for `slot` by every committee of the slot, each member
    /// counted once, for head `head`, on the chain as it stands: one item,
    /// since items of one block may not repeat a vote's digest.
    pub fn vote_all(&self, slot: u64, head: B32) -> VoteItem {
        let committed = self.committed();
        let cx = self.cx(self.slot + 1, &committed);
        let members = committees::of_slot(&self.state, &cx, slot).unwrap().members;
        let one = self.vote(slot, 0, head);
        let day = (self.sched.slot_start_ms(slot).unwrap() / DAY_MS) as u32;
        let entries: Vec<RosterEntry> = members.iter().flatten().map(|&i| self.list(day)[i as usize]).collect();
        let counted: Vec<(&[u8; 48], u16)> = entries.iter().map(|e| (&e.pubkey, 1)).collect();
        VoteItem {
            vote: one.vote,
            committees: ((1u32 << members.len()) - 1) as u16,
            counts: vec![1; entries.len()],
            signature: sign(&one.vote.digest(&NID), &counted),
        }
    }

    /// Day `day`'s TDH_DAILY_APPLY of `tdh_lists`, its lists not held: the
    /// item a rule version 5 block applies by attestation alone.
    pub fn v5_day(&mut self, day: u32) -> TdhDailyApply {
        let item = tdh_day_of(self, day);
        self.tdh.remove(day);
        item
    }
}

/// A TDH_ATTEST's signers over a roster of `n` entries, those at `set`
/// set: Participation's layout (8.3), `ceil(n / 8)` bytes, least
/// significant bit first.
pub fn signer_bits(n: usize, set: &[usize]) -> Vec<u8> {
    let mut bits = vec![0u8; n.div_ceil(8)];
    for &i in set {
        bits[i / 8] |= 1 << (i % 8);
    }
    bits
}

/// TDH_ATTEST of day `day` in round `round` (8.10): `day_root` with the
/// history pair (`history_root`, `history_count`), or ABSTAIN when
/// `day_root` is 0, in source class `class`, by the entries of `list`
/// (Roster(round)) at `signers`, ascending indices, their aggregate the
/// stand-in BLS's over the attestation digest, each key counted once.
#[allow(clippy::too_many_arguments)]
pub fn attest_signed(
    list: &[RosterEntry],
    day: u32,
    round: u32,
    day_root: B32,
    history_root: B32,
    history_count: u64,
    class: u8,
    signers: &[usize],
) -> TdhAttest {
    let agree = if day_root == ZERO32 { ZERO32 } else { attest::agree_root(&day_root, &history_root, history_count) };
    let digest = attest::attest_digest(&NID, day, round, &agree, class);
    let keys: Vec<(&[u8; 48], u16)> = signers.iter().map(|&i| (&list[i].pubkey, 1)).collect();
    TdhAttest {
        day,
        round,
        day_root,
        history_root,
        history_count,
        source_class: class,
        signers: signer_bits(list.len(), signers),
        aggregate: sign(&digest, &keys),
    }
}

/// `item`'s TDH_ATTEST in round `round`, by the entries of the head's
/// Roster(round) at `signers`, from this node's own computation (class 1),
/// history root 0 and count 0.
pub fn attest_by(c: &Chain, item: &TdhDailyApply, round: u32, signers: &[usize]) -> TdhAttest {
    attest_signed(c.list(round), item.cycle_day, round, attest::day_root(item), ZERO32, 0, 1, signers)
}

/// [`attest_by`] by every key of the head's Roster(round).
pub fn attest_all(c: &Chain, item: &TdhDailyApply, round: u32) -> TdhAttest {
    let all: Vec<usize> = (0..c.list(round).len()).collect();
    attest_by(c, item, round, &all)
}

/// ABSTAIN for day `day` in round `round` by the entries of the head's
/// Roster(round) at `signers`.
pub fn abstain_by(c: &Chain, day: u32, round: u32, signers: &[usize]) -> TdhAttest {
    attest_signed(c.list(round), day, round, ZERO32, ZERO32, 0, 1, signers)
}

/// The test chain's six genesis validators' wallets.
pub fn validator_wallets() -> Vec<[u8; 20]> {
    (0..6).map(|i| validator(i).address()).collect()
}

/// A FAULTS item: the key at index `i` of day N0's list of `n` entries,
/// `e`, votes twice for slot 1 with two heads, alone in each vote's inline
/// description (8.5).
pub fn double_vote(i: u32, e: &RosterEntry, n: usize) -> Vec<u8> {
    let desc = Description::of(n as u32, &[(i, 1)], &[]).unwrap();
    let vote = |head: u8| {
        let vote = ChainVote {
            slot: 1,
            head: [head; 32],
            source: ChainCheckpoint { epoch: 0, root: ZERO32 },
            target: ChainCheckpoint { epoch: 0, root: ZERO32 },
            roster_root: ZERO32,
        };
        Box::new(EvidenceVote {
            vote,
            signature: sign(&vote.digest(&NID), &[(&e.pubkey, 1)]),
            parts: vec![],
            desc: desc.clone(),
        })
    };
    encode_fault_item(&Evidence::Votes { key_id: e.key_id, a: vote(1), b: vote(2) }).unwrap()
}

// ------------------------------------------- champion key creation's lists

/// The champion the test chain's lists name.
pub const LIST_CHAMPION: B32 = [0x5c; 32];

/// Start the rehearsal at slot 4 so linear vesting has a preceding day.
pub(crate) fn rehearsal_schedule(profile: Rules) -> Schedule {
    let marker = Rules { system_work_bps: 1700, ..rules() };
    sched(vec![Entry::new(1, marker.params(), 4, T0 + DAY_MS)]).map_rule_sets(|r| {
        if r.system_work_bps == marker.system_work_bps {
            logs_clock(profile.clone())
        } else {
            r.clone()
        }
    })
}

/// The full Rule 19 rehearsal on the logs' clock, including CHAMPION_LIST.
pub fn list_sched() -> Schedule {
    rehearsal_schedule(Rules::rule19_devnet(NID))
}

impl Chain {
    /// The chain on `list_sched`, `LIST_CHAMPION` a champion released at
    /// T0, and the wallet that holds the next day's roster entry `index`, with
    /// 100 $fake6529 at its address for its fees.
    pub fn listing(index: u32) -> (Chain, Wallet) {
        let mut c = Chain::new(list_sched());
        let champion = typed::Champion { founder: [0x5d; 32], ..typed::Champion::default() };
        typed::put(&mut c.state, &keys::champion(&LIST_CHAMPION), &champion).unwrap();
        let release = typed::ChampionRelease { slot: 0, time_ms: T0 };
        typed::put(&mut c.state, &keys::champion_release(&LIST_CHAMPION), &release).unwrap();
        let list = chain_tx::ops::code::CHAMPION_LIST;
        assert!(!c.sched.rules_at(3).unwrap().accepts_op(list, 1));
        let active = c.sched.rules_at(4).unwrap();
        assert!(active.private_full_19() && active.accepts_op(list, 1));
        // The block at slot 3 runs the roster fix at slot 2 for the next day.
        c.apply(&c.build(3, Body::default()));
        let w = holder_of(&c.list(N0 + 1)[index as usize]);
        let (holder, fake) = (address_word(&w.address()), chain_tx::ids::asset_fake6529());
        chain_exec::money::credit(&mut c.state, keys::HolderKind::Address, &holder, &fake, 100 * 10u128.pow(18))
            .unwrap();
        (c, w)
    }
}

/// CHAMPION_LIST of `LIST_CHAMPION`'s term 0 by `from` at principal zero,
/// from the next day's roster index `index`, valid for a minute from slot
/// `slot`'s start: a first list as step 6 takes it.
pub fn list_tx(from: &Wallet, index: u32, slot: u64) -> Vec<u8> {
    let at = T0 + slot * SLOT_MS;
    let h = chain_tx::header::TxHeader {
        rule_version: 19,
        principal: ZERO32,
        key_type: 1,
        key_id: from.key_id(),
        nonce: 0,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
        max_work: 400_000,
        tip_per_ru: 1_000_000_000,
        ..chain_tx::header::TxHeader::default()
    };
    let list = chain_tx::champion_keys::ChampionList {
        champion: LIST_CHAMPION,
        term: 0,
        seat_table: [0x22; 32],
        attempt: 1,
        step: 1,
        turn: 1,
        digest: [0x33; 32],
        mark: 0,
        sender_day: N0 + 1,
        sender_index: index,
        seats: vec![0xff],
        out: vec![0x01],
        endorsers: vec![0xff],
        signature: vec![0xaa; 96],
    };
    let op = chain_tx::ops::Op::ChampionList(Box::new(list));
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header: h, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![from.entry(&id)];
    tx.encode().unwrap()
}
