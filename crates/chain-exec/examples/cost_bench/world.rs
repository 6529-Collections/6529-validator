//! The state the cases run on: filler records so the tree has the depth of
//! a chain with `records` records, the day's TDH lists, and helpers that
//! build identities, shared accounts and signed transactions.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::bindings;
use chain_exec::numbers;
use chain_exec::params::DAY_MS;
use chain_exec::tdh::{Actor, HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{self, AddressBinding, Balance, BindingScan, BoundAt, Meta, Principal, RatingScan, TdhDay};
use chain_exec::{Block, Env, Params};
use chain_state::keys::{self, HolderKind};
use chain_state::{records, State};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, keccak256, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ids;
use chain_tx::ops::Op;
use chain_tx::rules::{RuleSetKind, Rules};
use chain_tx::shared::{node, Policy, PolicyMember, PolicyNode};
use chain_tx::testing::{SessionKey as EdKey, Wallet};
use serde_json::{json, Value as Json};

pub const NET: B32 = [0x65; 32];
/// The day the cases run on: a multiple of 7, so a binding pass of it has
/// a weekly phase.
pub const DAY: u32 = 20_797;
/// The proposals' snapshot day: a list of its own, so a scenario that
/// changes DAY's lists leaves the proposals' wallet root alone.
pub const SNAPSHOT_DAY: u32 = DAY - 1;
/// Noon of DAY.
pub const NOW: u64 = DAY as u64 * DAY_MS + 43_200_000;
pub const HEIGHT: u64 = 1_000_000;
pub const ONE: u128 = 1_000_000_000_000_000_000;

/// The `maxWork` the next headers carry: maxTxWork, 6,000,000 in both rule
/// sets (`ops::build` reads it from the rules), unless a block sets the
/// least its transaction needs.
pub static MAX_WORK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(6_000_000);

pub fn block() -> Block {
    Block { height: HEIGHT, time_ms: NOW }
}

pub fn h32(tag: &str, i: u64) -> B32 {
    keccak256(format!("cost_bench {tag} {i}").as_bytes())
}

pub fn addr(tag: &str, i: u64) -> [u8; 20] {
    let h = h32(tag, i);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    a
}

pub fn wallet(tag: &str, i: u64) -> Wallet {
    Wallet::from_seed(format!("cost_bench wallet {tag} {i}").as_bytes())
}

pub fn ed_key(tag: &str, i: u64) -> EdKey {
    EdKey::from_seed(format!("cost_bench ed25519 {tag} {i}").as_bytes())
}

/// A 36-byte CID (CIDv1, raw, sha2-256), the form `ids::is_cid` takes.
pub fn cid(b: u8) -> Vec<u8> {
    [&[0x01, 0x55, 0x12, 0x20][..], &[b; 32]].concat()
}

/// A 15-byte handle, the longest.
pub fn handle(tag: &str, i: u64) -> String {
    let h = h32(tag, i);
    let mut s: String = h.iter().map(|b| (b'a' + b % 26) as char).take(15).collect();
    s.replace_range(0..1, "z");
    s
}

pub fn lone_cid(a: &[u8; 20]) -> B32 {
    chain_exec::handlers::proposal::lone_cluster(a)
}

pub struct World {
    pub s: State,
    /// The day's wallet list, by address.
    pub leaves: BTreeMap<[u8; 20], TdhLeaf>,
    pub changes: BTreeSet<[u8; 20]>,
    pub pairs: BTreeSet<([u8; 20], [u8; 20])>,
    pub actors: BTreeMap<[u8; 20], Actor>,
    pub held: HeldLists,
    /// Rule version 1's: BALANCE_TRANSFER's case and its block (block.rs).
    /// The system scenarios run under rule set L's, `later_params`
    /// (system.rs); the settle and the roster's cases build their own
    /// state under rule version 1 (settle.rs, roster.rs).
    pub params: Params,
    pub rules: Rules,
    /// Rule set L's, `Rules::with_later_ops`, the one rule set that runs
    /// the later rule versions' operations: their cases run under it, at
    /// its prices (`rule_set_of`). The profile statements are opened in it
    /// (D192).
    pub later_params: Params,
    pub later: Rules,
    /// Filler principals, for scenarios that need many.
    pub filler: u64,
}

impl World {
    /// A state of about `records` records: filler identities of one bound
    /// wallet each, every one numbered, with a balance; one in ten of their
    /// wallets in the day's list.
    pub fn new(records: u64) -> World {
        let mut s = State::new();
        let per = 8;
        let n = records / per;
        let mut leaves = BTreeMap::new();
        for i in 0..n {
            let p = h32("filler principal", i);
            let a = addr("filler wallet", i);
            let pr = Principal { kind: 1, status: 1, wallets: 1, anchor: a, created_height: 1, ..Principal::default() };
            typed::put(&mut s, &keys::principal(&p), &pr).unwrap();
            let cid = lone_cid(&a);
            let b = AddressBinding { principal_id: p, via: AddressBinding::ANCHOR, cid, bound_cycle: 1, index: 0 };
            typed::put(&mut s, &keys::address_binding(&a), &b).unwrap();
            typed::put(&mut s, &keys::bound_at(&p, 0), &BoundAt { address: a }).unwrap();
            records::write(&mut s, &keys::principal_address(&p, &a), vec![]).unwrap();
            records::write(&mut s, &keys::receivable(&a), vec![]).unwrap();
            let bk = keys::balance(HolderKind::Principal, &p, &ids::asset_fake6529());
            typed::put(&mut s, &bk, &Balance { amount: ONE }).unwrap();
            numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &p, 1).unwrap();
            if i % 10 == 0 {
                let t = 1_000 + i % 5_000;
                leaves.insert(a, TdhLeaf { wallet: a, cid, identity_tdh: t, wallet_tdh: t, wallet_count: 1 });
            }
        }
        let params = Params::v1_at(NET, DAY - 30);
        let rules = Rules::v1(NET);
        assert!(params.agrees_with(&rules));
        // Rule set L, with the profile statements opened over its
        // definition (D192, `statements::open`) so their cases run under it
        // too, at its prices, until a row of the first chain carries them.
        // They add operations and grant codes alone. The identity merges
        // (P61, rule version 10, `merges::open`) likewise: their operations,
        // wallet-only, IDENTITY_MERGE_STEP's principal zero.
        let mut later = Rules::with_later_ops(NET);
        let mut opened = chain_tx::versions::Definition::of(&later);
        chain_tx::statements::open(&mut opened);
        chain_tx::merges::open(&mut opened);
        later.define(&opened);
        let later_params = Params { rules: later.clone(), ..Params::with_later_ops_at(NET, DAY - 30) };
        assert!(later_params.agrees_with(&later));
        World {
            s,
            leaves,
            changes: BTreeSet::new(),
            pairs: BTreeSet::new(),
            actors: BTreeMap::new(),
            held: HeldLists::new(),
            params,
            rules,
            later_params,
            later,
            filler: n,
        }
    }

    /// The rule set a transaction runs under: rule version 1 when its steps
    /// 1-8 admit it on this state, else rule set L, which runs every
    /// operation and shape (the coordinator's ruling of 2026-11-11: each
    /// case at its own rule set's prices). Rule version 1 runs
    /// BALANCE_TRANSFER alone, from principal zero, with no memo.
    pub fn rule_set_of(&self, bytes: &[u8]) -> RuleSetKind {
        let v1 = chain_exec::tx::admit_signed_at(&self.s, bytes, &self.rules, &block(), &chain_tx::sig::Native);
        if v1.is_ok() {
            RuleSetKind::V1
        } else {
            RuleSetKind::L
        }
    }

    /// The rule set `kind`'s rules and parameters.
    pub fn rules_of(&self, kind: RuleSetKind) -> (&Rules, &Params) {
        match kind {
            RuleSetKind::V1 => (&self.rules, &self.params),
            RuleSetKind::L => (&self.later, &self.later_params),
        }
    }

    /// The block's environment under rule set `kind`.
    pub fn env_of(&self, kind: RuleSetKind) -> Env<'_> {
        static ORDINAL: chain_exec::EntryOrdinal = chain_exec::EntryOrdinal::new();
        Env { block: block(), params: self.rules_of(kind).1, tdh: &self.held, entry_ordinal: &ORDINAL }
    }

    /// The day's lists into `held` (and the same wallet list for
    /// SNAPSHOT_DAY, the proposals' snapshot), `TdhDay[DAY]` and `Meta`,
    /// and both scans finished for DAY, so neither runs and
    /// PROPOSAL_EXECUTE's REP reads are settled.
    pub fn finalize(&mut self) {
        let (mut held, td) = self.lists(DAY);
        let snapshot = Lists { leaves: self.leaves.values().copied().collect(), ..Lists::default() };
        held.insert_lists(SNAPSHOT_DAY, snapshot).unwrap();
        self.held = held;
        typed::put(&mut self.s, &keys::tdh_day(DAY), &td).unwrap();
        typed::put(&mut self.s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
        let bs = BindingScan { finished_day: DAY, ..BindingScan::default() };
        typed::put(&mut self.s, &keys::binding_scan(), &bs).unwrap();
        let rs = typed::get::<RatingScan, _>(&self.s, &keys::rating_scan()).unwrap();
        typed::put(&mut self.s, &keys::rating_scan(), &RatingScan { finished_day: DAY, ..rs }).unwrap();
    }

    /// Day `day`'s lists as held lists and the TdhDay record of them.
    pub fn lists(&self, day: u32) -> (HeldLists, TdhDay) {
        let leaves: Vec<TdhLeaf> = self.leaves.values().copied().collect();
        let total: u64 = leaves.iter().map(|l| l.wallet_tdh).sum();
        let ids: BTreeSet<B32> = leaves.iter().map(|l| l.cid).collect();
        let lists = Lists {
            leaves,
            changes: self.changes.iter().copied().collect(),
            pairs: self.pairs.iter().copied().collect(),
            actors: self.actors.values().cloned().collect(),
        };
        let mut held = HeldLists::new();
        let d = held.insert_lists(day, lists).unwrap();
        let td = TdhDay { total_tdh: total, identity_count: ids.len() as u32, ..d.tdh_day() };
        (held, td)
    }

    pub fn leaf(&mut self, a: [u8; 20], cid: B32, identity_tdh: u64, wallet_tdh: u64, count: u8) {
        self.leaves.insert(a, TdhLeaf { wallet: a, cid, identity_tdh, wallet_tdh, wallet_count: count });
    }

    /// A principal record and its PRINCIPAL number.
    pub fn principal(&mut self, p: &B32, pr: Principal) {
        typed::put(&mut self.s, &keys::principal(p), &pr).unwrap();
        numbers::assign(&mut self.s, numbers::kind::PRINCIPAL, &ZERO32, p, 1).unwrap();
    }

    /// An ACTIVE identity with these wallets bound, senior, each its own
    /// cluster in the day's list when `leaves`, and a balance.
    pub fn identity(&mut self, p: &B32, wallets: &[[u8; 20]], leaves: bool) {
        let pr = Principal { kind: 1, status: 1, anchor: wallets[0], created_height: 1, ..Principal::default() };
        self.principal(p, pr);
        for a in wallets {
            bindings::bind(
                &mut self.s,
                p,
                a,
                AddressBinding::ANCHOR,
                lone_cid(a),
                1,
                1,
                &chain_tx::ids::asset_fake6529(),
            )
            .unwrap();
            if leaves {
                self.leaf(*a, lone_cid(a), 5_000, 5_000, 1);
            }
        }
        self.balance(HolderKind::Principal, p, 1_000_000 * ONE);
    }

    pub fn balance(&mut self, kind: HolderKind, holder: &B32, amount: u128) {
        let k = keys::balance(kind, holder, &ids::asset_fake6529());
        typed::put(&mut self.s, &k, &Balance { amount }).unwrap();
    }

    pub fn proven(&mut self, a: &[u8; 20]) {
        records::write(&mut self.s, &keys::receivable(a), vec![]).unwrap();
    }

    /// Mean and largest depth of a sample of keys' proofs.
    pub fn depth_stats(&self) -> Json {
        let mut depths = Vec::new();
        for i in (0..self.filler).step_by((self.filler / 997).max(1) as usize).take(997) {
            let p = h32("filler principal", i);
            if let Ok(pf) = self.s.prove(&keys::principal(&p)) {
                depths.push(u64::from(pf.depth));
            }
        }
        let n = depths.len().max(1) as f64;
        json!({
            "sampled": depths.len(),
            "mean": depths.iter().sum::<u64>() as f64 / n,
            "max": depths.iter().copied().max().unwrap_or(0),
        })
    }
}

/// A header at the block's time, with the largest `maxWork` a transaction
/// may carry.
pub fn header(p: B32, key_type: u8, key_id: B32, auth_ref: B32) -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal: p,
        key_type,
        key_id,
        auth_ref,
        nonce_lane: 0,
        nonce: 0,
        not_before: NOW - 60_000,
        expires_at: NOW + 60_000,
        fee_mode: 3,
        max_work: MAX_WORK.load(std::sync::atomic::Ordering::Relaxed),
        ..TxHeader::default()
    }
}

pub fn wallet_header(p: B32, w: &Wallet) -> TxHeader {
    header(p, 1, w.key_id(), ZERO32)
}

/// Who signs role 0.
pub enum Role0<'a> {
    Wallet(&'a Wallet),
    Ed(&'a EdKey),
}

/// The signed bytes of `op` under `h`: role 0, then the co-signers in
/// ascending address order.
pub fn signed(h: TxHeader, op: &Op, role0: Role0<'_>, cosigners: &[&Wallet]) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: NET,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let first: SigEntry = match role0 {
        Role0::Wallet(w) => w.entry(&id),
        Role0::Ed(k) => k.entry(&id),
    };
    let mut co: Vec<&Wallet> = cosigners.to_vec();
    co.sort_by_key(|w| w.address());
    tx.signatures = vec![first];
    tx.signatures.extend(co.iter().map(|w| w.cosigner_entry(&id)));
    tx.encode().unwrap()
}

pub fn member_node(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

pub fn at_least(k: u8, inputs: Vec<u8>) -> PolicyNode {
    PolicyNode::new(node::AT_LEAST, inputs, vec![k])
}

/// A plain rule over `n` members: a MEMBER node each, `groups` AT_LEAST
/// nodes of n of the n, and a root AT_LEAST of all the groups. Every
/// member must sign, and the strengthening check's subset sets are as
/// large as they get.
pub fn heavy_rule(n: u8, groups: u8) -> Vec<PolicyNode> {
    let mut v: Vec<PolicyNode> = (0..n).map(member_node).collect();
    for _ in 0..groups {
        v.push(at_least(n, (0..n).collect()));
    }
    v.push(at_least(groups, (n..n + groups).collect()));
    v
}

pub fn members_of(ws: &[[u8; 20]]) -> Vec<PolicyMember> {
    ws.iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect()
}

/// The largest plain policy over these members that step 6 admits: MONEY,
/// POLICY and RECOVERY each a heavy rule with as many groups as fit 2,000
/// bytes.
pub fn heavy_policy(ws: &[[u8; 20]], rules: &Rules) -> Policy {
    let n = ws.len() as u8;
    for groups in (1..=15u8).rev() {
        let p = Policy::from_rules(
            members_of(ws),
            vec![(1, heavy_rule(n, groups)), (2, heavy_rule(n, groups)), (3, heavy_rule(n, groups))],
        );
        if p.check(rules).is_ok() {
            return p;
        }
    }
    panic!("no heavy policy fits");
}

/// The members' wallets of a policy, as test wallets.
pub fn wallets(tag: &str, n: u64) -> Vec<Wallet> {
    (0..n).map(|i| wallet(tag, i)).collect()
}

pub fn addrs(ws: &[Wallet]) -> Vec<[u8; 20]> {
    ws.iter().map(Wallet::address).collect()
}
