//! A test world for pTDH's integration: identities with bound wallets and
//! TDH on one day, two waves with a decision each (the Memes and a photo
//! contest), and pTDH records as a grant leaves them, so a credit, a
//! rating or a binding can be read against them.

use chain_state::keys;
use chain_state::state::StateWrite;
use chain_state::State;
use chain_tx::hash::{address_word, B32};
use chain_tx::header::TxHeader;
use chain_tx::rules::Rules;
use chain_tx::wave_ops as wo;

use super::{holder, key, mask};
use crate::decisions::{entry_status, phase, status, CREDIT_TDH, NATIVE, SCOPE_DECISION};
use crate::error::Fail;
use crate::handlers::testkit::{cx, BLOCK};
use crate::handlers::Cx;
use crate::meter::Meter;
use crate::params::Params;
use crate::signer::Signer;
use crate::tdh::{HeldLists, TdhLeaf};
use crate::typed::{
    self, AddressBinding, AuthorEntries, BoundAt, Decision, DecisionEntryAt, Entry, MembershipLog, Meta, Principal,
    PtdhHolder, PtdhIn, PtdhOut, TdhDay, Wave,
};

/// BLOCK's cycle day, so no TDH credit is stale.
pub const DAY: u32 = 20_833;
pub const W_MEMES: B32 = [0x51; 32];
pub const W_PHOTO: B32 = [0x52; 32];
pub const D_MEMES: B32 = [0xd1; 32];
pub const D_PHOTO: B32 = [0xd2; 32];
pub const E_MEMES: B32 = [0xe1; 32];
pub const E_PHOTO: B32 = [0xe2; 32];
/// An author of the entries, whose votes are not under test.
const AUTHOR: B32 = [0xa9; 32];

/// The pTDH row's rule set, and row 7's, which has no pTDH.
pub fn ptdh_params() -> Params {
    Params::new(Rules::ptdh_preview([0; 32]))
}

pub fn row7_params() -> Params {
    Params::new(Rules::row7_preview([0; 32]))
}

pub struct World {
    pub s: State,
    pub lists: HeldLists,
    leaves: Vec<TdhLeaf>,
    /// The TDH days held, each with every wallet's TDH as given.
    days: Vec<u32>,
}

impl Default for World {
    fn default() -> World {
        World::new()
    }
}

impl World {
    /// Meta on DAY, both waves OPEN with one PUBLISHED decision each,
    /// crediting TDH in DECISION scope, each with one ACTIVE entry.
    pub fn new() -> World {
        let mut s = State::new();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
        for (w, d, e) in [(W_MEMES, D_MEMES, E_MEMES), (W_PHOTO, D_PHOTO, E_PHOTO)] {
            let wave = Wave { version: 1, controller: AUTHOR, wave_type: 1, status: wo::wave::OPEN, ..Wave::default() };
            typed::put(&mut s, &keys::wave(&w), &wave).unwrap();
            let dec = Decision {
                wave_id: w,
                config_version: 1,
                status: status::PUBLISHED,
                frozen: true,
                origin: NATIVE,
                config: config(),
                next_result_time: BLOCK.time_ms + 86_400_000,
                phase: phase::OPEN,
                active_entries: 1,
                ..Decision::default()
            };
            typed::put(&mut s, &keys::decision(&d), &dec).unwrap();
            let entry = Entry {
                decision_id: d,
                author: AUTHOR,
                version: 1,
                origin: NATIVE,
                manifest_hash: [0x4d; 32],
                status: entry_status::ACTIVE,
                t_last: BLOCK.time_ms - 1_000,
                created_ms: BLOCK.time_ms - 1_000,
                ..Entry::default()
            };
            typed::put(&mut s, &keys::entry(&e), &entry).unwrap();
            typed::put(&mut s, &keys::decision_entry_at(&d, 0), &DecisionEntryAt { entry_id: e }).unwrap();
            typed::put(&mut s, &keys::author_entries(&d, &AUTHOR), &AuthorEntries { active: 1 }).unwrap();
        }
        let mut w = World { s, lists: HeldLists::new(), leaves: Vec::new(), days: vec![DAY] };
        w.seal();
        w
    }

    /// Identity p, ACTIVE, with `wallets` bound in order, each holding its
    /// TDH on DAY as a cluster of its own.
    pub fn identity(&mut self, p: B32, wallets: &[([u8; 20], u64)]) {
        let pr = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            anchor: wallets[0].0,
            wallets: wallets.len() as u8,
            ..Principal::default()
        };
        typed::put(&mut self.s, &keys::principal(&p), &pr).unwrap();
        // The log counts the wallets bound, which an unbinding lowers.
        let log = crate::membership::log(&self.s).unwrap();
        let more = MembershipLog { wallets: log.wallets + wallets.len() as u32, ..log };
        typed::put(&mut self.s, &keys::membership_log(), &more).unwrap();
        for (i, (w, tdh)) in wallets.iter().enumerate() {
            let b = AddressBinding { principal_id: p, via: 8, index: i as u8, ..AddressBinding::default() };
            typed::put(&mut self.s, &keys::address_binding(w), &b).unwrap();
            typed::put(&mut self.s, &keys::bound_at(&p, i as u8), &BoundAt { address: *w }).unwrap();
            self.wallet(*w, *tdh);
        }
    }

    /// Wallet w holds `tdh` on DAY, as a cluster of its own; bound to no one
    /// unless `identity` binds it.
    pub fn wallet(&mut self, w: [u8; 20], tdh: u64) {
        self.leaves.retain(|l| l.wallet != w);
        let mut cid = [0xc0; 32];
        cid[..20].copy_from_slice(&w);
        self.leaves.push(TdhLeaf { wallet: w, cid, identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 });
        self.seal();
    }

    /// DAY's lists over every wallet given so far, and their roots in state.
    fn seal(&mut self) {
        let mut leaves = self.leaves.clone();
        leaves.sort_by_key(|l| l.wallet);
        let mut lists = HeldLists::new();
        for day in self.days.clone() {
            let (wallet_root, changes_root) = lists.insert(day, leaves.clone(), vec![]).unwrap();
            let td = TdhDay { wallet_root, wallet_count: leaves.len() as u32, changes_root, ..TdhDay::default() };
            typed::put(&mut self.s, &keys::tdh_day(day), &td).unwrap();
        }
        self.lists = lists;
    }

    /// Day `day` applies with every wallet's TDH as before, and the binding
    /// step has finished it: execution reads it from now on.
    pub fn advance(&mut self, day: u32) {
        self.days.push(day);
        self.seal();
        typed::put(&mut self.s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
        let bs = crate::typed::BindingScan { finished_day: day, ..Default::default() };
        typed::put(&mut self.s, &keys::binding_scan(), &bs).unwrap();
    }

    /// Grantor g's decision `out` under key (kind, id) rises by `live` and
    /// `held`, as a grant does, and a cut or revoke then moves to held.
    pub fn out(&mut self, g: &B32, kind: u8, id: &B32, live: u64, held: u64) {
        out(&mut self.s, g, kind, id, live, held);
    }

    /// Holder (hk, id)'s `in` under key (kind, k_id) rises by `amount`, as
    /// a grant's settle adds it.
    pub fn grant_in(&mut self, hk: u8, id: &B32, kind: u8, k_id: &B32, amount: u64) {
        grant_in(&mut self.s, hk, id, kind, k_id, amount);
    }
}

/// `World::out` over any state.
pub fn out(s: &mut dyn StateWrite, g: &B32, kind: u8, id: &B32, live: u64, held: u64) {
    let hk = keys::ptdh_holder(holder::PRINCIPAL, g);
    let mut h = typed::get::<PtdhHolder, _>(&*s, &hk).unwrap();
    h.grants_out += 1;
    match kind {
        key::UNLIMITED => (h.out_u, h.held_u) = (h.out_u + live, h.held_u + held),
        key::ALL_DECISIONS => (h.out_a, h.held_a) = (h.out_a + live, h.held_a + held),
        _ => {
            let ok = keys::ptdh_out(g, kind, id);
            let mut o = typed::get::<PtdhOut, _>(&*s, &ok).unwrap();
            if o == PtdhOut::default() {
                o.narrow_index = h.narrow_keys;
                h.narrow_keys += 1;
            }
            o.amount += live;
            o.held += held;
            o.grants += 1;
            typed::put(s, &ok, &o).unwrap();
        }
    }
    typed::put(s, &hk, &h).unwrap();
}

/// `World::grant_in` over any state, with the receiving mask's upkeep.
pub fn grant_in(s: &mut dyn StateWrite, hk: u8, id: &B32, kind: u8, k_id: &B32, amount: u64) {
    let k = keys::ptdh_holder(hk, id);
    let mut h = typed::get::<PtdhHolder, _>(&*s, &k).unwrap();
    let before = h.in_keys;
    match kind {
        key::UNLIMITED => {
            h.in_keys += u32::from(h.in_u == 0);
            h.in_u += amount;
        }
        key::ALL_DECISIONS => {
            h.in_keys += u32::from(h.in_a == 0);
            h.in_a += amount;
        }
        _ => {
            let ik = keys::ptdh_in(hk, id, kind, k_id);
            let mut r = typed::get::<PtdhIn, _>(&*s, &ik).unwrap();
            h.in_keys += u32::from(r == PtdhIn::default());
            r.amount += amount;
            r.grants += 1;
            typed::put(s, &ik, &r).unwrap();
        }
    }
    super::put_holder(s, hk, id, &h).unwrap();
    if before == 0 && h.in_keys > 0 {
        mask::in_keys_changed(s, hk, id, true).unwrap();
    }
}

/// Every decision's configuration: a RANK decision crediting TDH, DECISION
/// scope.
pub fn config() -> wo::DecisionConfig {
    wo::DecisionConfig {
        kind: 1,
        credit_source: CREDIT_TDH,
        credit_scope: SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -10_000_000,
        max_vote: 10_000_000,
        first_result: BLOCK.time_ms + 86_400_000,
        gaps: vec![86_400_000],
        rolling: true,
        winners_per_result: 1,
        max_entries_per_author: 3,
        ballots: 1,
        ..wo::DecisionConfig::default()
    }
}

/// The header and signer of identity p's wallet w.
pub fn signed_by(p: B32, w: [u8; 20]) -> (TxHeader, Signer) {
    (
        TxHeader { principal: p, key_type: 1, key_id: address_word(&w), ..TxHeader::default() },
        Signer::Wallet { address: w },
    )
}

/// Runs `f` as a handler of identity p signed by its wallet w, under
/// `params`, on the world's TDH: its result and the work it added.
pub fn run_as<F>(
    w: &World,
    s: &mut dyn StateWrite,
    p: B32,
    wallet: [u8; 20],
    params: &Params,
    f: F,
) -> (Result<(), Fail>, u64)
where
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    let (h, signer) = signed_by(p, wallet);
    let m = Meter::unlimited();
    let ordinal = crate::EntryOrdinal::new();
    let c = Cx { tdh: &w.lists, meter: &m, entry_ordinal: &ordinal, ..cx(&h, &signer, params) };
    (f(s, &c), m.op_work())
}

/// VOTE_SET of `amount` on decision d's entry e, as identity p's wallet.
pub fn vote(
    w: &World,
    s: &mut dyn StateWrite,
    p: B32,
    wallet: [u8; 20],
    params: &Params,
    (d, e): (B32, B32),
    amount: i64,
) -> (Result<(), Fail>, u64) {
    let prior = typed::get::<crate::typed::Vote, _>(&*s, &keys::vote(&p, &d, &e)).unwrap().updated_height;
    let o = wo::VoteSet {
        decision_id: d,
        expected_config_version: 1,
        entry_id: e,
        amount,
        prior_vote_version: prior,
        budget_scope: SCOPE_DECISION,
    };
    run_as(w, s, p, wallet, params, |s, c| crate::handlers::decisions::vote_set(s, c, &o))
}
