//! Test worlds for the grant scan and the settle: grantors with TDH on
//! given days, grants opened with PTDH_GRANT's effects (P65 section 10)
//! but none of its checks, and the vote scan's progress set by hand.

use std::sync::OnceLock;

use chain_state::keys;
use chain_state::records;
use chain_state::State;
use chain_tx::hash::{address_word, keccak256, B32};
use chain_tx::ptdh_ops::GrantScope;
use chain_tx::work::Prices;

use super::book;
use super::holder::{ADDRESS, PRINCIPAL};
use super::key::{ALL_DECISIONS, DECISION, UNLIMITED, WAVE};
use super::list::{LAPSE, SETTLE};
use super::phase::NONE;
use super::scan::{self, Cx, Scanned, Work};
use super::settle::{self, Settled};
use super::status::{ACTIVE, PENDING};
use crate::decisions::status as decision_status;
use crate::tdh::{HeldLists, Lists, TdhLeaf};
use crate::typed::{
    self, BindingScan, Decision, Meta, Principal, PtdhGrant, PtdhGrantAt, PtdhGrantorAt, PtdhNarrowAt, PtdhOut,
    PtdhScan, PtdhScope, VoteScan, Wave,
};

/// The pTDH row's price table, at which the tests price units.
pub fn prices() -> &'static Prices {
    static PRICES: OnceLock<&'static Prices> = OnceLock::new();
    PRICES.get_or_init(|| chain_tx::rules::Rules::ptdh_preview([0; 32]).prices())
}

/// The units' prices at `prices()`.
pub fn work() -> Work {
    Work::of(prices())
}

/// The pTDH row's `grantScanWaitMs`.
pub fn wait_ms() -> u64 {
    static WAIT: OnceLock<u64> = OnceLock::new();
    *WAIT.get_or_init(|| chain_tx::rules::Rules::ptdh_preview([0; 32]).grant_scan_wait_ms)
}

/// A wave's id and its decisions' ids, by small numbers.
pub fn wave_id(n: u8) -> B32 {
    [0x50, n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
}

pub fn decision_id(n: u8) -> B32 {
    [0xd0, n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
}

/// An identity's id.
pub fn identity(n: u8) -> B32 {
    let mut id = [0u8; 32];
    id[0] = 0x1d;
    id[31] = n;
    id
}

/// A wallet address; ascending in `n`, as day lists need.
pub fn wallet(n: u8) -> [u8; 20] {
    let mut w = [0u8; 20];
    w[0] = 0xa0;
    w[19] = n;
    w
}

/// A grant id.
pub fn grant_id(n: u32) -> B32 {
    let mut id = [0u8; 32];
    id[0] = 0x6a;
    id[28..].copy_from_slice(&n.to_be_bytes());
    id
}

/// Scopes by their parts.
pub fn scope(flags: u8, waves: &[u8], decisions: &[u8]) -> GrantScope {
    GrantScope {
        flags,
        categories: vec![],
        rep_waves: vec![],
        waves: waves.iter().map(|n| wave_id(*n)).collect(),
        decisions: decisions.iter().map(|n| decision_id(*n)).collect(),
    }
}

/// A test world: state, the TDH day lists, and the day execution reads.
pub struct World {
    pub s: State,
    pub held: HeldLists,
    /// Each day's leaves, kept so a later wallet joins the day's list.
    leaves: Vec<(u32, Vec<TdhLeaf>)>,
    pub now_ms: u64,
}

impl Default for World {
    fn default() -> World {
        World::new()
    }
}

impl World {
    pub fn new() -> World {
        World { s: State::new(), held: HeldLists::new(), leaves: vec![], now_ms: 0 }
    }

    /// Day `day` is the one execution reads, and the pTDH row activates on
    /// it.
    pub fn activate(&mut self, day: u32) {
        self.day(day);
        scan::activate_row(&mut self.s).unwrap();
    }

    /// Identity `p` with its wallets, each in a cluster of its own.
    pub fn identity(&mut self, p: &B32, wallets: &[[u8; 20]]) {
        let pr = Principal { kind: 1, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut self.s, &keys::principal(p), &pr).unwrap();
        for w in wallets {
            let cid = keccak256(w);
            crate::bindings::bind(&mut self.s, p, w, 1, cid, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        }
    }

    /// Wallet `w`'s own TDH on `day`, in a cluster of its own.
    pub fn tdh(&mut self, day: u32, w: [u8; 20], tdh: u64) {
        let leaf = TdhLeaf { wallet: w, cid: keccak256(&w), identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 };
        let i = match self.leaves.iter().position(|(d, _)| *d == day) {
            Some(i) => i,
            None => {
                self.leaves.push((day, vec![]));
                self.leaves.len() - 1
            }
        };
        let day_leaves = &mut self.leaves[i].1;
        day_leaves.retain(|l| l.wallet != w);
        day_leaves.push(leaf);
        day_leaves.sort_by_key(|l| l.wallet);
        let lists = Lists { leaves: day_leaves.clone(), ..Lists::default() };
        let d = self.held.insert_lists(day, lists).unwrap();
        typed::put(&mut self.s, &keys::tdh_day(day), &d.tdh_day()).unwrap();
    }

    /// Day `day` is the one execution reads, and the binding step has
    /// finished it.
    pub fn day(&mut self, day: u32) {
        typed::put(&mut self.s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
        let bs = BindingScan { finished_day: day, ..BindingScan::default() };
        typed::put(&mut self.s, &keys::binding_scan(), &bs).unwrap();
    }

    /// The day execution reads.
    pub fn m(&self) -> u32 {
        typed::get::<Meta, _>(&self.s, &keys::meta()).unwrap().tdh_cycle_current
    }

    /// The vote scan: `finished` its last finished day, and a scan of
    /// `scanning` under way.
    pub fn votes(&mut self, finished: u32, scanning: Option<u32>) {
        let vs = VoteScan {
            finished_day: finished,
            scanning: u8::from(scanning.is_some()),
            scan_day: scanning.unwrap_or(0),
            ..VoteScan::default()
        };
        typed::put(&mut self.s, &keys::vote_scan(), &vs).unwrap();
    }

    /// A PUBLISHED decision `d` in wave `w`, the wave OPEN.
    pub fn decision(&mut self, d: u8, w: u8) {
        let wv = Wave { status: chain_tx::wave_ops::wave::OPEN, ..Wave::default() };
        typed::put(&mut self.s, &keys::wave(&wave_id(w)), &wv).unwrap();
        let dc = Decision { wave_id: wave_id(w), status: decision_status::PUBLISHED, ..Decision::default() };
        typed::put(&mut self.s, &keys::decision(&decision_id(d)), &dc).unwrap();
    }

    /// Opens grant `id` as PTDH_GRANT's effects do: PENDING with a SETTLE
    /// entry when its scope has a decision family, else ACTIVE; a LAPSE
    /// entry for an end day; `decPeak` raised.
    pub fn grant(&mut self, id: B32, grantor: &B32, grantee: (u8, B32), sc: &GrantScope, amount: u64, end_day: u32) {
        let s = &mut self.s;
        let m = typed::get::<Meta, _>(&*s, &keys::meta()).unwrap().tdh_cycle_current;
        let scope_id = sc.scope_id();
        let sk = keys::ptdh_scope(&scope_id);
        let mut scope = typed::get::<PtdhScope, _>(&*s, &sk).unwrap();
        scope.refs += 1;
        scope.scope = sc.clone();
        typed::put(s, &sk, &scope).unwrap();
        let fam = sc.families();
        let mut h = book::holder(&*s, PRINCIPAL, grantor).unwrap();
        if h.grants_out == 0 {
            let mut ps = typed::get::<PtdhScan, _>(&*s, &keys::ptdh_scan()).unwrap();
            typed::put(s, &keys::ptdh_grantor_at(ps.grantors), &PtdhGrantorAt { grantor: *grantor }).unwrap();
            h.grantor_at = ps.grantors;
            ps.grantors += 1;
            typed::put(s, &keys::ptdh_scan(), &ps).unwrap();
        }
        let list_index = h.grants_out;
        typed::put(s, &keys::ptdh_grant_at(grantor, list_index), &PtdhGrantAt { grant_id: id }).unwrap();
        h.grants_out += 1;
        if fam.rep {
            h.out_rep += amount;
        }
        if fam.nic {
            h.out_nic += amount;
        }
        if fam.wave_rep {
            h.out_wave_rep += amount;
        }
        super::put_holder(s, PRINCIPAL, grantor, &h).unwrap();
        for (kind, key) in sc.vote_keys() {
            let mut h = book::holder(&*s, PRINCIPAL, grantor).unwrap();
            match kind {
                UNLIMITED => h.out_u += amount,
                ALL_DECISIONS => h.out_a += amount,
                _ => {
                    let ok = keys::ptdh_out(grantor, kind, &key);
                    let mut o = typed::get::<PtdhOut, _>(&*s, &ok).unwrap();
                    if !records::exists(&*s, &ok).unwrap() {
                        o.narrow_index = h.narrow_keys;
                        o.wave_id = match kind {
                            DECISION => typed::get::<Decision, _>(&*s, &keys::decision(&key)).unwrap().wave_id,
                            _ => [0; 32],
                        };
                        let na = PtdhNarrowAt { kind, id: key };
                        typed::put(s, &keys::ptdh_narrow_at(grantor, h.narrow_keys), &na).unwrap();
                        h.narrow_keys += 1;
                    }
                    o.amount += amount;
                    o.grants += 1;
                    typed::put(s, &ok, &o).unwrap();
                }
            }
            super::put_holder(s, PRINCIPAL, grantor, &h).unwrap();
        }
        // decPeak, raised over the scope's narrow keys from live amounts.
        let p = self.narrow_peak(grantor, sc);
        let s = &mut self.s;
        let mut h = book::holder(&*s, PRINCIPAL, grantor).unwrap();
        h.dec_peak = h.dec_peak.max(p);
        super::put_holder(s, PRINCIPAL, grantor, &h).unwrap();
        let votes = fam.decisions;
        let mut g = PtdhGrant {
            grantor: *grantor,
            grantee_kind: grantee.0,
            grantee: grantee.1,
            scope_id,
            amount,
            end_day,
            status: if votes { PENDING } else { ACTIVE },
            list_index,
            ..PtdhGrant::default()
        };
        if votes {
            g.settle_day = book::settle_day(&*s, m).unwrap();
            book::append(s, SETTLE, g.settle_day, &id).unwrap();
        }
        if end_day != 0 {
            book::append(s, LAPSE, end_day, &id).unwrap();
        }
        typed::put(s, &keys::ptdh_grant(&id), &g).unwrap();
        records::write(s, &keys::ptdh_by_grantee(grantee.0, &grantee.1, &id), vec![]).unwrap();
    }

    /// PTDH_GRANT's P over `sc`'s narrow keys, live amounts only.
    fn narrow_peak(&self, grantor: &B32, sc: &GrantScope) -> u64 {
        let out = |kind: u8, id: &B32| typed::get::<PtdhOut, _>(&self.s, &keys::ptdh_out(grantor, kind, id)).unwrap();
        let h = book::holder(&self.s, PRINCIPAL, grantor).unwrap();
        let decisions_of = |w: &B32| -> u64 {
            (0..h.narrow_keys)
                .map(|i| typed::get::<PtdhNarrowAt, _>(&self.s, &keys::ptdh_narrow_at(grantor, i)).unwrap())
                .filter(|na| na.kind == DECISION)
                .map(|na| out(DECISION, &na.id))
                .filter(|o| o.wave_id == *w)
                .map(|o| o.amount)
                .max()
                .unwrap_or(0)
        };
        let mut p = 0u64;
        for w in &sc.waves {
            p = p.max(out(WAVE, w).amount + decisions_of(w));
        }
        for d in &sc.decisions {
            let w = typed::get::<Decision, _>(&self.s, &keys::decision(d)).unwrap().wave_id;
            p = p.max(out(WAVE, &w).amount + out(DECISION, d).amount);
        }
        p
    }

    /// A principal grantee.
    pub fn to(n: u8) -> (u8, B32) {
        (PRINCIPAL, identity(n))
    }

    /// A wallet grantee.
    pub fn to_wallet(w: [u8; 20]) -> (u8, B32) {
        (ADDRESS, address_word(&w))
    }

    /// One block of the grant scan, at the pTDH row's `grantScanWaitMs`.
    /// P69's records are defined while a test injects them
    /// (`signer::inject`).
    pub fn scan(&mut self, budget: u64) -> Scanned {
        let p69 = super::signer::defined(&chain_tx::rules::Rules::v1([0; 32]));
        let cx = Cx { now_ms: self.now_ms, inputs: &self.held, work: work(), p69, wait_ms: wait_ms() };
        scan::step(&mut self.s, &cx, budget).unwrap()
    }

    /// Grant scan blocks until the scan of the day execution reads ends.
    pub fn scan_day(&mut self) -> Vec<scan::Unit> {
        let mut units = vec![];
        for _ in 0..10_000 {
            units.extend(self.scan(2_000_000).units);
            let sc = self.ptdh_scan();
            if sc.phase == NONE && sc.finished_day >= self.m() {
                return units;
            }
        }
        panic!("the grant scan never finished");
    }

    /// One block of the settle.
    pub fn settle(&mut self, budget: u64) -> Settled {
        settle::step(&mut self.s, &work(), budget).unwrap()
    }

    /// The vote scan of `day` finishes, then the settle walks every day it
    /// may.
    pub fn settle_after_votes(&mut self, day: u32) -> Vec<settle::Unit> {
        self.votes(day, None);
        let mut units = vec![];
        for _ in 0..10_000 {
            let done = self.settle(2_000_000);
            if done.units.is_empty() && self.ptdh_scan().settle_cursor > day {
                return units;
            }
            units.extend(done.units);
        }
        panic!("the settle never caught up");
    }

    pub fn ptdh_scan(&self) -> PtdhScan {
        typed::get(&self.s, &keys::ptdh_scan()).unwrap()
    }

    pub fn grant_of(&self, id: &B32) -> Option<PtdhGrant> {
        records::exists(&self.s, &keys::ptdh_grant(id))
            .unwrap()
            .then(|| typed::get::<PtdhGrant, _>(&self.s, &keys::ptdh_grant(id)).unwrap())
    }

    pub fn amount(&self, id: &B32) -> u64 {
        self.grant_of(id).map_or(0, |g| g.amount)
    }

    pub fn out(&self, grantor: &B32, kind: u8, id: &B32) -> PtdhOut {
        typed::get(&self.s, &keys::ptdh_out(grantor, kind, id)).unwrap()
    }

    pub fn holder(&self, kind: u8, id: &B32) -> typed::PtdhHolder {
        book::holder(&self.s, kind, id).unwrap()
    }
}
