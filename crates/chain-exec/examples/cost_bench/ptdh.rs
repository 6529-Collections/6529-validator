//! pTDH's compute (P65 section 12): the work a PTDH_GRANT does for each
//! grantee, a grant's deletion unit, and each record operation alone, on
//! the bench's state, through the pTDH records' typed writes (`typed::ptdh`)
//! and the meter a handler uses. Reads are priced cold apart (5.4), so each
//! case reports its warm reads, and its compute is its median less those
//! reads at this run's own present and absent read rates, as 5.4 took
//! BALANCE_TRANSFER's.

use std::collections::BTreeSet;
use std::hint::black_box;

use chain_exec::meter::{Meter, Metered};
use chain_exec::typed::{
    self, PtdhGrant, PtdhGrantAt, PtdhGrantorAt, PtdhHolder, PtdhList, PtdhNarrowAt, PtdhOut, PtdhScope,
};
use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_state::Overlay;
use chain_tx::hash::{keccak256, B32};
use chain_tx::ids;
use chain_tx::ptdh_ops::{key, GrantScope};
use serde_json::{json, Value as Json};

use crate::harness::{time, us, Stats};
use crate::world::*;

/// PtdhGrant's family, the object kind of a grant id (P65 section 10).
const GRANT_KIND: u16 = 0x0811;
/// One transaction's grantees, timed together.
const GRANTEES: u32 = 100;
/// A scope's most narrow keys (`maxScopeItems`).
const K: u32 = 8;
/// The day lists (P65 3): 1 LAPSE, 2 SETTLE.
const LAPSE: u8 = 1;
const SETTLE: u8 = 2;
const PRINCIPAL: u8 = 1;

pub struct PtdhCase {
    pub name: &'static str,
    /// Units per timed run; the stats are per run.
    pub per_run: u64,
    pub present_reads: u64,
    pub absent_reads: u64,
    pub writes: u64,
    pub stats: Stats,
}

impl PtdhCase {
    pub fn each_ns(&self) -> f64 {
        self.stats.median() as f64 / self.per_run as f64
    }

    /// The case's compute a unit: its median less its warm reads at this
    /// run's rates.
    pub fn compute_ns(&self, present_ns: f64, absent_ns: f64) -> f64 {
        let reads =
            (self.present_reads as f64 * present_ns + self.absent_reads as f64 * absent_ns) / self.per_run as f64;
        (self.each_ns() - reads).max(0.0)
    }

    pub fn json(&self, present_ns: f64, absent_ns: f64) -> Json {
        json!({
            "name": self.name,
            "perRun": self.per_run,
            "presentReadsPerRun": self.present_reads,
            "absentReadsPerRun": self.absent_reads,
            "writesPerRun": self.writes,
            "time": self.stats.json(),
            "nsEachMedian": self.each_ns(),
            "computeNsEach": self.compute_ns(present_ns, absent_ns),
        })
    }

    pub fn print(&self, present_ns: f64, absent_ns: f64) {
        println!(
            "ptdh: {:<64} {:>9.2} us each, compute {:>9.2} us ({} writes, {} present and {} absent reads a run of {})",
            self.name,
            us(self.stats.median()) / self.per_run as f64,
            self.compute_ns(present_ns, absent_ns) / 1_000.0,
            self.writes,
            self.present_reads,
            self.absent_reads,
            self.per_run,
        );
    }
}

fn tag(s: &str, u: u32, j: u32) -> B32 {
    h32(&format!("ptdh {s} {u}"), u64::from(j))
}

/// A grant with every field set, as a live one holds them.
fn grant(id: &B32, n: u32) -> PtdhGrant {
    PtdhGrant {
        grantor: keccak256(id),
        grantee_kind: PRINCIPAL,
        grantee: *id,
        scope_id: keccak256(&id[..16]),
        amount: 10_000 + u64::from(n),
        held: 1_000,
        used_rep: 7,
        used_nic: 8,
        used_wave_rep: 9,
        end_day: DAY + 30,
        status: 2,
        votes_ended: 0,
        settle_day: DAY + 1,
        cut_day: DAY - 1,
        list_index: n,
    }
}

/// A grantor's summary with every field set.
fn holder(n: u32) -> PtdhHolder {
    let x = 1_000_000 + u64::from(n);
    PtdhHolder {
        out_u: x,
        out_a: x,
        held_u: x,
        held_a: x,
        out_rep: x,
        out_nic: x,
        out_wave_rep: x,
        used_rep: x,
        used_nic: x,
        used_wave_rep: x,
        dec_peak: x,
        in_u: x,
        in_a: x,
        grants_out: 4_000 + n,
        narrow_keys: 64,
        in_keys: 3,
        receiving_mask: 0x00ff,
        grantor_at: n + 1,
        checked_day: DAY,
    }
}

fn out(n: u32) -> PtdhOut {
    PtdhOut {
        amount: 50_000 + u64::from(n),
        held: 1_000,
        grants: 3,
        narrow_index: n,
        wave_id: tag("out wave", n, 0),
        reduce_day: DAY,
        reduce_den: 60_000,
    }
}

fn scope(u: u32) -> PtdhScope {
    let mut decisions: Vec<B32> = (0..K).map(|j| tag("scope decision", u, j)).collect();
    decisions.sort();
    PtdhScope {
        refs: 3,
        scope: GrantScope { flags: 0, categories: vec![], rep_waves: vec![], waves: vec![], decisions },
    }
}

/// The keys one deletion unit touches, built before the timing.
struct DelKeys {
    list: Vec<u8>,
    grant: Vec<u8>,
    by: Vec<u8>,
    grant_at: [Vec<u8>; 2],
    moved_grant: Vec<u8>,
    scope: Vec<u8>,
    holder: Vec<u8>,
    outs: Vec<Vec<u8>>,
    narrow_at: Vec<[Vec<u8>; 2]>,
    moved_outs: Vec<Vec<u8>>,
    grantor_at: [Vec<u8>; 2],
    moved_holder: Vec<u8>,
}

fn del_keys(u: u32) -> DelKeys {
    let g = tag("del grantor", u, 0);
    let id = tag("del grant", u, 0);
    DelKeys {
        list: keys::ptdh_list(SETTLE, DAY + u, 0),
        grant: keys::ptdh_grant(&id),
        by: keys::ptdh_by_grantee(PRINCIPAL, &tag("del grantee", u, 0), &id),
        grant_at: [keys::ptdh_grant_at(&g, 0), keys::ptdh_grant_at(&g, 1)],
        moved_grant: keys::ptdh_grant(&tag("del moved grant", u, 0)),
        scope: keys::ptdh_scope(&tag("del scope", u, 0)),
        holder: keys::ptdh_holder(PRINCIPAL, &g),
        outs: (0..K).map(|j| keys::ptdh_out(&g, key::DECISION, &tag("del decision", u, j))).collect(),
        narrow_at: (0..K).map(|j| [keys::ptdh_narrow_at(&g, j), keys::ptdh_narrow_at(&g, K + j)]).collect(),
        moved_outs: (0..K).map(|j| keys::ptdh_out(&g, key::DECISION, &tag("del moved decision", u, j))).collect(),
        grantor_at: [keys::ptdh_grantor_at(2 * u), keys::ptdh_grantor_at(2 * u + 1)],
        moved_holder: keys::ptdh_holder(PRINCIPAL, &tag("del moved grantor", u, 0)),
    }
}

fn put_deletion_state(w: &mut World, u: u32, k: &DelKeys) {
    let s = &mut w.s;
    let id = tag("del grant", u, 0);
    typed::put(s, &k.list, &PtdhList { grant_id: id }).unwrap();
    typed::put(s, &k.grant, &grant(&id, u)).unwrap();
    records::write(s, &k.by, vec![]).unwrap();
    typed::put(s, &k.grant_at[0], &PtdhGrantAt { grant_id: id }).unwrap();
    typed::put(s, &k.grant_at[1], &PtdhGrantAt { grant_id: tag("del moved grant", u, 0) }).unwrap();
    typed::put(s, &k.moved_grant, &grant(&tag("del moved grant", u, 0), u + 1)).unwrap();
    typed::put(s, &k.scope, &scope(u)).unwrap();
    typed::put(s, &k.holder, &holder(u)).unwrap();
    for j in 0..K as usize {
        typed::put(s, &k.outs[j], &out(j as u32)).unwrap();
        let nk = PtdhNarrowAt { kind: key::DECISION, id: tag("del decision", u, j as u32) };
        typed::put(s, &k.narrow_at[j][0], &nk).unwrap();
        typed::put(s, &k.narrow_at[j][1], &nk).unwrap();
        typed::put(s, &k.moved_outs[j], &out(j as u32 + 8)).unwrap();
    }
    typed::put(s, &k.grantor_at[0], &PtdhGrantorAt { grantor: tag("del grantor", u, 0) }).unwrap();
    typed::put(s, &k.grantor_at[1], &PtdhGrantorAt { grantor: tag("del moved grantor", u, 0) }).unwrap();
    typed::put(s, &k.moved_holder, &holder(u + 1)).unwrap();
}

/// One deletion unit's reads and writes at k = 8, on `m`: the SETTLE
/// entry, the grant, its scope, the grantor's holder and 8 Out read; the
/// entry, the grant and its PtdhByGrantee deleted; PtdhGrantAt's gap filled
/// and last deleted and the moved grant rewritten; the scope and the holder
/// rewritten; for each key its Out deleted, PtdhNarrowAt's gap filled and
/// last deleted and the moved Out rewritten; PtdhGrantorAt's gap filled and
/// last deleted and the moved holder rewritten. 32 reads, 43 writes.
fn deletion<S: StateWrite>(m: &mut S, k: &DelKeys) {
    black_box(typed::get::<PtdhList, _>(&*m, &k.list).unwrap());
    let gr = typed::get::<PtdhGrant, _>(&*m, &k.grant).unwrap();
    let mut sc = typed::get::<PtdhScope, _>(&*m, &k.scope).unwrap();
    let mut h = typed::get::<PtdhHolder, _>(&*m, &k.holder).unwrap();
    let outs: Vec<PtdhOut> = k.outs.iter().map(|o| typed::get::<PtdhOut, _>(&*m, o).unwrap()).collect();
    black_box((&gr, &outs));
    m.delete(&k.list).unwrap();
    m.delete(&k.grant).unwrap();
    m.delete(&k.by).unwrap();
    let moved = typed::get::<PtdhGrantAt, _>(&*m, &k.grant_at[1]).unwrap();
    typed::put(m, &k.grant_at[0], &moved).unwrap();
    m.delete(&k.grant_at[1]).unwrap();
    let mut mg = typed::get::<PtdhGrant, _>(&*m, &k.moved_grant).unwrap();
    mg.list_index = 0;
    typed::put(m, &k.moved_grant, &mg).unwrap();
    sc.refs -= 1;
    typed::put(m, &k.scope, &sc).unwrap();
    h.grants_out -= 1;
    h.narrow_keys -= 8;
    typed::put(m, &k.holder, &h).unwrap();
    for ((o, n), mo) in k.outs.iter().zip(&k.narrow_at).zip(&k.moved_outs) {
        m.delete(o).unwrap();
        let nm = typed::get::<PtdhNarrowAt, _>(&*m, &n[1]).unwrap();
        typed::put(m, &n[0], &nm).unwrap();
        m.delete(&n[1]).unwrap();
        let mut moved_out = typed::get::<PtdhOut, _>(&*m, mo).unwrap();
        moved_out.narrow_index = 0;
        typed::put(m, mo, &moved_out).unwrap();
    }
    let gm = typed::get::<PtdhGrantorAt, _>(&*m, &k.grantor_at[1]).unwrap();
    typed::put(m, &k.grantor_at[0], &gm).unwrap();
    m.delete(&k.grantor_at[1]).unwrap();
    let mut hh = typed::get::<PtdhHolder, _>(&*m, &k.moved_holder).unwrap();
    hh.grantor_at -= 1;
    typed::put(m, &k.moved_holder, &hh).unwrap();
}

pub fn run_all(w: &mut World, reps: usize) -> Vec<PtdhCase> {
    let mut out_cases = Vec::new();
    let g = tag("grantor", 0, 0);
    let tx_id = tag("tx", 0, 0);
    let grantees: Vec<B32> = (0..GRANTEES).map(|i| tag("grantee", i, 0)).collect();

    // PTDH_GRANT's own work for each grantee, reads aside: the duplicate
    // test, the grant id, and its five records new (the grant, its
    // PtdhGrantAt and PtdhByGrantee, a SETTLE and a LAPSE entry), each
    // written through the meter, which looks up the key's size before.
    let (st, _) = time(reps, || {
        let meter = Meter::new(u64::MAX, 0, 50);
        let mut o = Overlay::new(&w.s);
        let mut m = Metered::new(&mut o, &w.s, &meter);
        let mut seen = BTreeSet::new();
        for (i, p) in grantees.iter().enumerate() {
            let i = i as u32;
            assert!(seen.insert((PRINCIPAL, *p)));
            meter.add(1).unwrap();
            let id = ids::object_id(&tx_id, i, GRANT_KIND);
            typed::put(&mut m, &keys::ptdh_grant(&id), &grant(&id, i)).unwrap();
            typed::put(&mut m, &keys::ptdh_grant_at(&g, i), &PtdhGrantAt { grant_id: id }).unwrap();
            records::write(&mut m, &keys::ptdh_by_grantee(PRINCIPAL, p, &id), vec![]).unwrap();
            typed::put(&mut m, &keys::ptdh_list(SETTLE, DAY, i), &PtdhList { grant_id: id }).unwrap();
            typed::put(&mut m, &keys::ptdh_list(LAPSE, DAY + 30, i), &PtdhList { grant_id: id }).unwrap();
        }
        black_box(meter.state_bytes())
    });
    out_cases.push(PtdhCase {
        name: "PTDH_GRANT, a grantee's own work: its id and five records new",
        per_run: u64::from(GRANTEES),
        present_reads: 0,
        // The meter's size lookup of each new key, an absent read.
        absent_reads: 5 * u64::from(GRANTEES),
        writes: 5 * u64::from(GRANTEES),
        stats: st,
    });

    // scopeId (P65 section 2) of an 8-item scope: its CE, keccak256 of it,
    // and the tagged hash over that.
    let sc = scope(0).scope;
    let (st, _) = time(reps, || {
        for _ in 0..1_000 {
            black_box(sc.scope_id());
        }
    });
    out_cases.push(PtdhCase {
        name: "scopeId of an 8-item scope",
        per_run: 1_000,
        present_reads: 0,
        absent_reads: 0,
        writes: 0,
        stats: st,
    });

    // The deletion unit, once as system work writes, into the block's
    // overlay, and once as a transaction writes, through the meter, whose
    // size lookup before each write is a read of a present key.
    let units = 50u32;
    let dks: Vec<DelKeys> = (0..units).map(del_keys).collect();
    for (u, k) in dks.iter().enumerate() {
        put_deletion_state(w, u as u32, k);
    }
    let per = u64::from(units);
    let (st, _) = time(reps, || {
        let mut o = Overlay::new(&w.s);
        for k in &dks {
            deletion(&mut o, k);
        }
        black_box(o.diff().len())
    });
    out_cases.push(PtdhCase {
        name: "a grant's deletion unit, 8 narrow keys, as system work",
        per_run: per,
        present_reads: 32 * per,
        absent_reads: 0,
        writes: 43 * per,
        stats: st,
    });
    let (st, _) = time(reps, || {
        let meter = Meter::new(u64::MAX, 0, 50);
        let mut o = Overlay::new(&w.s);
        let mut m = Metered::new(&mut o, &w.s, &meter);
        for k in &dks {
            deletion(&mut m, k);
        }
        black_box(meter.state_bytes())
    });
    out_cases.push(PtdhCase {
        name: "the same deletion in a transaction, through the meter",
        per_run: per,
        present_reads: (32 + 43) * per,
        absent_reads: 0,
        writes: 43 * per,
        stats: st,
    });

    // Each record operation alone, 1,000 a run on distinct keys, so a unit's
    // compute is the sum of its operations': a decode (the typed read, its
    // raw read taken out), a system write into the block's overlay, a
    // deletion there, and a transaction's write of a new record through the
    // meter (its size lookup an absent read) and deletion, each for a
    // PtdhGrant, the largest record, standing for every summary-sized one,
    // and a PtdhList entry, standing for every entry, In and count.
    let n = 1_000u32;
    let large: Vec<Vec<u8>> = (0..n).map(|i| keys::ptdh_grant(&tag("op large", i, 0))).collect();
    let small: Vec<Vec<u8>> = (0..n).map(|i| keys::ptdh_list(SETTLE, DAY - 100, i)).collect();
    for (i, (l, s)) in large.iter().zip(&small).enumerate() {
        let id = tag("op id", i as u32, 0);
        typed::put(&mut w.s, l, &grant(&id, i as u32)).unwrap();
        typed::put(&mut w.s, s, &PtdhList { grant_id: id }).unwrap();
    }
    let fresh_large: Vec<Vec<u8>> = (0..n).map(|i| keys::ptdh_grant(&tag("op fresh large", i, 0))).collect();
    let fresh_small: Vec<Vec<u8>> = (0..n).map(|i| keys::ptdh_list(SETTLE, DAY - 101, i)).collect();
    let per = u64::from(n);
    let one = |name, present: u64, absent: u64, stats| PtdhCase {
        name,
        per_run: per,
        present_reads: present * per,
        absent_reads: absent * per,
        writes: 0,
        stats,
    };
    let (st, _) = time(reps, || {
        for k in &large {
            black_box(typed::get::<PtdhGrant, _>(&w.s, k).unwrap());
        }
    });
    out_cases.push(one("decode of a PtdhGrant", 1, 0, st));
    let (st, _) = time(reps, || {
        for k in &small {
            black_box(typed::get::<PtdhList, _>(&w.s, k).unwrap());
        }
    });
    out_cases.push(one("decode of a PtdhList entry", 1, 0, st));
    let id = tag("op value", 0, 0);
    let (lv, sv) = (grant(&id, 7), PtdhList { grant_id: id });
    let (st, _) = time(reps, || {
        let mut o = Overlay::new(&w.s);
        for k in &large {
            typed::put(&mut o, k, &lv).unwrap();
        }
        black_box(o.diff().len())
    });
    out_cases.push(one("system write of a PtdhGrant", 0, 0, st));
    let (st, _) = time(reps, || {
        let mut o = Overlay::new(&w.s);
        for k in &small {
            typed::put(&mut o, k, &sv).unwrap();
        }
        black_box(o.diff().len())
    });
    out_cases.push(one("system write of a PtdhList entry", 0, 0, st));
    let (st, _) = time(reps, || {
        let mut o = Overlay::new(&w.s);
        for k in &small {
            o.delete(k).unwrap();
        }
        black_box(o.diff().len())
    });
    out_cases.push(one("system deletion of a record", 0, 0, st));
    let (st, _) = time(reps, || {
        let meter = Meter::new(u64::MAX, 0, 50);
        let mut o = Overlay::new(&w.s);
        let mut m = Metered::new(&mut o, &w.s, &meter);
        for k in &fresh_large {
            typed::put(&mut m, k, &lv).unwrap();
        }
        black_box(meter.state_bytes())
    });
    out_cases.push(one("transaction write of a new PtdhGrant", 0, 1, st));
    let (st, _) = time(reps, || {
        let meter = Meter::new(u64::MAX, 0, 50);
        let mut o = Overlay::new(&w.s);
        let mut m = Metered::new(&mut o, &w.s, &meter);
        for k in &fresh_small {
            typed::put(&mut m, k, &sv).unwrap();
        }
        black_box(meter.state_bytes())
    });
    out_cases.push(one("transaction write of a new PtdhList entry", 0, 1, st));
    let (st, _) = time(reps, || {
        let meter = Meter::new(u64::MAX, 0, 50);
        let mut o = Overlay::new(&w.s);
        let mut m = Metered::new(&mut o, &w.s, &meter);
        for k in &small {
            m.delete(k).unwrap();
        }
        black_box(meter.state_bytes())
    });
    out_cases.push(one("transaction deletion of a record", 1, 0, st));
    out_cases
}
