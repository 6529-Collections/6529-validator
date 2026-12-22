//! Membership, managers and moderators (P61 1.15; P40 §5.4), read from p's
//! side in a fixed order, so the work a transaction is charged is the same
//! on every node.
//!
//! ```text
//! wallets(p)    BoundAt[(p, i)] for i below Principal[p].wallets: once a transaction, at its first use
//! cap(p)        5.5's, over wallets(p), on the TDH day execution reads; once a transaction
//! level(p)      1.14's level, REP plus TDH (D189): RatingTotal[(1, p, 1, ALL)] and cap(p); once a transaction
//! isMember(r, p), r a GroupRef:
//!   1. a zero groupId: true, false for an admin group
//!   2. v = r.version, or Group[r.groupId].version when 0; D = GroupDef[(groupId, v)];
//!      an admin group whose D admits everyone (ALL_CLAUSES, no clause): false
//!   3. false when an inline exclude matches p, or D.storedExcludes > 0 and stored(.., 2, p)
//!   4. true when an inline include matches p, or D.storedIncludes > 0 and stored(.., 1, p)
//!   5. LIST_ONLY: false; ALL_CLAUSES: every clause holds, in list order, the first failure ending it
//! isManager(W, p): (a) p is W.controller; (b) RoleGrant[(W, ADMIN, p)] with expiresAt 0;
//!   (c) isMember(W.adminGroup, p), false for a zero group, and for one of everyone;
//!   (d) (b)'s record with tau below expiresAt
//! isModerator(W, p) = isManager(W, p), else a live RoleGrant[(W, MODERATOR, p)]
//! ```
//!
//! A `Reader` is one transaction's: it reads `wallets(p)`, `cap(p)` and
//! `level(p)` once and reuses them (the decisions half's credit reads them
//! through it too), and charges the rule set's read price for each read it
//! makes as it makes it (P61 5.4: "3,700 RU a read as it is made").
//! `isMember` reads at most 68 records
//! (Group, GroupDef, 16 wallets, 17 for each stored list, one for each of
//! 16 clauses), `isManager` 69 and `isModerator` 70 (vector
//! `membershipWorst`).
//! Principal's `wallets` count is read with the envelope's Principal and
//! not charged again. Each read's key is kept in order (`reads`) for the
//! tests and the reference's vectors.
//!
//! A GroupRef stored in a wave or a decision was resolved when it was
//! written, and groups and their versions are never deleted in rule
//! version 7, so an absent Group or GroupDef here stops the block.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::ops::{MATTER_NIC, MATTER_REP, TARGET_PRINCIPAL};
use chain_tx::wave_ops::{group, role, Clause, GroupRef, Member, ALL};

use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::meter::Meter;
use crate::ratings::cap;
use crate::tdh::TdhInputs;
use crate::typed::{self, BoundAt, Group, GroupDef, Principal, Rating, RatingTotal, Record, RoleGrant, Wave};

/// Whether a group's definition admits everyone (P61 1.15): ALL_CLAUSES
/// with no clause holds for every principal its excludes leave out,
/// whatever its includes. A wave's admin group must not be one, and one
/// gives no one manager rights.
pub fn admits_everyone(d: &GroupDef) -> bool {
    d.predicate_mode == group::ALL_CLAUSES && d.clauses.is_empty()
}

/// How `isManager` held (1.15): the step that held it. ROLE_GRANT reads
/// `Expiring`'s expiry for 0x2402.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Manage {
    /// (a) p is the wave's controller.
    Controller,
    /// (b) p holds an ADMIN grant with no expiry.
    Admin,
    /// (c) p is a member of the wave's admin group.
    AdminGroup,
    /// (d) p holds an ADMIN grant that expires at this time, after tau.
    Expiring(u64),
}

/// One transaction's membership reads (1.15).
pub struct Reader<'a> {
    p: B32,
    now_ms: u64,
    read_ru: u64,
    tdh: &'a dyn TdhInputs,
    meter: &'a Meter,
    wallets: Option<Vec<[u8; 20]>>,
    cap: Option<u128>,
    level: Option<u16>,
    /// Every read made, in order: its state key.
    pub reads: Vec<Vec<u8>>,
}

impl<'a> Reader<'a> {
    /// The transaction's reader: p its principal, tau the block's time,
    /// each read at the rule set's read price.
    pub fn new(cx: &Cx<'a>) -> Reader<'a> {
        Reader::for_principal(cx.header.principal, cx.block.time_ms, cx.params.prices().read(), cx.tdh, cx.meter)
    }

    /// A reader for principal `p` at block time `now_ms`, charging
    /// `read_ru` a read to `meter`.
    pub fn for_principal(p: B32, now_ms: u64, read_ru: u64, tdh: &'a dyn TdhInputs, meter: &'a Meter) -> Reader<'a> {
        Reader { p, now_ms, read_ru, tdh, meter, wallets: None, cap: None, level: None, reads: Vec::new() }
    }

    /// The principal the tests are about.
    pub fn principal(&self) -> &B32 {
        &self.p
    }

    /// One charged read: the record at `key`, `None` when absent.
    pub fn read<R: Record, V: StateView + ?Sized>(&mut self, view: &V, key: Vec<u8>) -> Result<Option<R>, Fail> {
        self.meter.add(self.read_ru)?;
        let present = records::exists(view, &key)?;
        let r = if present { Some(typed::get::<R, _>(view, &key)?) } else { None };
        self.reads.push(key);
        Ok(r)
    }

    /// One charged read of a presence record.
    fn present<V: StateView + ?Sized>(&mut self, view: &V, key: Vec<u8>) -> Result<bool, Fail> {
        self.meter.add(self.read_ru)?;
        let present = records::exists(view, &key)?;
        self.reads.push(key);
        Ok(present)
    }

    /// One charged read of a record an invariant says is there.
    fn read_present<R: Record, V: StateView + ?Sized>(
        &mut self,
        view: &V,
        key: Vec<u8>,
        what: &'static str,
    ) -> Result<R, Fail> {
        self.read::<R, V>(view, key)?.ok_or(Fail::Stop(ExecError::Invariant(what)))
    }

    /// `wallets(p)`: p's BoundAt list, read once, each entry charged.
    pub fn wallets<V: StateView + ?Sized>(&mut self, view: &V) -> Result<&[[u8; 20]], Fail> {
        if self.wallets.is_none() {
            let n = typed::get::<Principal, _>(view, &keys::principal(&self.p))?.wallets;
            let mut out = Vec::with_capacity(usize::from(n));
            for i in 0..n {
                let at: BoundAt =
                    self.read_present(view, keys::bound_at(&self.p, i), "a wallet below Principal.wallets")?;
                out.push(at.address);
            }
            self.wallets = Some(out);
        }
        Ok(self.wallets.as_deref().unwrap_or_default())
    }

    /// `cap(p)` (5.5) over `wallets(p)` on the day execution reads, once.
    pub fn cap<V: StateView + ?Sized>(&mut self, view: &V) -> Result<u128, Fail> {
        if let Some(c) = self.cap {
            return Ok(c);
        }
        let wallets = self.wallets(view)?.to_vec();
        let c = cap::cap_wallets(view, self.tdh, &wallets)?;
        self.cap = Some(c);
        Ok(c)
    }

    /// `level(p)` (1.14, D189) on the day execution reads, once: REP
    /// received in every category plus `cap(p)`.
    pub fn level<V: StateView + ?Sized>(&mut self, view: &V) -> Result<u16, Fail> {
        if let Some(l) = self.level {
            return Ok(l);
        }
        let rep = self
            .read::<RatingTotal, V>(view, keys::rating_total(TARGET_PRINCIPAL, &self.p, MATTER_REP, &ALL))?
            .map_or(0, |t| t.sum);
        let tdh = self.cap(view)?;
        let l = crate::levels::LevelInputs { rep, tdh }.level();
        self.level = Some(l);
        Ok(l)
    }

    /// Whether member `m` is p (1.15's `matches`, read from p's side).
    fn matches<V: StateView + ?Sized>(&mut self, view: &V, m: &Member) -> Result<bool, Fail> {
        Ok(match m.kind {
            group::PRINCIPAL => m.value == self.p,
            _ => self.wallets(view)?.iter().any(|w| address_word(w) == m.value),
        })
    }

    /// Whether an inline list names p, in list order, stopping at the first
    /// match.
    fn any_matches<V: StateView + ?Sized>(&mut self, view: &V, list: &[Member]) -> Result<bool, Fail> {
        for m in list {
            if self.matches(view, m)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `stored(g, v, list, p)`: p's PRINCIPAL record, then each wallet's
    /// ADDRESS record in BoundAt order, stopping at the first present.
    fn stored<V: StateView + ?Sized>(&mut self, view: &V, g: &B32, v: u32, list: u8) -> Result<bool, Fail> {
        let p = self.p;
        if self.present(view, keys::group_member(g, v, list, group::PRINCIPAL, &p))? {
            return Ok(true);
        }
        let wallets = self.wallets(view)?.to_vec();
        for w in wallets {
            if self.present(view, keys::group_member(g, v, list, group::ADDRESS, &address_word(&w)))? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A clause's value for p (1.15), absent records 0.
    fn clause_value<V: StateView + ?Sized>(&mut self, view: &V, c: &Clause) -> Result<i128, Fail> {
        let p = self.p;
        Ok(match c.metric {
            group::TDH => i128::try_from(self.cap(view)?).unwrap_or(i128::MAX),
            group::REP if c.rater == ZERO32 => {
                let cat = if c.category == ZERO32 { ALL } else { c.category };
                let k = keys::rating_total(TARGET_PRINCIPAL, &p, MATTER_REP, &cat);
                self.read::<RatingTotal, V>(view, k)?.map_or(0, |t| t.sum)
            }
            group::REP => {
                let k = keys::rating(&c.rater, MATTER_REP, TARGET_PRINCIPAL, &p, &c.category);
                self.read::<Rating, V>(view, k)?.map_or(0, |r| i128::from(r.value))
            }
            group::NIC => {
                let k = keys::rating_total(TARGET_PRINCIPAL, &p, MATTER_NIC, &ZERO32);
                self.read::<RatingTotal, V>(view, k)?.map_or(0, |t| t.sum)
            }
            group::LEVEL => i128::from(self.level(view)?),
            _ => return Err(Fail::Stop(ExecError::Invariant("a stored clause of a metric rule version 7 refuses"))),
        })
    }

    /// `isMember(r, p)` (1.15); `admin` for an admin group, where a zero
    /// group is nobody and so is a group that admits everyone.
    pub fn is_member<V: StateView + ?Sized>(&mut self, view: &V, r: &GroupRef, admin: bool) -> Result<bool, Fail> {
        if r.is_none() {
            return Ok(!admin);
        }
        let g = r.group_id;
        let v = match r.version {
            0 => self.read_present::<Group, V>(view, keys::group(&g), "a GroupRef naming no Group")?.version,
            v => v,
        };
        let d: GroupDef = self.read_present(view, keys::group_def(&g, v), "a GroupRef naming no GroupDef")?;
        // An admin group that would include every identity gives no one
        // manager rights, its listed members neither (P61 1.15): an imported wave
        // never passed WAVE_CREATE's test, and a version-0 ref follows its
        // group's later versions.
        if admin && admits_everyone(&d) {
            return Ok(false);
        }
        if self.any_matches(view, &d.excludes)?
            || (d.stored_excludes > 0 && self.stored(view, &g, v, group::EXCLUDE)?)
        {
            return Ok(false);
        }
        if self.any_matches(view, &d.includes)?
            || (d.stored_includes > 0 && self.stored(view, &g, v, group::INCLUDE)?)
        {
            return Ok(true);
        }
        if d.predicate_mode == group::LIST_ONLY {
            return Ok(false);
        }
        for c in &d.clauses {
            let x = self.clause_value(view, c)?;
            if !(i128::from(c.min) <= x && x <= i128::from(c.max)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether `isMember`'s step 4 holds for p in the version `r` names: an
    /// inline include matches p, or a stored INCLUDE record names p's
    /// PRINCIPAL or a wallet's ADDRESS. Steps 2 and 4 alone, read as
    /// `is_member` reads them; false for a zero group. For the API's read
    /// of an identity's groups (`how`: on the list, or by the clauses).
    /// Execution never calls it, so no transaction's reads or charge move.
    pub fn included<V: StateView + ?Sized>(&mut self, view: &V, r: &GroupRef) -> Result<bool, Fail> {
        if r.is_none() {
            return Ok(false);
        }
        let g = r.group_id;
        let v = match r.version {
            0 => self.read_present::<Group, V>(view, keys::group(&g), "a GroupRef naming no Group")?.version,
            v => v,
        };
        let d: GroupDef = self.read_present(view, keys::group_def(&g, v), "a GroupRef naming no GroupDef")?;
        if self.any_matches(view, &d.includes)? {
            return Ok(true);
        }
        Ok(d.stored_includes > 0 && self.stored(view, &g, v, group::INCLUDE)?)
    }

    /// Whether a role grant is live at tau: no expiry, or tau below it.
    pub fn live(&self, g: &RoleGrant) -> bool {
        g.expires_at == 0 || self.now_ms < g.expires_at
    }

    /// `isManager(W, p)` (1.15) for the wave `w` at `wave_id`: how it held,
    /// or `None`.
    pub fn is_manager<V: StateView + ?Sized>(
        &mut self,
        view: &V,
        wave_id: &B32,
        w: &Wave,
    ) -> Result<Option<Manage>, Fail> {
        if self.p == w.controller {
            return Ok(Some(Manage::Controller));
        }
        let p = self.p;
        let admin = self.read::<RoleGrant, V>(view, keys::role_grant(wave_id, role::ADMIN, &p))?;
        if admin.as_ref().is_some_and(|g| g.expires_at == 0) {
            return Ok(Some(Manage::Admin));
        }
        if self.is_member(view, &w.admin_group, true)? {
            return Ok(Some(Manage::AdminGroup));
        }
        Ok(admin.filter(|g| self.now_ms < g.expires_at).map(|g| Manage::Expiring(g.expires_at)))
    }

    /// `isModerator(W, p)` (1.15).
    pub fn is_moderator<V: StateView + ?Sized>(&mut self, view: &V, wave_id: &B32, w: &Wave) -> Result<bool, Fail> {
        if self.is_manager(view, wave_id, w)?.is_some() {
            return Ok(true);
        }
        let p = self.p;
        let m = self.read::<RoleGrant, V>(view, keys::role_grant(wave_id, role::MODERATOR, &p))?;
        Ok(m.is_some_and(|g| self.live(&g)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::handlers::testkit::{state, ADDR, BLOCK, P};
    use crate::tdh::{HeldLists, TdhLeaf};
    use crate::typed::{put, Meta, TdhDay};
    use chain_state::State;
    use chain_tx::wave_ops::origin;

    /// P's second wallet.
    pub const ADDR2: [u8; 20] = [0xa2; 20];
    /// The read price under rule version 7's preview (rule version 1's
    /// table).
    pub const READ: u64 = 3_700;

    /// P with ADDR and ADDR2, one cluster of 150 TDH on day 9 (ADDR 100,
    /// ADDR2 50), and the TDH lists that hold it.
    pub fn world() -> (State, HeldLists) {
        let mut s = state();
        let pk = keys::principal(&P);
        let pr: Principal = typed::get(&s, &pk).unwrap();
        put(&mut s, &pk, &Principal { wallets: 2, ..pr }).unwrap();
        put(&mut s, &keys::bound_at(&P, 1), &BoundAt { address: ADDR2 }).unwrap();
        put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        let mut lists = HeldLists::new();
        let leaf =
            |wallet, wallet_tdh| TdhLeaf { wallet, cid: [0xc1; 32], identity_tdh: 150, wallet_tdh, wallet_count: 2 };
        let (wallet_root, changes_root) = lists.insert(9, vec![leaf(ADDR, 100), leaf(ADDR2, 50)], vec![]).unwrap();
        put(&mut s, &keys::tdh_day(9), &TdhDay { wallet_root, wallet_count: 2, changes_root, ..TdhDay::default() })
            .unwrap();
        (s, lists)
    }

    /// Group `g` at version 1 with definition `d`.
    pub fn group(s: &mut State, g: u8, d: GroupDef) -> GroupRef {
        let id = [g; 32];
        put(
            s,
            &keys::group(&id),
            &Group { version: 1, controller: P, visibility: 1, active_from: 1, origin: origin::NATIVE },
        )
        .unwrap();
        put(s, &keys::group_def(&id, 1), &d).unwrap();
        GroupRef { group_id: id, version: 0 }
    }

    fn all_clauses(clauses: Vec<Clause>) -> GroupDef {
        GroupDef { predicate_mode: group::ALL_CLAUSES, clauses, ..GroupDef::default() }
    }

    fn clause(metric: u8, category: B32, rater: B32, min: i64, max: i64) -> Clause {
        Clause { metric, category, rater, min, max }
    }

    fn principal_member(p: B32) -> Member {
        Member { kind: group::PRINCIPAL, value: p }
    }

    fn address_member(a: [u8; 20]) -> Member {
        Member { kind: group::ADDRESS, value: address_word(&a) }
    }

    /// The families of the reads `r` made, in order.
    fn families(r: &Reader<'_>) -> Vec<u16> {
        r.reads.iter().map(|k| keys::family_of(k).unwrap()).collect()
    }

    use chain_state::keys::family as f;

    #[test]
    fn is_member_reads_in_order_and_charges_each_read() {
        let (mut s, lists) = world();
        let tdh = group(&mut s, 1, all_clauses(vec![clause(group::TDH, ZERO32, ZERO32, 10, 1_000_000_000)]));
        let listed = group(
            &mut s,
            2,
            GroupDef { predicate_mode: group::LIST_ONLY, includes: vec![principal_member(P)], ..GroupDef::default() },
        );
        let excluded = group(&mut s, 3, GroupDef { excludes: vec![address_member(ADDR2)], ..all_clauses(vec![]) });
        let stored =
            group(&mut s, 4, GroupDef { predicate_mode: group::LIST_ONLY, stored_includes: 1, ..GroupDef::default() });
        records::write(
            &mut s,
            &keys::group_member(&stored.group_id, 1, group::INCLUDE, group::ADDRESS, &address_word(&ADDR2)),
            vec![],
        )
        .unwrap();
        let high = group(&mut s, 5, all_clauses(vec![clause(group::TDH, ZERO32, ZERO32, 151, 1_000)]));
        let cases: [(GroupRef, bool, Vec<u16>); 5] = [
            (tdh, true, vec![f::GROUP, f::GROUP_DEF, f::BOUND_AT, f::BOUND_AT]),
            (listed, true, vec![f::GROUP, f::GROUP_DEF]),
            (excluded, false, vec![f::GROUP, f::GROUP_DEF, f::BOUND_AT, f::BOUND_AT]),
            (
                stored,
                true,
                vec![
                    f::GROUP,
                    f::GROUP_DEF,
                    f::GROUP_MEMBER,
                    f::BOUND_AT,
                    f::BOUND_AT,
                    f::GROUP_MEMBER,
                    f::GROUP_MEMBER,
                ],
            ),
            (high, false, vec![f::GROUP, f::GROUP_DEF, f::BOUND_AT, f::BOUND_AT]),
        ];
        for (i, (g, want, reads)) in cases.into_iter().enumerate() {
            let m = Meter::unlimited();
            let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
            assert_eq!(r.is_member(&s, &g, false), Ok(want), "case {i}");
            assert_eq!(families(&r), reads, "case {i}");
            assert_eq!(m.op_work(), READ * reads.len() as u64, "case {i}: a read each");
        }
        // wallets(p) and cap(p) once a transaction: a second test reads no
        // wallet again.
        let m = Meter::unlimited();
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        assert_eq!(r.is_member(&s, &tdh, false), Ok(true));
        assert_eq!(r.is_member(&s, &high, false), Ok(false));
        assert_eq!(families(&r), [f::GROUP, f::GROUP_DEF, f::BOUND_AT, f::BOUND_AT, f::GROUP, f::GROUP_DEF]);
        assert_eq!(r.cap(&s), Ok(150));
        // A pinned version reads its GroupDef alone; a zero group none.
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        assert_eq!(r.is_member(&s, &GroupRef { version: 1, ..listed }, false), Ok(true));
        assert_eq!(families(&r), [f::GROUP_DEF]);
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        assert_eq!(r.is_member(&s, &GroupRef::default(), false), Ok(true));
        assert_eq!(r.is_member(&s, &GroupRef::default(), true), Ok(false), "a zero admin group is nobody");
        assert!(r.reads.is_empty());
        // A GroupRef naming no group stops the block: a stored ref was
        // resolved when written, and groups are never deleted.
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        let gone = GroupRef { group_id: [9; 32], version: 0 };
        assert!(matches!(r.is_member(&s, &gone, false), Err(Fail::Stop(_))));
    }

    #[test]
    fn rep_nic_and_level_clauses() {
        let (mut s, lists) = world();
        let cat = [0xca; 32];
        let rater = [0xb1; 32];
        let total = |s: &mut State, matter, category: B32, sum| {
            put(s, &keys::rating_total(TARGET_PRINCIPAL, &P, matter, &category), &RatingTotal { sum, raters: 1 })
                .unwrap()
        };
        total(&mut s, MATTER_REP, cat, 40);
        total(&mut s, MATTER_REP, ALL, 60);
        total(&mut s, MATTER_NIC, ZERO32, -5);
        put(
            &mut s,
            &keys::rating(&rater, MATTER_REP, TARGET_PRINCIPAL, &P, &cat),
            &Rating { value: 25, updated_height: 1, via_grant: ZERO32, index: 0 },
        )
        .unwrap();
        let m = Meter::unlimited();
        let test = |c: Clause| {
            let mut s2 = s.copy_full();
            let g = group(&mut s2, 7, all_clauses(vec![c]));
            let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
            (r.is_member(&s2, &g, false).unwrap(), families(&r)[2..].to_vec())
        };
        assert_eq!(test(clause(group::REP, cat, ZERO32, 40, 40)), (true, vec![f::RATING_TOTAL]));
        assert_eq!(test(clause(group::REP, ZERO32, ZERO32, 61, 100)), (false, vec![f::RATING_TOTAL]), "ALL is 60");
        assert_eq!(test(clause(group::REP, cat, rater, 25, 25)), (true, vec![f::RATING]));
        assert_eq!(test(clause(group::NIC, ZERO32, ZERO32, -5, 0)), (true, vec![f::RATING_TOTAL]));
        // LEVEL (D189): 60 REP + 150 TDH = 210, level 3 (250 is 4).
        assert_eq!(
            test(clause(group::LEVEL, ZERO32, ZERO32, 3, 3)),
            (true, vec![f::RATING_TOTAL, f::BOUND_AT, f::BOUND_AT])
        );
        assert!(!test(clause(group::LEVEL, ZERO32, ZERO32, 4, 100)).0);
        // TDH is the day's alone, and a stored clause of metric 7, which
        // step 6 refuses, stops the block.
        assert_eq!(test(clause(group::TDH, ZERO32, ZERO32, 150, 150)), (true, vec![f::BOUND_AT, f::BOUND_AT]));
        let mut s2 = s.copy_full();
        let g = group(&mut s2, 7, all_clauses(vec![clause(7, ZERO32, ZERO32, 0, 1_000)]));
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        assert!(matches!(r.is_member(&s2, &g, false), Err(Fail::Stop(_))));
        // The clauses stop at the first that fails, in list order.
        let g = group(
            &mut s,
            8,
            all_clauses(vec![clause(group::NIC, ZERO32, ZERO32, 0, 10), clause(group::REP, cat, ZERO32, 0, 100)]),
        );
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        assert_eq!(r.is_member(&s, &g, false), Ok(false));
        assert_eq!(families(&r), [f::GROUP, f::GROUP_DEF, f::RATING_TOTAL]);
    }

    /// rc.26's levels go on above 100 (D191), past what 8 bits hold: a
    /// LEVEL clause compares the reader's level whole, so a level of 300
    /// is admitted by [300, 300] and refused by [301, 400], never read as
    /// 300 mod 256.
    #[test]
    fn a_level_above_255_is_compared_whole() {
        let (mut s, lists) = world();
        // REP received makes the sum level 300's least score; the cluster's
        // 150 TDH comes on top.
        let least = crate::levels::min_score(300).expect("level 300 has a least score");
        put(
            &mut s,
            &keys::rating_total(TARGET_PRINCIPAL, &P, MATTER_REP, &ALL),
            &RatingTotal { sum: least - 150, raters: 1 },
        )
        .unwrap();
        let m = Meter::unlimited();
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        assert_eq!(r.level(&s), Ok(300));
        let test = |c: Clause| {
            let mut s2 = s.copy_full();
            let g = group(&mut s2, 7, all_clauses(vec![c]));
            let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
            r.is_member(&s2, &g, false).unwrap()
        };
        assert!(test(clause(group::LEVEL, ZERO32, ZERO32, 300, 300)), "level 300 admitted");
        assert!(!test(clause(group::LEVEL, ZERO32, ZERO32, 301, 400)), "level 300 refused below 301");
        // 300 mod 256 is 44: a clause that only an 8-bit level would meet.
        assert!(!test(clause(group::LEVEL, ZERO32, ZERO32, 44, 44)), "never read as 44");
    }

    /// The reference's `levelClause` (the reference,
    /// D191): at each raw score, REP received plus the cluster's 150 TDH,
    /// the reader's level, and whether a LEVEL clause from 0 to 100 admits
    /// it through isMember: 25,999,999 is level 100 and admitted,
    /// 26,000,000 level 101 and refused, up to level 256.
    #[test]
    fn the_reference_level_clause() {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-waves.json", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let (s0, lists) = world();
        let m = Meter::unlimited();
        let cases = v["levelClause"].as_array().unwrap();
        assert_eq!(cases.len(), 15);
        for c in cases {
            let (raw, level, holds) = (c[0].as_i64().unwrap(), c[1].as_u64().unwrap(), c[2].as_bool().unwrap());
            let mut s = s0.copy_full();
            let rep = RatingTotal { sum: i128::from(raw) - 150, raters: 1 };
            put(&mut s, &keys::rating_total(TARGET_PRINCIPAL, &P, MATTER_REP, &ALL), &rep).unwrap();
            let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
            assert_eq!(u64::from(r.level(&s).unwrap()), level, "{raw}: the level");
            let g = group(&mut s, 7, all_clauses(vec![clause(group::LEVEL, ZERO32, ZERO32, 0, 100)]));
            let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
            assert_eq!(r.is_member(&s, &g, false), Ok(holds), "{raw}: LEVEL [0, 100]");
        }
    }

    /// `included` is isMember's step 4 alone: on each include and clause
    /// fixture it equals isMember over a twin of the group with the same
    /// includes (inline and stored), LIST_ONLY, with no clause and no
    /// exclude; and each case's (included, member) is as 1.15 reads it. A
    /// stored exclude wins over a stored include, and `included` never
    /// reads the exclude list.
    #[test]
    fn included_agrees_with_is_members_include_step() {
        let (mut s, lists) = world();
        let (cat, rater) = ([0xca; 32], [0xb1; 32]);
        let total = |s: &mut State, matter, category: B32, sum| {
            put(s, &keys::rating_total(TARGET_PRINCIPAL, &P, matter, &category), &RatingTotal { sum, raters: 1 })
                .unwrap()
        };
        total(&mut s, MATTER_REP, cat, 40);
        total(&mut s, MATTER_REP, ALL, 60);
        total(&mut s, MATTER_NIC, ZERO32, -5);
        let rating = Rating { value: 25, updated_height: 1, via_grant: ZERO32, index: 0 };
        put(&mut s, &keys::rating(&rater, MATTER_REP, TARGET_PRINCIPAL, &P, &cat), &rating).unwrap();
        let list_only = |includes: Vec<Member>, stored_includes: u32| GroupDef {
            predicate_mode: group::LIST_ONLY,
            includes,
            stored_includes,
            ..GroupDef::default()
        };
        let tdh = |min| clause(group::TDH, ZERO32, ZERO32, min, 1_000);
        let other = Member { kind: group::PRINCIPAL, value: [0x77; 32] };
        let in_and_out = GroupDef {
            includes: vec![principal_member(P)],
            excludes: vec![principal_member(P)],
            ..all_clauses(vec![])
        };
        let nic_then_rep =
            all_clauses(vec![clause(group::NIC, ZERO32, ZERO32, 0, 10), clause(group::REP, cat, ZERO32, 0, 100)]);
        // (the definition, its stored INCLUDE members, (included, member))
        let cases: Vec<(GroupDef, Vec<Member>, (bool, bool))> = vec![
            (list_only(vec![principal_member(P)], 0), vec![], (true, true)),
            (list_only(vec![address_member(ADDR2)], 0), vec![], (true, true)),
            (list_only(vec![other], 0), vec![], (false, false)),
            (list_only(vec![], 1), vec![address_member(ADDR2)], (true, true)),
            (list_only(vec![], 1), vec![principal_member(P)], (true, true)),
            (list_only(vec![], 1), vec![address_member([0x55; 20])], (false, false)),
            (GroupDef { excludes: vec![address_member(ADDR2)], ..all_clauses(vec![]) }, vec![], (false, false)),
            (in_and_out, vec![], (true, false)),
            (all_clauses(vec![tdh(10)]), vec![], (false, true)),
            (all_clauses(vec![tdh(151)]), vec![], (false, false)),
            (all_clauses(vec![clause(group::REP, cat, ZERO32, 40, 40)]), vec![], (false, true)),
            (all_clauses(vec![clause(group::REP, ZERO32, ZERO32, 61, 100)]), vec![], (false, false)),
            (all_clauses(vec![clause(group::REP, cat, rater, 25, 25)]), vec![], (false, true)),
            (all_clauses(vec![clause(group::NIC, ZERO32, ZERO32, -5, 0)]), vec![], (false, true)),
            (all_clauses(vec![clause(group::LEVEL, ZERO32, ZERO32, 3, 3)]), vec![], (false, true)),
            (all_clauses(vec![clause(group::LEVEL, ZERO32, ZERO32, 4, 100)]), vec![], (false, false)),
            (GroupDef { includes: vec![principal_member(P)], ..all_clauses(vec![tdh(10)]) }, vec![], (true, true)),
            (GroupDef { stored_includes: 1, ..all_clauses(vec![tdh(151)]) }, vec![address_member(ADDR)], (true, true)),
            (all_clauses(vec![clause(group::TDH, ZERO32, ZERO32, 150, 150)]), vec![], (false, true)),
            (nic_then_rep, vec![], (false, false)),
            (list_only(vec![], 0), vec![principal_member(P)], (false, false)),
            (all_clauses(vec![]), vec![], (false, true)),
        ];
        let m = Meter::unlimited();
        for (id, (d, stored, want)) in (20u8..).zip(cases) {
            let g = group(&mut s, id, d.clone());
            let only = GroupDef { predicate_mode: group::LIST_ONLY, clauses: vec![], ..d };
            let twin = group(&mut s, id + 100, GroupDef { excludes: vec![], stored_excludes: 0, ..only });
            for x in &stored {
                for gr in [&g, &twin] {
                    let k = keys::group_member(&gr.group_id, 1, group::INCLUDE, x.kind, &x.value);
                    records::write(&mut s, &k, vec![]).unwrap();
                }
            }
            let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
            let included = r.included(&s, &g).unwrap();
            assert_eq!(included, r.is_member(&s, &twin, false).unwrap(), "case {id}: isMember's step 4 alone");
            assert_eq!((included, r.is_member(&s, &g, false).unwrap()), want, "case {id}: (included, member)");
        }
        // A stored exclude naming p wins over its stored include, and
        // `included` reads no exclude list: (true, false).
        let g = group(&mut s, 50, GroupDef { stored_excludes: 1, ..list_only(vec![], 1) });
        let twin = group(&mut s, 150, list_only(vec![], 1));
        let p = principal_member(P);
        for (gr, list) in [(&g, group::INCLUDE), (&twin, group::INCLUDE), (&g, group::EXCLUDE)] {
            records::write(&mut s, &keys::group_member(&gr.group_id, 1, list, p.kind, &p.value), vec![]).unwrap();
        }
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        assert_eq!(r.included(&s, &g), Ok(true));
        let excluded = keys::group_member(&g.group_id, 1, group::EXCLUDE, p.kind, &p.value);
        assert!(!r.reads.contains(&excluded), "included reads no exclude record");
        assert_eq!((r.is_member(&s, &twin, false), r.is_member(&s, &g, false)), (Ok(true), Ok(false)));
        // A zero group lists no one and reads nothing; a pinned version
        // reads its GroupDef alone.
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        assert_eq!(r.included(&s, &GroupRef::default()), Ok(false));
        assert!(r.reads.is_empty());
        assert_eq!(r.included(&s, &GroupRef { group_id: [20; 32], version: 1 }), Ok(true));
        assert_eq!(families(&r), [f::GROUP_DEF]);
    }

    #[test]
    fn managers_and_moderators() {
        let (mut s, lists) = world();
        let w_id = [0x77; 32];
        let admins = group(
            &mut s,
            1,
            GroupDef { predicate_mode: group::LIST_ONLY, includes: vec![principal_member(P)], ..GroupDef::default() },
        );
        let wave = |controller, admin_group| Wave { controller, admin_group, status: 1, ..Wave::default() };
        let m = Meter::unlimited();
        let reader = || Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        // (a) the controller: no read.
        let mut r = reader();
        assert_eq!(r.is_manager(&s, &w_id, &wave(P, GroupRef::default())), Ok(Some(Manage::Controller)));
        assert!(r.reads.is_empty());
        // (c) the admin group, after (b)'s one read.
        let other = [0x0b; 32];
        let mut r = reader();
        assert_eq!(r.is_manager(&s, &w_id, &wave(other, admins)), Ok(Some(Manage::AdminGroup)));
        assert_eq!(families(&r), [f::ROLE_GRANT, f::GROUP, f::GROUP_DEF]);
        // None: a zero admin group reads nothing more.
        let mut r = reader();
        assert_eq!(r.is_manager(&s, &w_id, &wave(other, GroupRef::default())), Ok(None));
        assert_eq!(families(&r), [f::ROLE_GRANT]);
        // (b) an ADMIN grant with no expiry; (d) one that expires after tau;
        // an expired one is no grant.
        let ak = keys::role_grant(&w_id, role::ADMIN, &P);
        for (expires_at, want) in [
            (0, Some(Manage::Admin)),
            (BLOCK.time_ms + 1, Some(Manage::Expiring(BLOCK.time_ms + 1))),
            (BLOCK.time_ms, None),
        ] {
            put(&mut s, &ak, &RoleGrant { version: 1, granted_by: other, expires_at }).unwrap();
            let mut r = reader();
            assert_eq!(r.is_manager(&s, &w_id, &wave(other, GroupRef::default())), Ok(want), "{expires_at}");
        }
        // A moderator: a manager, or a live MODERATOR grant.
        records::remove(&mut s, &ak).unwrap();
        let mk = keys::role_grant(&w_id, role::MODERATOR, &P);
        let mut r = reader();
        assert_eq!(r.is_moderator(&s, &w_id, &wave(other, GroupRef::default())), Ok(false));
        assert_eq!(families(&r), [f::ROLE_GRANT, f::ROLE_GRANT]);
        put(&mut s, &mk, &RoleGrant { version: 1, granted_by: other, expires_at: 0 }).unwrap();
        assert_eq!(reader().is_moderator(&s, &w_id, &wave(other, GroupRef::default())), Ok(true));
        put(&mut s, &mk, &RoleGrant { version: 1, granted_by: other, expires_at: BLOCK.time_ms }).unwrap();
        assert_eq!(reader().is_moderator(&s, &w_id, &wave(other, GroupRef::default())), Ok(false), "expired");
        assert_eq!(reader().is_moderator(&s, &w_id, &wave(P, GroupRef::default())), Ok(true), "the controller");
    }

    /// An admin group that would include every identity (ALL_CLAUSES, no
    /// clause, whatever its lists) gives no one manager rights; as a read or
    /// post group it still admits everyone. The controller and an ADMIN
    /// grant still manage, and an admin group with a clause is unchanged.
    #[test]
    fn an_admin_group_that_admits_everyone_gives_no_one_manager_rights() {
        let (mut s, lists) = world();
        let w_id = [0x77; 32];
        let other = [0x0b; 32];
        let everyone = group(&mut s, 1, all_clauses(vec![]));
        let listed_too = group(&mut s, 2, GroupDef { includes: vec![principal_member(P)], ..all_clauses(vec![]) });
        let tdh = group(&mut s, 3, all_clauses(vec![clause(group::TDH, ZERO32, ZERO32, 10, 1_000_000_000)]));
        let wave = |controller, admin_group| Wave { controller, admin_group, status: 1, ..Wave::default() };
        let m = Meter::unlimited();
        let reader = || Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        for g in [everyone, listed_too, GroupRef { version: 1, ..everyone }] {
            let mut r = reader();
            assert_eq!(r.is_member(&s, &g, false), Ok(true), "{g:?}: a read or post group");
            let mut r = reader();
            assert_eq!(r.is_member(&s, &g, true), Ok(false), "{g:?}: an admin group");
            let want: &[u16] = if g.version == 0 { &[f::GROUP, f::GROUP_DEF] } else { &[f::GROUP_DEF] };
            assert_eq!(families(&r), want, "no list or clause read");
            let mut r = reader();
            assert_eq!(r.is_manager(&s, &w_id, &wave(other, g)), Ok(None), "{g:?}");
            assert_eq!(reader().is_manager(&s, &w_id, &wave(P, g)), Ok(Some(Manage::Controller)));
        }
        // A clause: P's 150 TDH passes, so the admin group manages.
        assert_eq!(reader().is_manager(&s, &w_id, &wave(other, tdh)), Ok(Some(Manage::AdminGroup)));
        // An ADMIN grant still manages beside an everyone admin group.
        let ak = keys::role_grant(&w_id, role::ADMIN, &P);
        put(&mut s, &ak, &RoleGrant { version: 1, granted_by: other, expires_at: 0 }).unwrap();
        assert_eq!(reader().is_manager(&s, &w_id, &wave(other, everyone)), Ok(Some(Manage::Admin)));
        // A version-0 ref follows the group: once replaced by an everyone
        // version, it gives no rights.
        put(
            &mut s,
            &keys::group(&[3; 32]),
            &Group { version: 2, controller: P, visibility: 1, active_from: 1, origin: origin::NATIVE },
        )
        .unwrap();
        put(&mut s, &keys::group_def(&[3; 32], 2), &all_clauses(vec![])).unwrap();
        records::remove(&mut s, &ak).unwrap();
        assert_eq!(reader().is_manager(&s, &w_id, &wave(other, tdh)), Ok(None));
        let pinned = GroupRef { version: 1, ..tdh };
        assert_eq!(reader().is_manager(&s, &w_id, &wave(other, pinned)), Ok(Some(Manage::AdminGroup)));
    }
}
