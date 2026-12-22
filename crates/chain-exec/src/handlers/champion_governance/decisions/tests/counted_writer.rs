use super::super::ballot::counted::{self, digest, Admission, Balance, Counter, Domain, Ledger, Marker, Plan};
use super::*;
use crate::numbers;

fn proposal() -> Domain {
    Domain {
        network: [1; 32],
        action: [2; 32],
        policy: [3; 32],
        plan: [4; 32],
        kind: 1,
        mode: 3,
        quorum_bps: 500,
        ranked: vec![[7; 32], [6; 32]],
        binding: Binding {
            champion: [8; 32],
            version: 1,
            source: [9; 32],
            op: lifecycle::ACT,
            opens: 10,
            closes: 20,
            expires: 21,
        },
    }
}

#[test]
fn ordered_domain_is_immutable_across_first_and_later_votes() {
    let x = proposal();
    let id = digest(&x).unwrap();
    let mut y = x.clone();
    y.ranked.reverse();
    assert_ne!(digest(&y).unwrap(), id);
    y = x.clone();
    y.plan[0] ^= 1;
    assert_ne!(digest(&y).unwrap(), id);
    y = x.clone();
    y.binding.source[0] ^= 1;
    assert_ne!(digest(&y).unwrap(), id);
    let zero = Counter { options: 2, count: 0, digest: id };
    let one = zero.advance(2).unwrap();
    assert_eq!(one.digest, id);
    assert!(one.advance(2).is_err());
    assert_eq!(one.advance(3).unwrap().count, 2);
    assert!(Counter { count: u64::MAX, ..one }.advance(u64::MAX).is_err());
}

#[test]
fn both_modes_reject_empty_or_oversized_rank_data_when_incompatible() {
    let mut x = proposal();
    for n in [0usize, 1, 8, 9, 256] {
        x.ranked = (0..n).map(|k| [k.wrapping_add(1) as u8; 32]).collect();
        assert_eq!(x.choices().is_ok(), (1..=8).contains(&n));
    }
    x.ranked = vec![[1; 32], [1; 32]];
    assert!(x.choices().is_err());
    x.ranked = vec![ZERO32];
    assert!(x.choices().is_err());
    for mode in [1, 2] {
        x.mode = mode;
        x.ranked = vec![[1; 32]];
        assert!(x.choices().is_err());
        x.ranked.clear();
        assert_eq!(x.choices().unwrap(), 2);
    }
}

#[test]
fn fixed_count_has_no_missing_or_v1_default() {
    let id = digest(&proposal()).unwrap();
    let c = Counter { options: 2, count: 5, digest: id };
    let raw = c.bytes();
    assert_eq!(Counter::parse(&raw, &id, 2, 6).unwrap(), c);
    assert!(Counter::parse(&raw, &id, 2, 5).is_err());
    assert!(Counter::parse(&raw, &id, 1, 6).is_err());
    assert!(Counter::parse(&raw, &[9; 32], 2, 6).is_err());
    for n in 0..raw.len() {
        assert!(Counter::parse(&raw[..n], &id, 2, 6).is_err());
    }
    let mut old = raw;
    old[3] = 1;
    assert!(Counter::parse(&old, &id, 2, 6).is_err());
    let mut longer = raw.to_vec();
    longer.push(0);
    assert!(Counter::parse(&longer, &id, 2, 6).is_err());
}

#[test]
fn every_marker_keeps_the_accepted_time_and_checks_the_clock() {
    let x = proposal();
    for choice in 0..=u8::MAX {
        for t in [0, 9, 10, 19, 20, u64::MAX] {
            let m = Marker::checked(choice, t, &x);
            assert_eq!(m.is_ok(), (1..=2).contains(&choice) && (10..20).contains(&t));
            if let Ok(m) = m {
                let b = m.bytes();
                assert_eq!(Marker::parse(&b, &x).unwrap(), m);
                let mut old = b;
                old[3] = 1;
                assert!(Marker::parse(&old, &x).is_err());
                assert!(Marker::parse(&[0xe1, 0x62, 0, 1, choice], &x).is_err());
                let mut delayed = b;
                delayed[5..].copy_from_slice(&20u64.to_be_bytes());
                assert!(Marker::parse(&delayed, &x).is_err());
            }
        }
    }
}

// A deterministic input boundary, not a real payer or a verified appointment.
struct Fixture {
    domain: Domain,
    funded: bool,
    eligible: bool,
    changed: bool,
    reads: Cell<u64>,
}
impl Admission for Fixture {
    type Position = (u64, u64, u64);
    fn position(&self, _: &dyn StateWrite, cx: &Cx<'_>) -> Result<Self::Position, Fail> {
        let n = self.reads.get();
        self.reads.set(n + 1);
        Ok((cx.block.height, cx.block.time_ms, if self.changed { n } else { 0 }))
    }

    fn accepted(&self, _: &dyn StateWrite, _: &Cx<'_>, _: &B32) -> Result<Domain, Fail> {
        Ok(self.domain.clone())
    }

    fn eligible(&self, _: &dyn StateWrite, _: &Cx<'_>, _: &Domain, _: &B32) -> Result<(), Fail> {
        require(self.eligible, codes::NOT_AUTHORIZED_FOR_OBJECT)
    }

    fn plan(&self, _: &dyn StateWrite, _: &Domain) -> Result<Plan, Fail> {
        Ok(terms())
    }

    fn balance(&self, s: &dyn StateWrite, p: &Plan, id: &B32) -> Result<Balance, Fail> {
        Ok(Balance {
            available: money::balance(s, HolderKind::Principal, &p.owner, &p.asset)?,
            reserved: money::balance(s, HolderKind::System, id, &p.asset)?,
        })
    }

    fn lock_and_bind(&self, s: &mut dyn StateWrite, _: &Cx<'_>, _: &Domain, id: &B32) -> Result<(), Fail> {
        // Use a synthetic lock key, never a registered escrow account.
        let p = terms();
        let amount = p.required().unwrap();
        money::debit(s, HolderKind::Principal, &p.owner, &p.asset, amount)?;
        if !self.funded {
            return Err(Fail::field(codes::LIMIT, 0));
        }
        money::credit(s, HolderKind::System, id, &p.asset, amount)?;
        Ok(())
    }
}

fn with_ballot(f: impl FnOnce(&mut State, &Cx<'_>, &mut Fixture, B32)) {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    let plan = terms();
    money::credit(&mut s, HolderKind::Principal, &plan.owner, &plan.asset, plan.required().unwrap()).unwrap();
    let n = numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &VOTER, 500).unwrap();
    assert_eq!(n, 1);
    context(&p, &list, |cx| {
        let mut domain = proposal();
        domain.plan = plan.commitment();
        domain.network = cx.params.network_id;
        domain.binding.champion = ID;
        domain.binding.opens = NOW;
        domain.binding.closes = NOW + DAY_MS;
        domain.binding.expires = NOW + DAY_MS + 1;
        let id = digest(&domain).unwrap();
        let mut gate = Fixture { domain, funded: true, eligible: true, changed: false, reads: Cell::new(0) };
        f(&mut s, cx, &mut gate, id)
    })
}

#[test]
fn lock_failure_cannot_leave_a_binding_or_an_empty_aggregate() {
    with_ballot(|s, cx, gate, id| {
        let before = s.roots();
        gate.funded = false;
        assert!(matches!(counted::begin(s,cx,&id,gate),Err(Fail::Rule(e)) if e.code==codes::LIMIT));
        assert_eq!(s.roots(), before);
        gate.funded = true;
        counted::begin(s, cx, &id, gate).unwrap();
        let opened = s.roots();
        let p = terms();
        assert_eq!(gate.balance(s, &p, &id).unwrap(), Balance { available: 0, reserved: p.required().unwrap() });
        assert!(counted::begin(s, cx, &id, gate).is_err());
        assert_eq!(s.roots(), opened);
        let view = Ledger::on(s, &gate.domain, &id).unwrap();
        assert_eq!(view.counts(), (1, 0));
        assert_eq!(view.row(1).unwrap(), (VOTER, None));
        assert!(view.row(0).is_err() && view.row(2).is_err());
    });
}

#[test]
fn a_changed_branch_or_ineligible_signer_cannot_publish_a_vacant_cast() {
    with_ballot(|s, cx, gate, id| {
        counted::begin(s, cx, &id, gate).unwrap();
        let before = s.roots();
        let body = cast(&id, 2);
        gate.changed = true;
        assert!(counted::cast(s, cx, &body, gate).is_err());
        gate.changed = false;
        gate.eligible = false;
        assert!(counted::cast(s, cx, &body, gate).is_err());
        gate.eligible = true;
        gate.domain.ranked.reverse();
        assert!(counted::cast(s, cx, &body, gate).is_err());
        gate.domain.ranked.reverse();
        assert_eq!(s.roots(), before);
        counted::cast(s, cx, &body, gate).unwrap();
        let v = Ledger::on(s, &gate.domain, &id).unwrap();
        assert_eq!(v.counts(), (1, 1));
        assert_eq!(v.row(1).unwrap(), (VOTER, Some(Marker { choice: 2, accepted_ms: NOW })));
    })
}

#[test]
fn repeats_and_replacements_are_rejected_without_advancing_the_count() {
    for first in [1, 2] {
        with_ballot(|s, cx, gate, id| {
            counted::begin(s, cx, &id, gate).unwrap();
            counted::cast(s, cx, &cast(&id, first), gate).unwrap();
            let accepted = s.roots();
            for next in [1, 2] {
                let err = counted::cast(s, cx, &cast(&id, next), gate);
                assert!(matches!(err,Err(Fail::Rule(e)) if e.code==codes::ALREADY_EXISTS));
                assert_eq!(s.roots(), accepted);
            }
            let v = Ledger::on(s, &gate.domain, &id).unwrap();
            assert_eq!(v.counts(), (1, 1));
            assert_eq!(v.row(1).unwrap().1.unwrap().choice, first);
        });
    }
}

#[test]
fn missing_number_counter_and_reverse_mapping_never_imply_an_empty_ledger() {
    with_ballot(|s, cx, gate, id| {
        counted::begin(s, cx, &id, gate).unwrap();
        let kind = numbers::kind::PRINCIPAL;
        let mut broken = s.fork();
        chain_state::records::write(&mut broken, &keys::number_counter(kind, &ZERO32), vec![Value::Uint(0)]).unwrap();
        assert!(Ledger::on(&broken, &gate.domain, &id).is_err());
        for key in [
            keys::number_counter(kind, &ZERO32),
            keys::id_to_number(kind, &ZERO32, &VOTER),
            keys::number_to_id(kind, &ZERO32, 1),
            counted::pending(&id),
        ] {
            let mut fork = s.fork();
            fork.delete(&key).unwrap();
            let before = fork.roots();
            assert!(counted::cast(&mut fork, cx, &cast(&id, 1), gate).is_err());
            assert_eq!(fork.roots(), before);
        }
    })
}

#[test]
fn neither_legacy_row_can_be_read_as_a_counted_record_or_the_reverse() {
    with_ballot(|s, cx, gate, id| {
        counted::begin(s, cx, &id, gate).unwrap();
        let pending = counted::pending(&id);
        let marker = counted::voted(&id, &VOTER);
        assert!(read(s, &pending).is_err());
        assert!(voting::winner(s, &ID, &id, NOW + DAY_MS).is_err());
        counted::cast(s, cx, &cast(&id, 2), gate).unwrap();
        assert!(read(s, &marker).is_err());
        let mut old = s.fork();
        write(&mut old, &pending, &[0; 41]).unwrap();
        assert!(Ledger::on(&old, &gate.domain, &id).is_err());
        write(s, &marker, &[2]).unwrap();
        assert!(Ledger::on(s, &gate.domain, &id).unwrap().row(1).is_err());
    })
}

#[test]
fn unrelated_votes_do_not_invalidate_an_unpublished_intent() {
    with_ballot(|s, cx, gate, id| {
        counted::begin(s, cx, &id, gate).unwrap();
        let original = cast(&id, 2);
        for i in 1..=64u8 {
            let account = [i; 32];
            let address = [i; 20];
            let record =
                Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor: address, ..Default::default() };
            typed::put(s, &keys::principal(&account), &record).unwrap();
            typed::put(
                s,
                &keys::address_binding(&address),
                &AddressBinding { principal_id: account, via: 1, ..Default::default() },
            )
            .unwrap();
            let n = numbers::assign(s, numbers::kind::PRINCIPAL, &ZERO32, &account, 502).unwrap();
            assert_eq!(n, u64::from(i) + 1);
            let head = TxHeader {
                rule_version: 19,
                principal: account,
                key_type: 1,
                key_id: address_word(&address),
                fee_mode: 3,
                expires_at: NOW + 10_000,
                ..Default::default()
            };
            let signer = Signer::Wallet { address };
            let tx = [i; 32];
            let block = Block { height: 503, time_ms: NOW };
            let other = Cx {
                header: &head,
                tx_id: &tx,
                signer: &signer,
                block: &block,
                params: cx.params,
                tdh: cx.tdh,
                rosters: cx.rosters,
                meter: &Meter::unlimited(),
                fee: None,
                entry_ordinal: &EntryOrdinal::new(),
                cosigners: &[],
                signer_key: None,
                signed: &[],
            };
            counted::cast(s, &other, &cast(&id, 1), gate).unwrap();
        }
        let before = Ledger::on(s, &gate.domain, &id).unwrap();
        assert_eq!(before.counts(), (65, 64));
        assert_eq!(before.row(1).unwrap(), (VOTER, None));
        counted::cast(s, cx, &original, gate).unwrap();
        let view = Ledger::on(s, &gate.domain, &id).unwrap();
        assert_eq!(view.counts(), (65, 65));
        assert_eq!(view.row(1).unwrap().1.unwrap().choice, 2);
        for n in 2..=65 {
            let (who, mark) = view.row(n).unwrap();
            assert_eq!(who, [(n - 1) as u8; 32]);
            assert_eq!(mark.unwrap(), Marker { choice: 1, accepted_ms: NOW });
        }
    })
}

struct Fault<T> {
    storage: T,
    writes: u8,
}
impl<T: StateView> StateView for Fault<T> {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.storage.get(k)
    }
    fn range_counted(&self, k: &[u8], n: u64) -> Result<Entries, StateError> {
        self.storage.range_counted(k, n)
    }
}
impl<T: StateWrite> StateWrite for Fault<T> {
    fn set(&mut self, k: &[u8], v: Vec<u8>) -> Result<(), StateError> {
        self.writes += 1;
        if self.writes == 2 {
            return Err(StateError::Stale);
        }
        self.storage.set(k, v)
    }
    fn delete(&mut self, k: &[u8]) -> Result<(), StateError> {
        self.storage.delete(k)
    }
}

#[test]
fn publication_failure_stops_the_outer_overlay_without_committing_the_first_write() {
    with_ballot(|s, cx, gate, id| {
        counted::begin(s, cx, &id, gate).unwrap();
        let before = s.roots();
        {
            let mut branch = Fault { storage: Overlay::new(&*s), writes: 0 };
            let result = counted::cast(&mut branch, cx, &cast(&id, 1), gate);
            assert!(matches!(result, Err(Fail::Stop(_))));
            assert_eq!(branch.writes, 2);
            // An outer transaction cannot commit this partially published branch.
        }
        assert_eq!(before, s.roots());
        let ledger = Ledger::on(s, &gate.domain, &id).unwrap();
        assert_eq!(ledger.counts(), (1, 0));
        assert_eq!(ledger.row(1).unwrap(), (VOTER, None));
    })
}

fn terms() -> Plan {
    Plan {
        owner: VOTER,
        asset: ids::asset_fake6529(),
        allocation: [95; 32],
        bound: 4097,
        pairs: 14,
        per_page: 30,
        per_pair: 2,
        empty: 99,
        finish: 40,
        close_slot: 500,
        per_slot: 1,
        session_start: 490,
        cutoff: 800,
        proof_slots: 2,
        signing_slots: 2,
    }
}
#[test]
fn reserve_covers_every_full_tail_and_empty_proof_once() {
    let p = terms();
    let bound = p.required().unwrap();
    assert_eq!(bound, 293 * 30 + 4097 * 2 + 40);
    for n in [0, 1, 13, 14, 15, 128, 4096, 4097] {
        let mut work = 0;
        let mut read = 0;
        for page in 0.. {
            let part = p.portion(n, page).unwrap();
            assert_eq!(part.first, read + 1);
            work += part.ceiling;
            read += part.length;
            if part.last {
                assert_eq!(read, n);
                assert!(p.portion(n, page + 1).is_none());
                break;
            }
            assert_eq!(part.length, p.pairs);
        }
        assert_eq!(work, n.div_ceil(14).max(1) as u128 * 30 + (if n == 0 { 99 } else { u128::from(n) * 2 }) + 40);
        assert!(work <= bound);
    }
    assert!(p.portion(4098, 0).is_none());
    assert_eq!(Plan { bound: 1, ..p }.required(), Some(169));
}

#[test]
fn insufficient_remaining_session_or_overflow_never_opens() {
    let p = terms();
    assert_eq!(Plan { cutoff: 796, ..p }.required(), None);
    assert!(Plan { cutoff: 797, ..p }.required().is_some());
    for bad in [
        Plan { per_slot: 0, ..p },
        Plan { pairs: 0, ..p },
        Plan { bound: u64::MAX, ..p },
        Plan { close_slot: u64::MAX, ..p },
        Plan { signing_slots: u64::MAX, ..p },
        Plan { session_start: 799, ..p },
        Plan { allocation: ZERO32, ..p },
        Plan { per_pair: u128::MAX, ..p },
        Plan { empty: u128::MAX, ..p },
    ] {
        assert_ne!(p.commitment(), bad.commitment());
        assert_eq!(bad.required(), None);
    }
}

#[test]
fn one_unit_short_never_reserves_a_partial_count() {
    with_ballot(|s, cx, gate, id| {
        let p = terms();
        money::debit(s, HolderKind::Principal, &p.owner, &p.asset, 1).unwrap();
        let before = s.roots();
        assert!(matches!(counted::begin(s,cx,&id,gate),Err(Fail::Rule(e)) if e.code==codes::LIMIT));
        assert_eq!(before, s.roots());
        assert_eq!(gate.balance(s, &p, &id).unwrap().reserved, 0);
        assert!(s.get(&counted::pending(&id)).unwrap().is_none());
    })
}

use super::super::ballot::counted::{funding::Portion, CountStep, Expected, Progress};

// Simulate just the checkpoint adapter on a fresh isolated state. A single
// test-only balance bit distinguishes the empty checkpoint from publication.
// No payment or subsidy is inferred from this fixture.
struct OnePage {
    id: B32,
    missing: bool,
}
impl CountStep for OnePage {
    type Sum = u64;
    fn current(&self, s: &dyn StateWrite, _: &Cx<'_>, _: &Ledger<'_>) -> Result<(Plan, Progress), Fail> {
        let p = terms();
        let done = money::balance(s, HolderKind::System, &self.id, &p.asset)? == 1;
        let expected = Expected {
            vote: self.id,
            cut: [123; 32],
            index: if done { 1 } else { 0 },
            prior: if done { [11; 32] } else { [10; 32] },
        };
        Ok((p, Progress { expected, observed: if done { 1 } else { 0 }, finished: done }))
    }
    fn start(&self, _: &dyn StateWrite, _: &Cx<'_>, _: &Ledger<'_>, page: &Portion) -> Result<u64, Fail> {
        assert_eq!((page.index, page.first, page.length, page.last), (0, 1, 1, true));
        Ok(0)
    }
    fn include(&self, ledger: &Ledger<'_>, sum: &mut u64, n: u64, who: B32, vote: Option<Marker>) -> Result<(), Fail> {
        let _ = ledger.frozen_view();
        assert_eq!(ledger.domain().binding.champion, ID);
        assert_eq!((n, who), (1, VOTER));
        if self.missing {
            assert_eq!(vote, None);
        } else {
            assert_eq!(vote, Some(Marker { choice: 2, accepted_ms: NOW }));
        }
        *sum += 1;
        Ok(())
    }
    fn publish(
        &self,
        s: &mut dyn StateWrite,
        cx: &Cx<'_>,
        cut: &Ledger<'_>,
        _: &Portion,
        sum: u64,
        observed: u64,
    ) -> Result<Progress, Fail> {
        assert_eq!((sum, observed), (1, 1));
        money::credit(s, HolderKind::System, &self.id, &terms().asset, 1)?;
        Ok(self.current(s, cx, cut)?.1)
    }
}
#[test]
fn a_stale_checkpoint_and_an_omitted_marker_cannot_finish_the_count() {
    with_ballot(|s, cx, gate, id| {
        counted::begin(s, cx, &id, gate).unwrap();
        counted::cast(s, cx, &cast(&id, 2), gate).unwrap();
        let mut omitted = s.fork();
        let ledger = Ledger::on(s, &gate.domain, &id).unwrap();
        let worker = OnePage { id, missing: false };
        let mut run = State::new();
        let expected = worker.current(&run, cx, &ledger).unwrap().1.expected;
        let initial = run.roots();
        assert!(ledger.advance(&mut run, cx, expected, &worker).is_err());
        let block = Block { height: 600, time_ms: gate.domain.binding.closes };
        let mut header = (*cx.header).clone();
        header.expires_at = block.time_ms + 1;
        let at_close = Cx {
            header: &header,
            tx_id: cx.tx_id,
            signer: cx.signer,
            block: &block,
            params: cx.params,
            tdh: cx.tdh,
            rosters: cx.rosters,
            meter: &Meter::unlimited(),
            fee: None,
            entry_ordinal: &EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let stale = Expected { index: 1, ..expected };
        assert!(ledger.advance(&mut run, &at_close, stale, &worker).is_err());

        omitted.delete(&counted::voted(&id, &VOTER)).unwrap();
        let missing = Ledger::on(&omitted, &gate.domain, &id).unwrap();
        assert!(missing.advance(&mut run, &at_close, expected, &OnePage { id, missing: true }).is_err());
        assert_eq!(run.roots(), initial);
        let done = ledger.advance(&mut run, &at_close, expected, &worker).unwrap();
        assert!(done.finished);
        let completed = run.roots();
        assert!(ledger.advance(&mut run, &at_close, expected, &worker).is_err());
        assert!(ledger.advance(&mut run, &at_close, done.expected, &worker).is_err());
        assert_eq!(run.roots(), completed);
    });
}
