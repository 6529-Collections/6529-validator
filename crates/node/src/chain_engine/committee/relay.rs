//! Gossip for key creation. Forwarding a checked creation envelope never
//! elects a runner, approves an action or accesses a signing key.
use super::{creation, rounds, DiskChain, Records};
use chain_exec::{
    fees::First,
    typed::{self, ChampionAt, ChampionRelease, ChampionScan},
};
use chain_node::{
    driver::{
        chain::Gossip,
        duties::{Duty, Shared},
        ports::Cx,
    },
    engine::tree::HeadWatch,
};
use chain_state::keys as state;
use chain_tx::champion_keys::{in_reach, term_of};
use chain_tx::hash::B32;
use champion_keys::{
    service::{Record, RECORD},
    wire::{body_cap, Envelope},
    Session,
};
use keys::bls::{PublicKey, Signature};
use std::collections::BTreeMap;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

struct Window {
    pin: HeadWatch,
    slot: u64,
    until: Instant,
    draws: BTreeMap<(B32, u64, u32), First>,
    holders: BTreeMap<B32, [u8; 48]>,
    network: B32,
    records: Records,
}

fn index(s: Session) -> (B32, u64, u32) {
    (s.champion_id, s.term, s.attempt)
}
impl Window {
    fn current(&self) -> bool {
        self.pin.current() && Instant::now() < self.until
    }
    fn check(&mut self, bytes: &[u8]) -> Option<()> {
        if !self.current() {
            return None;
        }
        if bytes.first() == Some(&RECORD) {
            let r = Record::decode(bytes).ok()?;
            if r.network_id != self.network {
                return None;
            }
            let verifier = PublicKey::from_bytes(self.holders.get(&r.key_id)?).ok()?;
            if verifier.key_id() != r.key_id
                || !r.keys_usable()
                || !verifier.verify(&r.signed_digest(), &Signature::from_bytes(&r.sig).ok()?)
            {
                return None;
            }
            self.records.keep(r).then_some(())?;
        } else {
            let e = Envelope::decode(bytes).ok()?;
            if !creation(e.kind) {
                return None;
            }
            if e.session.network_id != self.network {
                return None;
            }
            let draw = self.draws.get(&index(e.session))?;
            if e.body.len() > body_cap(e.kind, draw.policy.seats, draw.policy.threshold) {
                return None;
            }
            let key = draw.seat_keys.get(usize::from(e.seat))?;
            let record = self.records.entries.get(key)?.as_ref()?;
            if record.network_id != draw.network {
                return None;
            }
            e.verify(&record.message_key).ok()?;
        }
        self.current().then_some(())
    }
}

/// Only the private duty may install snapshots. A missing view always
/// suppresses forwarding. The weak selection pin dies on any tree move.
#[derive(Default)]
pub(in crate::chain_engine) struct Relay {
    gate: Arc<Mutex<Option<Window>>>,
    attached: bool,
    cursor: u32,
    scanned: u32,
}

impl Relay {
    fn refresh(&mut self, cx: &Cx<'_, DiskChain>) -> Option<()> {
        let start = Instant::now();
        let chain = cx.chain;
        let tree = chain.tree();
        let at = cx.now.ms;
        let slot = cx.now.slot;
        let remaining = chain.sched().slot_start_ms(slot.checked_add(1)?)?.checked_sub(at)?;
        let until = start.checked_add(Duration::from_millis(remaining))?;
        let mut guard = self.gate.lock().ok()?;
        if !cx.now.may_sign
            || !matches!(cx.following(), chain_node::driver::ports::Follow::Following)
            || !chain.sched().rules_at(slot).is_some_and(|r| r.joint_19())
            || cx.choice.head() != Some(tree.head())
            || cx.choice.slot() != slot
            || chain.sched().slot_at_ms(at) != Some(slot)
        {
            *guard = None;
            return None;
        }
        if guard.as_ref().is_none_or(|w| !w.current() || w.slot != slot) {
            let network = chain.sched().rules_at(slot)?.network_id;
            let records = guard
                .take()
                .map(|mut old| {
                    // A signed holder advertisement is per network and key,
                    // not per attempt. Never retain its authority or seat.
                    old.records.entries.retain(|id, _| old.holders.contains_key(id));
                    old.records
                })
                .unwrap_or_default();
            *guard = Some(Window {
                pin: tree.watch_head(),
                slot,
                until,
                draws: BTreeMap::new(),
                holders: BTreeMap::new(),
                network,
                records,
            });
            self.scanned = 0;
        }
        let view = guard.as_mut()?;
        view.until = view.until.min(until);
        let state = tree.head_state();
        let count = typed::get::<ChampionScan, _>(state, &state::champion_scan()).ok()?.count;
        if self.scanned >= count {
            return None;
        }
        // Never let peer input drive a scan or archive read. Inspect at
        // most one new registered champion on an ordinary driver pass.
        if self.cursor >= count {
            self.cursor = 0;
        }
        let id = typed::get_present::<ChampionAt, _>(state, &state::champion_at(self.cursor), "champion index")
            .ok()?
            .champion;
        self.cursor += 1;
        self.scanned += 1;
        drop(guard);
        let release = typed::get::<ChampionRelease, _>(state, &state::champion_release(&id)).ok()?;
        if release.time_ms == 0 {
            return None;
        }
        let k = term_of(release.time_ms, at)?;
        for term in [Some(k), k.checked_add(1)].into_iter().flatten() {
            if !in_reach(release.time_ms, at, term) {
                continue;
            }
            let Some((primary, grace)) = rounds(cx, &id, term, None).ok()? else { continue };
            let mut guard = self.gate.lock().ok()?;
            let view = guard.as_mut().filter(|v| v.current())?;
            for duty in std::iter::once(primary).chain(grace) {
                for h in &duty.draw().holders {
                    view.holders.insert(h.key_id, h.pubkey);
                }
                view.draws.insert(index(duty.session()), duty.view);
            }
        }
        Some(())
    }
}

impl Duty<DiskChain> for Relay {
    fn due(&self, _: u64) -> bool {
        false
    }
    fn run(&mut self, cx: &mut Cx<'_, DiskChain>, _: &mut Shared) {
        if !self.attached {
            let Some(net) = cx.net() else { return };
            let gate = self.gate.clone();
            net.set_champion_gate(Arc::new(move |bytes| {
                if gate.try_lock().ok().and_then(|mut v| v.as_mut()?.check(bytes)).is_some() {
                    Gossip::Accept
                } else {
                    Gossip::Ignore
                }
            }));
            self.attached = true;
        }
        let _ = self.refresh(cx);
    }
}
