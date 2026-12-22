//! Exercise the retained archive's real checkpoint and proof methods.
//! These locally synthesized headers exercise pre-accepted block input.
//! No signature is produced, admitted or verified by this test.
use super::*;
use crate::handlers::standing::follow::{
    retained::{Archive, View},
    Checkpoint, History,
};
use chain_state::StateCommitment;
use chain_tx::{
    block::SignedBlockHeader,
    schedule::{schedule_root, Schedule},
};

struct Retained<'a, 'b>(&'a View<'b>);
impl Checkpoints for Retained<'_, '_> {
    fn selected(&self, parent: &B32, height: u64) -> Option<Anchor> {
        let p = self.0.checkpoint(parent, height)?;
        Some(Anchor { network: p.network, rule: p.rule_version, height: p.height, time: p.time_ms, root: p.root })
    }
}

fn local_schedule() -> chain_tx::schedule::Schedule {
    use chain_tx::schedule::{decode_schedule_file, Entry, Schedule};
    let mut rows = decode_schedule_file(include_bytes!("../../../../../../chain-node/release/schedule.bin")).unwrap();
    rows.retain(|e| e.rule_version <= 18);
    let last = rows.last().unwrap();
    assert_eq!(last.rule_version, 18);
    let old = Schedule::new(rows.clone(), ids::NETWORK_ID_CHAIN_1);
    let step = u64::from(old.rules_at(last.activation_slot).unwrap().slot_ms);
    let day = 86_400_000;
    assert_eq!(day % step, 0);
    rows.push(Entry::new(
        19,
        versions::entry_params(19).unwrap(),
        last.activation_slot + day / step,
        last.activation_time_ms + day,
    ));
    let selected = Schedule::new(rows, ids::NETWORK_ID_CHAIN_1);
    assert!(selected.check().is_empty(), "{:?}", selected.check());
    selected
}

fn append(db: &mut Archive<'_>, sc: &Schedule, slot: u64, world: &World, tag: u8) -> Checkpoint {
    let at = world.selected.current;
    let state = &world.state;
    assert_eq!(sc.slot_start_ms(slot), Some(at.time));
    let (app_state_root, registration_root) = state.roots();
    let fields = StateCommitment {
        network_id: at.network,
        rule_version: at.rule,
        native_time: at.time,
        height: at.height,
        epoch: sc.epoch(slot).unwrap(),
        app_state_root,
        registration_root,
        rule_schedule_root: schedule_root(sc.activated(slot)),
        ..StateCommitment::default()
    };
    let header = SignedBlockHeader {
        network_id: at.network,
        rule_version: at.rule,
        slot,
        height: at.height,
        parent_root: at.parent,
        proposer_key_id: [91; 32],
        randao_reveal: [0; 96],
        state_commitment: fields.hash(),
        body_root: [tag; 32],
        results_root: [92; 32],
        body_bytes: 2048,
        body_encoding: 1,
        resources: vec![],
        signature: [0; 96],
    };
    let point = db.append(&header, &fields).unwrap();
    // Retain only ordinary public records. The scratch keys are unassigned.
    for key in [keys::work(&C.work), keys::nft_class(&C.work, C.class), keys::unit(&C.work, C.class, C.serial)] {
        let path = Archive::witness(&header, &fields, state, &key).unwrap();
        path.verify(&point.root).unwrap();
        db.retain(path).unwrap();
    }
    point
}

fn advance(world: &mut World, selected: Checkpoint, time: u64) {
    let end = world.selected.current;
    assert_eq!(selected.height, end.height);
    assert_eq!(selected.time_ms, end.time);
    let next = At { parent: selected.root, height: end.height + 1, time, ordinal: 0, ..end };
    world.history.seal(end, selected.root, next).unwrap();
    world.selected.next(end, next).unwrap();
}

fn observed(w: &World, v: &View<'_>) -> Check<Description> {
    let meter = Meter::unlimited();
    let provider = Retained(v);
    let query = w.history.inspect_through(&meter, w.p.prices().read(), &provider)?;
    let outcome = describe(&w.state, &w.selected, &query, w.selected.current, C, &meter, RATE)?;
    assert_eq!(query.lookups.get(), 8);
    Ok(outcome)
}

fn initial(sc: &Schedule, slot: u64) -> World {
    let mut w = World::blank(19);
    let rule = sc.rules_at(slot).unwrap();
    assert_eq!(w.p.currency_asset, rule.currency_asset);
    w.p = Params::new(rule.clone());
    let current = At { time: sc.slot_start_ms(slot).unwrap(), ..w.selected.current };
    w.selected = Selected::start(current).unwrap();
    w.history = Replay::begin(current, current).unwrap();
    for p in [B, C] {
        let mut d = terms(p);
        if p == C {
            d.steps = vec![
                Step::TimeFree(current.time - 1),
                Step::Equip,
                Step::TimeFree(sc.slot_start_ms(slot + 3).unwrap()),
            ];
        }
        w.create(&d).unwrap();
        w.mint(p, 3);
    }
    w
}

#[test]
fn selected_archive_matches_independent_replay_and_rejects_a_common_parent_sibling() {
    let sc = local_schedule();
    let slot = sc.entries().last().unwrap().activation_slot;
    let mut db = Archive::new(&sc).unwrap();
    let mut peer = Archive::new(&sc).unwrap();
    let mut w = initial(&sc, slot);
    let mut fresh = initial(&sc, slot);
    assert_eq!(w.state.roots(), fresh.state.roots());
    let first = append(&mut db, &sc, slot, &w, 111);
    assert_eq!(append(&mut peer, &sc, slot, &fresh, 111), first);
    for x in [&mut w, &mut fresh] {
        advance(x, first, sc.slot_start_ms(slot + 1).unwrap());
        let step = x.edit(B, Equip(C, SLOT)).unwrap();
        assert_eq!(step.historical, 11);
        assert_eq!(step.events.unwrap().step, Some(2));
        assert_eq!(x.edit(B, Remove(SLOT)).unwrap().historical, 0);
        // The accepted step is earlier than the block-end post-state.
        assert_ne!(x.history.writes[&C.key(MARK)].after, x.state.roots());
    }
    assert_eq!(w.history.writes, fresh.history.writes);
    assert_eq!(w.state.roots(), fresh.state.roots());
    let chosen = append(&mut db, &sc, slot + 1, &w, 112);
    let sibling = append(&mut peer, &sc, slot + 1, &fresh, 113);
    assert_eq!(chosen.height, sibling.height);
    assert_ne!(chosen.root, sibling.root);
    assert!(db.view(first).is_err());
    let next = sc.slot_start_ms(slot + 2).unwrap();
    advance(&mut w, chosen, next);
    advance(&mut fresh, sibling, next);
    {
        let v = db.view(chosen).unwrap();
        let other = peer.view(sibling).unwrap();
        let witnessed = observed(&w, &v).unwrap();
        assert!(witnessed.restricted);
        assert_eq!(witnessed.binding_step, 2);
        assert_eq!(observed(&fresh, &other).unwrap().holder, Some(wallet(1)));
        assert_eq!(observed(&fresh, &v), Err(Stop::History));
        assert_eq!(observed(&w, &other), Err(Stop::History));
        for k in [keys::work(&C.work), keys::nft_class(&C.work, C.class), keys::unit(&C.work, C.class, C.serial)] {
            let path = v.proof(&chosen, &k).unwrap();
            path.verify(&chosen.root).unwrap();
            assert_eq!(path.proof.value, get(&w.state, &k).unwrap());
            assert!(path.verify(&sibling.root).is_err());
            assert!(other.proof(&chosen, &k).is_none());
        }
        assert!(v.proof(&chosen, &C.key(MARK)).is_none());
    }
    let last = append(&mut db, &sc, slot + 2, &w, 114);
    advance(&mut w, last, sc.slot_start_ms(slot + 3).unwrap());
    let v = db.view(last).unwrap();
    let expired = observed(&w, &v).unwrap();
    assert!(!expired.restricted);
    assert_eq!(expired.binding_step, 3);
    // A now-expired slot restriction cannot authorize a disallowed slot.
    assert_eq!(w.edit(B, Equip(C, SLOT + 1)), Err(Stop::Slot));
}
