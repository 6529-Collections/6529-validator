//! An unsigned slot-processing check on the first chain's calendar.
//! The grant vector supplies its own synthetic roster. Only the roster
//! fixes run up to the day before the raise. There are no import files,
//! blocks or votes here, so these openings do not establish finality.

use chain_block::anchor::{self, GenesisFiles};
use chain_block::frame::Beside;
use chain_block::roots::{block_root, header_fields_hash};
use chain_exec::consensus::auth::GenesisSeats;
use chain_exec::consensus::cap::groups_v1;
use chain_exec::consensus::roster::{self, FixAt, Fixed};
use chain_exec::consensus::slot::{self, Committed};
use chain_exec::consensus::Cx8;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Roster, RosterHandover};
use chain_node::bls::KeysBls;
use chain_node::engine::lists::Rosters;
use chain_node::release_schedule::CARRIED;
use chain_node::store::{mem::MemStore, Store};
use chain_state::{keys, State, StateCommitment, StateProof};
use chain_tx::actions;
use chain_tx::block::HEADER_VERSION;
use chain_tx::consensus::registry_domain;
use chain_tx::hash::{hex, keccak256, unhex, B32, ZERO32};
use chain_tx::ids::NETWORK_ID_CHAIN_1 as NET;
use chain_tx::rules::{SectionCap, DAY_MS};
use chain_tx::schedule::{decode_schedule_file, encode_schedule_file, node_schedule, schedule_root, Schedule};

const DAY: u32 = 20_817;
const START: u64 = 133_920;
const SLOTS: u64 = 2_880;
const LEAD: u64 = 240;
const PREVIOUS: u64 = START - LEAD;
const FIX: u64 = PREVIOUS + SLOTS;
const CHANGE: u64 = START + SLOTS;

fn remember(store: &mut MemStore, fixed: &Fixed) {
    roster::verify_list(fixed.day, &fixed.record, &fixed.entries).unwrap();
    store.put_roster(fixed.day, &fixed.record.roster_root, &fixed.entries).unwrap();
}

struct Walk {
    seats: GenesisSeats,
    bls: KeysBls,
    state: State,
    store: MemStore,
    beside: Beside,
    slot: u64,
    height: u64,
    root: B32,
    header_fields: B32,
}

impl Walk {
    fn before(schedule: &Schedule) -> Self {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-tx/vectors/spec/chain-spec-vectors.json");
        let input: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let grant = &input["8"]["genesisGrantRoster"]["authVersionZero"]["file"];
        let roster = unhex(grant.as_str().unwrap()).unwrap();
        let genesis = encode_schedule_file(&schedule.entries()[..1]).unwrap();
        let files = GenesisFiles { roster: &roster, schedule: &genesis, reservations: None };
        let bls = KeysBls::new();
        let mut a = anchor::build(&NET, &registry_domain(), &files, &bls).unwrap();
        let mut store = MemStore::new();
        remember(&mut store, &a.roster);
        // Carry the roster forward under the rules in force at each fix.
        // With no votes, the leases lapse. The normal fix keeps the list.
        for day in a.roster.day + 1..DAY {
            let at = schedule.slot_at_ms(u64::from(day) * DAY_MS).unwrap() - LEAD;
            let mut state = a.state.copy_full();
            let lists = Rosters(&store);
            let held = Committed::new(&a.state, &lists);
            let cx = Cx8 { bls: &bls, rosters: &held, ..Cx8::bare(schedule, at) };
            assert_eq!(slot::fix_day(&cx, at).unwrap(), Some(day));
            let fix = FixAt::alone(schedule, day, at).unwrap();
            let fixed = roster::fix(&mut state, &cx, &HeldLists::new(), fix, &groups_v1()).unwrap();
            remember(&mut store, &fixed);
            a.state = state;
        }
        Self {
            seats: a.start.seats,
            bls,
            state: a.state,
            store,
            beside: a.beside,
            slot: PREVIOUS - 1,
            height: u64::from(DAY - a.roster.day),
            root: a.root,
            header_fields: header_fields_hash(&a.header),
        }
    }

    // Heights count the synthetic observations, not the slots crossed.
    fn run(&mut self, schedule: &Schedule, slot: u64, expected: Option<u32>) -> StateCommitment {
        let mut next = self.state.copy_full();
        let lists = Rosters(&self.store);
        let held = Committed::new(&self.state, &lists);
        let cx = Cx8 {
            parent_slot: self.slot,
            parent_root: self.root,
            bls: &self.bls,
            rosters: &held,
            ..Cx8::bare(schedule, slot)
        };
        self.height += 1;
        assert_eq!(slot::runs_fix(&cx).unwrap(), expected.is_some());
        let ran = slot::run(&mut next, &cx, &held, &HeldLists::new(), &self.seats, self.height).unwrap();
        assert!(ran.fixes.iter().map(|f| f.day).eq(expected));
        for f in &ran.fixes {
            assert_ne!(f.record.flags & Roster::KEPT, 0);
            remember(&mut self.store, f);
        }
        self.slot = slot;
        self.state = next;
        let c = self.beside.finalized_commitment(&self.state, schedule, slot, self.height).unwrap();
        assert_eq!(StateCommitment::from_words(&c.words()), Some(c.clone()));
        assert_eq!(c.network_id, NET);
        assert_eq!(c.height, self.height);
        assert_eq!(c.native_time, schedule.slot_start_ms(slot).unwrap());
        assert_eq!(c.epoch, slot / 8);
        assert_eq!(c.rule_version, if slot < START { 19 } else { 20 });
        assert_eq!(c.rule_schedule_root, schedule_root(schedule.activated(slot)));
        // The new limits apply at the block's slot, even when the
        // block also crosses a roster fix made under the earlier rule.
        let rules = schedule.rules_at(slot).unwrap();
        assert_eq!(rules.section_cap(12), SectionCap::default());
        assert_eq!(rules.holds_key(0x021d), slot >= START);
        assert_eq!(actions::store_profile(rules), slot >= START);
        assert_eq!(rules.nft_agreement_settings(), slot >= START);
        // Use the anchor's empty, unsigned header shape to bind the slot,
        // height, parent and commitment by the block codec independently.
        let mut header = anchor::anchor_header(rules, &c.hash());
        header.parent_root = self.root;
        header.slot = slot;
        header.height = self.height;
        self.root = block_root(&header);
        self.header_fields = header_fields_hash(&header);
        println!(
            "FIX|{}|{}|{}|{}|{}|{}|{}|{}",
            slot,
            c.height,
            c.epoch,
            c.rule_version,
            c.next_roster_height,
            hex(&c.rule_schedule_root),
            hex(&c.registration_root),
            hex(&self.root)
        );
        c
    }

    fn open(&self, fields: &StateCommitment, key: &[u8]) -> StateProof {
        let opening = StateProof {
            header_version: HEADER_VERSION,
            header_fields_hash: self.header_fields,
            fields: fields.clone(),
            proof: self.state.prove(key).unwrap(),
        };
        let bytes = opening.encode();
        let answer = StateProof::decode(&bytes).unwrap();
        assert_eq!(answer, opening);
        assert_eq!(answer.proof.state_key, key);
        answer.verify(&self.root).unwrap();
        let mut wrong = answer.clone();
        wrong.fields.height += 1;
        assert!(wrong.verify(&self.root).is_err());
        wrong = answer.clone();
        wrong.header_fields_hash[0] ^= 1;
        assert!(wrong.verify(&self.root).is_err());
        assert!(StateProof::decode(&bytes[..bytes.len() - 1]).is_err());
        answer
    }

    fn roster(&self, fields: &StateCommitment, day: u32) -> Roster {
        let p = self.open(fields, &keys::roster(day));
        let value = p.proof.value.as_deref().unwrap();
        assert_eq!(value.len(), 101);
        assert_eq!(&value[..4], &[0x0c, 0x17, 0, 1]);
        let r: Roster = typed::from_value(value).unwrap();
        let list = self.store.roster(day, &r.roster_root).unwrap();
        roster::verify_list(day, &r, list).unwrap();
        r
    }
}

#[test]
fn the_old_fix_creates_only_the_roster_and_the_next_one_binds_both_lists() {
    let rows = decode_schedule_file(CARRIED).unwrap();
    let schedule = node_schedule(&rows, &[], &rows[0], NET).unwrap();
    assert!(!actions::active(schedule.rules_at(START - 1).unwrap()));
    assert!(actions::active(schedule.rules_at(START).unwrap()));
    assert_eq!(schedule.slot_start_ms(START), Some(u64::from(DAY) * DAY_MS));
    let published = node_schedule(&rows[..19], &[], &rows[0], NET).unwrap();
    let mut earlier = Walk::before(&published);
    let mut walk = Walk::before(&schedule);

    let today = keys::roster_handover(DAY);
    let tomorrow = keys::roster_handover(DAY + 1);
    assert_eq!(today, [0x0c, 0x29, 0, 0, 0x51, 0x51]);
    assert_eq!(tomorrow, [0x0c, 0x29, 0, 0, 0x51, 0x52]);
    assert_eq!(keys::roster(DAY + 1), [0x0c, 0x17, 0, 0, 0x51, 0x52]);
    let old = walk.run(&schedule, PREVIOUS, Some(DAY));
    assert_eq!(old, earlier.run(&published, PREVIOUS, Some(DAY)));
    assert_eq!(walk.root, earlier.root);
    let prior = walk.roster(&old, DAY);
    assert_eq!((old.next_roster_root, old.next_roster_height), (prior.roster_root, START));
    assert!(walk.open(&old, &today).proof.value.is_none());
    let last = walk.run(&schedule, START - 1, None);
    assert_eq!(last, earlier.run(&published, START - 1, None));
    assert_eq!(walk.root, earlier.root);
    assert_eq!(last.rule_schedule_root, old.rule_schedule_root);
    let first = walk.run(&schedule, START, None);
    assert_ne!(first.rule_schedule_root, last.rule_schedule_root);
    assert_eq!(first.roster_root, prior.roster_root);
    assert_eq!((first.next_roster_root, first.next_roster_height), (ZERO32, 0));
    assert!(walk.open(&first, &today).proof.value.is_none());
    assert!(walk.open(&first, &tomorrow).proof.value.is_none());

    let before = walk.run(&schedule, FIX - 1, None);
    let absence = walk.open(&before, &tomorrow);
    assert!(absence.proof.value.is_none());
    assert!(walk.open(&before, &keys::roster(DAY + 1)).proof.value.is_none());
    let fixed = walk.run(&schedule, FIX, Some(DAY + 1));
    assert!(absence.proof.verify_in(&fixed).is_err());
    assert!(walk.open(&fixed, &today).proof.value.is_none());
    assert_eq!(walk.roster(&fixed, DAY), prior);
    let next = walk.roster(&fixed, DAY + 1);
    assert_eq!((fixed.next_roster_root, fixed.next_roster_height), (next.roster_root, CHANGE));
    let proof = walk.open(&fixed, &tomorrow);
    assert!(proof.proof.verify_in(&before).is_err());
    let mut other_day = proof.clone();
    other_day.proof.state_key = today;
    assert!(other_day.verify(&walk.root).is_err());
    let bytes = proof.proof.value.as_deref().unwrap();
    assert_eq!(bytes.len(), 211);
    assert_eq!(&bytes[..4], &[0x0c, 0x29, 0, 2]);
    let handover: RosterHandover = typed::from_value(bytes).unwrap();
    let list = walk.store.roster(DAY + 1, &next.roster_root).unwrap();
    let mut stale = list.to_vec();
    stale[0].weight += 1;
    assert!(roster::verify_list(DAY + 1, &next, &stale).is_err());
    assert!(roster::verify_list(DAY, &next, list).is_err());
    let mut members = Vec::new();
    let mut weights = Vec::new();
    for e in list {
        members.extend(e.pubkey);
        members.extend(e.account);
        weights.extend(e.weight.to_be_bytes());
        weights.push(u8::from(e.first) + 2 * u8::from(e.active));
    }
    assert_eq!(
        handover,
        RosterHandover {
            prior_root: prior.roster_root,
            activation_slot: CHANGE,
            day: DAY + 1,
            roster_root: next.roster_root,
            fix_schedule: first.rule_schedule_root,
            rule_version: 20,
            suite: 1,
            count: next.keys,
            w: next.w,
            x: next.x,
            f: next.f,
            flags: next.flags,
            members_hash: keccak256(&members),
            weights_hash: keccak256(&weights),
        }
    );
    let mut altered = proof.clone();
    altered.proof.value.as_mut().unwrap()[3] = 1;
    assert!(altered.verify(&walk.root).is_err());
    assert!(typed::from_value::<RosterHandover>(altered.proof.value.as_deref().unwrap()).is_err());
    let mut stale = proof.clone();
    stale.fields.rule_schedule_root = old.rule_schedule_root;
    assert!(stale.verify(&walk.root).is_err());
    let boundary = walk.run(&schedule, CHANGE, None);
    assert_eq!(boundary.roster_root, next.roster_root);
    assert_eq!((boundary.next_roster_root, boundary.next_roster_height), (ZERO32, 0));
    assert_eq!(walk.open(&boundary, &tomorrow).proof.value, proof.proof.value);
    assert!(proof.verify(&walk.root).is_err());
}

#[test]
fn a_gap_uses_the_rule_at_each_fix_even_when_the_observation_is_late() {
    let rows = decode_schedule_file(CARRIED).unwrap();
    let schedule = node_schedule(&rows, &[], &rows[0], NET).unwrap();
    let mut walk = Walk::before(&schedule);
    // The block that runs the previous day's fix already uses rule 20.
    // It must not add a handover to a roster fixed under rule 19.
    let first = walk.run(&schedule, START + 1, Some(DAY));
    assert!(walk.open(&first, &keys::roster_handover(DAY)).proof.value.is_none());
    assert_eq!(walk.roster(&first, DAY).roster_root, first.roster_root);
    // This observation runs the first rule 20 fix after the next midnight.
    // Its proven record cannot establish *earlier* support for a transition.
    let late = walk.run(&schedule, CHANGE + 1, Some(DAY + 1));
    assert_eq!(late.height, first.height + 1);
    assert_eq!(late.next_roster_height, 0);
    let record = walk.open(&late, &keys::roster_handover(DAY + 1));
    let handover: RosterHandover = typed::from_value(record.proof.value.as_deref().unwrap()).unwrap();
    assert_eq!(handover.activation_slot, CHANGE);
    assert!(late.native_time > schedule.slot_start_ms(handover.activation_slot).unwrap());
    assert_eq!(handover.fix_schedule, first.rule_schedule_root);
    assert_eq!((handover.prior_root, handover.roster_root), (first.roster_root, late.roster_root));
    assert!(record.proof.verify_in(&first).is_err());
}
