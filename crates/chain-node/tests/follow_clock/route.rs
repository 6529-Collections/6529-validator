//! Build the synthetic history with authorized validator keys. The producer
//! assembles a proposal from its parent's evidence. The receiving engine
//! gets only encoded signed blocks and the agreed daily inputs.
use super::{owner, schedule, secret, sign, wallet, Schedule, State, B32, NET, VALIDATORS};
use chain_block::{
    frame::{slot_step, Inputs, Parent},
    propose::{self, Contents, Unsigned},
    roots::{randao_digest, TxResult},
};
use chain_exec::{
    consensus::{ffg::Finality, RosterStore},
    fees::Timeline,
    ordered::{history::Lease, with_batch},
};
use chain_node::{
    bls::KeysBls,
    engine::{history, import::Copy, lists::Rosters, Engine, Gossip, Out},
    store::{disk::DiskStore, Store},
};
use chain_tx::sig::Native;
use std::{
    collections::{BTreeSet, VecDeque},
    rc::Rc,
    sync::Arc,
};
#[path = "route/ballot.rs"]
mod ballot;
#[path = "route/days.rs"]
mod days;
#[path = "route/disk.rs"]
mod disk;
#[path = "route/genesis.rs"]
mod genesis;
#[path = "route/replica.rs"]
mod replica;
#[path = "route/review.rs"]
mod review;

const DAY: u64 = 86_400_000;
const SLOTS: u64 = 2880;

pub(super) struct Chain {
    engine: Option<Engine<DiskStore, u8>>,
    home: disk::Home,
    anchor: Rc<chain_block::anchor::Anchor>,
    blocks: Vec<(B32, B32)>,
    receipts: Vec<TxResult>,
    days: days::Days,
    skipped: u64,
}

impl Chain {
    pub(super) fn new(fund: impl FnOnce(&mut State, &Schedule)) -> Self {
        Self::with_schedule(schedule(), fund)
    }

    pub(super) fn with_schedule(s: Schedule, fund: impl FnOnce(&mut State, &Schedule)) -> Self {
        assert!(s.check().is_empty());
        let cut = s.entries().last().unwrap().activation_slot;
        let anchor = Rc::new(genesis::anchor(&s, fund));
        let mut c = Self::empty(s, anchor);
        c.advance(cut - 1);
        assert_eq!(c.slot(), cut - 1);
        c
    }

    fn empty(s: Schedule, anchor: Rc<chain_block::anchor::Anchor>) -> Self {
        let days = days::Days::new(&s);
        let home = disk::Home::new();
        let store = DiskStore::open(&home.0).unwrap();
        assert!(store.anchor().is_none());
        let (node, opened) =
            Engine::open(store, &anchor, s, Arc::new(KeysBls::new()), Arc::new(days.given()), 0).unwrap();
        assert!(opened.refused.is_empty() && opened.left.is_empty());
        assert_eq!(node.tree().head(), anchor.root);
        Self { engine: Some(node), home, anchor, blocks: vec![], receipts: vec![], days, skipped: 0 }
    }

    fn node(&self) -> &Engine<DiskStore, u8> {
        self.engine.as_ref().unwrap()
    }
    fn node_mut(&mut self) -> &mut Engine<DiskStore, u8> {
        self.engine.as_mut().unwrap()
    }

    fn parent(&self) -> Parent<'_> {
        self.node().tree().parent(&self.root(), self.state()).unwrap()
    }
    pub(super) fn slot(&self) -> u64 {
        self.parent().slot
    }
    pub(super) fn height(&self) -> u64 {
        self.parent().height
    }
    pub(super) fn root(&self) -> B32 {
        self.node().tree().head()
    }
    pub(super) fn state(&self) -> &State {
        self.node().tree().head_state()
    }
    pub(super) fn sched(&self) -> &Schedule {
        self.node().sched()
    }
    fn finality(&self) -> Finality {
        chain_exec::typed::get(self.state(), &chain_state::keys::finality()).unwrap()
    }

    // Keep a full run of votes each day before the next roster fix.
    // Short advances and the appointment boundary include every slot.
    pub(super) fn advance(&mut self, to: u64) {
        assert_eq!(self.skipped, 0);
        let from = self.slot() + 1;
        assert!(to + 1 >= from);
        if from > to {
            return;
        }
        let mut plan = BTreeSet::from([to]);
        if to < from + 200 {
            plan.extend(from..=to);
        } else {
            let cut = self.sched().entries().last().unwrap().activation_slot;
            for day in from / SLOTS..=to / SLOTS {
                let first = day * SLOTS;
                plan.insert(first + 300);
                plan.extend(first + 2400..=first + 2432);
            }
            for start in [cut, cut + SLOTS, cut + 2 * SLOTS] {
                plan.extend(start - 64..=start + 200);
            }
        }
        for slot in plan.range(from..=to).copied() {
            while self.slot() + 240 < slot {
                self.frame(self.slot() + 240, vec![], None);
            }
            self.frame(slot, vec![], None);
        }
    }

    pub(super) fn history<R>(
        &self,
        slot: u64,
        read: impl FnOnce(&Timeline<'_>, &dyn RosterStore, &history::Bundle<'_>) -> R,
    ) -> R {
        let p = self.parent();
        let b =
            history::capture_at(self.node().tree(), self.node().store(), &p, self.sched(), &[], slot).unwrap().unwrap();
        b.recover_lists(self.node().store(), self.node().bls()).unwrap();
        let rows = b.items();
        let frames = b.frames(&rows).unwrap();
        let view = b.view().unwrap();
        let at = self.sched().slot_start_ms(slot).unwrap();
        let timeline = Timeline::open(&view, b.checkpoint(), p.state, at, b.first_slot(), &frames).unwrap();
        let rosters = history::Rosters::new(self.node().store(), &b);
        let r = read(&timeline, &rosters, &b);
        assert!(!view.proof_failure());
        r
    }

    pub(super) fn timeline<R>(&self, read: impl FnOnce(&Timeline<'_>, &dyn RosterStore) -> R) -> R {
        self.history(self.next_slot(), |t, r, _| read(t, r))
    }

    fn make(
        &self,
        slot: u64,
        contents: &Contents,
        attachment: Option<&[u8]>,
    ) -> Result<Unsigned, chain_block::frame::Invalid> {
        let parent = self.parent();
        let make = |rosters: &dyn RosterStore,
                    ordered: Option<(&Timeline<'_>, chain_exec::ordered::Opening<'_>)>,
                    archive: Option<&chain_exec::count_service::Recovery<'_>>| {
            let inputs = Inputs {
                sched: self.sched(),
                tdh: &self.days.lists,
                rosters,
                bls: self.node().bls(),
                secp: &Native,
                start: self.node().start(),
            };
            let step = slot_step(&parent, slot, &inputs).unwrap();
            let proposer = *step.proposer();
            let reveal = sign(owner(&proposer.pubkey), &randao_digest(&NET, self.sched().epoch(slot).unwrap()));
            let outcome = match (ordered, attachment) {
                (None, None) => propose::assemble(&parent, step, reveal, contents, &inputs),
                (None, Some(_)) => panic!("an attachment requires a transaction"),
                (Some((timeline, opening)), Some(item)) => propose::assemble_with_store_as(
                    &parent,
                    step,
                    &proposer.key_id,
                    reveal,
                    contents,
                    &inputs,
                    timeline,
                    opening,
                    None,
                    item,
                ),
                (Some((timeline, opening)), None) => propose::assemble_ordered_as(
                    &parent,
                    step,
                    &proposer.key_id,
                    reveal,
                    contents,
                    &inputs,
                    timeline,
                    opening,
                    archive,
                ),
            };
            outcome.unwrap_or_else(|e| panic!("proposal stopped at {slot}: {e:?}"))
        };
        if contents.txs.is_empty() {
            return make(&Rosters(self.node().store()), None, None);
        }
        self.history(slot, |t, r, b| {
            let ms = self.sched().slot_start_ms(slot).unwrap();
            let mut lease =
                Lease::bind(t, &parent.root, parent.height, ms, parent.state, self.sched(), b.numbered(parent.height))
                    .unwrap();
            let opening = with_batch(&mut lease).unwrap();
            self.count_archive(slot, b, r, &contents.txs, |archive| make(r, Some((t, opening)), archive))
        })
    }

    fn frame(&mut self, slot: u64, txs: Vec<Vec<u8>>, attachment: Option<&[u8]>) -> Vec<TxResult> {
        let contents = Contents { txs, votes: self.votes(slot), system: self.system(slot), ..Default::default() };
        let unsigned =
            self.make(slot, &contents, attachment).unwrap_or_else(|e| panic!("invalid proposal at {slot}: {e:?}"));
        let root = unsigned.root();
        let maker = VALIDATORS
            .into_iter()
            .find(|&i| {
                chain_tx::consensus::validator_key_id(&secret(i).sk_to_pk().compress())
                    == unsigned.block().header.proposer_key_id
            })
            .unwrap();
        let signature = sign(maker, &unsigned.digest());
        let (block, first) = unsigned.seal(signature);
        let bytes = block.encode();
        let at = self.sched().slot_start_ms(slot).unwrap();
        let packet = Copy { bytes: bytes.clone(), from: 1, received_ms: at };
        let mut gossip = vec![];
        let mut responses = VecDeque::from(self.node_mut().receive(packet, slot, &mut |v| gossip.push(v)).unwrap());
        assert_eq!(gossip, [Gossip::Accept]);
        let mut kept = false;
        while let Some(e) = responses.pop_front() {
            match e {
                Out::Checked { root: r, block } => {
                    assert_eq!((r, block.root, block.slot), (root, root, slot));
                    responses.extend(self.node_mut().keep(&r, slot).unwrap());
                }
                Out::Kept { root: r } => {
                    assert_eq!(r, root);
                    assert!(!kept);
                    kept = true;
                }
                other => panic!("unexpected event at {slot}: {other:?}"),
            }
        }
        assert!(kept);
        let second = &self.node().tree().get(&root).unwrap().applied;
        assert_eq!(first.results, second.results);
        assert_eq!(first.prepared.diff(), second.prepared.diff());
        assert_eq!(first.commitment.hash(), second.commitment.hash());
        self.node_mut().set_head(&root).unwrap();
        assert_eq!(self.root(), root);
        self.blocks.push((root, chain_tx::hash::keccak256(&bytes)));
        self.receipts.extend_from_slice(&first.results);
        assert_eq!(contents.txs.len(), first.results.len());
        for (wire, receipt) in contents.txs.iter().zip(&first.results) {
            let rules = self.sched().rules_at(slot).unwrap();
            let envelope = chain_tx::envelope::admit(wire, rules).unwrap();
            assert_eq!(envelope.tx_id, receipt.tx_id);
            assert_eq!(envelope.tx.encode().unwrap(), *wire);
            assert!(receipt.ru_used > 0 && receipt.fee_paid > 0);
            println!(
                "NATIVE_ACTION|{}|{slot}|{:04X}|{}|{:04X}|{}|{}|{}|{}|{}|{}",
                std::thread::current().name().unwrap(),
                envelope.tx.op_type,
                envelope.tx.op_version,
                receipt.code,
                receipt.fee_paid,
                receipt.ru_used,
                chain_tx::hash::hex(&receipt.tx_id),
                chain_tx::hash::hex(&root),
                rules.version,
                self.height()
            );
        }
        assert_eq!(self.node().store().block_bytes(&root).unwrap(), Some(bytes));
        assert_eq!(self.state().roots(), (first.commitment.app_state_root, first.commitment.registration_root));
        let finality = self.finality();
        if finality.finalized.epoch > 0 && self.node().tree().base().root != finality.finalized.root {
            self.node_mut().finalize(&finality.finalized.root).unwrap();
            assert_eq!(self.node().tree().base().root, finality.finalized.root);
        }
        first.results
    }

    pub(super) fn next_slot(&self) -> u64 {
        self.slot() + self.skipped + 1
    }

    pub(super) fn skip(&mut self, count: u64) {
        assert_eq!(self.skipped, 0);
        assert!(count > 0 && count < 240);
        self.skipped = count;
    }

    // Evaluate a sibling at the same slot without sealing or importing
    // it. A charged refusal still has a receipt. An invalid proposal cannot.
    fn sibling(&self, bytes: &[u8], item: Option<&[u8]>) -> Result<TxResult, chain_block::frame::Invalid> {
        let before = (self.root(), self.height(), self.state().roots());
        let slot = self.next_slot();
        let contents = Contents {
            txs: vec![bytes.to_vec()],
            votes: self.votes(slot),
            system: self.system(slot),
            ..Default::default()
        };
        let result = self.make(slot, &contents, item).map(|u| {
            let receipts = &u.applied().results;
            assert_eq!(receipts.len(), 1);
            assert!(receipts[0].fee_paid > 0 && receipts[0].ru_used > 0);
            receipts[0]
        });
        assert_eq!((self.root(), self.height(), self.state().roots()), before);
        result
    }

    pub(super) fn preview(&self, bytes: &[u8]) -> TxResult {
        self.sibling(bytes, None).unwrap()
    }

    pub(super) fn reject_plain(&self, bytes: &[u8]) {
        let e = self.sibling(bytes, None).unwrap_err();
        println!("FOLLOW_INVALID|{}|{e:?}", self.next_slot());
    }

    pub(super) fn reject_tx(&self, bytes: &[u8], expected: chain_tx::codes::Reject) {
        let e = self.sibling(bytes, None).unwrap_err();
        println!("FOLLOW_INVALID|{}|{e:?}", self.next_slot());
        let chain_block::frame::Invalid::Tx { item: 0, reject } = e else {
            panic!("expected rejection of the first transaction, got {e:?}");
        };
        assert_eq!(reject, expected);
    }

    pub(super) fn reject_attachment(&self, bytes: &[u8], bad: &[u8]) {
        let e = self.sibling(bytes, Some(bad)).unwrap_err();
        println!("FOLLOW_ATTACHMENT|{}|{e:?}", self.next_slot());
    }

    /// Run the actual local proposer path against the same selected head
    /// and ordinary candidate. The signer and the follower see identical
    /// bytes to a direct reconstruction of the checked block.
    pub(super) fn offered(&self, bytes: &[u8], sidecar: &[u8]) {
        use chain_node::driver::{
            ports::Now,
            proposer::{StoreInbox, StoreRefusal},
        };
        let inbox = Arc::new(StoreInbox::new(Arc::new(self.sched().clone())));
        let slot = self.next_slot();
        let before = (self.root(), self.height(), self.state().roots());
        let c = Contents { votes: self.votes(slot), system: self.system(slot), ..Default::default() };
        let parent = self.parent();
        let rosters = Rosters(self.node().store());
        let inp = Inputs {
            sched: self.sched(),
            tdh: &self.days.lists,
            rosters: &rosters,
            bls: self.node().bls(),
            secp: &Native,
            start: self.node().start(),
        };
        let step = slot_step(&parent, slot, &inp).unwrap();
        let reveal = sign(owner(&step.proposer().pubkey), &randao_digest(&NET, self.sched().epoch(slot).unwrap()));
        let now = Now { ms: self.sched().slot_start_ms(slot).unwrap() - 10_000, slot: slot - 1, may_sign: true };
        let offer = || inbox.prepare(slot, parent.root, bytes, sidecar);
        let signed = chain_tx::envelope::admit(bytes, self.sched().rules_at(slot).unwrap()).unwrap();
        let max_fee = signed.tx.header.max_fee;
        let confirmation = offer().unwrap();
        assert!(confirmation.confirms(&signed.tx_id, max_fee));
        assert!(!confirmation.confirms(&signed.tx_id, max_fee ^ 1));
        assert!(!confirmation.confirms(&[0; 32], max_fee));
        assert!(matches!(
            confirmation.check_before(self.node(), now, std::time::Instant::now()),
            Err(StoreRefusal::Stale)
        ));
        let build = |original| inbox.assemble(self.node(), &parent, &inp, &step, reveal, original);
        assert!(build(&c).is_none());
        assert!(matches!(inbox.prepare(slot, parent.root, bytes, &[]), Err(StoreRefusal::Invalid)));
        let current = self.sched().slot_start_ms(now.slot).unwrap();
        let deadline = self.sched().rules_at(now.slot).unwrap().vote_deadline_ms;
        let lead = self.sched().slot_start_ms(slot).unwrap() - chain_node::driver::proposer::LEAD_MS;
        for outside in [
            Now { may_sign: false, ..now },
            Now { ms: current + u64::from(deadline), ..now },
            Now { ms: lead, ..now },
            Now { slot, ..now },
        ] {
            assert!(matches!(offer().unwrap().check(self.node(), outside), Err(StoreRefusal::Stale)));
            assert!(build(&c).is_none());
        }
        let expired = Now { ms: self.sched().slot_start_ms(slot).unwrap() - 1, ..now };
        assert!(matches!(offer().unwrap().check(self.node(), expired), Err(StoreRefusal::Stale)));
        let unknown = inbox.prepare(slot, [0; 32], bytes, sidecar).unwrap();
        assert!(matches!(unknown.check(self.node(), now), Err(StoreRefusal::Stale)));
        let mut bad = sidecar.to_vec();
        bad[bad_signature(sidecar)] ^= 1;
        let changed = inbox.prepare(slot, parent.root, bytes, &bad).unwrap();
        assert!(matches!(changed.check(self.node(), now), Err(StoreRefusal::Invalid)));
        assert!(build(&c).is_none());
        let pending = offer().unwrap().check(self.node(), now).unwrap();
        assert!(matches!(offer(), Err(StoreRefusal::Busy)));
        drop(pending);
        assert!(build(&c).is_none());
        let id = offer().unwrap().check(self.node(), now).unwrap().queue().unwrap();
        assert!(matches!(offer(), Err(StoreRefusal::Busy)));
        let (actual, selected) = build(&c).expect("eligible signed offer");
        let expected = Contents { txs: vec![bytes.to_vec()], ..c.clone() };
        assert_eq!(selected, expected);
        let direct = self.make(slot, &expected, Some(sidecar)).unwrap();
        assert_eq!(actual.root(), direct.root());
        assert_eq!(actual.applied().results, direct.applied().results);
        assert_eq!(actual.applied().results[0].tx_id, id);
        distinct_storage_sections(&actual.block().body, self.sched().rules_at(slot).unwrap());
        assert!(build(&c).is_none());
        offer().unwrap().check(self.node(), now).unwrap().queue().unwrap();
        assert!(build(&expected).is_none());
        assert!(build(&c).is_none());
        assert_eq!(before, (self.root(), self.height(), self.state().roots()));

        fn bad_signature(section: &[u8]) -> usize {
            use chain_block::store_sidecar::{decode, Notice};
            match decode(section).unwrap() {
                Notice::Create(_) => 4 + 154,
                Notice::Post(_, _, Some(_), _, _) => 4 + 4 * 8,
                Notice::Post(..) => 4 + 3 * 8,
            }
        }
    }

    pub(super) fn submit(&mut self, bytes: Vec<u8>) -> TxResult {
        self.submit_inner(bytes, None)
    }

    pub(super) fn submit_with_sidecar(&mut self, bytes: Vec<u8>, attachment: Vec<u8>) -> TxResult {
        self.submit_inner(bytes, Some(&attachment))
    }

    fn submit_inner(&mut self, bytes: Vec<u8>, attachment: Option<&[u8]>) -> TxResult {
        let slot = self.next_slot();
        let tx = chain_tx::envelope::SignedTx::decode_admitted(&bytes, self.sched().rules_at(slot).unwrap()).unwrap();
        if attachment.is_some() {
            assert!(matches!((tx.op_type, tx.op_version), (0x1103, 3) | (0x1020, _)));
        }
        let mut receipts = self.frame(slot, vec![bytes], attachment);
        self.skipped = 0;
        assert_eq!(receipts.len(), 1);
        let receipt = receipts.pop().unwrap();
        assert_eq!(receipt.tx_id, tx.tx_id().unwrap());
        assert!(receipt.fee_paid > 0 && receipt.ru_used > 0);
        receipt
    }
}

/// Only the section shape is exercised on the first-chain definition.
/// Changing the network invalidates the original signature. No transaction
/// is signed, executed or submitted on that network.
fn distinct_storage_sections(signed: &chain_block::codec::BlockBody, fixture: &chain_tx::Rules) {
    use chain_block::{
        codec::{SEC_CONTEXT, SEC_TXS},
        validity::{check_body, Invalid},
    };
    use chain_tx::{actions, ids::NETWORK_ID_CHAIN_1, versions, Rules};
    let mut body = signed.clone();
    assert_eq!(actions::store_section(fixture), 12);
    assert_eq!(body.sections.last().unwrap().id, 12);
    assert!(check_body(&body, fixture).is_ok());
    body.sections.last_mut().unwrap().id = 13;
    assert_eq!(check_body(&body, fixture), Err(Invalid::SectionClosed { id: 13 }));
    body.sections.retain(|s| matches!(s.id, SEC_CONTEXT | SEC_TXS | 13));
    let mut rules = Rules::v1(NETWORK_ID_CHAIN_1);
    for version in 1..=20 {
        rules.version = version;
        rules.define(versions::definition(version).unwrap());
        if let Some(changes) = versions::entry_params(version) {
            rules.apply_params(&changes).unwrap();
        }
        if version < 20 {
            assert_eq!(check_body(&body, &rules), Err(Invalid::SectionClosed { id: 13 }));
        }
    }
    let mut tx = chain_tx::admit(&body.section(SEC_TXS).unwrap().items[0], fixture).unwrap().tx;
    tx.network_id = NETWORK_ID_CHAIN_1;
    tx.header.rule_version = rules.version;
    body.sections[1].items[0] = tx.encode().unwrap();
    assert_eq!(actions::store_section(&rules), 13);
    assert!(check_body(&body, &rules).is_ok());
    let mut both = body.clone();
    body.sections.last_mut().unwrap().id = 12;
    both.sections.insert(2, body.sections.last().unwrap().clone());
    for changed in [body, both] {
        assert_eq!(check_body(&changed, &rules), Err(Invalid::SectionClosed { id: 12 }));
    }
}

#[test]
fn signed_history_starts_with_address_seats_and_keeps_them_after_binding() {
    let mut c = Chain::new(super::fund);
    c.cold();
    c.timeline(|_, _| ());
    let f = c.finality();
    println!("FOLLOW_OPEN|{}|{}|{}|{}", c.slot(), c.height(), f.finalized.epoch, chain_tx::hash::hex(&c.root()));
    assert!(f.finalized.epoch > 0);
    let activation = c.next_slot();
    c.advance(activation + SLOTS + 96);
    assert!(!c.sched().rules_at(c.next_slot()).unwrap().reads_through_bindings());
    let day = c.sched().cycle_day(c.slot()).unwrap() as u32;
    let (_, seats) = c.seats(day);
    assert_eq!(seats.len(), VALIDATORS.len());
    let before = seats.to_vec();
    for i in VALIDATORS {
        let op = chain_tx::ops::Op::IdentityCreate(chain_tx::ops::IdentityCreate {
            legacy_id: [0; 16],
            handle: String::new(),
            profile_doc_cid: vec![],
        });
        let bytes = c.signed_as([0; 32], i, op);
        let preview = c.preview(&bytes);
        assert_eq!(preview.code, 0, "validator {i} identity failure: {preview:?}");
        assert_eq!(c.submit(bytes.clone()), preview);
        let who = chain_tx::ids::object_id(&preview.tx_id, 0, chain_tx::ids::kind::PRINCIPAL);
        assert_eq!(chain_exec::money::bound_to(c.state(), &wallet(i).address()).unwrap(), Some(who));
        let rejected = c.sibling(&bytes, None).unwrap_err();
        assert!(
            matches!(rejected, chain_block::frame::Invalid::Tx { item: 0, reject } if reject.code == chain_tx::codes::NONCE)
        );
        println!("FOLLOW_BOUND|{}|{}|{}|{}", c.slot(), c.height(), preview.fee_paid, preview.ru_used);
    }
    c.advance(activation + 2 * SLOTS);
    c.cold();
    let (root, after) = c.seats(day + 1);
    assert_eq!(after, before);
    assert!(after.iter().all(|e| e.active && !e.first));
    println!("FOLLOW_ROSTER|{}|{}|{}", day + 1, after.len(), chain_tx::hash::hex(&root));
    c.timeline(|_, _| ());
}
