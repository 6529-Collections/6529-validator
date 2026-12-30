//! Register auditors, check two panels and pay a fault from a provider's
//! bond. The anchor contains the model, a provider with its serving key,
//! funded wallets and the initial reputation for each prospective auditor.
//! Later draws use the epoch mix from the replayed block history.
use super::*;
use chain_exec::{
    handlers::{
        ai_audit::verdict_digest,
        ai_payments::{bond, put_bond, Bond},
    },
    typed::{ModelEntry, RatingTotal},
};
use chain_tx::{
    ai_audit as audit,
    ids::{category_id, derived_id},
    testing::SessionKey,
};
#[path = "../../../chain-exec/tests/common/action_receipt.rs"]
mod example;
const MODEL: B32 = [90; 32];
const C: B32 = [91; 32];

pub(crate) fn accounts(s: &Schedule) -> chain_block::anchor::Anchor {
    let mut a = genesis(s);
    let r = Params::lone(s.rules_at(0).unwrap().clone());
    let state = &mut a.state;
    people(state, &r, 37);
    let provider = addr(1);
    typed::put(state, &keys::provider(&provider), &typed::Provider { status: 1, version: 1, ..Default::default() })
        .unwrap();
    put_bond(
        state,
        &provider,
        &r.currency_asset,
        &Bond { bond: 100, bond_required: 100, status: 1, ..Default::default() },
    )
    .unwrap();
    money::credit(state, HolderKind::Bond, &provider, &r.currency_asset, 100).unwrap();
    let verify = SessionKey::from_seed(b"synthetic receipt").public_key();
    typed::put(
        state,
        &keys::serving_key(&provider, 0),
        &typed::ServingKey { public_key: verify, active_from: 1, retired_at: 0 },
    )
    .unwrap();
    let policy = chain_tx::ai_models::AuditRef {
        int_files_root: [1; 32],
        int_spec_sha256: [2; 32],
        intref_build: [3; 32],
        commit_scheme: 1,
        prover_config_root: [4; 32],
        max_context: 1024,
        decode_modes: 1,
        proof_kinds: vec![1],
    };
    typed::put(
        state,
        &keys::model_entry(&MODEL),
        &ModelEntry { status: 1, audit_ref: vec![policy], ..Default::default() },
    )
    .unwrap();
    for i in 3..=37 {
        typed::put(
            state,
            &keys::rating_total(1, &person(i), 1, &category_id("AI auditor")),
            &RatingTotal { sum: 1, raters: 1 },
        )
        .unwrap();
    }
    (a.commitment.app_state_root, a.commitment.registration_root) = state.roots();
    a.header = chain_block::anchor::anchor_header(&r.rules, &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    a
}

fn cid() -> Value {
    let mut bytes = vec![1, 0x55, 0x12, 32];
    bytes.extend([9; 32]);
    Value::Bytes(bytes)
}

impl Story<'_> {
    fn later(&mut self, at: u64) {
        let slot = self.chain.sched.slot_at_ms(at).unwrap();
        self.before(slot);
    }
    fn service_panel(&mut self, start: u64, id: B32, proof: B32, vote: u8) -> Value {
        let e = self.chain.sched.epoch(self.chain.sched.slot_at_ms(start).unwrap()).unwrap() + 2;
        let draw_slot = self.chain.sched.epoch_first_slot(e).unwrap();
        self.block(draw_slot, None);
        self.before(self.chain.sched.epoch_first_slot(e + 1).unwrap());
        let mix = chain_state::randao::mix_of(&self.chain.state, e).unwrap().unwrap();
        let mut panel = vec![];
        for i in 0..448 {
            let h = Abi::tagged("6529.AI.Panel.v1").bytes32(&mix).bytes32(&id).uint(1).uint(i as u128).hash();
            let pos = h.into_iter().fold(0usize, |n, b| (n * 256 + usize::from(b)) % 35);
            let who = person(3 + pos as u8);
            if !panel.contains(&who) {
                panel.push(who)
            }
            if panel.len() == 7 {
                break;
            }
        }
        assert_eq!(panel.len(), 7);
        let digest = verdict_digest(&actions::NET, &id, 1, vote, &proof, start);
        let signatures =
            panel[..5].iter().map(|p| Value::Bytes(SessionKey::from_seed(p).sign(&digest).to_vec())).collect();
        println!(
            "PANEL|{e}|{}|{}|{}|{}",
            chain_tx::hash::hex(&mix),
            chain_tx::hash::hex(&id),
            start,
            chain_tx::hash::hex(&digest)
        );
        S(vec![L(vec![S(vec![b(id), N(1), L(vec![N(vote.into()); 5]), N(31), L(signatures)])])])
    }
    fn audits(&mut self) {
        let post = |expires: u64| S(vec![b([2; 32]), b([3; 32]), cid(), N(expires.into())]);
        let opening = self.time();
        self.send(1, 0x1015, post(opening), 0x3016);
        let tx = self.pay(1, 0x1015, post(opening + DAY));
        self.send(1, 0x1015, post(opening + DAY), 0x3036);
        let job = object_id(&tx, 0, 0x1206);
        assert_eq!(held_money::held(&self.chain.state, &job, &self.cur()).unwrap(), 100_000_000_000_000_000);
        let request = |i: u8| S(vec![b(SessionKey::from_seed(&person(i)).public_key()), N(5), L(vec![b(MODEL)])]);
        for i in 3..=37 {
            self.pay(i, audit::JOIN, request(i));
        }
        self.send(3, audit::JOIN, request(3), chain_tx::codes::SERVING_KEY);
        self.send(3, audit::JOIN, request(38), chain_tx::codes::ALREADY_EXISTS);
        let enter = || S(vec![b(MODEL), N(2), b(C), cid()]);
        let start = self.time();
        self.pay(1, audit::REGISTER, enter());
        self.send(1, audit::REGISTER, enter(), 0x304f);
        self.send(1, audit::RETIRE, S(vec![N(2)]), 0x304d);
        let ballot = self.service_panel(start, derived_id(&C, 2, 0x1207), C, 4);
        self.pay(1, audit::VERDICT, ballot.clone());
        self.send(1, audit::VERDICT, ballot, 0x3045);
        self.later(start + 5 * DAY);
        self.block(self.next(), None);
        assert_eq!(held_money::held(&self.chain.state, &job, &self.cur()).unwrap(), 0);
        assert!(bond(&self.chain.state, &addr(1), &self.cur()).unwrap().commitments.contains(&C));
        let start = self.time();
        let (id, challenge) = example::signed_receipt(&wallet(1), start, 0, 8);
        self.pay(2, audit::CHALLENGE, challenge.clone());
        self.send(2, audit::CHALLENGE, challenge, 0x3044);
        let proof = [92; 32];
        let response = || S(vec![L(vec![S(vec![b(id), N(1), N(2), b(proof), cid(), Value::Bytes(vec![])])])]);
        self.send(2, audit::RESPONSE, response(), chain_tx::codes::NOT_AUTHORIZED_FOR_OBJECT);
        let responded = self.time();
        self.pay(1, audit::RESPONSE, response());
        self.send(1, audit::RESPONSE, response(), 0x3041);
        assert!(responded > start);
        let ballot = self.service_panel(responded, id, proof, 1);
        self.pay(2, audit::VERDICT, ballot);
        self.later(start + 5 * DAY);
        self.block(self.next(), None);
        let before = bond(&self.chain.state, &addr(1), &self.cur()).unwrap();
        assert_eq!((before.bond, before.open_audits), (100, 0));
        self.pay(1, audit::RETIRE, S(vec![N(2)]));
        self.send(1, audit::RETIRE, S(vec![N(2)]), 0x304d);
        self.pay(3, audit::UPDATE, S(vec![L(vec![]), N(1)]));
        self.send(3, audit::UPDATE, S(vec![L(vec![]), N(1)]), 0x305c);
        let at = self.time();
        let message = |result| {
            let (_, v) = example::signed_receipt(&wallet(1), at, 29, result);
            let f = v.as_struct().unwrap();
            (f[1].clone(), f[2].clone())
        };
        let pair = |x: (Value, Value), y: (Value, Value)| S(vec![N(1), x.0, x.1, y.0, y.1]);
        self.send(2, 0x1034, pair(message(8), message(8)), 0x304b);
        self.pay(2, 0x1034, pair(message(8), message(34)));
        self.send(3, 0x1034, pair(message(34), message(8)), 0x304c);
        assert_eq!(bond(&self.chain.state, &addr(1), &self.cur()).unwrap().bond, 50);
    }
}
pub(crate) fn run(mut record: impl FnMut(&Chain, &[u8])) {
    let s = calendar();
    let other = Schedule::action_clock(decode_schedule_file(&encode_schedule_file(s.entries()).unwrap()).unwrap());
    let cut = s.entries().last().unwrap().activation_slot;
    let mut life = Story {
        label: "SERVICE",
        chain: Chain::anchored(s.clone(), accounts(&s)),
        other: Chain::anchored(other.clone(), accounts(&other)),
        observe: &mut record,
        ok: BTreeSet::new(),
        refused: BTreeSet::new(),
        calls: 0,
    };
    life.before(cut);
    life.audits();
    for op in [0x1015, 0x1030, 0x1031, 0x1032, 0x1034, 0x1035, 0x1036, 0x1037, 0x1038] {
        assert!(life.ok.contains(&op) && life.refused.contains(&op), "{op:04X}");
    }
    println!(
        "SERVICE_END|{}|{}|{}|{}|{}",
        life.chain.height,
        life.calls,
        life.ok.len(),
        life.refused.len(),
        chain_tx::hash::hex(&life.chain.root)
    );
}
