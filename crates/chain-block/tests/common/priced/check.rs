//! Check admission and the signed transaction's charge before sealing the block.
use super::*;
use chain_block::frame::{judge::NextSlot, slot_step, StepAhead};
use chain_econ::fees::FeeResource;
use chain_exec::{
    consensus::{
        naming::Named,
        slot::{Committed, WithFixed},
    },
    fees::{BlockFees, FeeRules, FeeStep},
    settle::Names,
    tx, Block, EntryOrdinal, Env, EpochClock, TxOutcome,
};
use chain_state::{state::Recorder, Overlay};
use chain_tx::private_groups::RefSlots;

pub(super) struct Checked {
    pub(super) raw: Vec<u8>,
    pub(super) id: B32,
    pub(super) ru: u64,
    pub(super) fee: u128,
    pub(super) writes: chain_state::state::Diff,
    pub(super) detail: Option<u32>,
}

pub(super) fn signed(c: &Chain, i: u8, op: u16, body: Value) -> SignedTx {
    let slot = c.slot + 1;
    let rules = c.sched.rules_at(slot).unwrap();
    let now = c.sched.slot_start_ms(slot).unwrap();
    let key = wallet(i);
    let principal = person(i);
    let mut tx = SignedTx {
        network_id: rules.network_id,
        header: TxHeader {
            rule_version: rules.version,
            principal,
            key_type: 1,
            key_id: key.key_id(),
            nonce: nonce::expected(&c.state, &principal, &key.key_id(), 0).unwrap(),
            not_before: now,
            expires_at: now + 60_000,
            fee_mode: 3,
            max_fee: 20 * UNIT,
            max_work: rules.max_tx_work,
            ..Default::default()
        },
        op_type: op,
        op_version: 1,
        body,
        signatures: vec![],
    };
    tx.signatures.push(key.entry(&tx.tx_id().unwrap()));
    tx
}

// NextSlot::tx checks membership in the proposed block. Run the charged
// path at the same position to compare the complete receipt as well.
fn receipt(c: &Chain, step: &StepAhead, next: &NextSlot, view: &dyn StateView, raw: &[u8]) -> TxOutcome {
    let input = c.inputs();
    let rules = next.rules();
    let params = Params {
        rules: rules.clone(),
        activation_day: c.sched.cycle_day(0).unwrap() as u32,
        epochs: EpochClock::of(&c.sched).unwrap(),
    };
    let env = Env {
        block: Block { height: c.height + 1, time_ms: next.time_ms() },
        params: &params,
        tdh: input.tdh,
        entry_ordinal: &EntryOrdinal::new(),
    };
    let (a, signers, listed) = tx::admit_listed(view, raw, rules, &env.block, input.secp).unwrap();
    let committed = Committed::new(&c.state, input.rosters);
    let rosters = WithFixed::new(&committed, &step.ran().fixes);
    let names = Named {
        view,
        rosters: &rosters,
        day: c.sched.cycle_day(next.slot()).unwrap() as u32,
        through_bindings: rules.reads_through_bindings(),
    };
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            (
                *id,
                FeeResource {
                    kind: r.kind,
                    section_id: r.section_id,
                    target_per_slot: r.target_per_slot,
                    max_per_block: r.max_per_block,
                    min_base_fee: r.min_base_fee,
                    change_denominator: r.change_denominator,
                },
            )
        })
        .collect();
    let block = BlockFees {
        fee_rules: &FeeRules::new(resources).unwrap(),
        base_fees: next.base_fees().to_vec(),
        ru_so_far: 0,
        proposer: (names.namer(next.proposer()).unwrap().unwrap_or(ZERO32), *next.proposer()),
    };
    let fee =
        FeeStep::new(&block, signers.fee_allowance, rules).at_slot(RefSlots::at(input.sched, next.slot()).unwrap());
    tx::execute_charged_in(view, &env, &rosters, &a, &signers.cosigners, &listed, &fee).unwrap()
}

pub(super) fn inspect(c: &Chain, tx: SignedTx, expected: Result<u16, codes::Reject>) -> Checked {
    let (parent, inputs) = (c.parent(), c.inputs());
    let slot = c.slot + 1;
    let step = slot_step(&parent, slot, &inputs).unwrap();
    let next = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
    let raw = tx.encode().unwrap();
    let id = tx.tx_id().unwrap();
    let decoded = SignedTx::decode_admitted(&raw, next.rules()).unwrap();
    assert_eq!(decoded.tx_id().unwrap(), id);
    assert_eq!(decoded.encode().unwrap(), raw);
    let mut prefix = c.state.fork();
    prefix.apply(next.state(&parent).unwrap().diff()).unwrap();
    let execute = |state: &dyn StateView| {
        let mut v = Overlay::new(state);
        let mut ru = 0;
        let result = next.tx(&mut v, &parent, &inputs, &raw, false, &mut ru).unwrap();
        assert_eq!(result, expected.map(|_| ()));
        if result.is_ok() {
            let first = v.diff().clone();
            let mut more = 0;
            let duplicate = next.tx(&mut v, &parent, &inputs, &raw, false, &mut more).unwrap().unwrap_err();
            assert_eq!(duplicate, codes::Reject::header(codes::NONCE, 7));
            assert_eq!(more, 0);
            assert_eq!(v.diff(), &first);
        } else {
            assert_eq!(ru, 0);
            assert!(v.diff().is_empty());
        }
        let outcome = receipt(c, &step, &next, state, &raw);
        match (&outcome, expected) {
            (TxOutcome::Executed(e), Ok(code)) => {
                assert_eq!((e.code, e.ru_used), (code, ru));
                assert_eq!(v.diff(), &e.diff);
            }
            (TxOutcome::Inadmissible(r), Err(want)) => assert_eq!(*r, want),
            _ => panic!("wrong stage for {:04X}", tx.op_type),
        }
        (v.into_diff(), ru, outcome)
    };
    let record = Recorder::new(&prefix);
    let result = execute(&record);
    let mut touched = record.keys();
    touched.extend(result.0.keys().cloned());
    let (app, reg) = prefix.roots();
    let witness = prefix.witness(&touched).encode_witness();
    let mut compact = chain_state::State::decode_witness(&witness, &app, &reg).unwrap();
    assert_eq!(execute(&compact), result);
    let (writes, ru, outcome) = result;
    if expected != Ok(codes::OK) {
        assert!(writes.keys().all(|key| !matches!(key.as_slice(), [0x0b, 0x10..=0x19, ..])));
    }
    compact.apply(&writes).unwrap();
    prefix.apply(&writes).unwrap();
    assert_eq!(compact.roots(), prefix.roots());
    // Wallet fee mode 3, no tip. Look up bytes and work by section and kind.
    let price = |kind| {
        let (id, _) = next.rules().fee_resources.iter().find(|(_, r)| (r.kind, r.section_id) == (kind, 6)).unwrap();
        next.base_fees().iter().find(|(r, _)| r == id).unwrap().1
    };
    let fee = if expected.is_ok() { price(1) * raw.len() as u128 + price(2) * u128::from(ru) } else { 0 };
    let detail = match outcome {
        TxOutcome::Executed(e) => {
            assert_eq!(e.fee.unwrap().charge, fee);
            Some(e.detail)
        }
        TxOutcome::Inadmissible(_) => None,
    };
    println!("PRICED_WITNESS|{slot}|{:04X}|{}|{}|{}|{ru}|{fee}", tx.op_type, hex(&id), touched.len(), witness.len());
    Checked { raw, id, ru, fee, writes, detail }
}
