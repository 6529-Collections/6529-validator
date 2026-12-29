//! One branch, step 9, full admitted wallet. Use the existing ST.6 signed
//! example and the synthetic prior act and committee of this fixture.
//! The history cannot come from the transaction sender.
use super::*;
mod recovery;
use crate::{
    consensus::ffg::{ChainCheckpoint, Finality},
    fees::{self, BlockFees, FeeRules, FeeStep, Timeline},
    membership, money,
    tdh::HeldLists,
    tx,
    typed::{self, Principal},
    EntryOrdinal, Env, Params, TxOutcome,
};
use chain_state::keys::HolderKind;
use chain_tx::{actions, sig::Native, testing::Wallet};

#[test]
fn a_signed_follow_requires_the_same_retained_branch_at_the_frame_position() {
    let s = actions::calendar(&Rules::v1(NETWORK));
    let mut x = Scenario::new(&s);
    // Rebuild the test prefix with one last pre-19 checkpoint. No committee
    // assignment is inferred from that earlier finality horizon.
    let boundary = s.entries().iter().find(|e| e.rule_version == 19).unwrap();
    let mut cold = recovery::Evidence::new();
    let mut db = Archive::new(&s).unwrap();
    let old = Block::new(&s, boundary.activation_time_ms - 8 * SLOT, None, &x.before);
    let base = old.commit(&mut db, &x.before, &[]);
    assert_eq!(base.rule_version, 18);
    let earlier = Block::new(&s, BIRTH - SLOT, Some(base), &x.before);
    let prev = earlier.commit(&mut db, &x.before, &[]);
    cold.keep(&old, &x.before, &keys_needed()[..1]);
    cold.keep(&earlier, &x.before, &keys_needed()[..1]);
    x.at.parent = prev;
    let height = Uint((prev.height + 1).into());
    records::write(&mut x.after, &state_keys::id_to_number(NUMBER, &ZERO32, &id()), vec![Uint(1), height.clone()])
        .unwrap();
    records::write(&mut x.after, &state_keys::number_to_id(NUMBER, &ZERO32, 1), vec![Value::b32(&id()), height])
        .unwrap();
    let mut corrected = Block::new(&s, BIRTH, Some(prev), &x.after);
    corrected.header.body_root = x.block.header.body_root;
    corrected.header.results_root = x.block.header.results_root;
    x.at.block = corrected.commit(&mut db, &x.after, &keys_needed());
    cold.keep(&corrected, &x.after, &keys_needed());
    x.block = corrected;
    x.archive = db;
    let acts = x.acts();
    assert_eq!(x.fixture(&acts), Ok(id()));
    let mut state = x.after.fork();
    let appointment = x.case.appointment.unwrap();
    let revision = appointment.revision;
    let committee = [&[0xe1, 0x4e][..], &CHAMPION].concat();
    let raw = [
        &[0xe1, 0x4e, 0, 1][..],
        &revision.term.to_be_bytes(),
        &revision.revision.to_be_bytes(),
        &revision.transcript,
        &appointment.key,
    ]
    .concat();
    state.set(&committee, raw).unwrap();
    let mut need = vec![state_keys::st_store(&id()), committee];
    let frame_at = Block::new(&s, FIRST, Some(x.at.block), &state);
    let at = frame_at.commit(&mut x.archive, &state, &need);
    cold.keep(&frame_at, &state, &need);
    let original = x.case.original.unwrap();
    let anchor = records::encode_key(
        0x1205,
        vec![Uint(3), Uint(original.minute.into()), Value::b32(&original.poster), Uint(65535)],
    )
    .unwrap();
    records::write(
        &mut state,
        &anchor,
        vec![
            Uint(2),
            Value::b32(&x.case.list),
            Uint(x.case.count.into()),
            Uint(0),
            Uint(0),
            Bytes(vec![]),
            Uint((FIRST + MINUTE).into()),
        ],
    )
    .unwrap();
    need.push(anchor);
    need.push([&[0xe1, 0x60][..], &CHAMPION].concat());
    let frame_posted = Block::new(&s, FIRST + MINUTE, Some(at), &state);
    let posted = frame_posted.commit(&mut x.archive, &state, &need);
    cold.keep(&frame_posted, &state, &need);
    let fin = ChainCheckpoint { epoch: old.fields.epoch, root: base.root };
    typed::put(
        &mut state,
        &state_keys::finality(),
        &Finality { finalized: fin, curr_justified: fin, prev_justified: fin, ..Default::default() },
    )
    .unwrap();
    let now = FIRST + 4 * SLOT;
    let rule = s.rules_at(s.slot_at_ms(now).unwrap()).unwrap();
    assert!(actions::active(rule));
    let params = Params::lone(rule.clone());
    let payer = [65; 32];
    let w = Wallet::from_seed(b"action clock synthetic wallet");
    typed::put(
        &mut state,
        &state_keys::principal(&payer),
        &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor: w.address(), ..Default::default() },
    )
    .unwrap();
    membership::bind(&mut state, &payer, &w.address(), membership::VIA_JOINED, 0, 1, params.ptdh()).unwrap();
    let funds = 100_000_000_000_000_000_000;
    money::credit(&mut state, HolderKind::Principal, &payer, &params.currency_asset, funds).unwrap();
    typed::put(
        &mut state,
        &state_keys::identity_import(),
        &typed::IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 },
    )
    .unwrap();
    need.push(state_keys::finality());
    let frame_parent = Block::new(&s, now - SLOT, Some(posted), &state);
    let parent = frame_parent.commit(&mut x.archive, &state, &need);
    cold.keep(&frame_parent, &state, &need);
    let replay = Replay {
        at,
        posted,
        parent,
        event: Original { start_height: at.height, start_root: at.root, post_height: posted.height, ..original },
        appointment: Appointment { first_height: x.at.block.height, end_height: parent.height, ..appointment },
    };
    let view = x.archive.view(parent).unwrap().with_replay(&replay);
    let history = Timeline::open(&view, parent, &state, now, boundary.activation_slot, &[]).unwrap();
    let row = sample(0);
    let fields = Struct(vec![
        Value::b32(&id()),
        Bytes(unhex(row["canonical"].as_str().unwrap()).unwrap()),
        Bytes(unhex(row["inclusionCE"].as_str().unwrap()).unwrap()),
    ]);
    let block = crate::Block { height: parent.height + 1, time_ms: now };
    let header = TxHeader {
        principal: payer,
        key_type: 1,
        key_id: w.key_id(),
        rule_version: rule.version,
        nonce: crate::nonce::expected(&state, &payer, &w.key_id(), 0).unwrap(),
        not_before: now,
        expires_at: now + MINUTE,
        fee_mode: 3,
        max_fee: 10_000_000_000_000_000_000,
        max_work: rule.max_tx_work,
        ..Default::default()
    };
    let mut item = SignedTx {
        network_id: NETWORK,
        header,
        op_type: actions::FOLLOW,
        op_version: 1,
        body: fields,
        signatures: vec![],
    };
    item.signatures.push(w.entry(&item.tx_id().unwrap()));
    let (admitted, authorized) = tx::admit_signed_at(&state, &item.encode().unwrap(), rule, &block, &Native).unwrap();
    let prices = FeeRules::new(
        rule.fee_resources
            .iter()
            .map(|(n, x)| {
                (
                    *n,
                    chain_econ::fees::FeeResource {
                        kind: x.kind,
                        section_id: x.section_id,
                        target_per_slot: x.target_per_slot,
                        max_per_block: x.max_per_block,
                        min_base_fee: x.min_base_fee,
                        change_denominator: x.change_denominator,
                    },
                )
            })
            .collect(),
    )
    .unwrap();
    let fees = BlockFees {
        fee_rules: &prices,
        base_fees: fees::base_fees_of(&state, &prices).unwrap(),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let frame = |root| {
        FeeStep::new(&fees, authorized.fee_allowance, rule).at_champion_item(
            (&state, root, parent.height),
            &block,
            0,
            &admitted,
            &Verifier,
        )
    };
    let env = Env { params: &params, block, tdh: &HeldLists::new(), entry_ordinal: &EntryOrdinal::new() };
    let run = |step: &FeeStep| tx::execute_charged(&state, &env, &admitted, &authorized.cosigners, step).unwrap();
    let wrong = frame(at.root).with_champion_history(&history, &s);
    assert!(wrong.is_none());
    assert!(matches!(run(&frame(parent.root)), TxOutcome::Inadmissible(_)));
    let bound = frame(parent.root).with_champion_history(&history, &s).unwrap();
    let TxOutcome::Executed(result) = run(&bound) else { panic!("accepted historical follow") };
    assert_eq!(result.code, 0);
    assert!(!history.proof_failure());

    // Read the six selected headers and proofs back, without access to
    // the original archive. A cold start still needs the certified event.
    let mut recovered = cold.reopen(&s);
    cold.clean();
    assert!(recovered.view(posted).is_err());
    assert_eq!(recovered.view(parent).unwrap().accepted_creation(&parent.root, &id()), None);
    let input = Carried { header: &x.block.header, before: &x.before, action_index: 1, proof: proof() };
    assert_eq!(recovered.capture_fixture(input, &acts, &Verifier, x.case.public_key), Ok(id()));
    let incomplete = recovered.view(parent).unwrap();
    let missing = Timeline::open(&incomplete, parent, &state, now, boundary.activation_slot, &[]).unwrap();
    let refused = frame(parent.root).with_champion_history(&missing, &s).unwrap();
    assert!(matches!(
        tx::execute_charged(&state, &env, &admitted, &authorized.cosigners, &refused),
        Err(crate::error::ExecError::Invariant("missing or mismatched retained store evidence"))
    ));
    let reopened = recovered.view(parent).unwrap().with_replay(&replay);
    let from_disk = Timeline::open(&reopened, parent, &state, now, boundary.activation_slot, &[]).unwrap();
    let same = frame(parent.root).with_champion_history(&from_disk, &s).unwrap();
    assert_eq!(run(&same), TxOutcome::Executed(result.clone()));
    assert!(!from_disk.proof_failure());
    println!(
        "RETAINED|{}|{}|{}|{}|{}",
        cold.frames(),
        cold.paths(),
        parent.height,
        chain_tx::hash::hex(&parent.root),
        chain_tx::hash::hex(&admitted.tx_id)
    );
    let mut after = state.fork();
    after.apply(&result.diff).unwrap();
    assert_eq!(records::read(&after, &state_keys::st_store(&id())).unwrap(), next());
    assert_eq!(
        money::balance(&after, HolderKind::Principal, &payer, &params.currency_asset).unwrap()
            + result.fee.unwrap().charge,
        funds
    );
}
