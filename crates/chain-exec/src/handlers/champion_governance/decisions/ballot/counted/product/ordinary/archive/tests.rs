//! A one-branch accepted-header fixture. No live signature or admission
//! from the network. The transaction uses the real V2 envelope decoder.
use super::super::super::super::membership::snapshot::tests::{clock, point};
use super::*;
use chain_tx::header::{SigEntry, TxHeader, ROLE_SIGNER};

struct History {
    state: State,
    tip: SignedBlockHeader,
    fields: StateCommitment,
}

impl ArchiveSource for History {
    fn snapshot(&self, h: u64) -> Option<(&State, &SignedBlockHeader, &StateCommitment)> {
        (h == self.tip.height).then_some((&self.state, &self.tip, &self.fields))
    }
    fn txs(&self, _: u64) -> Option<&[Vec<u8>]> {
        None
    }
    fn crossing(&self, at: u64) -> Option<u64> {
        (at <= self.fields.native_time).then_some(self.tip.height)
    }
    fn before_txs(&self, _: u64) -> Option<&State> {
        None
    }
    fn held(&self, _: u64, _: bool) -> Option<Arc<HeldLists>> {
        None
    }
}

const ID: B32 = [55; 32];

fn fixture(close_delta: i64) -> (Schedule, History, Admitted) {
    let (schedule, first) = clock();
    let mut state = State::new();
    let selected = first + 7;
    let at = schedule.slot_start_ms(selected).unwrap();
    let row = Opening {
        position: Position {
            branch: [5; 32],
            principal: [6; 32],
            tx: [8; 32],
            at: schedule.slot_start_ms(first).unwrap(),
            height: 1,
        },
        ordinal: 0,
        receipt: [7; 32],
        close: at.checked_add_signed(close_delta).unwrap(),
    };
    state.set(&opening_key(&ID), row.bytes()).unwrap();
    let (tip, fields) = point(&schedule, selected, 8, [43; 32], &state);
    let rules = schedule.rules_at(selected + 1).unwrap();
    let tx = SignedTx {
        network_id: rules.network_id,
        header: TxHeader {
            key_type: 1,
            principal: [9; 32],
            key_id: address_word(&[8; 20]),
            fee_mode: 3,
            rule_version: 19,
            not_before: at,
            expires_at: at + 100_000,
            max_work: rules.max_tx_work,
            max_fee: 1_000_000_000_000_000_000,
            ..Default::default()
        },
        op_type: governance::VOTE,
        op_version: 2,
        body: Value::Struct(vec![Value::b32(&ID), Value::b32(&[25; 32]), Value::Uint(0), Value::b32(&[27; 32])]),
        signatures: vec![SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![1; 65], proof: vec![] }],
    };
    let a = chain_tx::envelope::admit(&tx.encode().unwrap(), rules).unwrap();
    (schedule, History { state, tip, fields }, a)
}

#[test]
fn an_exact_close_needs_one_prefix_only_while_a_skipped_close_uses_the_parent() {
    for (offset, count) in [(-1, 0), (0, 1), (1, 0)] {
        let (schedule, h, candidate) = fixture(offset);
        let at = schedule.slot_start_ms(h.tip.slot + 1).unwrap();
        let mut missing = candidate.clone();
        missing.tx.body = Value::Struct(vec![]);
        let steps =
            required_crossings(&h.state, 9, at, &schedule, &h, &[candidate.clone(), candidate, missing]).unwrap();
        assert_eq!(steps.len(), count);
        if count != 0 {
            assert_eq!(steps, [8]);
        }
        assert!(required_crossings(&h.state, 9, at, &schedule, &h, &[]).unwrap().is_empty());
    }
}

#[test]
fn sibling_same_state_reorg_or_height_change_requires_a_new_handle() {
    let (schedule, h, _) = fixture(0);
    let slot = h.tip.slot + 1;
    let at = schedule.slot_start_ms(slot).unwrap();
    let parent = h.tip.block_root();
    let handle = recover(&h.state, &parent, 9, at, &schedule, &h).unwrap().unwrap();
    assert!(handle.matches(&parent, 8, slot, &schedule));
    let mut sibling = h.tip.clone();
    sibling.body_root = [77; 32];
    let other = sibling.block_root();
    assert_ne!(other, parent);
    assert!(!handle.matches(&other, 8, slot, &schedule));
    assert!(!handle.matches(&parent, 7, slot, &schedule));
    assert!(!handle.matches(&parent, 8, slot + 1, &schedule));
    assert!(!handle.matches(&parent, u64::MAX, slot, &schedule));
    assert!(recover(&h.state, &other, 9, at, &schedule, &h).is_err());
    assert!(recover(&State::new(), &parent, 9, at, &schedule, &h).is_err());
    assert!(recover(&h.state, &parent, 9, at + 1, &schedule, &h).is_err());
}

#[test]
fn absent_opening_is_an_ordinary_rejection_corrupt_inventory_stops_execution() {
    let (schedule, mut h, a) = fixture(0);
    let at = schedule.slot_start_ms(h.tip.slot + 1).unwrap();
    let key = opening_key(&ID);
    let raw = h.state.get(&key).unwrap().unwrap();
    assert_eq!(raw.len(), 159);
    assert_eq!(Opening::parse(&raw).unwrap().bytes(), raw);
    for n in 0..159 {
        assert!(Opening::parse(&raw[..n]).is_err());
    }
    h.state.delete(&key).unwrap();
    assert!(required_crossings(&h.state, 9, at, &schedule, &h, std::slice::from_ref(&a)).unwrap().is_empty());
    // Keep the storage family tag intact. The application must also
    // validate the original payer even for well-typed E161 values.
    let mut corrupted = raw;
    corrupted[71..103].fill(0);
    h.state.set(&key, corrupted).unwrap();
    assert!(matches!(required_crossings(&h.state, 9, at, &schedule, &h, &[a]), Err(ExecError::Invariant(_))));
}

#[test]
fn record_remains_immutable_and_materializes_its_full_prefix() {
    let (schedule, mut h, _) = fixture(0);
    let slot = h.tip.slot;
    let roots = h.state.roots();
    let lists = Arc::new(HeldLists::new());
    let mut source = Fixture::new();
    source.record(&h.state, h.tip, h.fields, vec![vec![9]], Arc::clone(&lists), Some((&h.state, Arc::clone(&lists))));
    h.state.delete(&opening_key(&ID)).unwrap();
    assert_eq!(source.before_txs(8).unwrap().roots(), roots);
    assert_eq!(source.txs(8).unwrap()[0], [9]);
    assert!(Arc::ptr_eq(&source.held(8, true).unwrap(), &lists));
    let bound = source.bind(&schedule, 9, slot + 1);
    assert!(bound.matches(&source.snapshot(8).unwrap().1.block_root(), 8, slot + 1, &schedule));
}

/// A structurally valid unsigned committee proposal requests only the
/// vote's own historical boundary. It remains inadmissible as a transaction.
fn pay_draft(rules: &chain_tx::rules::Rules, now: u64, vote: B32) -> MemberDraft {
    use Value::{Bool, Bytes, List, Struct, Uint as U};
    let id = |n| Bytes(vec![n; 32]);
    let t = |ms: u64| U(u128::from(ms));
    let header = TxHeader {
        key_type: 2,
        principal: [1; 32],
        key_id: [17; 32],
        auth_ref: [19; 32],
        fee_mode: 3,
        rule_version: rules.version,
        not_before: now,
        expires_at: now + 1_000,
        max_work: rules.max_tx_work,
        max_fee: 1_000_000_000_000_000_000,
        ..Default::default()
    };
    let deadline = header.expires_at;
    let proof = Struct(vec![
        id(1),
        U(3),
        U(4),
        U(0),
        U(1),
        id(2),
        U(7),
        id(3),
        id(4),
        id(0),
        t(deadline),
        U(0),
        U(0),
        U(0),
        Bytes(vec![11; 64]),
        Bytes(vec![0; 64]),
    ]);
    let mut fields = vec![
        U(2),
        id(1),
        id(2),
        id(3),
        id(4),
        Value::b32(&vote),
        id(6),
        id(7),
        id(8),
        id(9),
        U(41),
        t(now - 30_000),
        t(deadline + 1),
        t(now - 20_000),
        t(now - 1),
        t(deadline),
        t(now),
        t(deadline),
        U(3),
        U(500),
        U(1),
        U(2),
        id(9),
        id(10),
        U(17),
        U(3),
        List(vec![proof]),
        Struct(vec![
            Value::b32(&rules.currency_asset),
            U(header.max_fee),
            t(header.max_work),
            t(deadline),
            U(0),
            U(4096),
        ]),
        Bytes(vec![1; 16]),
        Bytes(vec![0; 96]),
        id(12),
        U(6),
        Bool(false),
        Bool(true),
        U(4097),
    ];
    let parsed = voted::parse_draft(&Struct(fields.clone())).unwrap();
    fields[1] = Value::b32(&parsed.expect_source(&rules.network_id, &header));
    let tx = SignedTx {
        network_id: rules.network_id,
        header,
        op_type: champion_lifecycle::ACT,
        op_version: voted::VERSION,
        body: Struct(fields),
        signatures: vec![],
    };
    let raw = tx.encode().unwrap();
    assert!(chain_tx::envelope::admit(&raw, rules).is_err());
    chain_tx::envelope::admit_member_draft(&raw, rules).unwrap()
}

#[test]
fn a_member_payment_and_count_share_the_same_accepted_close() {
    for delta in [-1, 0, 1] {
        let (schedule, h, admitted) = fixture(delta);
        let next = h.tip.slot + 1;
        let now = schedule.slot_start_ms(next).unwrap();
        let rules = schedule.rules_at(next).unwrap();
        let pay = pay_draft(rules, now, ID);
        let expected = required_crossings(&h.state, 9, now, &schedule, &h, &[admitted]).unwrap();
        let got = member_crossings(&h.state, 9, now, &schedule, &h, &pay).unwrap();
        assert_eq!(got, expected);
        assert_eq!(got.len(), usize::from(delta == 0));
        let missing = pay_draft(rules, now, [99; 32]);
        assert!(member_crossings(&h.state, 9, now, &schedule, &h, &missing).unwrap().is_empty());
    }
}
