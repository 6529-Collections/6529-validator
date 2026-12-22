//! The index and item bodies are real types. The fixtures build local
//! rows only. They never submit an envelope or authorize a caller.
use super::*;
use crate::store::index::IndexBlock;
use chain_block::codec::{BlockBody, Section};
use chain_tx::{block::SignedBlockHeader, header::TxHeader, ops::TARGET_WAVE, schema::Value};

const ID: B32 = [30; 32];
const PERSON: B32 = [31; 32];
const TARGET: B32 = [32; 32];
const LEFT: B32 = [33; 32];
const RIGHT: B32 = [34; 32];

fn rating(matter: u8, target: B32, category: u8, value: i64, prior: u64) -> Op {
    Op::RatingSet(RatingSet {
        matter,
        target_kind: TARGET_PRINCIPAL,
        target,
        category: [category; 32],
        category_name: String::new(),
        value,
        prior_version: prior,
    })
}

fn vote(entry: u8, value: i64, prior: u64) -> Op {
    Op::VoteSet(VoteSet {
        decision_id: [5; 32],
        expected_config_version: 7,
        entry_id: [entry; 32],
        amount: value,
        prior_vote_version: prior,
        budget_scope: 1,
    })
}

pub(super) fn request() -> MixedRequest {
    let batch = MixedRequest {
        entries: vec![
            rating(MATTER_REP, TARGET, 3, 200, 99),
            vote(8, -5, 0),
            rating(MATTER_NIC, TARGET, 0, 0, 99),
            rating(MATTER_REP, TARGET, 4, 50, 99),
            vote(9, 0, 82),
        ],
    };
    let fields = batch.fields().unwrap();
    assert_eq!(MixedRequest::from_fields(&fields).as_ref(), Some(&batch));
    batch
}

fn outcome(code: u16, detail: u32) -> TxOutcome {
    TxOutcome { code, detail, fee_paid: 17, ru_used: 20 }
}

fn row(root: B32, result: Option<TxOutcome>) -> IndexBlock {
    let tx = IndexTx {
        position: 0,
        tx_id: ID,
        op_type: MIXED_REQUEST,
        principal: PERSON,
        key_id: [37; 32],
        nonce_lane: 1,
        nonce: 4,
        max_fee: 19,
        transfer: None,
        result,
    };
    IndexBlock {
        root,
        parent: [6; 32],
        slot: 101,
        height: 99,
        day: 10,
        time_ms: 864_000_000,
        proposer_key: [1; 32],
        proposer_account: [2; 32],
        txs: vec![tx],
        executed: true,
        settled: vec![],
        fixes: vec![],
        auth: vec![],
        faults: vec![],
        credits: vec![],
        extra: Default::default(),
    }
}

fn location(root: B32) -> At {
    At { root, position: 0 }
}

fn select(b: IndexBlock) -> Option<Selected> {
    let root = b.root;
    let mut index = Index::in_memory();
    index.kept(b).unwrap();
    Selected::get(&index, &BTreeSet::from([root]), location(root), &ID)
}

fn read(code: u16, detail: u32) -> Option<Receipt> {
    select(row(LEFT, Some(outcome(code, detail))))?.outcome(request())
}

#[test]
fn an_applied_request_keeps_one_fee_and_every_signed_item_in_order() {
    let receipt = read(codes::OK, 0).unwrap();
    assert_eq!(receipt.result, outcome(codes::OK, 0));
    assert_eq!((receipt.tx_id, receipt.at, receipt.principal, receipt.height), (ID, location(LEFT), PERSON, 99));
    let Status::Applied(items) = receipt.status else { panic!() };
    assert_eq!(items.len(), 5);
    let keys = items.iter().map(|i| i.key).collect::<BTreeSet<_>>();
    assert_eq!(keys.len(), items.len());
    for (index, item) in items.iter().enumerate() {
        assert_eq!(item.key, ItemKey { at: location(LEFT), tx_id: ID, index: u32::try_from(index).unwrap() });
    }
    let order: Vec<_> = items.iter().map(|i| i.request.operation()).collect();
    assert_eq!(order, [0x0701, 0x0606, 0x0701, 0x0701, 0x0606]);
    let prior: Vec<_> = items.iter().map(|i| i.request.prior_version()).collect();
    assert_eq!(prior, [99, 0, 99, 99, 82]);
    let Request::Vote(v) = &items[1].request else { panic!() };
    assert_eq!((v.expected_config_version, v.prior_vote_version, v.amount), (7, 0, -5));
    let Request::Rating(r) = &items[2].request else { panic!() };
    assert_eq!((r.matter, r.value, r.prior_version), (MATTER_NIC, 0, 99));
}

#[test]
fn item_failures_have_no_applied_prefix_and_preserve_one_charge() {
    for (code, field, number) in [
        (codes::STALE_VERSION, 7, 1),
        (codes::STALE_VERSION, 5, 2),
        (codes::RATING_LIMIT, 0, 3),
        (codes::CATEGORY_NOT_FOUND, 4, 4),
        (codes::BUDGET_SCOPE_MISMATCH, 6, 5),
    ] {
        let detail = codes::detail(field, number);
        let receipt = read(code, detail).unwrap();
        let item = ItemKey { at: location(LEFT), tx_id: ID, index: number - 1 };
        assert_eq!(receipt.result, outcome(code, detail));
        let submitted = read(codes::OK, 0).unwrap().submitted().to_vec();
        assert_eq!(
            receipt.status,
            Status::Rejected { item: Some(item), field: u16::try_from(field).unwrap(), submitted }
        );
    }
}

#[test]
fn a_failure_of_the_whole_request_never_points_to_item_zero() {
    let receipt = read(codes::WORK_EXHAUSTED, 0).unwrap();
    let submitted = read(codes::OK, 0).unwrap().submitted().to_vec();
    assert_eq!(receipt.status, Status::Rejected { item: None, field: 0, submitted });
}

#[test]
fn rejection_preserves_signed_order_and_never_applies_any_item() {
    let accepted = read(codes::OK, 0).unwrap();
    assert_eq!(accepted.applied(), accepted.submitted());
    assert_eq!(accepted.applied().len(), 5);
    for (field, number) in [(0, 0), (7, 1), (2, 2), (7, 3), (7, 4), (5, 5)] {
        let code = if number == 0 { codes::WORK_EXHAUSTED } else { codes::STALE_VERSION };
        let detail = codes::detail(field, number);
        let rejected = read(code, detail).unwrap();
        assert_eq!(rejected.result, outcome(code, detail));
        assert!(rejected.applied().is_empty());
        assert_eq!(rejected.submitted(), accepted.submitted());
        let Status::Rejected { item, .. } = rejected.status else { panic!() };
        let key = number.checked_sub(1).map(|index| ItemKey { at: location(LEFT), tx_id: ID, index });
        assert_eq!(item, key);
    }
}

#[test]
fn invalid_details_and_inadmissible_or_unknown_outcomes_are_unavailable() {
    for (field, number) in [(8, 1), (7, 2), (2, 0), (0, 6), (0, 65535), (256, 1)] {
        assert!(read(codes::STALE_VERSION, codes::detail(field, number)).is_none());
    }
    assert!(read(codes::OK, 1).is_none());
    assert!(read(codes::FIELD_RULE, 0).is_none());
    assert!(read(u16::MAX, 1).is_none());
}

#[test]
fn a_body_only_rebuild_and_missing_results_cannot_imply_success() {
    let mut block = row(LEFT, Some(outcome(codes::OK, 0)));
    block.executed = false;
    assert!(select(block).is_none());
    assert!(select(row(LEFT, None)).is_none());
}

#[test]
fn same_height_replacement_selects_the_right_result_before_finality() {
    let mut index = Index::in_memory();
    index.kept(row(LEFT, Some(outcome(codes::OK, 0)))).unwrap();
    index.kept(row(RIGHT, Some(outcome(codes::STALE_VERSION, codes::detail(5, 2))))).unwrap();
    let branch =
        |root, expected| Selected::get(&index, &BTreeSet::from([root]), location(expected), &ID)?.outcome(request());
    assert!(branch(LEFT, RIGHT).is_none());
    assert!(branch(RIGHT, LEFT).is_none());
    let Status::Applied(a) = branch(LEFT, LEFT).unwrap().status else { panic!() };
    let Status::Rejected { item: Some(b), .. } = branch(RIGHT, RIGHT).unwrap().status else { panic!() };
    assert_eq!(a[1].key.index, b.index);
    assert_ne!(a[1].key, b);
    assert_eq!(a[1].key.tx_id, b.tx_id);
}

#[test]
fn account_discovery_deduplicates_people_without_merging_their_receipt_items() {
    let mut entries = request().entries;
    let other = [42; 32];
    entries.push(rating(MATTER_REP, other, 6, 7, 0));
    let mut wave = rating(MATTER_REP, [43; 32], 7, 8, 0);
    let Op::RatingSet(v) = &mut wave else { panic!() };
    v.target_kind = TARGET_WAVE;
    entries.push(wave);
    assert_eq!(targets(&entries), [TARGET, other]);
    assert!(targets(&[vote(3, 1, 0)]).is_empty());
}

#[test]
fn child_version_or_code_cannot_be_reinterpreted() {
    let mut fields = request().fields().unwrap();
    let [Value::List(entries)] = fields.as_mut_slice() else { panic!() };
    let Value::Struct(first) = &mut entries[0] else { panic!() };
    first[1] = Value::Uint(2);
    assert!(MixedRequest::from_fields(&fields).is_none());
    let mut fields = request().fields().unwrap();
    let [Value::List(entries)] = fields.as_mut_slice() else { panic!() };
    let Value::Struct(first) = &mut entries[0] else { panic!() };
    first[0] = Value::Uint(0x0608);
    assert!(MixedRequest::from_fields(&fields).is_none());
}

#[test]
fn a_sibling_position_id_or_ordinary_rating_is_not_the_parent() {
    let mut index = Index::in_memory();
    index.kept(row(LEFT, Some(outcome(codes::OK, 0)))).unwrap();
    let chain = BTreeSet::from([LEFT]);
    assert!(Selected::get(&index, &chain, At { root: LEFT, position: 1 }, &ID).is_none());
    assert!(Selected::get(&index, &chain, location(LEFT), &RIGHT).is_none());
    assert!(Selected::get(&index, &chain, location(RIGHT), &ID).is_none());
    let mut rating = row(LEFT, Some(outcome(codes::OK, 0)));
    rating.txs[0].op_type = code::RATING_SET;
    assert!(select(rating).is_none());
}

#[test]
fn a_missing_position_or_a_second_copy_of_an_id_invalidates_the_block() {
    for (position, id, have_result) in [(2, RIGHT, true), (1, ID, true), (1, RIGHT, false)] {
        let mut block = row(LEFT, Some(outcome(codes::OK, 0)));
        let mut other = block.txs[0].clone();
        other.tx_id = id;
        other.position = position;
        if !have_result {
            other.result = None;
        }
        block.txs.push(other);
        assert!(select(block).is_none());
    }
}

#[test]
fn prior_rules_cannot_be_used_for_a_mixed_receipt() {
    let selected = select(row(LEFT, Some(outcome(codes::OK, 0)))).unwrap();
    let rules = Rules::v1([77; 32]);
    let tx = SignedTx {
        network_id: rules.network_id,
        header: TxHeader {
            rule_version: rules.version,
            principal: PERSON,
            key_id: selected.tx.key_id,
            nonce_lane: selected.tx.nonce_lane,
            nonce: selected.tx.nonce,
            max_fee: selected.tx.max_fee,
            max_work: 100,
            ..TxHeader::default()
        },
        op_type: MIXED_REQUEST,
        op_version: VERSION,
        body: Value::Struct(request().fields().unwrap()),
        signatures: Vec::new(),
    };
    assert!(!selected.matches(&tx, &rules));
}

#[test]
fn a_result_at_the_right_height_with_the_wrong_fee_or_detail_is_rejected() {
    // Only exercise the independent commitment check. These placeholder
    // item bytes cannot produce a transaction, a body proof or a receipt.
    let mut selected = select(row(LEFT, Some(outcome(codes::OK, 0)))).unwrap();
    let rules = Rules::v1([77; 32]);
    let body = BlockBody { sections: vec![Section { id: SEC_TXS, items: vec![vec![1]] }] };
    let header = SignedBlockHeader {
        network_id: rules.network_id,
        rule_version: rules.version,
        slot: selected.slot,
        height: selected.height,
        parent_root: selected.parent,
        proposer_key_id: [11; 32],
        randao_reveal: [0; 96],
        state_commitment: [14; 32],
        body_root: [12; 32],
        results_root: results_root(&selected.results),
        body_bytes: u32::try_from(body.encoded_len()).unwrap(),
        body_encoding: chain_block::codec::BODY_ENCODING,
        resources: vec![],
        signature: [0; 96],
    };
    selected.at.root = header.block_root();
    let block = Block { header, body };
    let bytes = block.encode();
    assert_eq!(selected.block(&bytes, &rules).as_ref(), Some(&block));
    assert!(selected.original(&block, &rules).is_none());
    selected.results[0].fee_paid += 1;
    assert!(selected.block(&bytes, &rules).is_none());
    selected.results[0].fee_paid -= 1;
    selected.results[0].detail = 1;
    assert!(selected.block(&bytes, &rules).is_none());
}

fn ballot() -> Op {
    Op::PollBallotSet(PollBallotSet {
        poll_id: [73; 32],
        selection: (1u32 << 31) | 1,
        prior_version: u32::MAX - 1,
        wallet: [77; 20],
    })
}

fn with_ballot() -> MixedRequest {
    let batch = MixedRequest { entries: vec![vote(8, -5, 0), ballot(), rating(MATTER_REP, TARGET, 3, 200, 99)] };
    let signed_fields = batch.fields().unwrap();
    let parsed = MixedRequest::from_fields(&signed_fields).unwrap();
    assert_eq!(batch, parsed);
    parsed
}

#[test]
fn a_poll_selection_and_its_snapshot_wallet_survive_the_ordered_receipt() {
    let batch = with_ballot();
    assert_eq!(targets(&batch.entries), [TARGET]);
    assert!(targets(&[ballot()]).is_empty());
    let selected = select(row(LEFT, Some(outcome(codes::OK, 0)))).unwrap();
    let receipt = selected.outcome(batch).unwrap();
    let items = receipt.applied();
    assert_eq!(items, receipt.submitted());
    assert_eq!(items.iter().map(|i| i.request.operation()).collect::<Vec<_>>(), [0x0606, 0x0608, 0x0701]);
    assert_eq!(items[1].key, ItemKey { at: location(LEFT), tx_id: ID, index: 1 });
    assert_eq!(items[1].request.prior_version(), u64::from(u32::MAX - 1));
    let Request::Ballot(b) = &items[1].request else { panic!() };
    assert_eq!(b.poll_id, [73; 32]);
    assert_eq!(b.selection, 0x8000_0001);
    assert_eq!(b.wallet, [77; 20]);
}

#[test]
fn a_rejected_poll_keeps_every_submission_without_applying_a_vote_or_rating() {
    let original = select(row(LEFT, Some(outcome(codes::OK, 0)))).unwrap().outcome(with_ballot()).unwrap();
    for (code, field) in [
        (codes::NO_CHANGE, 0),
        (codes::NOT_FOUND, 1),
        (codes::POLL_CHOICES, 2),
        (codes::STALE_VERSION, 3),
        (codes::POLL_NOT_ELIGIBLE, 4),
    ] {
        let result = outcome(code, codes::detail(field, 2));
        let rejected = select(row(LEFT, Some(result))).unwrap().outcome(with_ballot()).unwrap();
        assert_eq!(rejected.result, result);
        assert_eq!(rejected.submitted(), original.submitted());
        assert!(rejected.applied().is_empty());
        let Status::Rejected { item, field: position, .. } = rejected.status else { panic!() };
        assert_eq!(item, Some(original.submitted()[1].key));
        assert_eq!(u32::from(position), field);
    }
    let invalid = outcome(codes::STALE_VERSION, codes::detail(5, 2));
    assert!(select(row(LEFT, Some(invalid))).unwrap().outcome(with_ballot()).is_none());
}

#[test]
fn a_poll_body_never_accepts_another_version_or_a_trailing_byte() {
    for mode in 0..3 {
        let mut fields = with_ballot().fields().unwrap();
        let [Value::List(items)] = fields.as_mut_slice() else { panic!() };
        let Value::Struct(parts) = &mut items[1] else { panic!() };
        match mode {
            0 => parts[1] = Value::Uint(2),
            1 => parts[0] = Value::Uint(0x0607),
            _ => {
                let Value::Bytes(raw) = &mut parts[2] else { panic!() };
                raw.push(0);
            }
        }
        assert!(MixedRequest::from_fields(&fields).is_none());
    }
}

#[test]
fn a_repeated_wallet_and_two_wallets_for_one_ballot_have_different_receipts() {
    use chain_tx::{codes::Reject, ids::NETWORK_ID_CHAIN_1, versions};
    let mut rules = Rules::v1(NETWORK_ID_CHAIN_1);
    for version in 1..=19 {
        rules.version = version;
        rules.define(versions::definition(version).unwrap());
        if let Some(params) = versions::entry_params(version) {
            rules.apply_params(&params).unwrap();
        }
    }
    assert!(rules.joint_19());
    assert!(rules.accepts_op(MIXED_REQUEST, VERSION));
    let header = TxHeader { rule_version: 19, key_type: 1, principal: PERSON, ..TxHeader::default() };
    fn cast(id: u8, wallet: u8, selection: u32, prior_version: u32) -> Op {
        Op::PollBallotSet(PollBallotSet { poll_id: [id; 32], wallet: [wallet; 20], selection, prior_version })
    }
    let mut batch = MixedRequest {
        entries: vec![
            cast(1, 70, 1, 0),
            cast(2, 70, 1, 0),
            cast(3, 70, 1, 0),
            cast(4, 70, 1, 0),
            cast(5, 70, 1, 0),
            cast(5, 70, 2, 1),
        ],
    };
    let duplicate = Reject::field(codes::FIELD_RULE, 0, 6);
    assert_eq!(batch.check(&header, &rules), Err(duplicate));
    let invalid = outcome(codes::FIELD_RULE, codes::detail(0, 6));
    assert!(select(row(LEFT, Some(invalid))).unwrap().outcome(batch.clone()).is_none());
    for prior in [0, 1] {
        // Only execution knows whether these wallets share a snapshot
        // cluster. Here the original result identifies the second wallet.
        batch.entries[5] = cast(5, 71, 2, prior);
        let decoded = MixedRequest::from_fields(&batch.fields().unwrap()).unwrap();
        assert_eq!(decoded, batch);
        assert_eq!(decoded.check(&header, &rules), Ok(()));
        assert!(select(row(LEFT, Some(invalid))).unwrap().outcome(decoded.clone()).is_none());
        let result = outcome(codes::ALREADY_EXISTS, codes::detail(4, 6));
        let rejected = select(row(LEFT, Some(result))).unwrap().outcome(decoded).unwrap();
        assert_eq!(rejected.result, result);
        assert_eq!(rejected.principal, PERSON);
        assert!(rejected.applied().is_empty());
        let submitted = rejected.submitted();
        assert_eq!(submitted.len(), 6);
        let Request::Ballot(left) = &submitted[4].request else { panic!() };
        let Request::Ballot(right) = &submitted[5].request else { panic!() };
        assert_eq!(left.poll_id, right.poll_id);
        assert_eq!((left.wallet, right.wallet), ([70; 20], [71; 20]));
        assert_eq!(right.prior_version, prior);
        assert_eq!(submitted[5].key.index, 5);
        assert!(matches!(&rejected.status,Status::Rejected{item:Some(item),field:4,..} if *item==submitted[5].key));
    }
}

#[test]
fn a_known_code_still_requires_a_paid_decision_for_the_correct_child() {
    use chain_tx::codes::{IDENTITY_HELD, PTDH_VOTES_NOT_OPEN, WAVES_IMPORT_RUNNING};
    for code in [IDENTITY_HELD, WAVES_IMPORT_RUNNING, PTDH_VOTES_NOT_OPEN] {
        assert!(code >= 0x1000);
        assert!(codes::is_inadmissible_signed(MIXED_REQUEST, 1, code));
        for detail in [0, codes::detail(0, 1), codes::detail(1, 2)] {
            assert!(read(code, detail).is_none());
        }
    }
    assert!(!codes::is_inadmissible_signed(MIXED_REQUEST, 1, 0x2c09));
    for (code, field, number) in [
        (0x2c09, 0, 1),
        (codes::ARITHMETIC, 0, 0),
        (codes::ARITHMETIC, 1, 0),
        (codes::STALE_VERSION, 0, 3),
        (codes::STALE_VERSION, 4, 4),
        (codes::STALE_VERSION, 6, 5),
        (codes::WORK_EXHAUSTED, 1, 0),
        (codes::WORK_EXHAUSTED, 0, 4),
        (codes::POLL_CHOICES, 2, 2),
        (codes::NOT_FOUND, 3, 1),
        (codes::POLL_CLOSED, 1, 1),
        (codes::CATEGORY_NOT_FOUND, 4, 2),
    ] {
        assert!(read(code, codes::detail(field, number)).is_none());
    }
    for number in 0..=5 {
        assert!(read(codes::STALE_VERSION, codes::detail(0, number)).is_none());
    }
}

#[test]
fn terminal_exhaustion_records_the_entire_work_limit() {
    let header = TxHeader { max_work: 20, max_fee: 17, ..TxHeader::default() };
    let mut result = outcome(codes::WORK_EXHAUSTED, 0);
    assert!(within_header(&result, &header));
    result.ru_used = 19;
    assert!(!within_header(&result, &header));
    result.code = codes::STALE_VERSION;
    result.detail = codes::detail(5, 2);
    assert!(within_header(&result, &header));
    result.ru_used = 21;
    assert!(!within_header(&result, &header));
}

#[test]
fn the_alias_result_requires_an_earlier_wallet_for_the_same_poll() {
    let rejected = |first: Op| {
        let batch = MixedRequest { entries: vec![first, ballot()] };
        let result = outcome(codes::ALREADY_EXISTS, codes::detail(4, 2));
        select(row(LEFT, Some(result))).unwrap().outcome(batch)
    };
    assert!(rejected(vote(8, 2, 0)).is_none());
    assert!(rejected(ballot()).is_none());
    let mut other = ballot();
    let Op::PollBallotSet(b) = &mut other else { panic!() };
    b.wallet = [78; 20];
    b.poll_id = [74; 32];
    assert!(rejected(other).is_none());
    let result = outcome(codes::ALREADY_EXISTS, codes::detail(4, 1));
    let batch = MixedRequest { entries: vec![ballot()] };
    assert!(select(row(LEFT, Some(result))).unwrap().outcome(batch).is_none());
}

#[test]
fn the_index_and_reader_cover_the_reviewed_failure_matrix() {
    // Independent fixture taken from the PERSON receipt classifier.
    const PERSON_RATING: &[(u16, u16)] = &[
        (codes::REDUCTION_UNDER_WAY, 0),
        (codes::SELF_RATING, 3),
        (codes::STALE_VERSION, 7),
        (codes::CATEGORY_NOT_FOUND, 4),
        (codes::RATING_LIMIT, 0),
        (codes::ARITHMETIC, 0),
        (codes::OVER_RATING_BUDGET, 6),
        (codes::TARGET_INACTIVE, 3),
        (codes::MERGED, 0),
    ];
    const WAVE_RATING: &[(u16, u16)] = &[
        (codes::REDUCTION_UNDER_WAY, 0),
        (codes::SELF_RATING, 3),
        (codes::STALE_VERSION, 7),
        (codes::CATEGORY_NOT_FOUND, 4),
        (codes::RATING_LIMIT, 0),
        (codes::ARITHMETIC, 0),
        (codes::OVER_RATING_BUDGET, 6),
        (codes::NOT_FOUND, 3),
        (codes::NOT_ELIGIBLE, 3),
    ];
    const VOTE: &[(u16, u16)] = &[
        (codes::VOTES_REDUCING, 0),
        (codes::NOT_FOUND, 1),
        (codes::DECISION_NOT_OPEN, 1),
        (codes::STALE_VERSION, 2),
        (codes::BUDGET_SCOPE_MISMATCH, 6),
        (codes::RESULT_PENDING, 1),
        (codes::VOTING_CLOSED, 1),
        (codes::ENTRY_NOT_IN_DECISION, 3),
        (codes::ENTRY_NOT_ACTIVE, 3),
        (codes::NOT_ELIGIBLE, 1),
        (codes::CREDIT_STALE, 0),
        (codes::STALE_VERSION, 5),
        (codes::NEGATIVE_FORBIDDEN, 4),
        (codes::VOTE_OUT_OF_RANGE, 4),
        (codes::OVER_CAP, 4),
        (codes::VOTE_LIMIT, 0),
        (codes::OVER_CREDIT, 4),
    ];
    const POLL: &[(u16, u16)] = &[
        (codes::NOT_FOUND, 1),
        (codes::POLL_CLOSED, 1),
        (codes::NOT_IN_IDENTITY, 4),
        (codes::POLL_NOT_ELIGIBLE, 4),
        (codes::NOT_ELIGIBLE, 1),
        (codes::ALREADY_EXISTS, 4),
        (codes::STALE_VERSION, 3),
        (codes::POLL_CHOICES, 2),
        (codes::NO_CHANGE, 0),
    ];
    let principal = rating(MATTER_REP, TARGET, 3, 2, 0);
    let mut wave = principal.clone();
    let Op::RatingSet(r) = &mut wave else { panic!() };
    r.target_kind = TARGET_WAVE;
    let mut earlier = ballot();
    let Op::PollBallotSet(b) = &mut earlier else { panic!() };
    b.wallet = [81; 20];
    let mut accepted = 0;
    for (child, expected) in [(principal, PERSON_RATING), (wave, WAVE_RATING), (vote(8, 1, 0), VOTE), (ballot(), POLL)]
    {
        let entries = [earlier.clone(), child];
        for &(code, _) in codes::REGISTRY.iter() {
            if code == codes::OK {
                continue;
            }
            for field in 0u16..=8 {
                let r = outcome(code, codes::detail(u32::from(field), 2));
                let supported = disposition(&entries, &r).is_some();
                assert_eq!(supported, expected.contains(&(code, field)), "code={code} field={field}");
                accepted += usize::from(supported);
            }
        }
    }
    let entries = [earlier];
    for &(code, _) in codes::REGISTRY.iter() {
        if code == codes::OK {
            continue;
        }
        let supported = disposition(&entries, &outcome(code, 0)).is_some();
        assert_eq!(supported, code == codes::WORK_EXHAUSTED);
        accepted += usize::from(supported);
    }
    assert_eq!(accepted, 45);
}
