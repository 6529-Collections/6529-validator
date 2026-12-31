//! The stock decoder is intentionally unaware of this operation. Resolve
//! only with rules for the original accepted block. Keep the attempt for
//! either outcome. Never turn a rebuilt header into a result.
use super::*;
use crate::store::index::{extra::BlockExtra, index_decoded, IndexBlock};
use chain_block::frame::Applied;
use chain_tx::schedule::Schedule;

struct Appearance {
    row: IndexTx,
    named: Vec<B32>,
}

fn active(rules: &Rules) -> bool {
    matches!(rules.joint_version(), 19 | 20) && rules.joint_19() && rules.accepts_op(MIXED_REQUEST, VERSION)
}

// A retained result must belong to this exact parent and position. Never
// search for an equal fee or infer a committed prefix from a refusal.
fn recorded(id: &B32, h: &chain_tx::header::TxHeader, result: &TxResult, entries: &[Op]) -> Option<TxOutcome> {
    let outcome =
        TxOutcome { code: result.code, detail: result.detail, fee_paid: result.fee_paid, ru_used: result.ru_used };
    if *id != result.tx_id || !within_header(&outcome, h) {
        return None;
    }
    disposition(entries, &outcome)?;
    Some(outcome)
}

fn appearances(
    index: &IndexBlock,
    block: &Block,
    schedule: &Schedule,
    results: Option<&[TxResult]>,
) -> Option<Vec<Appearance>> {
    let rules = schedule.rules_at(index.slot)?;
    if !active(rules) || !schedule.check().is_empty() || schedule.slot_start_ms(index.slot)? != index.time_ms {
        return None;
    }
    let h = &block.header;
    let body = &block.body;
    let items = &body.section(SEC_TXS)?.items;
    if index.root == ZERO32
        || h.try_encode().is_err()
        || h.block_root() != index.root
        || h.parent_root != index.parent
        || h.slot != index.slot
        || h.height != index.height
        || h.network_id != rules.network_id
        || h.rule_version != rules.version
        || body.sections.iter().filter(|s| s.id == SEC_TXS).count() != 1
        || usize::try_from(h.body_bytes).ok()? != body.encoded_len()
        || block.encoded_len() > usize::try_from(rules.block_max_bytes).ok()?
    {
        return None;
    }
    if let Some(receipts) = results {
        if receipts.len() != items.len() || results_root(receipts) != h.results_root {
            return None;
        }
    }
    let mut fresh = Vec::new();
    let mut ids = BTreeSet::new();
    let roots = body_roots(body, |i, bytes| -> Result<B32, ()> {
        let tx = SignedTx::decode_admitted(bytes, rules).map_err(|_| ())?;
        let id = tx.tx_id().map_err(|_| ())?;
        if tx.network_id != rules.network_id
            || !rules.accepts_rule_version(tx.header.rule_version)
            || !ids.insert(id)
            || results.is_some_and(|rs| rs.get(i).map(|r| r.tx_id) != Some(id))
        {
            return Err(());
        }
        let leaf = tx.tx_leaf(&id);
        if tx.op_type == MIXED_REQUEST {
            if tx.op_version != VERSION
                || tx.header.rule_version != rules.version
                || tx.header.principal == ZERO32
                || tx.encode().map_err(|_| ())? != bytes
            {
                return Err(());
            }
            let request = MixedRequest::from_fields(tx.body.as_struct().ok_or(())?).ok_or(())?;
            if !request.ordinary(rules) || request.check(&tx.header, rules).is_err() {
                return Err(());
            }
            let position = u32::try_from(i).map_err(|_| ())?;
            let outcome = match results {
                Some(receipts) => {
                    Some(recorded(&id, &tx.header, receipts.get(i).ok_or(())?, &request.entries).ok_or(())?)
                }
                None => None,
            };
            let mut row = index_decoded(position, tx).ok_or(())?;
            row.result = outcome;
            let named = crate::store::index::extra::named_of(&Op::MixedRequest(request));
            fresh.push(Appearance { row, named });
        }
        Ok(leaf)
    })
    .ok()?;
    (roots.body_root == h.body_root).then_some(fresh)
}

fn merge(index: &mut IndexBlock, fresh: Vec<Appearance>) -> Option<()> {
    if fresh.is_empty()
        || fresh.windows(2).any(|pair| pair[0].row.position >= pair[1].row.position)
        || fresh.iter().any(|a| {
            a.row.op_type != MIXED_REQUEST
                || a.row.result.is_some() != index.executed
                || index.txs.binary_search_by_key(&a.row.position, |t| t.position).is_ok()
        })
    {
        return None;
    }
    for entry in fresh {
        index.extra.set_mixed_names(entry.row.position, entry.named);
        index.txs.push(entry.row);
    }
    index.txs.sort_unstable_by_key(|t| t.position);
    Some(())
}

/// Called only for the stored block chosen by the engine, or the
/// previously accepted record being rebuilt. In the latter case neither
/// signatures nor names confer an execution outcome.
pub(crate) fn capture(
    index: &mut IndexBlock,
    block: &Block,
    schedule: &Schedule,
    applied: Option<&Applied>,
) -> Option<()> {
    if index.txs.len() >= block.body.section(SEC_TXS)?.items.len() || index.executed != applied.is_some() {
        return None;
    }
    if let Some(a) = applied {
        let h = &block.header;
        let c = &a.commitment;
        if h.network_id != c.network_id
            || h.rule_version != c.rule_version
            || h.height != c.height
            || h.state_commitment != c.hash()
            || h.results_root != a.results_root
            || h.resources != a.field13
        {
            return None;
        }
    }
    let fresh = appearances(index, block, schedule, applied.map(|a| a.results.as_slice()))?;
    merge(index, fresh)?;
    if let Some(a) = applied {
        // A block consisting solely of active-only operations had no
        // stock-decoded rows when the ordinary payer index was built.
        if !index.extra.fee_payers_known {
            index.extra.fee_payers(&a.fee_payers);
        }
    }
    Some(())
}

/// A damaged account reference file can be repopulated from a block
/// already in the index. Without the original schedule keep the block
/// pending, so an empty set of names cannot be recorded as complete.
pub(in crate::store::index) fn recovered_names(
    index: &IndexBlock,
    block: &Block,
    schedule: Option<&Schedule>,
) -> Option<BlockExtra> {
    let result = BlockExtra::from_body(&block.body);
    if !index.txs.iter().any(|row| row.op_type == MIXED_REQUEST) {
        return Some(result);
    }
    let verified = appearances(index, block, schedule?, None)?;
    restore(index, result, verified)
}

fn restore(index: &IndexBlock, mut result: BlockExtra, verified: Vec<Appearance>) -> Option<BlockExtra> {
    let mut required = index.txs.iter().filter(|row| row.op_type == MIXED_REQUEST);
    for item in verified {
        let mut indexed = (*required.next()?).clone();
        indexed.result = None;
        if indexed != item.row {
            return None;
        }
        result.set_mixed_names(indexed.position, item.named);
    }
    required.next().is_none().then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::BlockInfo;
    use chain_block::codec::BlockBody;
    use chain_tx::header::TxHeader;

    const ID: B32 = [4; 32];
    const WHO: B32 = [5; 32];

    fn blank(executed: bool) -> IndexBlock {
        let b = BlockInfo { root: [1; 32], parent: [2; 32], slot: 3, height: 2, day: 0 };
        let mut index = IndexBlock::from_body(&b, &BlockBody::default(), 3_000);
        index.executed = executed;
        index
    }

    fn appearance(position: u32, result: Option<TxOutcome>) -> Appearance {
        Appearance {
            row: IndexTx {
                position,
                tx_id: ID,
                op_type: MIXED_REQUEST,
                principal: [6; 32],
                key_id: [7; 32],
                nonce_lane: 1,
                nonce: 4,
                max_fee: 70,
                transfer: None,
                result,
            },
            named: vec![WHO],
        }
    }

    #[test]
    fn a_rejected_attempt_keeps_its_actual_fee_and_account_references() {
        let mut block = blank(true);
        let result = TxOutcome { code: codes::STALE_VERSION, detail: codes::detail(5, 2), ru_used: 5, fee_paid: 9 };
        merge(&mut block, vec![appearance(0, Some(result))]).unwrap();
        assert_eq!(block.txs[0].result, Some(result));
        assert_eq!(block.extra.tx(0).unwrap().named, [WHO]);
        assert!(merge(&mut block, vec![appearance(0, Some(result))]).is_none());
        assert_eq!(block.txs.len(), 1);
    }

    #[test]
    fn rejected_parent_and_named_accounts_survive_the_two_index_records() {
        use crate::store::index::codec::{decode, encode, Record};
        let mut block = blank(true);
        let result = TxOutcome { code: codes::STALE_VERSION, detail: codes::detail(5, 2), ru_used: 5, fee_paid: 9 };
        merge(&mut block, vec![appearance(0, Some(result))]).unwrap();
        let root = block.root;
        let at = At { root, position: 0 };
        let extra = Record::Extra { root, extra: BlockExtra::clone(&block.extra) };
        let record = Record::Block(Box::new(block));
        let Record::Block(mut restored) = decode(&encode(&record)).unwrap() else { panic!() };
        let Record::Extra { root: selected, extra } = decode(&encode(&extra)).unwrap() else { panic!() };
        assert_eq!(selected, root);
        restored.extra = extra.into();
        let mut index = Index::in_memory();
        index.kept(*restored).unwrap();
        let on = BTreeSet::from([root]);
        assert_eq!(index.txs_page(&WHO, &on, None, 5), (vec![at], false));
        assert_eq!(index.txs_page(&WHO, &BTreeSet::from([[9u8; 32]]), None, 5), (vec![], false));
        assert_eq!(index.tx_at(&at).unwrap().1.result, Some(result));
        assert_eq!(Selected::get(&index, &on, at, &ID).unwrap().tx.result, Some(result));
    }

    #[test]
    fn a_cold_rebuild_cannot_add_an_execution_outcome() {
        let mut block = blank(false);
        let result = TxOutcome { code: codes::OK, detail: 0, ru_used: 5, fee_paid: 9 };
        let original = block.clone();
        assert!(merge(&mut block, vec![appearance(0, None), appearance(1, Some(result))]).is_none());
        assert_eq!(block, original);
        merge(&mut block, vec![appearance(0, None)]).unwrap();
        assert_eq!(block.txs[0].result, None);
        assert!(!block.executed);
        assert_eq!(block.extra.tx(0).unwrap().named, [WHO]);
    }

    #[test]
    fn a_missing_or_mismatched_account_reference_stays_pending() {
        let mut source = blank(false);
        merge(&mut source, vec![appearance(0, None)]).unwrap();
        source.extra = Default::default();
        assert!(restore(&source, BlockExtra::default(), Vec::new()).is_none());
        assert!(restore(&source, BlockExtra::default(), vec![appearance(1, None)]).is_none());
        let mut sibling = appearance(0, None);
        sibling.row.tx_id = WHO;
        assert!(restore(&source, BlockExtra::default(), vec![sibling]).is_none());
        let same = restore(&source, BlockExtra::default(), vec![appearance(0, None)]).unwrap();
        assert_eq!(same.tx(0).unwrap().named, [WHO]);
        assert!(source.extra.tx(0).is_none());
        assert!(source.txs[0].result.is_none());
    }

    #[test]
    fn recovery_preserves_the_recorded_fee_and_unrelated_names() {
        let mut source = blank(true);
        let result = TxOutcome { code: codes::OK, detail: 0, ru_used: 5, fee_paid: 9 };
        merge(&mut source, vec![appearance(0, Some(result))]).unwrap();
        let mut existing = BlockExtra::default();
        existing.set_mixed_names(1, vec![ID]);
        let same = restore(&source, existing, vec![appearance(0, None)]).unwrap();
        assert_eq!(same.tx(0).unwrap().named, [WHO]);
        assert_eq!(same.tx(1).unwrap().named, [ID]);
        assert_eq!(source.txs[0].result, Some(result));
    }

    #[test]
    fn only_joint_definitions_index_mixed_attempts() {
        use chain_tx::{ids::NETWORK_ID_CHAIN_1, versions};
        let mut rules = Rules::v1(NETWORK_ID_CHAIN_1);
        for version in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            rules.version = version;
            rules.define(versions::definition(version).unwrap());
            if let Some(values) = versions::entry_params(version) {
                rules.apply_params(&values).unwrap();
            }
            if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                rules.currency_asset = chain_tx::ids::asset_6529();
                rules.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            }
            assert_eq!(active(&rules), version >= 19);
        }
        assert!(rules.joint_19());
    }

    #[test]
    fn an_attempt_requires_a_matching_id_and_fee_and_work_within_the_header() {
        let entries = super::super::tests::request().entries;
        let h = TxHeader { max_work: 10, max_fee: 9, ..TxHeader::default() };
        let mut r = TxResult { tx_id: ID, code: codes::OK, detail: 0, fee_paid: 9, ru_used: 10 };
        assert_eq!(recorded(&ID, &h, &r, &entries).unwrap().fee_paid, 9);
        assert!(recorded(&WHO, &h, &r, &entries).is_none());
        r.ru_used = 0;
        assert!(recorded(&ID, &h, &r, &entries).is_none());
        r.ru_used = 11;
        assert!(recorded(&ID, &h, &r, &entries).is_none());
        r.ru_used = 10;
        r.fee_paid = 10;
        assert!(recorded(&ID, &h, &r, &entries).is_none());
    }

    #[test]
    fn the_index_requires_a_reachable_recorded_outcome() {
        let h = TxHeader { key_type: 1, max_work: 10, max_fee: 9, ..TxHeader::default() };
        let entries = super::super::tests::request().entries;
        let check = |code, field, item, ru_used| {
            let r = TxResult { tx_id: ID, code, detail: codes::detail(field, item), fee_paid: 9, ru_used };
            recorded(&ID, &h, &r, &entries)
        };
        for code in [codes::IDENTITY_HELD, codes::WAVES_IMPORT_RUNNING, codes::PTDH_VOTES_NOT_OPEN, 0x2c09, u16::MAX] {
            assert!(check(code, 0, 1, 10).is_none());
        }
        assert!(check(codes::OK, 0, 1, 10).is_none());
        assert!(check(codes::STALE_VERSION, 5, 1, 10).is_none());
        assert!(check(codes::STALE_VERSION, 5, 2, 10).is_some());
        assert!(check(codes::WORK_EXHAUSTED, 0, 0, 9).is_none());
        assert!(check(codes::WORK_EXHAUSTED, 0, 4, 10).is_none());
        assert!(check(codes::WORK_EXHAUSTED, 0, 0, 10).is_some());
    }
}
