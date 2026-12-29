//! Recover the store follower's two openings from one accepted block.
//! The frame authenticates the proposer and execution. This reader checks
//! the carried bytes and the result against that header. It cannot establish
//! acceptance, fork choice or finality on its own.

use crate::{
    codec::{Block, BlockContext, BODY_ENCODING, SEC_TXS},
    copy::match_bytes,
    history_proof::TransactionProof,
    roots::TxResult,
    validity,
};
use chain_exec::{consensus::Bls, handlers::standing::follow::retained::Inclusion};
use chain_tx::{hash::keccak256, schedule::Schedule, schema::Reader};

/// A paid success in a block with one TXS item. The transaction and
/// result paths are empty. The body path includes every other section.
pub struct Evidence {
    fee_paid: u128,
    ru_used: u64,
    section_index: u32,
    section_count: u32,
    section: Vec<u8>,
}

impl Evidence {
    /// Supply the exact accepted block, its ordered results and its schedule.
    /// The copy check reads the signature encoding. The caller has already
    /// checked the signature against the proposer from the parent state.
    pub fn verified(block: &Block, results: &[TxResult], schedule: &Schedule, bls: &dyn Bls) -> Option<Self> {
        let h = &block.header;
        let rules = schedule.rules_at(h.slot)?;
        let [paid] = results else { return None };
        let [bytes] = block.body.section(SEC_TXS)?.items.as_slice() else { return None };
        if paid.code != 0
            || paid.detail != 0
            || paid.fee_paid == 0
            || paid.ru_used == 0
            || h.height == 0
            || h.height > h.slot
            || h.network_id != rules.network_id
            || h.rule_version != rules.version
            || h.body_encoding != BODY_ENCODING
            || h.body_bytes as usize != block.body.encoded_len()
            || bytes.len() > rules.max_tx_bytes
            || !bls.decodes_signature(&h.randao_reveal)
        {
            return None;
        }
        h.try_encode().ok()?;
        validity::check_size(block, rules).ok()?;
        validity::check_resource_shape(h, rules).ok()?;
        // Keep the original order and all sections, including any attachment.
        let items = validity::check_body(&block.body, rules).ok()?;
        // The frame derives the mix using the parent state.
        items
            .check_context(&BlockContext {
                slot: h.slot,
                time_ms: schedule.slot_start_ms(h.slot)?,
                epoch: schedule.epoch(h.slot)?,
                cycle_day: schedule.cycle_day(h.slot)?.try_into().ok()?,
                rule_version: h.rule_version,
                parent_root: h.parent_root,
                proposer_key_id: h.proposer_key_id,
                randao_mix: items.context.randao_mix,
            })
            .ok()?;
        let a = chain_tx::admit(bytes, rules).ok()?;
        if a.tx_id != paid.tx_id
            || a.tx.network_id != h.network_id
            || a.tx.header.rule_version != h.rule_version
            || a.tx.encode().ok()? != *bytes
        {
            return None;
        }
        let matched = match_bytes(&block.encode(), &rules.network_id, rules, bls).ok()?;
        let proof = TransactionProof::new(&matched, rules, 0, Some(results))?;
        Self::paired(&proof, block, paid, &a.tx.signatures_ce())
    }

    fn paired(proof: &TransactionProof, block: &Block, paid: &TxResult, signatures: &[u8]) -> Option<Self> {
        // Convert the paired opening only after the history reader has
        // checked both roots. Its v1 wire prefixes each path with a count,
        // whereas the storage reader takes only the sibling bytes.
        let wire = proof.encode();
        let mut r = Reader::new(&wire);
        if r.u8().ok()? != 1
            || r.u8().ok()? != 3
            || r.u32().ok()? != 1
            || r.b32().ok()? != keccak256(signatures)
            || r.u8().ok()? != 0
        {
            return None;
        }
        let section_index = r.u8().ok()?;
        let section_count = r.u8().ok()?;
        let n = usize::from(r.u8().ok()?);
        let section = r.take(n * 32).ok()?.to_vec();
        if usize::from(section_count) != block.body.sections.len()
            || block.body.sections.get(usize::from(section_index))?.id != SEC_TXS
            || r.u16().ok()? != paid.code
            || r.u32().ok()? != paid.detail
            || r.u128().ok()? != paid.fee_paid
            || r.u64().ok()? != paid.ru_used
            || r.u8().ok()? != 0
        {
            return None;
        }
        r.finish().ok()?;
        Some(Self {
            fee_paid: paid.fee_paid,
            ru_used: paid.ru_used,
            section_index: section_index.into(),
            section_count: section_count.into(),
            section,
        })
    }

    pub fn inclusion(&self) -> Inclusion<'_> {
        Inclusion {
            index: 0,
            count: 1,
            transaction: &[],
            result: &[],
            fee_paid: self.fee_paid,
            ru_used: self.ru_used,
            section_index: self.section_index,
            section_count: self.section_count,
            section: &self.section,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        anchor::schedule_of,
        codec::{Section, SEC_CONTEXT, SEC_VOTES},
        copy,
        roots::{body_roots, results_root},
        spec_vectors::{b32, bytes, vectors, KeysBls},
    };
    use chain_tx::hash::{Abi, B32};
    use std::sync::OnceLock;

    // The v1 execution log has one paid transaction at height 77. Its
    // proposer signed the header, and the v1log test replays the block.
    fn fixture() -> &'static (Block, [TxResult; 1], Schedule) {
        static DATA: OnceLock<(Block, [TxResult; 1], Schedule)> = OnceLock::new();
        DATA.get_or_init(|| {
            let doc = vectors();
            let anchor = &doc["5"]["v1Log"]["anchor"];
            let nid = b32(&anchor["stateCommitmentFields"]["networkId"]);
            let schedule = schedule_of(&nid, &bytes(&anchor["genesisFiles"]["schedule"])).unwrap();
            let row = &doc["5"]["v1LogMore"]["blocks"][3];
            let proposer = b32(&row["header"]["proposerKeyId"]);
            let roster = anchor["roster"]["entries"].as_array().unwrap();
            let entry = roster.iter().find(|r| b32(&r["keyId"]) == proposer).unwrap();
            let key = bytes(&entry["pubkey"]).try_into().unwrap();
            let matched = copy::check(&bytes(&row["block"]), &nid, &schedule, &key, &KeysBls).unwrap();
            assert_eq!(matched.root(), b32(&row["blockRoot"]));
            assert_eq!(matched.block().header.height, 77);
            let [r] = row["results"].as_array().unwrap().as_slice() else { panic!() };
            let paid = TxResult {
                tx_id: b32(&r["txId"]),
                code: r["code"].as_u64().unwrap().try_into().unwrap(),
                detail: r["detail"].as_u64().unwrap().try_into().unwrap(),
                fee_paid: r["feePaid"].as_u64().unwrap().into(),
                ru_used: r["ruUsed"].as_u64().unwrap(),
            };
            (matched.block().clone(), [paid], schedule)
        })
    }

    fn leaf(id: u16, root: &B32) -> B32 {
        Abi::tagged("6529.BodySectionLeaf.v1").uint(id.into()).bytes32(root).hash()
    }

    #[test]
    fn signed_paid_block_opens_the_same_item_and_charge() {
        let (block, rows, schedule) = fixture();
        let proof = Evidence::verified(block, rows, schedule, &KeysBls).unwrap();
        let p = proof.inclusion();
        assert_eq!((p.count, p.index, p.section_count, p.section_index), (1, 0, 2, 1));
        assert!(p.result.is_empty() && p.transaction.is_empty());
        assert_eq!((p.fee_paid, p.ru_used), (rows[0].fee_paid, rows[0].ru_used));
        let net = &block.header.network_id;
        let m = match_bytes(&block.encode(), net, schedule, &KeysBls).unwrap();
        assert_eq!(p.section, leaf(SEC_CONTEXT, &m.body_roots().section(SEC_CONTEXT).unwrap()));
        assert!(TransactionProof::new(&m, schedule, 1, Some(rows)).is_none());
        assert!(Evidence::verified(block, &[], schedule, &KeysBls).is_none());
        assert!(Evidence::verified(block, &[rows[0]; 2], schedule, &KeysBls).is_none());
    }

    #[test]
    fn rejects_wrong_charges_and_failed_or_unpaid_results() {
        let (block, [paid], schedule) = fixture();
        let changed = TxResult { fee_paid: paid.fee_paid + 1, ..*paid };
        assert!(Evidence::verified(block, &[changed], schedule, &KeysBls).is_none());
        let mut b = block.clone();
        for row in [
            TxResult { tx_id: [0; 32], ..*paid },
            TxResult { code: 1, ..*paid },
            TxResult { detail: 1, ..*paid },
            TxResult { fee_paid: 0, ..*paid },
            TxResult { ru_used: 0, ..*paid },
        ] {
            b.header.results_root = results_root(&[row]);
            assert!(Evidence::verified(&b, &[row], schedule, &KeysBls).is_none());
        }
    }

    fn body_commitments(block: &mut Block, schedule: &Schedule) {
        let rules = schedule.rules_at(block.header.slot).unwrap();
        block.header.body_bytes = block.body.encoded_len().try_into().unwrap();
        block.header.body_root = body_roots(&block.body, |_, item| {
            let a = chain_tx::admit(item, rules)?;
            Ok::<_, chain_tx::codes::Reject>(a.tx.tx_leaf(&a.tx_id))
        })
        .unwrap()
        .body_root;
    }

    #[test]
    fn a_matching_root_cannot_repair_invalid_order_or_context() {
        let (block, rows, schedule) = fixture();
        let reject = |mut b: Block| {
            body_commitments(&mut b, schedule);
            assert!(Evidence::verified(&b, rows, schedule, &KeysBls).is_none());
        };
        let mut b = block.clone();
        b.body.sections.swap(0, 1);
        reject(b);
        let mut b = block.clone();
        b.body.sections.push(b.body.sections[1].clone());
        reject(b);
        let mut b = block.clone();
        let txs = &mut b.body.sections[1].items;
        txs.push(txs[0].clone());
        reject(b);
        let mut b = block.clone();
        b.body.sections[0].items[0][15] ^= 1;
        reject(b);
        for change in [
            |b: &mut Block| b.header.body_root[0] ^= 1,
            |b: &mut Block| b.header.results_root[0] ^= 1,
            |b: &mut Block| b.header.parent_root[0] ^= 1,
            |b: &mut Block| b.header.network_id[0] ^= 1,
            |b: &mut Block| b.header.proposer_key_id[0] ^= 1,
            |b: &mut Block| b.header.signature.fill(0),
            |b: &mut Block| b.header.body_encoding += 1,
            |b: &mut Block| b.header.body_bytes += 1,
            |b: &mut Block| b.header.rule_version += 1,
            |b: &mut Block| b.header.resources.clear(),
        ] {
            let mut b = block.clone();
            change(&mut b);
            assert!(Evidence::verified(&b, rows, schedule, &KeysBls).is_none());
        }
    }

    #[test]
    fn the_history_path_counts_votes_and_a_trailing_attachment() {
        // Exercise the section tree in isolation. These extra sections
        // test positions only. They cannot make this earlier block valid.
        let (block, rows, schedule) = fixture();
        let txs = &block.body.sections[1];
        let rules = schedule.rules_at(block.header.slot).unwrap();
        let a = chain_tx::admit(&txs.items[0], rules).unwrap();
        let node = |l: &B32, r: &B32| Abi::tagged("6529.MerkleNode.v1").bytes32(l).bytes32(r).hash();
        let context = &block.body.sections[0];
        for ids in [
            vec![SEC_CONTEXT, SEC_VOTES, SEC_TXS],
            vec![SEC_CONTEXT, SEC_TXS, 12],
            vec![SEC_CONTEXT, SEC_VOTES, SEC_TXS, 12],
            vec![SEC_CONTEXT, SEC_TXS, 13],
            vec![SEC_CONTEXT, SEC_VOTES, SEC_TXS, 13],
            (1..=12).collect(),
        ] {
            let mut b = block.clone();
            b.body.sections = ids
                .iter()
                .map(|&id| match id {
                    SEC_CONTEXT => context.clone(),
                    SEC_TXS => txs.clone(),
                    _ => Section { id, items: vec![id.to_be_bytes().to_vec()] },
                })
                .collect();
            body_commitments(&mut b, schedule);
            let m = match_bytes(&b.encode(), &rules.network_id, rules, &KeysBls).unwrap();
            let proof = TransactionProof::new(&m, rules, 0, Some(rows)).unwrap();
            let e = Evidence::paired(&proof, &b, &rows[0], &a.tx.signatures_ce()).unwrap();
            let got = e.inclusion();
            let l = |id| leaf(id, &m.body_roots().section(id).unwrap());
            let pair = |i, j| node(&l(i), &l(j));
            let want = match ids.as_slice() {
                [1, 3, 6] => vec![pair(1, 3)],
                [1, 6, id] => vec![l(1), l(*id)],
                [1, 3, 6, id] => vec![l(*id), pair(1, 3)],
                _ => vec![l(5), pair(7, 8), node(&pair(1, 2), &pair(3, 4)), node(&pair(9, 10), &pair(11, 12))],
            };
            assert_eq!(got.section, want.concat());
            assert_eq!(got.section_count as usize, ids.len());
            assert_eq!(ids[got.section_index as usize], SEC_TXS);
            assert!(Evidence::verified(&b, rows, schedule, &KeysBls).is_none());
        }
    }
}
