//! A local read of the checkpoint in the replayed head's Finality record.
//! The caller supplies the accepted header and state fields it kept from
//! execution. The block root binds the header fields and the state, but
//! excludes the proposal signature. Never take the header from a peer here.
//! A remote reader still needs its own source of finality for this root.

use chain_exec::{consensus::ffg::Finality, typed};
use chain_state::{keys, State, StateCommitment, StateProof};
use chain_tx::{
    block::{SignedBlockHeader, HEADER_VERSION},
    hash::{B32, ZERO32},
    schedule::{schedule_root, Schedule},
};

/// One finalized checkpoint. When the first slot of an epoch was empty,
/// the checkpoint can name a block from an earlier epoch. Its time and
/// state fields always belong to that earlier block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub epoch: u64,
    pub time_ms: u64,
    pub root: B32,
    pub header: SignedBlockHeader,
    pub commitment: StateCommitment,
}

impl Record {
    /// Open a state key against this record using a retained post-state.
    /// The durable header supplies the binding even after restart, when
    /// a read snapshot may have the state but no cached header.
    pub fn state_proof(&self, state: &State, key: &[u8]) -> Option<StateProof> {
        if state.roots() != (self.commitment.app_state_root, self.commitment.registration_root) {
            return None;
        }
        let proof = StateProof {
            header_version: HEADER_VERSION,
            header_fields_hash: self.header.fields_hash(),
            fields: self.commitment.clone(),
            proof: state.prove(key).ok()?,
        };
        proof.verify(&self.root).ok()?;
        Some(proof)
    }

    /// Verify a complete StateProof v1 against this local record. Return
    /// `Some(false)` only for a verified absence of the requested key.
    /// A missing, malformed or mismatched proof returns `None`.
    pub fn membership(&self, key: &[u8], bytes: &[u8]) -> Option<bool> {
        let proof = StateProof::decode(bytes).ok()?;
        if proof.proof.state_key != key
            || proof.header_version != HEADER_VERSION
            || proof.header_fields_hash != self.header.fields_hash()
            || proof.fields != self.commitment
        {
            return None;
        }
        proof.verify(&self.root).ok()?;
        Some(proof.proof.value.is_some())
    }

    /// Read one complete local record. Check the relationships within
    /// the record only. A reader must still obtain the epoch and root
    /// from a trusted local source. This does not verify a proposal
    /// signature or provide a proof of finality.
    pub fn decode(bytes: &[u8]) -> Option<Record> {
        let mut r = chain_tx::schema::Reader::new(bytes);
        let epoch = r.u64().ok()?;
        let time_ms = r.u64().ok()?;
        let root = r.b32().ok()?;
        let header = SignedBlockHeader::read(&mut r).ok()?;
        let mut words = [ZERO32; 18];
        for word in &mut words {
            *word = r.b32().ok()?;
        }
        r.finish().ok()?;
        let commitment = StateCommitment::from_words(&words)?;
        if epoch == 0
            || epoch < commitment.epoch
            || time_ms == 0
            || root == ZERO32
            || root != header.block_root()
            || header.height == 0
            || header.height > header.slot
            || header.rule_version == 0
            || header.network_id != commitment.network_id
            || header.rule_version != commitment.rule_version
            || header.height != commitment.height
            || time_ms != commitment.native_time
            || header.state_commitment != commitment.hash()
        {
            return None;
        }
        Some(Record { epoch, time_ms, root, header, commitment })
    }

    /// Local export in order: checkpoint epoch and block time in Unix ms
    /// (each a big-endian u64), block root (32 bytes), SignedBlockHeader
    /// v1, then the 18 words of StateCommitment v2 (576 bytes).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48 + self.header.encoded_len() + 18 * 32);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.time_ms.to_be_bytes());
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.header.encode());
        for word in self.commitment.words() {
            out.extend_from_slice(&word);
        }
        out
    }
}

/// Returns nothing for the anchor, missing finality, a different checkpoint
/// or fields inconsistent with the slot's active schedule. Use the head's
/// accepted post-state, never an unrealized fork choice projection.
pub fn record(
    head: &State,
    sched: &Schedule,
    header: &SignedBlockHeader,
    commitment: &StateCommitment,
) -> Option<Record> {
    let cp = typed::get::<Finality, _>(head, &keys::finality()).ok()?.finalized;
    let slot = header.slot;
    let rules = sched.rules_at(slot)?;
    let time_ms = sched.slot_start_ms(slot)?;
    if cp.root == ZERO32
        || cp.epoch == 0
        || header.height == 0
        || slot > sched.epoch_first_slot(cp.epoch)?
        || header.network_id != rules.network_id
        || header.rule_version != rules.version
        || header.block_root() != cp.root
        || header.state_commitment != commitment.hash()
        || commitment.network_id != rules.network_id
        || commitment.rule_version != rules.version
        || commitment.height != header.height
        || commitment.native_time != time_ms
        || commitment.epoch != sched.epoch(slot)?
        || commitment.rule_schedule_root != schedule_root(sched.activated(slot))
    {
        return None;
    }
    Some(Record { epoch: cp.epoch, time_ms, root: cp.root, header: header.clone(), commitment: commitment.clone() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Body, Chain, SLOT_MS, T0};
    use chain_tx::consensus::ChainCheckpoint;

    #[test]
    fn only_an_opening_at_the_requested_key_and_record_counts() {
        let mut c = Chain::logs();
        let block = c.build(3, Body::default());
        let fields = c.apply(&block).commitment;
        let r = Record {
            epoch: 2,
            time_ms: fields.native_time,
            root: c.root,
            header: block.block.header,
            commitment: fields,
        };
        // The first block must have a roster. It need not contain any
        // Finality entry yet, so the latter cannot stand in for membership.
        let member = keys::roster(crate::testing::N0);
        let absent = keys::principal(&[99; 32]);
        for (key, wanted) in [(&member, true), (&absent, false)] {
            let p = r.state_proof(&c.state, key).unwrap();
            let bytes = p.encode();
            assert_eq!(r.membership(key, &bytes), Some(wanted));
            assert_eq!(r.membership(key, &bytes[..bytes.len() - 1]), None);
            let mut other = p.clone();
            other.fields.network_id[0] ^= 1;
            assert_eq!(r.membership(key, &other.encode()), None);
            let mut other = p;
            other.proof.top[0] ^= 1;
            assert_eq!(r.membership(key, &other.encode()), None);
        }
        let p = r.state_proof(&c.state, &member).unwrap().encode();
        assert_eq!(r.membership(&absent, &p), None);
        assert!(r.state_proof(&c.state, &[1]).is_none());
        assert!(r.state_proof(&State::default(), &member).is_none());
    }

    #[test]
    fn empty_checkpoint_slot_preserves_the_earlier_blocks_time() {
        let mut c = Chain::logs();
        let block = c.build(3, Body::default());
        let fields = c.apply(&block).commitment;
        let header = &block.block.header;
        // Simulate two Finality records against the same accepted block.
        // Epoch 2 begins at slot 4. It can name block 3 when slot 4 was
        // empty. Epoch 1 began before block 3, so it cannot name it.
        for epoch in [2, 1] {
            let finalized = ChainCheckpoint { epoch, root: c.root };
            typed::put(&mut c.state, &keys::finality(), &Finality { finalized, ..Default::default() }).unwrap();
            let result = record(&c.state, &c.sched, header, &fields);
            if epoch == 2 {
                let r = result.unwrap();
                assert_eq!((r.epoch, r.commitment.epoch), (2, 1));
                assert_eq!(r.time_ms, T0 + 3 * SLOT_MS);
                let bytes = r.encode();
                assert_eq!(Record::decode(&bytes), Some(r));
                for n in 0..bytes.len() {
                    assert!(Record::decode(&bytes[..n]).is_none());
                }
                let mut extra = bytes.clone();
                extra.push(0);
                assert!(Record::decode(&extra).is_none());
                for index in [8, 16, 48, 54, bytes.len() - 1] {
                    let mut other = bytes.clone();
                    other[index] ^= 1;
                    assert!(Record::decode(&other).is_none(), "byte {index}");
                }
            } else {
                assert!(result.is_none());
            }
        }
    }
}
