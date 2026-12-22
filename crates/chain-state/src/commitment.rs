//! The StateCommitment (the network P28 §5.1; CHAIN-SPEC §2.6): the 18 words
//! a block header commits to, hashed flat so a verifier opens any field by
//! hashing 18 words. The layout is P28's; the tag is `6529.State.v2`
//! because the chain gives some fields new meanings (CHAIN-SPEC). A
//! StateProof carries the 17 fields in their CE types (§4.6).
//!
//! ```text
//! H("6529.State.v2", NETWORK_ID, uint32 ruleVersion, uint64 height,
//!   uint64 nativeTime, uint64 epoch, appStateRoot, registrationRoot,
//!   tdhAccountingRoot, tdhExportHash, tdhExportAcc, ethInputRoot,
//!   rosterRoot, nextRosterRoot, uint64 nextRosterHeight, outboxRoot,
//!   txHistoryAcc, ruleScheduleRoot)
//! ```

use chain_tx::hash::{keccak256, tag, uint_word, B32};
use chain_tx::schema::Reader;

/// The commitment's tag.
pub const TAG_NAME: &str = "6529.State.v2";

/// The 17 fields after the tag. Readers take `height` and `native_time`
/// from here, never from the header that carries it: a later rule version
/// may put a lagged state in a header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateCommitment {
    pub network_id: B32,
    pub rule_version: u32,
    pub height: u64,
    pub native_time: u64,
    pub epoch: u64,
    pub app_state_root: B32,
    pub registration_root: B32,
    pub tdh_accounting_root: B32,
    pub tdh_export_hash: B32,
    pub tdh_export_acc: B32,
    pub eth_input_root: B32,
    pub roster_root: B32,
    pub next_roster_root: B32,
    pub next_roster_height: u64,
    pub outbox_root: B32,
    pub tx_history_acc: B32,
    pub rule_schedule_root: B32,
}

impl StateCommitment {
    /// The 18 words: `TAG("6529.State.v2")`, then each field as an ABI word.
    pub fn words(&self) -> [B32; 18] {
        [
            tag(TAG_NAME),
            self.network_id,
            uint_word(self.rule_version.into()),
            uint_word(self.height.into()),
            uint_word(self.native_time.into()),
            uint_word(self.epoch.into()),
            self.app_state_root,
            self.registration_root,
            self.tdh_accounting_root,
            self.tdh_export_hash,
            self.tdh_export_acc,
            self.eth_input_root,
            self.roster_root,
            self.next_roster_root,
            uint_word(self.next_roster_height.into()),
            self.outbox_root,
            self.tx_history_acc,
            self.rule_schedule_root,
        ]
    }

    /// The commitment: keccak-256 of the 18 words.
    pub fn hash(&self) -> B32 {
        keccak256(&self.words().concat())
    }

    /// The 17 fields in their CE types (§4.6's StateFields): uint32
    /// ruleVersion; uint64 height, nativeTime, epoch and nextRosterHeight;
    /// bytes32 the rest.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 8 * 4 + 32 * 12);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.rule_version.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.native_time.to_be_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        for w in [
            &self.app_state_root,
            &self.registration_root,
            &self.tdh_accounting_root,
            &self.tdh_export_hash,
            &self.tdh_export_acc,
            &self.eth_input_root,
            &self.roster_root,
            &self.next_roster_root,
        ] {
            out.extend_from_slice(w);
        }
        out.extend_from_slice(&self.next_roster_height.to_be_bytes());
        out.extend_from_slice(&self.outbox_root);
        out.extend_from_slice(&self.tx_history_acc);
        out.extend_from_slice(&self.rule_schedule_root);
        out
    }

    /// Reads the 17 fields of `encode`.
    pub fn read(r: &mut Reader<'_>) -> Option<StateCommitment> {
        Some(StateCommitment {
            network_id: r.b32().ok()?,
            rule_version: r.u32().ok()?,
            height: r.u64().ok()?,
            native_time: r.u64().ok()?,
            epoch: r.u64().ok()?,
            app_state_root: r.b32().ok()?,
            registration_root: r.b32().ok()?,
            tdh_accounting_root: r.b32().ok()?,
            tdh_export_hash: r.b32().ok()?,
            tdh_export_acc: r.b32().ok()?,
            eth_input_root: r.b32().ok()?,
            roster_root: r.b32().ok()?,
            next_roster_root: r.b32().ok()?,
            next_roster_height: r.u64().ok()?,
            outbox_root: r.b32().ok()?,
            tx_history_acc: r.b32().ok()?,
            rule_schedule_root: r.b32().ok()?,
        })
    }

    /// Reads the 18 words back; `None` unless the first is the tag and
    /// every integer word fits its width.
    pub fn from_words(w: &[B32; 18]) -> Option<StateCommitment> {
        if w[0] != tag(TAG_NAME) {
            return None;
        }
        let int = |x: &B32, bits: u32| -> Option<u64> {
            let v = u128::from_be_bytes(x[16..].try_into().ok()?);
            if x[..16].iter().any(|&b| b != 0) || (bits < 128 && v >> bits != 0) {
                return None;
            }
            u64::try_from(v).ok()
        };
        Some(StateCommitment {
            network_id: w[1],
            rule_version: int(&w[2], 32)? as u32,
            height: int(&w[3], 64)?,
            native_time: int(&w[4], 64)?,
            epoch: int(&w[5], 64)?,
            app_state_root: w[6],
            registration_root: w[7],
            tdh_accounting_root: w[8],
            tdh_export_hash: w[9],
            tdh_export_acc: w[10],
            eth_input_root: w[11],
            roster_root: w[12],
            next_roster_root: w[13],
            next_roster_height: int(&w[14], 64)?,
            outbox_root: w[15],
            tx_history_acc: w[16],
            rule_schedule_root: w[17],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::hash::Abi;

    #[test]
    fn hash_is_h_of_the_fields() {
        let c = StateCommitment {
            network_id: [1; 32],
            rule_version: 1,
            height: 7,
            native_time: 1_800_000_000_000,
            epoch: 3,
            app_state_root: [2; 32],
            registration_root: [3; 32],
            roster_root: [4; 32],
            next_roster_height: 9,
            tx_history_acc: [5; 32],
            rule_schedule_root: [6; 32],
            ..StateCommitment::default()
        };
        let h = Abi::tagged(TAG_NAME)
            .bytes32(&c.network_id)
            .uint(1)
            .uint(7)
            .uint(1_800_000_000_000)
            .uint(3)
            .bytes32(&[2; 32])
            .bytes32(&[3; 32])
            .bytes32(&[0; 32])
            .bytes32(&[0; 32])
            .bytes32(&[0; 32])
            .bytes32(&[0; 32])
            .bytes32(&[4; 32])
            .bytes32(&[0; 32])
            .uint(9)
            .bytes32(&[0; 32])
            .bytes32(&[5; 32])
            .bytes32(&[6; 32])
            .hash();
        assert_eq!(c.hash(), h);
        assert_eq!(StateCommitment::from_words(&c.words()), Some(c.clone()));
        let mut w = c.words();
        w[2][0] = 1;
        assert_eq!(StateCommitment::from_words(&w), None, "ruleVersion over 32 bits");
        let mut w = c.words();
        w[0] = [0; 32];
        assert_eq!(StateCommitment::from_words(&w), None);
    }
}
