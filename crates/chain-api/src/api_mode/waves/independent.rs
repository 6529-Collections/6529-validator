//! Local checks against a full state replayed independently of the list
//! server. The caller supplies a network and finalized block root from
//! its own consensus verifier. Never obtain either from the page under check.

use super::super::Side;
use super::*;
use chain_exec::typed::CurationPost;
use chain_state::StateProof;

/// A complete state bound to an independently selected checkpoint.
pub struct Snapshot<'a> {
    side: &'a Side,
    network: B32,
    version: u32,
}

/// Native checks at a particular block. They cannot date a signed post or
/// prove that a relay admitted it, that its grant was live or that the
/// post is visible now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PostingRights {
    pub wallet_bound: bool,
    pub active: bool,
    pub wave_open: bool,
    pub wave_public: bool,
    pub in_post_group: bool,
}

impl<'a> Snapshot<'a> {
    /// The state must have both complete trees and the header binding.
    /// A witness can prove each record it holds while hiding another post.
    pub fn bind(side: &'a Side, network: B32, finalized: B32) -> Result<Self, ApiError> {
        let invalid = || ApiError::unavailable("need complete state for the trusted finalized block");
        let b = side.binding.as_ref().ok_or_else(invalid)?;
        let fields = &b.fields;
        if side.state.is_witness()
            || side.at.root != finalized
            || fields.network_id != network
            || fields.height != side.at.height
            || fields.native_time != side.at.time_ms
            || (fields.app_state_root, fields.registration_root) != side.state.roots()
        {
            return Err(invalid());
        }
        // Membership and absence of Meta both bind the same pair of trees.
        let proof = StateProof {
            header_version: b.header_version,
            header_fields_hash: b.header_fields_hash,
            fields: fields.clone(),
            proof: side.state.prove(&keys::meta())?,
        };
        proof.verify(&finalized).map_err(|_| invalid())?;
        Ok(Self { side, network, version: fields.rule_version })
    }

    /// Scan the raw state prefix, independently of the page index, cursor
    /// and reported total. The client verifies distinct inclusions against
    /// this count and Curation.entryCount at the same block.
    pub fn scope(&self, wave: &B32, id: &B32) -> Result<J, ApiError> {
        let state = &self.side.state;
        let c = need_curation(state, id)?;
        if c.wave_id != *wave || chain_tx::rules::joint_version(self.version) != 19 {
            return Err(ApiError::bad("wrong wave or rule version for the curation"));
        }
        need_wave(state, wave)?;
        let prefix = KeyBuilder::new(family::CURATION_POST).b32(id).build();
        let mut count = 0_u64;
        scan_all(state, &prefix, |key, value| {
            let row: CurationPost = decode(family::CURATION_POST, value)?;
            if key.len() != 66 || b32_at(key, 34)? == ZERO32 || row.version == 0 {
                return Err(ApiError::new(500, "state", "invalid public post reference"));
            }
            count += 1;
            Ok(())
        })?;
        let at = self.side.at;
        Ok(json!({
            "network": h32(&self.network), "root": h32(&at.root), "height": at.height,
            "time": at.time_ms, "curationId": h32(id), "postCount": count,
        }))
    }

    /// Check a wallet and principal in the state at the chosen block.
    /// Group membership uses the same inputs and rules as execution.
    /// A missing state or missing required TDH input is an error.
    pub fn posting_rights(
        &self,
        wave: &B32,
        principal: &B32,
        wallet: &[u8; 20],
        lists: &HeldLists,
    ) -> Result<PostingRights, ApiError> {
        let state = &self.side.state;
        let w = need_wave(state, wave)?;
        let bound = chain_exec::bindings::binding_of(state, wallet)?;
        let active = active(state, principal)?.ok_or_else(|| ApiError::not_found("missing historical principal"))?;
        let mut reader =
            Reader::for_principal(*principal, self.side.at.time_ms, 0, lists, &chain_exec::meter::UNMETERED);
        Ok(PostingRights {
            wallet_bound: bound.is_some_and(|b| b.principal_id == *principal),
            active,
            wave_open: w.status == wo::wave::OPEN,
            wave_public: w.read_group.is_none(),
            in_post_group: reader.is_member(state, &w.post_group, false).map_err(fail)?,
        })
    }
}
