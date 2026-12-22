//! The model list's record (6529 AI's part A): `ModelEntry[modelId]`, in
//! the app tree. MODEL_REGISTER writes it, MODEL_WITHDRAW marks it
//! WITHDRAWN, and no rule deletes one. Its AuditRefs are chain-tx's body
//! struct (`chain_tx::ai_models::AuditRef`), so the record holds what the
//! body carried.

use chain_state::keys::family as fam;
use chain_tx::ai_models::{status, AuditRef, ModelRegister};
use chain_tx::hash::B32;
use chain_tx::schema::Value;

use super::{record, FieldValue};

// Not imported: `BodyField` beside `FieldValue` would make every field's
// `to_value` in `record!` ambiguous.
impl FieldValue for Vec<AuditRef> {
    fn from_value(v: &Value) -> Option<Vec<AuditRef>> {
        <Vec<AuditRef> as chain_tx::wave_ops::BodyField>::from_value(v)
    }
    fn to_value(&self) -> Value {
        chain_tx::wave_ops::BodyField::to_value(self)
    }
}

record! {
    /// `ModelEntry[modelId]` (0x1201): one entry of the model list, keyed by
    /// `DerivedId` of its MODEL_REGISTER body (`chain_tx::ai_models::model_id`).
    ModelEntry = fam::MODEL_ENTRY;
    /// The address word of the account that sent this body last.
    registrant: B32 = "registrant",
    /// 1 REGISTERED, 2 WITHDRAWN (`chain_tx::ai_models::status`).
    status: u8 = "status",
    kind: u8 = "kind",
    inputs: u8 = "inputs",
    outputs: u16 = "outputs",
    files_cid: Vec<u8> = "filesCid",
    cid_profile: u8 = "cidProfile",
    files_root: B32 = "filesRoot",
    total_bytes: u64 = "totalBytes",
    license_id: u16 = "licenseId",
    license_class: u8 = "licenseClass",
    conditions: u32 = "conditions",
    engines: u16 = "engines",
    manifest_cid: Vec<u8> = "manifestCid",
    manifest_sha256: B32 = "manifestSha256",
    base_model_id: B32 = "baseModelId",
    relation: u8 = "relation",
    audit_ref: Vec<AuditRef> = "auditRef",
    /// The time, ms, of the block that registered it last.
    registered_at: u64 = "registeredAt",
    /// 0 until withdrawn; then the withdrawing block's time, ms.
    withdrawn_at: u64 = "withdrawnAt",
}

impl ModelEntry {
    /// The entry a MODEL_REGISTER of `o` writes: REGISTERED, `registrant`
    /// the signer's address word, the body's sixteen fields, `registeredAt`
    /// the block's time and `withdrawnAt` 0.
    pub fn registered(o: &ModelRegister, registrant: B32, time_ms: u64) -> ModelEntry {
        ModelEntry {
            registrant,
            status: status::REGISTERED,
            kind: o.kind,
            inputs: o.inputs,
            outputs: o.outputs,
            files_cid: o.files_cid.clone(),
            cid_profile: o.cid_profile,
            files_root: o.files_root,
            total_bytes: o.total_bytes,
            license_id: o.license_id,
            license_class: o.license_class,
            conditions: o.conditions,
            engines: o.engines,
            manifest_cid: o.manifest_cid.clone(),
            manifest_sha256: o.manifest_sha256,
            base_model_id: o.base_model_id,
            relation: o.relation,
            audit_ref: o.audit_ref.clone(),
            registered_at: time_ms,
            withdrawn_at: 0,
        }
    }

    /// The body that lists this entry: its sixteen fields as registered.
    /// Its `model_id` is the entry's key.
    pub fn body(&self) -> ModelRegister {
        ModelRegister {
            kind: self.kind,
            inputs: self.inputs,
            outputs: self.outputs,
            files_cid: self.files_cid.clone(),
            cid_profile: self.cid_profile,
            files_root: self.files_root,
            total_bytes: self.total_bytes,
            license_id: self.license_id,
            license_class: self.license_class,
            conditions: self.conditions,
            engines: self.engines,
            manifest_cid: self.manifest_cid.clone(),
            manifest_sha256: self.manifest_sha256,
            base_model_id: self.base_model_id,
            relation: self.relation,
            audit_ref: self.audit_ref.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::check::check;

    #[test]
    fn the_record_fits_its_family() {
        let a = AuditRef {
            int_files_root: [1; 32],
            int_spec_sha256: [2; 32],
            intref_build: [3; 32],
            commit_scheme: 1,
            prover_config_root: [4; 32],
            max_context: 1_024,
            decode_modes: 1,
            proof_kinds: vec![1, 2],
        };
        let o = ModelRegister {
            kind: 1,
            inputs: 1,
            outputs: 1,
            files_cid: vec![1; 36],
            cid_profile: 2,
            files_root: [5; 32],
            total_bytes: 9,
            license_id: 1,
            license_class: 1,
            conditions: 1,
            engines: 1,
            manifest_cid: vec![2; 36],
            manifest_sha256: [6; 32],
            base_model_id: [7; 32],
            relation: 1,
            audit_ref: vec![a],
        };
        let e = ModelEntry::registered(&o, [8; 32], 1_799_415_540_000);
        assert_eq!((e.status, e.registered_at, e.withdrawn_at), (status::REGISTERED, 1_799_415_540_000, 0));
        assert_eq!(e.body(), o);
        check(e);
    }
}
