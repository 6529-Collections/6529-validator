//! The model list's read (6529 AI's part A): one entry by its ID, with its
//! MODEL number, at the read's state. The validator's page reads it through
//! the local API's identity routes (`models` among
//! `node_api::chain::ID_ROUTES`) to check a listing or a withdrawal against
//! the chain's state before any wallet signs it: whether the entry is new,
//! listed or withdrawn, which wallet listed it last, and whether the entry
//! it comes from is listed. It answers what the chain's state holds,
//! nothing more: the chain never fetches a model's files or manifest.
//!
//! - `GET /v1/models/{modelId}`: [`entry`], 404 for an ID no entry has.

use chain_exec::numbers;
use chain_exec::typed::{self, ModelEntry};
use chain_state::state::StateView;
use chain_state::{keys, records};
use chain_tx::ai_models::{status, LICENSES};
use chain_tx::hash::{word_address, B32, ZERO32};
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::ApiError;

/// The entry under `id`, or `None` without one: its MODEL number, its
/// status in words (`listed` or `withdrawn`), the wallet that listed it
/// last, its sixteen fields as its MODEL_REGISTER body carried them, the
/// license's SPDX identifier from the license table (OTHER for one with
/// none), and its two times.
pub fn entry<S: StateView + ?Sized>(s: &S, id: &B32) -> Result<Option<J>, ApiError> {
    let k = keys::model_entry(id);
    if !records::exists(s, &k)? {
        return Ok(None);
    }
    let e = typed::get::<ModelEntry, _>(s, &k)?;
    let number = numbers::number_of(s, numbers::kind::MODEL, &ZERO32, id)?;
    let registrant =
        word_address(&e.registrant).ok_or_else(|| ApiError::new(500, "state", "a registrant that isn't an address"))?;
    let status = match e.status {
        status::REGISTERED => J::from("listed"),
        status::WITHDRAWN => J::from("withdrawn"),
        other => J::from(other),
    };
    let license = LICENSES.iter().find(|(l, _)| *l == e.license_id).map(|(_, name)| *name);
    let audit_ref: Vec<J> = e
        .audit_ref
        .iter()
        .map(|a| {
            json!({
                "intFilesRoot": h32(&a.int_files_root),
                "intSpecSha256": h32(&a.int_spec_sha256),
                "intrefBuild": h32(&a.intref_build),
                "commitScheme": a.commit_scheme,
                "proverConfigRoot": h32(&a.prover_config_root),
                "maxContext": a.max_context,
                "decodeModes": a.decode_modes,
                "proofKinds": a.proof_kinds,
            })
        })
        .collect();
    Ok(Some(json!({
        "modelId": h32(id),
        "number": number,
        "status": status,
        "registrant": h(&registrant),
        "kind": e.kind,
        "inputs": e.inputs,
        "outputs": e.outputs,
        "filesCid": h(&e.files_cid),
        "cidProfile": e.cid_profile,
        "filesRoot": h32(&e.files_root),
        "totalBytes": e.total_bytes.to_string(),
        "licenseId": e.license_id,
        "license": license,
        "licenseClass": e.license_class,
        "conditions": e.conditions,
        "engines": e.engines,
        "manifestCid": h(&e.manifest_cid),
        "manifestSha256": h32(&e.manifest_sha256),
        "baseModelId": h32(&e.base_model_id),
        "relation": e.relation,
        "auditRef": audit_ref,
        "registeredAt": e.registered_at,
        "withdrawnAt": e.withdrawn_at,
    })))
}
