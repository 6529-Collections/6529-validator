//! The model list (6529 AI's part A, docs/chain-transactions-a.md at
//! draft A, its entries unchanged since draft B): MODEL_REGISTER (0x1001)
//! lists a model or an agent image by its files' Cid and hashes, and
//! MODEL_WITHDRAW (0x1002) lets the account that listed it last withdraw
//! it. What the list puts in a rule version's definition (`open`) and its
//! entry (`entry_params`, nothing: it registers no key), its bodies, the
//! license table and the step-6 rules. Like the AI row
//! (`ai`), it names no rule version: the rule version that opens it is
//! composed outside this crate, from each family's `open` over the
//! definition before it. Tests run it under `Rules::ai_models_preview`.
//!
//! - **Operations**, each at opVersion 1, in 6529 AI's module 0x10:
//!   MODEL_REGISTER and MODEL_WITHDRAW. Their numbers are assigned at the
//!   rule version 12 pin.
//! - **Signers**: the wallet of an address account, principal zero always
//!   (header row 2's 0x020C otherwise), no `authRef`, and no grant lists
//!   them (a CAPABILITY_GRANT that does fails step 5, 0x010D). They take
//!   the signers any operation takes: entry 0 of key type 1, 5 or 6 (1.29's
//!   passkeys, a passkey wallet's), and the co-signers its policy asks for
//!   (1.32), after the sponsor's entry in fee mode 2. A wallet with no
//!   policy signs alone: step 9 refuses a co-signer, 0x010F naming its
//!   item (2, or 3 after a sponsor's entry). Both are EVERYDAY in 1.29's class table
//!   (`wallet_rules::EVERYDAY_OPS`). They are not among
//!   `ops::ADDRESS_ACCOUNT_OPS`, so a wallet bound to an identity lists a
//!   model as its own address account. The registrant is the header's
//!   `keyId`, the wallet, never the member key that signed entry 0.
//! - **Fees**, in the currency in force: $fake6529 before the switch, $6529
//!   after. Fee mode 3: the signing address pays from its own balance.
//!   Where the rule version runs fee sponsors (1.34), modes 1 and 2 too: a
//!   sponsor pays, from an allowance that lists the wallet and the
//!   operation (1), or by signing its approval of this transaction's fee
//!   as the signature list's entry 1 (2). Neither of the list's operations
//!   is among those 1.34 keeps from a sponsor. Mode 0 fails step 5
//!   (0x0309), and a mode above 3 too (0x010A). No body names an asset and
//!   no record holds money, so the list is the same on either side of the
//!   switch: it opens on $fake6529. There is no storage deposit: anyone
//!   lists a model for its fee.
//! - **Entries** are never deleted. An entry's ID is `DerivedId(keccak256 of
//!   the body's CE, 0, 0x1201)`, so it binds every field: a body that
//!   differs in any field is another entry. A WITHDRAWN entry can be listed
//!   again, by any account, and keeps its MODEL number (number kind 13).
//! - **The license table** is the rule version's own (`LICENSES`): 0 OTHER,
//!   then Apache-2.0, MIT, BSD-3-Clause, CC-BY-4.0 and CC-BY-NC-4.0 by
//!   their SPDX identifiers. A later rule version that
//!   adds a license adds it here.
//! - **Audit references.** Rule version 12 registers no new key and requires
//!   an empty list at step 6. The first chain's rule version 20 registers
//!   AUDIT_REF_MAX (0x0B6D). A file-backed model can carry one reference
//!   under the current header when its rules enable the audit panel.
//!   Step 6 checks the reference fields. Execution checks the proof kind,
//!   context and supported decode mode.
//! - **Prices.** `work::ai_models` charges for the additional reference
//!   bytes and proof kind read. A plain registration keeps its prior price.
//! - The list leaves `minTxRuleVersion` unchanged.

use crate::codes::{self, Reject};
use crate::hash::{keccak256, B32, ZERO32};
use crate::ops::code;
use crate::params::Param;
use crate::schema::{registry, Ty, Value};
use crate::versions::Definition;
use crate::wave_ops::{body, list_field, BodyField};

/// The list's two operations, in the order `open` adds them.
pub const OPS: [u16; 2] = [code::MODEL_REGISTER, code::MODEL_WITHDRAW];

/// The list's name, as a rule version's row that carries it names it.
pub const ROW_NAME: &str = "6529 AI model list";

/// Puts the model list's operations into `d`, over the definition before
/// it: each at opVersion 1, wallet-only, principal zero always. It only
/// adds, and adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.wallet_only_ops, c);
        add(&mut d.principal_zero_ops, c);
        add(&mut d.principal_zero_only_ops, c);
    }
}

/// The params the list needs in the entry of the rule version that opens
/// it: none, since it registers no key (`params::KEYS_AI_MODELS`).
pub fn entry_params() -> Vec<Param> {
    Vec::new()
}

/// `kind`: what the entry lists.
pub mod kind {
    pub const MODEL: u8 = 1;
    pub const AGENT_IMAGE: u8 = 2;
}

/// `licenseClass`.
pub mod license_class {
    pub const PERMISSIVE: u8 = 1;
    pub const CONDITIONAL: u8 = 2;
    pub const NON_COMMERCIAL: u8 = 3;
    /// Only an upstream entry, one no engine here runs.
    pub const CLOSED: u8 = 4;
}

/// `relation`: how an entry comes from its `baseModelId`.
pub mod relation {
    pub const NONE: u8 = 0;
    pub const QUANTIZED: u8 = 1;
    pub const CONVERTED: u8 = 2;
    pub const FINE_TUNED: u8 = 3;
    pub const DISTILLED: u8 = 4;
    pub const ADAPTER: u8 = 5;
}

/// ModelEntry's `status`.
pub mod status {
    pub const REGISTERED: u8 = 1;
    pub const WITHDRAWN: u8 = 2;
}

/// The license table, `licenseId` to its SPDX identifier (OTHER for a
/// license with none, its text's hash in the manifest). The rule version's
/// own table: step 6 refuses any other `licenseId` (0x010A).
pub const LICENSES: [(u16, &str); 6] =
    [(0, "OTHER"), (1, "Apache-2.0"), (2, "MIT"), (3, "BSD-3-Clause"), (4, "CC-BY-4.0"), (5, "CC-BY-NC-4.0")];

/// Whether `id` is in the license table.
pub fn is_license(id: u16) -> bool {
    LICENSES.iter().any(|(l, _)| *l == id)
}

/// `inputs`' defined bits, 0 to 3: text, image, audio, video.
pub const INPUTS_ALL: u8 = 0x0F;
/// `outputs`' defined bits, 0 to 9.
pub const OUTPUTS_ALL: u16 = 0x03FF;
/// `conditions`' defined bits, 0 to 14.
pub const CONDITIONS_ALL: u32 = 0x7FFF;
/// The one condition a PERMISSIVE license may carry, bit 0.
pub const CONDITIONS_PERMISSIVE: u32 = 1;
/// `engines`' defined bits, 0 to 8.
pub const ENGINES_ALL: u16 = 0x01FF;
/// `engines` of an upstream entry: bit 7 alone, a model served behind
/// another service's API, with no files here.
pub const ENGINES_UPSTREAM: u16 = 1 << 7;
/// `cidProfile`'s most: 1 or 2 with files, 0 without.
pub const CID_PROFILE_MAX: u8 = 2;
/// The multicodec of a raw CIDv1, which `manifestCid` must carry.
pub const RAW_CODEC: u8 = 0x55;

/// The CE maxima step 1 holds a body to: `filesCid` and `manifestCid` 64
/// bytes, one AuditRef with at most 4 proof kinds.
pub const MAX_CID_BYTES: u32 = 64;
pub const MAX_AUDIT_REFS: u32 = 1;
pub const MAX_PROOF_KINDS: u32 = 4;

/// The family of ModelEntry, which an entry's ID names as its kind.
pub const MODEL_ENTRY_KIND: u16 = crate::ids::kind::MODEL;

body! {
    /// Part D's reference from an entry to its proved build. Rule version
    /// 12 takes none (step 6's check 15).
    AuditRef {
        int_files_root: B32 = "intFilesRoot",
        int_spec_sha256: B32 = "intSpecSha256",
        intref_build: B32 = "intrefBuild",
        commit_scheme: u16 = "commitScheme",
        prover_config_root: B32 = "proverConfigRoot",
        max_context: u32 = "maxContext",
        decode_modes: u8 = "decodeModes",
        proof_kinds: Vec<u16> = "proofKinds",
    }
}

list_field!(AuditRef);

body! {
    /// MODEL_REGISTER (0x1001): an entry for a model or an agent image, by
    /// its files' Cid and hashes and its manifest's.
    ModelRegister {
        /// `kind::MODEL` or `AGENT_IMAGE`.
        kind: u8 = "kind",
        /// What a model reads, bits 0 to 3; 0 for an agent image.
        inputs: u8 = "inputs",
        /// What a model makes, bits 0 to 9; 0 for an agent image.
        outputs: u16 = "outputs",
        /// The files' Cid; empty for an upstream entry.
        files_cid: Vec<u8> = "filesCid",
        /// 1 or 2 with files, 0 without.
        cid_profile: u8 = "cidProfile",
        /// The list-tree root over the files' SHA-256; zero without files.
        files_root: B32 = "filesRoot",
        /// The files' size; zero without files.
        total_bytes: u64 = "totalBytes",
        /// A number of the license table (`LICENSES`).
        license_id: u16 = "licenseId",
        /// `license_class::PERMISSIVE` to `CLOSED`.
        license_class: u8 = "licenseClass",
        /// Bits 0 to 14; bit 0 alone for a permissive license.
        conditions: u32 = "conditions",
        /// The engines that run it, bits 0 to 8; bit 7 alone is upstream.
        engines: u16 = "engines",
        /// The manifest's raw CIDv1, 36 bytes.
        manifest_cid: Vec<u8> = "manifestCid",
        /// The manifest's SHA-256, `manifestCid`'s digest.
        manifest_sha256: B32 = "manifestSha256",
        /// Zero, or the entry this one comes from.
        base_model_id: B32 = "baseModelId",
        /// `relation::NONE` exactly when `base_model_id` is zero.
        relation: u8 = "relation",
        /// Empty under rule version 12 (step 6's check 15); at most one by
        /// its CE maximum.
        audit_ref: Vec<AuditRef> = "auditRef",
    }
}

body! {
    /// MODEL_WITHDRAW (0x1002): the entry's last registrant withdraws it.
    ModelWithdraw {
        model_id: B32 = "modelId",
    }
}

/// The body's CE, as the transaction carries it after its opType and
/// opVersion; `None` for a body over its CE maxima, which step 1 refuses.
pub fn body_ce(o: &ModelRegister) -> Option<Vec<u8>> {
    registry().encode_vec(&Ty::Struct("ModelRegisterBody"), &Value::Struct(o.to_fields())).ok()
}

/// An entry's ID: `DerivedId(keccak256 of the MODEL_REGISTER body's CE, 0,
/// 0x1201)`, so it binds every field of the body. `None` for a body over its
/// CE maxima.
pub fn model_id(o: &ModelRegister) -> Option<B32> {
    Some(crate::ids::derived_id(&keccak256(&body_ce(o)?), 0, MODEL_ENTRY_KIND))
}

/// Whether `engines` is an upstream entry's, bit 7 alone.
pub fn is_upstream(engines: u16) -> bool {
    engines == ENGINES_UPSTREAM
}

/// A raw CIDv1's digest: the last 32 bytes of a valid 36-byte Cid whose
/// codec is raw. `None` for any other Cid.
pub fn raw_digest(c: &[u8]) -> Option<&[u8]> {
    (c.len() == 36 && crate::ids::is_cid(c) && c[1] == RAW_CODEC).then(|| &c[4..])
}

/// MODEL_REGISTER's step 6, checks 1 to 15 in field order:
/// 1. `kind` 1 or 2 (0x010A, field 1);
/// 2. `inputs` with no bit above 3, non-zero exactly when `kind` is MODEL
///    (0x010D, field 2);
/// 3. `outputs` with no bit above 9, the same (0x010D, field 3);
/// 4. `filesCid` empty or a Cid (0x0111, field 4), empty exactly when
///    `engines` is upstream (0x010D, field 4);
/// 5. `cidProfile` 0 to 2 (0x010A, field 5), 0 exactly when `filesCid` is
///    empty (0x010D, field 5);
/// 6. `filesRoot` zero exactly when `filesCid` is empty (0x010D, field 6);
/// 7. `totalBytes` zero exactly when `filesCid` is empty (0x010D, field 7);
/// 8. `licenseId` in the license table (0x010A, field 8);
/// 9. `licenseClass` 1 to 4 (0x010A, field 9), CLOSED exactly when
///    `engines` is upstream (0x010D, field 9);
/// 10. `conditions` with no bit above 14, and bit 0 alone at most for a
///     permissive license (0x010D, field 10);
/// 11. `engines` with no bit above 8, non-zero exactly when `kind` is MODEL
///     (0x010D, field 11);
/// 12. `manifestCid` a Cid, not empty (0x0111, field 12), of the raw codec
///     (0x010D, field 12);
/// 13. `manifestSha256` `manifestCid`'s digest (0x010D, field 13);
/// 14. `relation` 0 to 5 (0x010A, field 15), NONE exactly when
///     `baseModelId` is zero (0x010D, field 15);
/// 15. `auditRef` empty (0x0109, field 16): rule version 12 takes no
///     AuditRef.
pub fn check_register(o: &ModelRegister) -> Result<(), Reject> {
    check_register_count(o, 0)
}

pub(crate) fn check_panel_register(o: &ModelRegister, rules: &crate::rules::Rules) -> Result<(), Reject> {
    let limit = if crate::actions::model_panel::enabled(o, rules) { rules.audit_ref_max } else { 0 };
    check_register_count(o, limit)?;
    // Check the single entry only where this chain opens the field. The
    // execution check still decides which kinds and contexts the panel accepts.
    if let (true, [a]) = (rules.network_id == crate::ids::NETWORK_ID_CHAIN_1, o.audit_ref.as_slice()) {
        check_reference(a)?;
    }
    Ok(())
}

fn check_reference(a: &AuditRef) -> Result<(), Reject> {
    if a.commit_scheme != 1 {
        return Err(Reject::field(codes::BAD_ENUM, 16, 1));
    }
    if a.int_files_root == ZERO32
        || a.int_spec_sha256 == ZERO32
        || a.intref_build == ZERO32
        || a.prover_config_root == ZERO32
        || a.max_context == 0
        || a.decode_modes & 1 == 0
        || !(1..=MAX_PROOF_KINDS as usize).contains(&a.proof_kinds.len())
    {
        return Err(Reject::field(codes::FIELD_RULE, 16, 1));
    }
    Ok(())
}

fn check_register_count(o: &ModelRegister, limit: u8) -> Result<(), Reject> {
    let rule = |field| Err(Reject::field(codes::FIELD_RULE, field, 0));
    let enumerated = |field| Err(Reject::field(codes::BAD_ENUM, field, 0));
    if !(kind::MODEL..=kind::AGENT_IMAGE).contains(&o.kind) {
        return enumerated(1);
    }
    let model = o.kind == kind::MODEL;
    if o.inputs & !INPUTS_ALL != 0 || (o.inputs != 0) != model {
        return rule(2);
    }
    if o.outputs & !OUTPUTS_ALL != 0 || (o.outputs != 0) != model {
        return rule(3);
    }
    crate::ops::cid_or_empty(&o.files_cid, 4)?;
    let files = !o.files_cid.is_empty();
    if files == is_upstream(o.engines) {
        return rule(4);
    }
    if o.cid_profile > CID_PROFILE_MAX {
        return enumerated(5);
    }
    if (o.cid_profile != 0) != files {
        return rule(5);
    }
    if (o.files_root != ZERO32) != files {
        return rule(6);
    }
    if (o.total_bytes != 0) != files {
        return rule(7);
    }
    if !is_license(o.license_id) {
        return enumerated(8);
    }
    if !(license_class::PERMISSIVE..=license_class::CLOSED).contains(&o.license_class) {
        return enumerated(9);
    }
    if (o.license_class == license_class::CLOSED) != is_upstream(o.engines) {
        return rule(9);
    }
    let permissive = o.license_class == license_class::PERMISSIVE;
    if o.conditions & !CONDITIONS_ALL != 0 || (permissive && o.conditions & !CONDITIONS_PERMISSIVE != 0) {
        return rule(10);
    }
    if o.engines & !ENGINES_ALL != 0 || (o.engines != 0) != model {
        return rule(11);
    }
    if !crate::ids::is_cid(&o.manifest_cid) {
        return Err(Reject::field(codes::BAD_CID, 12, 0));
    }
    let Some(digest) = raw_digest(&o.manifest_cid) else { return rule(12) };
    if o.manifest_sha256[..] != *digest {
        return rule(13);
    }
    if o.relation > relation::ADAPTER {
        return enumerated(15);
    }
    if (o.relation != relation::NONE) != (o.base_model_id != ZERO32) {
        return rule(15);
    }
    if o.audit_ref.len() > usize::from(limit) {
        return Err(Reject::field(codes::FIELD_BOUND, 16, 0));
    }
    Ok(())
}

/// MODEL_WITHDRAW's step 6: `modelId` not zero (0x010D, field 1).
pub fn check_withdraw(o: &ModelWithdraw) -> Result<(), Reject> {
    if o.model_id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hex, unhex};
    use crate::rules::Rules;
    use crate::versions::{definition, FIRST_CHAIN};

    /// 6529 AI's vector "a text model llama.cpp runs, Apache-2.0":
    /// its body, CE and modelId.
    const FILES_CID: &str = "0x017012201e4b2c281a3a7afa0cdf9c83f8aa9d68bd7b468462f2fc6288e408372e6207f4";
    const FILES_ROOT: &str = "0x26a76a45266e46f9651254193b0d0d16d6343b23322fab8dcce37b3021c52041";
    const MANIFEST_CID: &str = "0x01551220adeb410c6a8d7bec141b231d8e19ca68e1251c638ea218dc3c17c784e22264b9";
    const CE_BODY: &str = "0x0101000100000024017012201e4b2c281a3a7afa0cdf9c83f8aa9d68bd7b468462f2fc6288e408372e6207f4\
                           0226a76a45266e46f9651254193b0d0d16d6343b23322fab8dcce37b3021c520410000000094d97d4000010100\
                           00000100010000002401551220adeb410c6a8d7bec141b231d8e19ca68e1251c638ea218dc3c17c784e22264b9\
                           adeb410c6a8d7bec141b231d8e19ca68e1251c638ea218dc3c17c784e22264b900000000000000000000000000\
                           000000000000000000000000000000000000000000000000";
    const MODEL_ID: &str = "0xf35886e395f2d78e52b862b891381a467ed40177ecc56344a046e9f8dea36ed3";

    fn x(s: &str) -> Vec<u8> {
        unhex(s).unwrap()
    }

    fn b32(s: &str) -> B32 {
        x(s).try_into().unwrap()
    }

    fn text_model() -> ModelRegister {
        let manifest = x(MANIFEST_CID);
        ModelRegister {
            kind: kind::MODEL,
            inputs: 1,
            outputs: 1,
            files_cid: x(FILES_CID),
            cid_profile: 2,
            files_root: b32(FILES_ROOT),
            total_bytes: 2_497_281_344,
            license_id: 1,
            license_class: license_class::PERMISSIVE,
            conditions: 1,
            engines: 1,
            manifest_sha256: manifest[4..].try_into().unwrap(),
            manifest_cid: manifest,
            base_model_id: ZERO32,
            relation: relation::NONE,
            audit_ref: vec![],
        }
    }

    /// An upstream entry: no files, CLOSED, engines bit 7 alone.
    fn upstream() -> ModelRegister {
        ModelRegister {
            files_cid: vec![],
            cid_profile: 0,
            files_root: ZERO32,
            total_bytes: 0,
            license_id: 0,
            license_class: license_class::CLOSED,
            conditions: 0,
            engines: ENGINES_UPSTREAM,
            ..text_model()
        }
    }

    /// An agent image: files, no inputs, outputs or engines.
    fn agent_image() -> ModelRegister {
        ModelRegister { kind: kind::AGENT_IMAGE, inputs: 0, outputs: 0, engines: 0, ..text_model() }
    }

    #[cfg(feature = "test-clock")]
    #[test]
    fn only_the_opted_in_calendar_allows_a_model_reference() {
        use crate::actions::{self, model_panel};
        use crate::params::AUDIT_REF_MAX;
        use crate::schedule::{decode_schedule_file, encode_schedule_file, schedule_root, Schedule};
        let plain = actions::calendar(&actions::clock_genesis());
        let panel = model_panel::calendar();
        let last = panel.entries().len() - 1;
        assert_eq!(&plain.entries()[..last], &panel.entries()[..last]);
        assert_ne!(schedule_root(plain.entries()), schedule_root(panel.entries()));
        let copy =
            Schedule::action_clock(decode_schedule_file(&encode_schedule_file(panel.entries()).unwrap()).unwrap());
        let r = copy.rules_at(u64::MAX).unwrap();
        assert!(copy.check().is_empty() && model_panel::active(r));
        assert!(r.registered().contains(&AUDIT_REF_MAX));
        assert_eq!(r.param(AUDIT_REF_MAX), Some(vec![1]));
        let item = ModelRegister { audit_ref: vec![proof_ref(vec![1])], ..text_model() };
        let denied = Err(Reject::field(codes::FIELD_BOUND, 16, 0));
        assert_eq!(check_register(&item), denied);
        assert_eq!(check_panel_register(&item, r), Ok(()));
        let pair = ModelRegister { audit_ref: vec![item.audit_ref[0].clone(); 2], ..item.clone() };
        assert_eq!(check_panel_register(&pair, r), denied);
        assert!(body_ce(&pair).is_none());
        let altered = Rules { audit_ref_max: 2, ..r.clone() };
        assert_eq!(check_panel_register(&item, &altered), denied);
        assert_eq!(check_panel_register(&pair, &altered), denied);
        for row in plain.entries() {
            let before = plain.rules_at(row.activation_slot).unwrap();
            assert!(!before.registered().contains(&AUDIT_REF_MAX));
            assert_eq!(check_panel_register(&item, before), denied);
            assert_eq!(check_panel_register(&item, &Rules { audit_ref_max: 1, ..before.clone() }), denied);
        }
        for mut other in [upstream(), agent_image()] {
            other.audit_ref = item.audit_ref.clone();
            assert_eq!(check_panel_register(&other, r), denied);
        }
        assert!(!Schedule::new(panel.entries().to_vec(), actions::NET).check().is_empty());
        let mut mixed = actions::store_calendar().entries().to_vec();
        mixed[last] = panel.entries()[last].clone();
        assert!(!Schedule::action_clock(mixed).check().is_empty());
        let mut wrong = panel.entries().to_vec();
        wrong[last].params.iter_mut().find(|p| p.0 == AUDIT_REF_MAX).unwrap().1 = vec![2];
        wrong[last].params_hash = crate::params::params_hash(&wrong[last].params);
        assert!(!Schedule::action_clock(wrong).check().is_empty());
    }

    #[test]
    fn first_chain_checks_the_reference_before_looking_up_a_proof_kind() {
        use crate::{actions::model_panel, Op, TxHeader};
        let mut rules = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
        for version in 1..=20 {
            rules.version = version;
            rules.define(definition(version).unwrap());
            if let Some(params) = crate::versions::entry_params(version) {
                rules.apply_params(&params).unwrap();
            }
        }
        assert!(model_panel::active(&rules));
        let h = TxHeader { rule_version: 20, ..Default::default() };
        let check = |a| {
            let o = ModelRegister { audit_ref: vec![a], ..text_model() };
            Op::ModelRegister(Box::new(o)).check(&h, &rules)
        };
        let good = proof_ref(vec![model_panel::PANEL_KIND]);
        assert_eq!(check(good.clone()), Ok(()));
        let bad = Err(Reject::field(codes::FIELD_RULE, 16, 1));
        for a in [
            AuditRef { int_files_root: ZERO32, ..good.clone() },
            AuditRef { int_spec_sha256: ZERO32, ..good.clone() },
            AuditRef { intref_build: ZERO32, ..good.clone() },
            AuditRef { prover_config_root: ZERO32, ..good.clone() },
            AuditRef { max_context: 0, ..good.clone() },
            AuditRef { decode_modes: 0, ..good.clone() },
            AuditRef { decode_modes: 2, ..good.clone() },
            proof_ref(vec![]),
        ] {
            assert_eq!(check(a), bad);
        }
        let scheme = AuditRef { commit_scheme: 2, ..good.clone() };
        assert_eq!(check(scheme), Err(Reject::field(codes::BAD_ENUM, 16, 1)));
        // These have a complete reference. The original panel checks still
        // refuse an unavailable kind, a short context and unsupported modes.
        for a in [
            proof_ref(vec![2]),
            proof_ref(vec![1, 2, 3, 4]),
            AuditRef { max_context: 255, ..good.clone() },
            AuditRef { decode_modes: 3, ..good },
        ] {
            assert_eq!(check(a.clone()), Ok(()));
            let item = ModelRegister { audit_ref: vec![a], ..text_model() };
            assert!(!model_panel::accepts(&item, &rules));
        }
    }

    #[cfg(feature = "test-clock")]
    #[test]
    fn only_a_current_header_can_register_a_model_with_a_panel_reference() {
        use crate::{actions::model_panel, Op, TxHeader};
        let schedule = model_panel::calendar();
        let rules = schedule.rules_at(u64::MAX).unwrap();
        let plain = Op::ModelRegister(Box::new(text_model()));
        let audited = Op::ModelRegister(Box::new(ModelRegister {
            audit_ref: vec![proof_ref(vec![model_panel::PANEL_KIND])],
            ..text_model()
        }));
        for rule_version in [rules.version - 1, rules.version, rules.version + 1] {
            let h = TxHeader { rule_version, ..Default::default() };
            assert_eq!(plain.check(&h, rules), Ok(()));
            let denied = Err(Reject::field(codes::FIELD_BOUND, 16, 0));
            assert_eq!(audited.check(&h, rules), if rule_version == rules.version { Ok(()) } else { denied });
        }
    }

    #[cfg(feature = "test-clock")]
    #[test]
    fn one_panel_reference_prices_the_read_and_every_added_byte() {
        use crate::actions::model_panel;
        use crate::header::SigEntry;
        use crate::ops::Op;
        use crate::work::{self, ai_models as price};
        let calendar = model_panel::calendar();
        let rules = calendar.rules_at(u64::MAX).unwrap();
        let mut item = text_model();
        let plain = Op::ModelRegister(Box::new(item.clone()));
        let mut reference = proof_ref(vec![1]);
        reference.max_context = 256;
        item.audit_ref = vec![reference];
        assert!(model_panel::accepts(&item, rules));
        let bytes = body_ce(&item).unwrap().len() - body_ce(&text_model()).unwrap().len();
        assert_eq!(bytes as u64, price::PANEL_REFERENCE_BYTES);
        let listed = Op::ModelRegister(Box::new(item));
        let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        let start = |o| work::operation_base(o, rules).unwrap();
        let bound = |o| work::admission_bound(o, &sig, rules, false).unwrap();
        let safe = |o| price::least_max_work(o, &sig, rules).unwrap();
        assert_eq!(start(&plain), price::REGISTER_START);
        assert_eq!(start(&listed) - start(&plain), 3_700);
        assert_eq!(bound(&listed) - bound(&plain), 3_700);
        assert_eq!(safe(&listed) - safe(&plain), 3_700 + 141 * u64::from(rules.state_ru_per_byte));
    }

    fn proof_ref(kinds: Vec<u16>) -> AuditRef {
        AuditRef {
            int_files_root: [1; 32],
            int_spec_sha256: [2; 32],
            intref_build: [3; 32],
            commit_scheme: 1,
            prover_config_root: [4; 32],
            max_context: 1_024,
            decode_modes: 1,
            proof_kinds: kinds,
        }
    }

    /// The table's model list row's rule version, if the table holds one
    /// (a provisional row, as a composed line adds it).
    fn table_row() -> Option<u32> {
        FIRST_CHAIN.iter().position(|r| r.what == ROW_NAME).map(|i| i as u32 + 1)
    }

    /// The definition the list opens over: the row before the table's model
    /// list row where the table holds one, else the pTDH row's with the AI
    /// row over it, as `Rules::ai_models_preview` opens it. It doesn't run
    /// the list's operations.
    fn before() -> Definition {
        if let Some(v) = table_row() {
            return definition(v - 1).expect("the row before the model list").clone();
        }
        let mut d = definition(9).expect("the table's row 9").clone();
        crate::ai::open(&mut d);
        d
    }

    #[test]
    fn open_gives_the_lists_definition() {
        let before = before();
        let mut d = before.clone();
        open(&mut d);
        for c in OPS {
            assert!(d.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
            assert!(!d.runs(c, 2), "0x{c:04X} at opVersion 2");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}");
            assert!(d.principal_zero_ops.contains(&c) && d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}: no grant lists it");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}: no 0x2101 at step 9");
        }
        assert_eq!(d.ops.len(), before.ops.len() + 2);
        assert!(before.ops.iter().all(|o| d.ops.contains(o)));
        assert_eq!((&d.prices, &d.key_types, &d.fee_modes), (&before.prices, &before.key_types, &before.fee_modes));
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
    }

    /// Over every row of the table, `open` only adds: the four lists it
    /// touches keep what they held, and nothing else moves.
    #[test]
    fn open_only_adds() {
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let before = definition(v).unwrap();
            let mut d = before.clone();
            open(&mut d);
            let back = Definition {
                ops: before.ops.clone(),
                wallet_only_ops: before.wallet_only_ops.clone(),
                principal_zero_ops: before.principal_zero_ops.clone(),
                principal_zero_only_ops: before.principal_zero_only_ops.clone(),
                ..d.clone()
            };
            assert_eq!(&back, before, "rule version {v}");
            assert!(before.ops.iter().all(|o| d.ops.contains(o)), "rule version {v}");
        }
    }

    /// The list registers no key, so its entry adds no params.
    /// The name and type in 3.2's table precede the panel's registration.
    #[test]
    fn the_list_adds_no_key() {
        assert_eq!(entry_params(), Vec::<Param>::new());
        assert!(crate::params::KEYS_AI_MODELS.is_empty());
        assert!(!crate::params::registered_keys(12).contains(&0x0B6D));
        assert!(crate::params::registered_keys(20).contains(&0x0B6D));
        // Named as 3.2 names its keys; the registry compares names on
        // letters and digits alone, so it is part A's AUDIT_REF_MAX.
        assert_eq!(crate::params::key_name_type(0x0B6D), Some(("auditRefMax".into(), crate::params::Ce::U8)));
    }

    /// The tests' rule set, rule version 12's: the AI row's over row 9 with
    /// rule version 11's fee sponsors (`Rules::ai_sponsors_preview`), then
    /// `open`, the AI row's change (`ai::open_wallet_signers`) and the
    /// refusal of a mode-2 sponsor with rules (`sponsor::open_mode2_no_rules`)
    /// over its definition, and the same keys; without them the same rule
    /// set runs neither operation, holds the AI row's three to one wallet
    /// key, and takes any mode-2 sponsor.
    #[test]
    fn the_preview_opens_the_list_over_the_ai_row() {
        let (before, r) = (Rules::ai_sponsors_preview([8; 32]), Rules::ai_models_preview([8; 32]));
        let mut d = Definition::of(&before);
        open(&mut d);
        crate::ai::open_wallet_signers(&mut d);
        crate::sponsor::open_mode2_no_rules(&mut d);
        assert_eq!(Definition::of(&r), d);
        assert!(r.mode2_no_rules() && !before.mode2_no_rules());
        assert!(crate::ai::signed_grant_reads_policy(&r) && crate::ai::signed_grant_reads_policy(&before));
        assert!(crate::ai::signed_grant_prices_policy_read(&r) && !crate::ai::signed_grant_prices_policy_read(&before));
        for c in OPS {
            assert!(r.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
        }
        assert_eq!(r.registered(), before.registered(), "the list adds no key");
        assert!(!r.registered().contains(&0x0B6D));
        assert!(r.faults().is_empty(), "{:?}", r.faults());
        let at_12 = Rules::ai_models_preview_at([8; 32], 12);
        assert_eq!((at_12.version, at_12.registered()), (12, r.registered()));
        assert!(at_12.identities() && at_12.native_membership() && at_12.waves() && !at_12.ptdh());
        assert_eq!(Definition::of(&at_12), d);
    }

    /// AUDIT_REF_MAX's rule, 0 or 1 (part A's), is read only where a rule
    /// set registers the key, and the list's doesn't.
    #[test]
    fn audit_ref_max_is_never_read() {
        assert!(Rules { audit_ref_max: 2, ..Rules::ai_models_preview([8; 32]) }.faults().is_empty());
        assert!(Rules { audit_ref_max: 2, ..Rules::row7_preview([8; 32]) }.faults().is_empty());
    }

    /// The EIP-712 types: each body's field list, the type hashes 6529 AI's
    /// vectors give, and each primary type the header and its
    /// body.
    #[test]
    fn the_eip712_types() {
        let r = registry();
        assert_eq!(
            r.encode_type("ModelRegister"),
            "ModelRegister(TxHeader header,ModelRegisterBody body)AuditRef(bytes32 intFilesRoot,bytes32 \
             intSpecSha256,bytes32 intrefBuild,uint16 commitScheme,bytes32 proverConfigRoot,uint32 maxContext,uint8 \
             decodeModes,uint16[] proofKinds)ModelRegisterBody(uint8 kind,uint8 inputs,uint16 outputs,bytes \
             filesCid,uint8 cidProfile,bytes32 filesRoot,uint64 totalBytes,uint16 licenseId,uint8 licenseClass,uint32 \
             conditions,uint16 engines,bytes manifestCid,bytes32 manifestSha256,bytes32 baseModelId,uint8 \
             relation,AuditRef[] auditRef)TxHeader(uint32 ruleVersion,bytes32 principal,uint8 keyType,bytes32 \
             keyId,bytes32 authRef,uint32 nonceLane,uint64 nonce,uint64 notBefore,uint64 expiresAt,uint64 \
             ethRefNumber,bytes32 ethRefHash,uint8 feeMode,bytes32 sponsorRef,uint128 maxFee,uint64 maxWork,uint128 \
             tipPerRU)"
        );
        assert_eq!(
            hex(&r.type_hash("ModelRegister")),
            "0x4f089dd886997303aa32f3d7c7850342c3962788cfb7f5537b5c7ad66288ece1"
        );
        assert_eq!(r.encode_type("ModelWithdrawBody"), "ModelWithdrawBody(bytes32 modelId)");
        assert_eq!(OPS.map(|c| r.op(c).unwrap().name), ["MODEL_REGISTER", "MODEL_WITHDRAW"]);
        assert_eq!(OPS.map(|c| r.primary_type(c, 1)), [Some("ModelRegister"), Some("ModelWithdraw")]);
        assert_eq!(ModelRegister::FIELDS.len(), 16);
        assert_eq!(AuditRef::FIELDS.len(), 8);
    }

    /// The body's CE and its ID, against the vector.
    #[test]
    fn an_entrys_id_binds_its_body() {
        let o = text_model();
        assert_eq!(body_ce(&o), Some(x(CE_BODY)));
        assert_eq!(model_id(&o), Some(b32(MODEL_ID)));
        // Any other field is another entry.
        let other = ModelRegister { files_root: [9; 32], ..o.clone() };
        assert_ne!(model_id(&other), model_id(&o));
        let round = ModelRegister::from_fields(&o.to_fields());
        assert_eq!(round, Some(o));
    }

    #[test]
    fn registers_step_6() {
        let ok = text_model();
        for good in [ok.clone(), upstream(), agent_image()] {
            assert_eq!(check_register(&good), Ok(()));
        }
        let with = |base: &ModelRegister, f: &dyn Fn(&mut ModelRegister)| {
            let mut o = base.clone();
            f(&mut o);
            check_register(&o)
        };
        let rule = |field| Err(Reject::field(codes::FIELD_RULE, field, 0));
        let enumerated = |field| Err(Reject::field(codes::BAD_ENUM, field, 0));
        let cid = |field| Err(Reject::field(codes::BAD_CID, field, 0));
        assert_eq!(with(&ok, &|o| o.kind = 0), enumerated(1));
        assert_eq!(with(&ok, &|o| o.kind = 3), enumerated(1));
        assert_eq!(with(&ok, &|o| o.inputs = 0x10), rule(2), "inputs bit 4");
        assert_eq!(with(&ok, &|o| o.inputs = 0), rule(2), "a model that reads nothing");
        assert_eq!(with(&agent_image(), &|o| o.inputs = 1), rule(2));
        assert_eq!(with(&ok, &|o| o.outputs = 0x400), rule(3), "outputs bit 10");
        assert_eq!(with(&agent_image(), &|o| o.outputs = 1), rule(3), "an agent image that produces text");
        assert_eq!(with(&ok, &|o| o.files_cid.push(0)), cid(4));
        assert_eq!(with(&ok, &|o| o.files_cid[3] = 0x14), cid(4), "a SHA-1 multihash");
        assert_eq!(with(&ok, &|o| o.files_cid.clear()), rule(4), "no files for a model an engine runs");
        assert_eq!(with(&upstream(), &|o| o.files_cid = x(FILES_CID)), rule(4), "files for an upstream entry");
        assert_eq!(with(&ok, &|o| o.cid_profile = 3), enumerated(5));
        assert_eq!(with(&ok, &|o| o.cid_profile = 0), rule(5));
        assert_eq!(with(&upstream(), &|o| o.cid_profile = 1), rule(5));
        assert_eq!(with(&ok, &|o| o.files_root = ZERO32), rule(6));
        assert_eq!(with(&upstream(), &|o| o.files_root = [1; 32]), rule(6));
        assert_eq!(with(&ok, &|o| o.total_bytes = 0), rule(7));
        assert_eq!(with(&upstream(), &|o| o.total_bytes = 1), rule(7));
        for id in 0..=5 {
            assert_eq!(with(&ok, &|o| o.license_id = id), Ok(()), "license {id}");
        }
        assert_eq!(with(&ok, &|o| o.license_id = 6), enumerated(8));
        assert_eq!(with(&ok, &|o| o.license_class = 0), enumerated(9));
        assert_eq!(with(&ok, &|o| o.license_class = 5), enumerated(9));
        assert_eq!(with(&ok, &|o| o.license_class = license_class::CLOSED), rule(9), "CLOSED weights");
        assert_eq!(with(&upstream(), &|o| o.license_class = license_class::CONDITIONAL), rule(9));
        assert_eq!(with(&ok, &|o| o.conditions = 1 << 15), rule(10));
        assert_eq!(with(&ok, &|o| o.conditions = 0b11), rule(10), "a permissive license with a restriction");
        let conditional = ModelRegister { license_class: license_class::CONDITIONAL, conditions: 0x7FFF, ..ok.clone() };
        assert_eq!(check_register(&conditional), Ok(()));
        assert_eq!(with(&ok, &|o| o.engines = 1 << 9), rule(11));
        assert_eq!(with(&agent_image(), &|o| o.engines = 1), rule(11));
        assert_eq!(with(&ok, &|o| o.manifest_cid.clear()), cid(12));
        assert_eq!(with(&ok, &|o| o.manifest_cid[1] = 0x70), rule(12), "a dag-pb manifest");
        assert_eq!(with(&ok, &|o| o.manifest_sha256[0] ^= 1), rule(13));
        assert_eq!(with(&ok, &|o| o.relation = 6), enumerated(15));
        assert_eq!(with(&ok, &|o| o.relation = relation::QUANTIZED), rule(15), "a relation with no base");
        assert_eq!(with(&ok, &|o| o.base_model_id = [7; 32]), rule(15), "a base with relation 0");
        let quantized = ModelRegister { base_model_id: [7; 32], relation: relation::QUANTIZED, ..ok.clone() };
        assert_eq!(check_register(&quantized), Ok(()));
        // An AuditRef, well formed or not: rule version 12 takes none.
        let audited = ModelRegister { audit_ref: vec![proof_ref(vec![1])], ..ok.clone() };
        assert_eq!(check_register(&audited), Err(Reject::field(codes::FIELD_BOUND, 16, 0)));
        let schemed =
            ModelRegister { audit_ref: vec![AuditRef { commit_scheme: 2, ..proof_ref(vec![1]) }], ..ok.clone() };
        assert_eq!(check_register(&schemed), Err(Reject::field(codes::FIELD_BOUND, 16, 0)));
        // The checks run in field order: the first fault named.
        assert_eq!(with(&ok, &|o| (o.kind, o.relation) = (3, 9)), enumerated(1));
        assert_eq!(with(&ok, &|o| (o.license_id, o.license_class) = (9, 9)), enumerated(8));
    }

    #[test]
    fn withdraws_step_6() {
        assert_eq!(check_withdraw(&ModelWithdraw { model_id: b32(MODEL_ID) }), Ok(()));
        assert_eq!(check_withdraw(&ModelWithdraw { model_id: ZERO32 }), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
    }

    /// Part A's step-6 rules said once more, as what a body is rather than
    /// the order they run in: the property test's oracle.
    fn valid(o: &ModelRegister) -> bool {
        let model = o.kind == kind::MODEL;
        let upstream = o.engines == ENGINES_UPSTREAM;
        let files = !o.files_cid.is_empty();
        let cid = |c: &[u8]| crate::ids::is_cid(c);
        (o.kind == kind::MODEL || o.kind == kind::AGENT_IMAGE)
            && o.inputs <= INPUTS_ALL
            && (o.inputs != 0) == model
            && o.outputs <= OUTPUTS_ALL
            && (o.outputs != 0) == model
            && (!files || cid(&o.files_cid))
            && files != upstream
            && o.cid_profile <= 2
            && (o.cid_profile != 0) == files
            && (o.files_root != ZERO32) == files
            && (o.total_bytes != 0) == files
            && o.license_id <= 5
            && (1..=4).contains(&o.license_class)
            && (o.license_class == 4) == upstream
            && o.conditions <= CONDITIONS_ALL
            && (o.license_class != 1 || o.conditions <= 1)
            && o.engines <= ENGINES_ALL
            && (o.engines != 0) == model
            && o.manifest_cid.len() == 36
            && cid(&o.manifest_cid)
            && o.manifest_cid[1] == RAW_CODEC
            && o.manifest_sha256[..] == o.manifest_cid[4..]
            && o.relation <= 5
            && (o.relation != 0) == (o.base_model_id != ZERO32)
            && o.audit_ref.is_empty()
    }

    /// Field `field` of `o` set to one of its edges, `r` choosing which:
    /// each range's ends and a step past them, the Cids of the raw and
    /// another codec, and the zero words, so a valid body becomes invalid,
    /// or stays valid, one rule at a time.
    fn mutate(o: &mut ModelRegister, field: usize, r: u32) {
        let pick = |xs: &[u64]| xs[r as usize % xs.len()];
        let cid = |codec: u8, d: u8| [&[0x01, codec, 0x12, 0x20][..], &[d; 32]].concat();
        match field {
            0 => o.kind = pick(&[0, 1, 2, 3]) as u8,
            1 => o.inputs = pick(&[0, 1, 15, 16]) as u8,
            2 => o.outputs = pick(&[0, 1, 0x3FF, 0x400]) as u16,
            3 => o.files_cid = [vec![], cid(0x55, 7), cid(0x70, 7), vec![1, 2, 3]][r as usize % 4].clone(),
            4 => o.cid_profile = pick(&[0, 1, 2, 3]) as u8,
            5 => o.files_root = if r % 2 == 0 { ZERO32 } else { [3; 32] },
            6 => o.total_bytes = pick(&[0, 1, 9]),
            7 => o.license_id = pick(&[0, 1, 5, 6]) as u16,
            8 => o.license_class = pick(&[0, 1, 2, 3, 4, 5]) as u8,
            9 => o.conditions = pick(&[0, 1, 2, 0x7FFF, 0x8000]) as u32,
            10 => o.engines = pick(&[0, 1, 0x80, 0x81, 0x1FF, 0x200]) as u16,
            11 => o.manifest_cid = [cid(0x55, 0xc2), cid(0x70, 0xc2), vec![]][r as usize % 3].clone(),
            12 => {
                o.manifest_sha256 = match (r % 2, o.manifest_cid.get(4..).and_then(|d| <B32>::try_from(d).ok())) {
                    (0, Some(d)) => d,
                    _ => [5; 32],
                }
            }
            13 => o.base_model_id = if r % 2 == 0 { ZERO32 } else { [4; 32] },
            14 => o.relation = pick(&[0, 1, 5, 6]) as u8,
            _ => o.audit_ref = if r % 2 == 0 { vec![] } else { vec![proof_ref(vec![1])] },
        }
    }

    /// One of the three valid bodies (a text model, an upstream entry, an
    /// agent image) with up to two fields moved to an edge (`mutate`).
    fn body_strategy() -> impl proptest::strategy::Strategy<Value = ModelRegister> {
        use proptest::prelude::*;
        (0usize..3, prop::collection::vec((0usize..16, any::<u32>()), 0..=2)).prop_map(|(base, edits)| {
            let mut o = [text_model(), upstream(), agent_image()][base].clone();
            for (field, r) in edits {
                mutate(&mut o, field, r);
            }
            o
        })
    }

    /// Bodies around each rule's edges, from the three valid bodies with up
    /// to two fields moved: step 6 takes exactly the bodies the oracle calls
    /// valid, none with an AuditRef; a body within the CE maxima encodes and
    /// decodes to itself; and its ID is the DerivedId of its bytes, which
    /// another `filesRoot` or `totalBytes` moves. The runs draw from
    /// proptest's fixed-seed generator, and a fifth or more of the bodies
    /// are valid and some are not, so neither side of the claim is empty.
    #[test]
    fn step_6_is_part_as_rules_and_an_id_binds_its_body() {
        use proptest::test_runner::{Config, TestRng, TestRunner};
        let config = Config { cases: 512, ..Config::default() };
        let rng = TestRng::deterministic_rng(config.rng_algorithm);
        let mut runner = TestRunner::new_with_rng(config, rng);
        let (accepted, total) = (std::cell::Cell::new(0u32), std::cell::Cell::new(0u32));
        runner
            .run(&body_strategy(), |o| {
                let ok = check_register(&o).is_ok();
                proptest::prop_assert_eq!(ok, valid(&o));
                total.set(total.get() + 1);
                accepted.set(accepted.get() + u32::from(ok));
                let ce = body_ce(&o).unwrap();
                let back =
                    registry().decode(&Ty::Struct("ModelRegisterBody"), &mut crate::schema::Reader::new(&ce)).unwrap();
                proptest::prop_assert_eq!(ModelRegister::from_fields(back.as_struct().unwrap()), Some(o.clone()));
                let id = model_id(&o).unwrap();
                proptest::prop_assert_eq!(id, crate::ids::derived_id(&keccak256(&ce), 0, 0x1201));
                let other = ModelRegister { files_root: [0xee; 32], ..o.clone() };
                proptest::prop_assert_ne!(model_id(&other), Some(id));
                let bigger = ModelRegister { total_bytes: o.total_bytes + 1, ..o.clone() };
                proptest::prop_assert_ne!(model_id(&bigger), Some(id));
                Ok(())
            })
            .unwrap();
        let (a, t) = (accepted.get(), total.get());
        assert!(a * 5 >= t && a < t, "{a} of {t} bodies valid");
    }

    #[test]
    fn the_license_table() {
        assert_eq!(LICENSES.map(|(id, _)| id), [0, 1, 2, 3, 4, 5]);
        assert!((0..=5).all(is_license) && !is_license(6) && !is_license(u16::MAX));
        assert_eq!(LICENSES[1].1, "Apache-2.0");
    }
}
