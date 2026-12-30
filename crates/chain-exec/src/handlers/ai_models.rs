//! MODEL_REGISTER (0x1001) and MODEL_WITHDRAW (0x1002): 6529 AI's model
//! list, its part A (docs/chain-transactions-a.md). The wallet
//! of an address account signs each, principal zero; the signer is that
//! account, its address word the header's `keyId`. Step 6 has checked the
//! bodies (chain-tx `ai_models`). Rule version 12 refuses every AuditRef
//! at step 6 (check 15).
//!
//! | Operation | # | Check, in order | On failure |
//! | --- | ---: | --- | --- |
//! | MODEL_REGISTER | 1 | no REGISTERED entry under the body's `modelId`; a WITHDRAWN one is listed again | 0x1003, 0 |
//! | MODEL_REGISTER | 2 | `baseModelId` zero, or an entry | 0x1002, field 14 |
//! | MODEL_REGISTER | 3 | that entry REGISTERED | 0x100F, field 14 |
//! | MODEL_WITHDRAW | 1 | the entry exists | 0x1002, field 1 |
//! | MODEL_WITHDRAW | 2 | the signer is its `registrant` | 0x1004, field 1 |
//! | MODEL_WITHDRAW | 3 | the entry is REGISTERED | 0x100F, field 1 |
//!
//! Part D's check of an AuditRef's proof kinds (0x3005) and the ProofKind
//! records it reads come with 6529 AI's proved-class row.
//! A schedule may authorize the existing integer panel for field 16.
//! Listing its reference creates no verifier or deposit.
//!
//! **Effects.** MODEL_REGISTER: `ModelEntry[modelId]` = (the signer's
//! address word, REGISTERED, the body's sixteen fields, the block's time,
//! 0), and on an entry's first registration its MODEL number (kind 13,
//! scope zero): NumberCounter, NumberToId and IdToNumber. An entry listed
//! again keeps its number, and its fields, which its ID binds; it takes the
//! new signer as `registrant` and the new block's time. MODEL_WITHDRAW:
//! WITHDRAWN, `withdrawnAt` the block's time. No rule deletes an entry.
//!
//! **Work** (part A's Cost lines, 5.4): each operation's opWork, added
//! whole when it starts (`chain_tx::work::ai_models`), holds its reads.
//! Neither adds anything after. The state bytes count themselves as
//! the records are written.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::ai_models::{self as am, status, ModelRegister, ModelWithdraw};
use chain_tx::codes;
use chain_tx::hash::ZERO32;

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::numbers;
use crate::typed::{self, ModelEntry};

/// MODEL_REGISTER: the entry and, on its first registration, its MODEL
/// number; checks 1 to 3 in order. The registrant is the header's `keyId`,
/// the wallet's address word, whatever key signed entry 0 (a member's
/// under a policy, 1.29).
pub fn register(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ModelRegister) -> Result<(), Fail> {
    let id = am::model_id(o).ok_or(ExecError::Invariant("an admitted MODEL_REGISTER body over its CE maxima"))?;
    let k = keys::model_entry(&id);
    // Check 1: a WITHDRAWN entry is listed again.
    if records::exists(&*s, &k)? && typed::get::<ModelEntry, _>(&*s, &k)?.status == status::REGISTERED {
        return Err(Fail::field(codes::ALREADY_EXISTS, 0));
    }
    // Checks 2 and 3: the entry it comes from, listed now.
    if o.base_model_id != ZERO32 {
        let bk = keys::model_entry(&o.base_model_id);
        if !records::exists(&*s, &bk)? {
            return Err(Fail::field(codes::NOT_FOUND, 14));
        }
        if typed::get::<ModelEntry, _>(&*s, &bk)?.status != status::REGISTERED {
            return Err(Fail::field(codes::TARGET_INACTIVE, 14));
        }
    }
    if !o.audit_ref.is_empty() {
        use chain_tx::actions::model_panel;
        if cx.header.rule_version != cx.params.rules.version || !model_panel::accepts(o, &cx.params.rules) {
            return Err(Fail::field(model_panel::PROOF_KIND, 16));
        }
    }
    let w = cx.header.key_id;
    typed::put(s, &k, &ModelEntry::registered(o, w, cx.block.time_ms))?;
    numbers::assign(s, numbers::kind::MODEL, &ZERO32, &id, cx.block.height)?;
    Ok(())
}

/// MODEL_WITHDRAW: the signer's REGISTERED entry becomes WITHDRAWN; checks 1
/// to 3 in order, the registrant compared with the header's `keyId`. The
/// record stays.
pub fn withdraw(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ModelWithdraw) -> Result<(), Fail> {
    let k = keys::model_entry(&o.model_id);
    if !records::exists(&*s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let mut e = typed::get::<ModelEntry, _>(&*s, &k)?;
    if e.registrant != cx.header.key_id {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if e.status != status::REGISTERED {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    e.status = status::WITHDRAWN;
    e.withdrawn_at = cx.block.time_ms;
    typed::put(s, &k, &e)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::cx;
    use crate::params::{Block, Params};
    use crate::signer::Signer;
    use chain_state::state::StateView;
    use chain_state::{Overlay, State};
    use chain_tx::ai_models::{kind, license_class, relation};
    use chain_tx::codes::Reject;
    use chain_tx::hash::{address_word, B32};
    use chain_tx::header::TxHeader;
    use chain_tx::rules::Rules;

    fn go<F>(s: &mut dyn StateWrite, who: u8, time_ms: u64, f: F) -> Result<(), Fail>
    where
        F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
    {
        let header = TxHeader { key_type: 1, key_id: address_word(&[who; 20]), fee_mode: 3, ..TxHeader::default() };
        let signer = Signer::PreIdentity { address: [who; 20] };
        let block = Block { height: 2_398, time_ms };
        let p = Params::new(Rules::ai_models_preview([0; 32]));
        let c = Cx { block: &block, ..cx(&header, &signer, &p) };
        f(s, &c)
    }

    /// A text model's body; `files_root` tells two apart.
    fn body(files_root: u8) -> ModelRegister {
        let mut manifest = vec![0x01, 0x55, 0x12, 0x20];
        manifest.extend([6; 32]);
        ModelRegister {
            kind: kind::MODEL,
            inputs: 1,
            outputs: 1,
            files_cid: [&[0x01, 0x70, 0x12, 0x20][..], &[5; 32]].concat(),
            cid_profile: 2,
            files_root: [files_root; 32],
            total_bytes: 1_000,
            license_id: 1,
            license_class: license_class::PERMISSIVE,
            conditions: 1,
            engines: 1,
            manifest_cid: manifest,
            manifest_sha256: [6; 32],
            base_model_id: ZERO32,
            relation: relation::NONE,
            audit_ref: vec![],
        }
    }

    fn entry<V: StateView + ?Sized>(s: &V, o: &ModelRegister) -> ModelEntry {
        typed::get::<ModelEntry, _>(s, &keys::model_entry(&am::model_id(o).unwrap())).unwrap()
    }

    fn fail(code: u16, field: u32, item: u32) -> Result<(), Fail> {
        Err(Fail::Rule(Reject::field(code, field, item)))
    }

    #[test]
    fn only_the_registered_panel_can_list_an_audit_reference() {
        use chain_tx::actions::{self, model_panel};
        let mut s = State::new();
        let mut o = body(1);
        o.audit_ref.push(am::AuditRef {
            int_files_root: [1; 32],
            int_spec_sha256: [2; 32],
            intref_build: [3; 32],
            commit_scheme: 1,
            prover_config_root: [4; 32],
            max_context: 256,
            decode_modes: 1,
            proof_kinds: vec![1],
        });
        let panel = Params::lone(model_panel::calendar().rules_at(u64::MAX).unwrap().clone());
        let h = TxHeader {
            rule_version: panel.rules.version,
            key_type: 1,
            key_id: address_word(&[1; 20]),
            fee_mode: 3,
            ..Default::default()
        };
        let signer = Signer::PreIdentity { address: [1; 20] };
        let refused = fail(model_panel::PROOF_KIND, 16, 0);
        let before = s.roots();
        let mut unlisted = Params::lone(actions::rules(&actions::clock_genesis()));
        for limit in [0, 1] {
            unlisted.rules.audit_ref_max = limit;
            assert_eq!(register(&mut s, &cx(&h, &signer, &unlisted), &o), refused);
            assert_eq!(s.roots(), before);
        }
        let old = TxHeader { rule_version: h.rule_version - 1, ..h.clone() };
        assert_eq!(register(&mut s, &cx(&old, &signer, &panel), &o), refused);
        assert_eq!(s.roots(), before);
        let context = cx(&h, &signer, &panel);
        o.audit_ref[0].proof_kinds = vec![2];
        assert_eq!(register(&mut s, &context, &o), refused);
        assert_eq!(s.roots(), before);
        o.audit_ref[0].proof_kinds = vec![1];
        register(&mut s, &context, &o).unwrap();
        assert_eq!(entry(&s, &o).body(), o);
    }

    /// A first registration writes the entry and its number; another account
    /// sending the same body is refused; a withdrawal by anyone but the
    /// registrant is refused; after it, another account lists the entry
    /// again and keeps its number.
    #[test]
    fn an_entrys_life() {
        let mut s = State::new();
        let o = body(1);
        let id = am::model_id(&o).unwrap();
        go(&mut s, 0x42, 1_000, |s, cx| register(s, cx, &o)).unwrap();
        let e = entry(&s, &o);
        assert_eq!((e.registrant, e.status, e.registered_at, e.withdrawn_at), (address_word(&[0x42; 20]), 1, 1_000, 0));
        assert_eq!(e.body(), o);
        let kind = numbers::kind::MODEL;
        assert_eq!(numbers::number_of(&s, kind, &ZERO32, &id).unwrap(), Some(1));
        assert_eq!(numbers::next(&s, kind, &ZERO32).unwrap(), 2);
        let run = |s: &State, who: u8, f: &dyn Fn(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>| {
            let mut ov = Overlay::new(s);
            let r = go(&mut ov, who, 2_000, f);
            (r, ov.into_diff().is_empty())
        };
        assert_eq!(run(&s, 0x43, &|s, cx| register(s, cx, &o)), (fail(codes::ALREADY_EXISTS, 0, 0), true));
        let wd = ModelWithdraw { model_id: id };
        assert_eq!(run(&s, 0x43, &|s, cx| withdraw(s, cx, &wd)), (fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, 0), true));
        let none = ModelWithdraw { model_id: [9; 32] };
        assert_eq!(run(&s, 0x42, &|s, cx| withdraw(s, cx, &none)), (fail(codes::NOT_FOUND, 1, 0), true));
        go(&mut s, 0x42, 3_000, |s, cx| withdraw(s, cx, &wd)).unwrap();
        assert_eq!((entry(&s, &o).status, entry(&s, &o).withdrawn_at), (status::WITHDRAWN, 3_000));
        assert_eq!(run(&s, 0x42, &|s, cx| withdraw(s, cx, &wd)), (fail(codes::TARGET_INACTIVE, 1, 0), true));
        // Listed again by another account: its registrant, a new time, the
        // same number.
        go(&mut s, 0x43, 4_000, |s, cx| register(s, cx, &o)).unwrap();
        let e = entry(&s, &o);
        assert_eq!((e.registrant, e.status, e.registered_at, e.withdrawn_at), (address_word(&[0x43; 20]), 1, 4_000, 0));
        assert_eq!(numbers::number_of(&s, kind, &ZERO32, &id).unwrap(), Some(1));
        assert_eq!(numbers::next(&s, kind, &ZERO32).unwrap(), 2);
        // The first registrant can't withdraw it now.
        assert_eq!(run(&s, 0x42, &|s, cx| withdraw(s, cx, &wd)), (fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, 0), true));
        // Another body is another entry, with the next number.
        go(&mut s, 0x42, 5_000, |s, cx| register(s, cx, &body(2))).unwrap();
        assert_eq!(numbers::number_of(&s, kind, &ZERO32, &am::model_id(&body(2)).unwrap()).unwrap(), Some(2));
    }

    /// Checks 2 and 3 in order: an unknown base and a WITHDRAWN base, each
    /// writing nothing.
    #[test]
    fn a_bases_checks() {
        let mut s = State::new();
        let base = body(1);
        let base_id: B32 = am::model_id(&base).unwrap();
        let child = |id: B32| ModelRegister { base_model_id: id, relation: relation::QUANTIZED, ..body(2) };
        let run = |s: &State, o: &ModelRegister| {
            let mut ov = Overlay::new(s);
            let r = go(&mut ov, 0x42, 2_000, |s, cx| register(s, cx, o));
            (r, ov.into_diff().is_empty())
        };
        assert_eq!(run(&s, &child(base_id)), (fail(codes::NOT_FOUND, 14, 0), true));
        go(&mut s, 0x42, 1_000, |s, cx| register(s, cx, &base)).unwrap();
        assert_eq!(run(&s, &child(base_id)), (Ok(()), false));
        go(&mut s, 0x42, 1_500, |s, cx| withdraw(s, cx, &ModelWithdraw { model_id: base_id })).unwrap();
        assert_eq!(run(&s, &child(base_id)), (fail(codes::TARGET_INACTIVE, 14, 0), true));
    }
}
