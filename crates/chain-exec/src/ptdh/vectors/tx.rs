//! The grant operations' steps (the records lane): PTDH_GRANT, PTDH_REVOKE
//! and PTDH_END_SET, each run as a transaction runs them: step 6, step 9's
//! 0x2811, then the handler over the state, its writes kept only when it
//! succeeds. Each compares its result and detail, a grant's ids, the
//! checks' reads in order, the effects' reads as a set, and their price at
//! the rule set's two prices (P65 section 12; cap(g)'s BoundAt reads are
//! listed but priced apart).
//!
//! `signer` and `principal` give the header: a wallet's address with its
//! principal, principal zero for a wallet that sends as itself, or a
//! session key's keyId, whose SessionKey names its grant.

use chain_state::keys;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, hex, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::{Op, RatingSet};
use chain_tx::ptdh_ops::{self as po, GrantScope, PtdhGrantee};
use serde_json::Value as Json;

use super::{b32, bytes, named, reads_of, result_of, s, u, World};
use crate::error::Fail;
use crate::handlers::{ptdh as handlers, Cx};
use crate::meter::Meter;
use crate::ptdh::once;
use crate::signer::Signer;
use crate::typed::{self, Capability, SessionKey};

fn scope_of(j: &Json) -> Result<GrantScope, String> {
    let ids = |j: &Json| -> Result<Vec<B32>, String> { j.as_array().ok_or("a list")?.iter().map(b32).collect() };
    Ok(GrantScope {
        flags: u(&j["flags"])? as u8,
        categories: ids(&j["categories"])?,
        rep_waves: ids(&j["repWaves"])?,
        waves: ids(&j["waves"])?,
        decisions: ids(&j["decisions"])?,
    })
}

/// The step's operation, from its body.
fn op_of(kind: &str, b: &Json) -> Result<Op, String> {
    Ok(match kind {
        "PTDH_RATE" => Op::PtdhRate(po::PtdhRate {
            rating: RatingSet {
                matter: u(&b["matter"])? as u8,
                target_kind: u(&b["targetKind"])? as u8,
                target: b32(&b["target"])?,
                category: b32(&b["category"])?,
                category_name: s(&b["categoryName"])?.to_string(),
                value: b["value"].as_i64().ok_or("value")?,
                prior_version: u(&b["priorVersion"])?,
            },
            grant_id: b32(&b["grantId"])?,
        }),
        "PTDH_GRANT" => Op::PtdhGrant(Box::new(po::PtdhGrant {
            scope: scope_of(&b["scope"])?,
            end_day: u(&b["endDay"])? as u32,
            grantees: b["grantees"]
                .as_array()
                .ok_or("grantees")?
                .iter()
                .map(|g| Ok(PtdhGrantee { kind: u(&g["kind"])? as u8, id: b32(&g["id"])? }))
                .collect::<Result<_, String>>()?,
            amounts: b["amounts"].as_array().ok_or("amounts")?.iter().map(u).collect::<Result<_, String>>()?,
        })),
        "PTDH_REVOKE" => Op::PtdhRevoke(po::PtdhRevoke {
            grant_ids: b["grantIds"].as_array().ok_or("grantIds")?.iter().map(b32).collect::<Result<_, String>>()?,
        }),
        "PTDH_END_SET" => {
            Op::PtdhEndSet(po::PtdhEndSet { grant_id: b32(&b["grantId"])?, end_day: u(&b["endDay"])? as u32 })
        }
        other => return Err(format!("no body for {other}")),
    })
}

/// A row's transaction as admitted, from its `op`, `principal`,
/// `signerKey`, `authRef` and `body`: a header whose window, work bound
/// and fee mode the rule set takes from this signer, so only the rules the
/// row is about can refuse it.
fn row_tx(w: &World, row: &Json) -> Result<chain_tx::envelope::Admitted, String> {
    let kind = s(&row["op"])?;
    let kind = match kind {
        "0x0801" => "PTDH_GRANT",
        "0x0802" => "PTDH_REVOKE",
        "0x0803" => "PTDH_END_SET",
        "0x0804" => "PTDH_RATE",
        other => other,
    };
    let op = op_of(kind, &row["body"])?;
    let key = &row["signerKey"];
    let principal = b32(&row["principal"])?;
    let auth_ref = match &row["authRef"] {
        Json::Null => ZERO32,
        a => b32(a)?,
    };
    let (key_type, key_id) = match s(&key["kind"])? {
        "wallet" => (1, address_word(&bytes(&key["address"])?.try_into().map_err(|_| "an address")?)),
        "session" => (2, b32(&key["keyId"])?),
        other => return Err(format!("a signer key {other}")),
    };
    let modes = match principal == ZERO32 {
        true => &w.rules.pre_identity_fee_modes,
        false => &w.rules.fee_modes,
    };
    let fee_mode = *modes.iter().find(|m| !matches!(m, 1 | 2)).ok_or("no fee mode without a sponsor")?;
    let h = TxHeader {
        principal,
        key_type,
        key_id,
        auth_ref,
        not_before: 0,
        expires_at: 1,
        max_work: 1_000_000,
        fee_mode,
        ..TxHeader::default()
    };
    Ok(crate::handlers::testkit::admitted(&h, &op))
}

fn refusal(r: Result<(), Fail>) -> Result<Option<(u16, u32)>, String> {
    match r {
        Ok(()) => Ok(None),
        Err(Fail::Rule(r)) => Ok(Some((r.code, r.detail))),
        Err(Fail::Stop(e)) => Err(format!("a stop: {e:?}")),
    }
}

/// A signer row's steps 5 and 9 on its start's records (P61 1.3): the
/// header's rules, the signer's among them, then step 9's resolution of
/// the signer: what `steps5and9` pins, `[0, 0]` when both pass.
pub(super) fn steps_5_and_9(w: &World, row: &Json) -> Result<(u16, u32), String> {
    let a = row_tx(w, row)?;
    if let Err(r) = chain_tx::envelope::check_header(&a.tx, &w.rules) {
        return Ok((r.code, r.detail));
    }
    let resolved = crate::signer::resolve(&w.view(), &a, w.now).map(|_| ());
    Ok(refusal(resolved)?.unwrap_or((0, 0)))
}

/// A step-9 order row's steps 5 to 9 on the state its log leaves: step 5,
/// step 6, then step 9 as far as signer resolution, in the transaction
/// path's order: the identity import's gate (0x210D, where the vectors'
/// rule set registers importFileHash), the waves gate
/// (0x2507), the pTDH row's (0x2811), then the identity checks and the
/// signer's (`signer::resolve`). With the vectors' waves row out of force
/// there is no waves gate, and 0x2811 is judged as P65 1 states it.
pub(super) fn steps_5_to_9(w: &World, row: &Json) -> Result<(u16, u32), String> {
    let a = row_tx(w, row)?;
    if let Err(r) = chain_tx::envelope::check_header(&a.tx, &w.rules) {
        return Ok((r.code, r.detail));
    }
    if let Err(r) = a.op.check(&a.tx.header, &w.rules) {
        return Ok((r.code, r.detail));
    }
    let view = w.view();
    let h = &a.tx.header;
    let identity = crate::import::identities::gate_when(&view, w.import_gate, &h.principal, a.op.code());
    let gates = identity.and_then(|()| match w.waves_row {
        true => crate::waves::gate(&view, &w.rules, &a.op).and_then(|()| crate::ptdh::gate(&view, &w.rules, &a.op)),
        false if crate::ptdh::needs_waves(&a.op) => Err(Fail::Rule(Reject::new(codes::PTDH_VOTES_NOT_OPEN))),
        false => Ok(()),
    });
    if let Some(r) = refusal(gates)? {
        return Ok(r);
    }
    Ok(refusal(crate::signer::resolve(&view, &a, w.now).map(|_| ()))?.unwrap_or((0, 0)))
}

/// The header and the signer step 9 resolved, from the step's `principal`
/// and `signer`.
pub(super) fn signer_of(w: &World, st: &Json) -> Result<(TxHeader, Signer), String> {
    let principal = b32(&st["principal"])?;
    let sg = &st["signer"];
    match s(&sg["kind"])? {
        "wallet" => {
            let address: [u8; 20] = bytes(&sg["address"])?.try_into().map_err(|_| "an address")?;
            let h = TxHeader { principal, key_type: 1, key_id: address_word(&address), ..TxHeader::default() };
            let signer = match principal == ZERO32 {
                true => Signer::PreIdentity { address },
                false => Signer::Wallet { address },
            };
            Ok((h, signer))
        }
        "session" => {
            let key_id = b32(&sg["keyId"])?;
            let view = w.view();
            let sk = typed::get::<SessionKey, _>(&view, &keys::session_key(&principal, &key_id))
                .map_err(|e| format!("{e:?}"))?;
            let grant =
                typed::get::<Capability, _>(&view, &keys::capability(&sk.grant_id)).map_err(|e| format!("{e:?}"))?;
            let h = TxHeader { principal, key_type: 2, key_id, auth_ref: sk.grant_id, ..TxHeader::default() };
            Ok((h, Signer::SessionKey { key_id, grant_id: sk.grant_id, grant: Box::new(grant) }))
        }
        other => Err(format!("a signer {other}")),
    }
}

/// What a run returned: `[code, detail]`, 0 for success.
pub(super) fn code_detail(r: &Result<(), Fail>) -> Result<(u16, u32), String> {
    match r {
        Ok(()) => Ok((0, 0)),
        Err(Fail::Rule(Reject { code, detail })) => Ok((*code, *detail)),
        Err(Fail::Stop(e)) => Err(format!("a stop: {e:?}")),
    }
}

/// The reads `once` logged against the step's: the checks' in order, the
/// effects' as a set, and their price.
pub(super) fn compare_reads(w: &World, st: &Json, logged: &[once::Logged]) -> Result<(), String> {
    let want = reads_of(&st["reads"])?;
    let mut want_effects = reads_of(&st["effectReads"])?;
    let got: Vec<(String, String)> = logged.iter().map(|l| named(&l.key)).collect();
    let n = want.len().min(got.len());
    if got[..n] != want[..] {
        return Err(format!("reads {:?}, want {want:?}", &got[..n]));
    }
    let mut got_effects = got[n..].to_vec();
    got_effects.sort();
    want_effects.sort();
    if got_effects != want_effects {
        let missing: Vec<_> = want_effects.iter().filter(|r| !got_effects.contains(r)).collect();
        let extra: Vec<_> = got_effects.iter().filter(|r| !want_effects.contains(r)).collect();
        return Err(format!("effect reads: missing {missing:?}, not wanted {extra:?}"));
    }
    let p = w.rules.prices();
    let ru: u64 = logged.iter().filter(|l| !l.apart).map(|l| if l.present { p.read() } else { p.absent() }).sum();
    let want_ru = u(&st["readRu"])?;
    if ru != want_ru {
        return Err(format!("readRu {ru}, want {want_ru}"));
    }
    Ok(())
}

/// PTDH_GRANT, PTDH_REVOKE and PTDH_END_SET; false for any other step.
pub(super) fn step(w: &mut World, st: &Json) -> Result<bool, String> {
    let kind = s(&st["op"])?;
    if !matches!(kind, "PTDH_GRANT" | "PTDH_REVOKE" | "PTDH_END_SET") {
        return Ok(false);
    }
    // A field the vectors pin that this replay doesn't know fails the
    // step, so a new pin is never passed over.
    const KNOWN: [&str; 13] = [
        "op",
        "principal",
        "signer",
        "txId",
        "body",
        "result",
        "grantIds",
        "reads",
        "effectReads",
        "readRu",
        "computeRu",
        "root",
        "wrote",
    ];
    if let Some(k) = st.as_object().ok_or("a step")?.keys().find(|k| !KNOWN.contains(&k.as_str())) {
        return Err(format!("a field this replay doesn't compare: {k}"));
    }
    // P65 12's compute charges are RATING_SET's and a binding's; a grant
    // operation's is 0.
    if u(&st["computeRu"])? != 0 {
        return Err(format!("computeRu {}, from a grant operation", st["computeRu"]));
    }
    if st.get("root").and_then(Json::as_str).is_none() {
        return Err("a grant operation's step with no root".into());
    }
    let op = op_of(kind, &st["body"])?;
    let (h, signer) = signer_of(w, st)?;
    // Only a grant's ids come from its transaction's id.
    let tx_id = match (kind, st.get("txId")) {
        (_, Some(t)) => b32(t)?,
        ("PTDH_GRANT", None) => return Err("a PTDH_GRANT with no txId".into()),
        _ => ZERO32,
    };
    let want = result_of(&st["result"])?;
    let params = w.params();
    // Step 6, then step 9's 0x2811. No rule set of the validator's table
    // has the pTDH row without the waves row, so with the vectors' row out
    // of force the gate is judged as P65 1 states it.
    let early = op.check(&h, &params.rules).map_err(Fail::Rule).and_then(|()| match w.waves_row {
        true => crate::ptdh::gate(&w.view(), &params.rules, &op),
        false if crate::ptdh::needs_waves(&op) => Err(Fail::Rule(Reject::new(codes::PTDH_VOTES_NOT_OPEN))),
        false => Ok(()),
    });
    if early.is_err() {
        let got = code_detail(&early)?;
        if got != want {
            return Err(format!("result {got:?} before the handler, want {want:?}"));
        }
        return compare_reads(w, st, &[]).map(|()| true);
    }
    let meter = Meter::unlimited();
    let block = w.block();
    let ordinal = crate::EntryOrdinal::new();
    let lists = std::mem::take(&mut w.lists);
    once::logged();
    let ran = w.apply(|s| {
        let cx = Cx {
            header: &h,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &lists,
            rosters: &crate::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        match &op {
            Op::PtdhGrant(o) => handlers::grant(s, &cx, o),
            Op::PtdhRevoke(o) => handlers::revoke(s, &cx, o),
            Op::PtdhEndSet(o) => handlers::end_set(s, &cx, o),
            _ => unreachable!("a grant operation"),
        }
    });
    w.lists = lists;
    let ran = ran?;
    let logged = once::logged();
    let got = code_detail(&ran)?;
    if got != want {
        return Err(format!("result {got:?}, want {want:?}"));
    }
    if let (Ok(()), Some(want_ids), Op::PtdhGrant(o)) = (&ran, st.get("grantIds"), &op) {
        let ids: Vec<String> =
            (0..o.grantees.len()).map(|i| hex(&ids::object_id(&tx_id, i as u32, ids::kind::PTDH_GRANT))).collect();
        // The handler wrote each grant under its id; the root pins the rest.
        for i in 0..o.grantees.len() {
            let id = ids::object_id(&tx_id, i as u32, ids::kind::PTDH_GRANT);
            if !chain_state::records::exists(&w.s, &keys::ptdh_grant(&id)).map_err(|e| format!("{e:?}"))? {
                return Err(format!("no grant written at {}", hex(&id)));
            }
        }
        let want_ids: Vec<String> = want_ids
            .as_array()
            .ok_or("grantIds")?
            .iter()
            .map(|j| s(j).map(str::to_string))
            .collect::<Result<_, _>>()?;
        if ids != want_ids {
            return Err(format!("grant ids {ids:?}, want {want_ids:?}"));
        }
    }
    // `wrote` is pinned for a run that succeeds, null for one refused.
    if let Some(wrote) = st.get("wrote").and_then(Json::as_bool) {
        if wrote != w.wrote {
            return Err(format!("wrote {}, want {wrote}", w.wrote));
        }
    }
    compare_reads(w, st, &logged)?;
    Ok(true)
}
