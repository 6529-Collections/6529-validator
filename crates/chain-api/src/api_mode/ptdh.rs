//! The pTDH row's reads (P65 sections 14 and 16: every grant by grantor
//! and by grantee, and a voter's credit broken down by source), read-only,
//! in the routes' usual answer (`routes`). Amounts are decimal strings
//! (they are uint64 and uint128 on the chain); days are TDH day numbers.
//!
//! | Route | Answer |
//! | --- | --- |
//! | `GET /v1/ptdh/grants/{grantId}` | one grant (below) |
//! | `GET /v1/ptdh/grants/by-grantor/{principalId}?limit=&after=` | the grants it gave, PtdhGrantAt order; `after` is the last `index` a page gave |
//! | `GET /v1/ptdh/grants/by-grantee/{principalId or wallet}?limit=&after=` | the grants it holds, by grant id; `after` is the last `grantId`. A wallet is 0x and 40 hex digits: its own grants (an identity's wallets each read their own) |
//! | `GET /v1/ptdh/holders/{principalId or wallet}` | its summary: what it gave and holds in all, by family |
//! | `GET /v1/ptdh/credit/{decisionId}/{principalId}` | its credit in the decision, own, out and in by key |
//!
//! **A grant**: `grantId`, `index` (its place in the grantor's list),
//! `grantor`, `grantee` (`kind` "identity" or "wallet", `principalId` or
//! `wallet`), `status` ("pending", "active" or "ended"), `amount` (live),
//! `held` (ended or cut, waiting for its settle), `used` (`rep`, `nic`,
//! `waveRep`: ratings set through it), `endDay`, `settleDay` (0 for a
//! ratings-only grant), `cutDay`, `votesEnded`, and `scope`: `scopeId`,
//! `flags`, `unlimited` (everything), `nic`, `repAnyCategory` and
//! `repCategories` (each `{id, name}`), `waveRepAnyWave` and
//! `waveRepWaves`, `allDecisions`, `waves` and `decisions` (vote keys), and
//! `families` (`rep`, `nic`, `waveRep`, `decisions`: what the grant counts
//! in).
//!
//! **A credit**: `decisionId`, `principalId`, `creditSource`, `ptdh` (whether
//! the credit is pTDH's: source 1 under the pTDH row), `credit` (unscaled,
//! as the vote scan reads it), and with `ptdh`: `own` (T), `out` (`total`,
//! `unlimited`, `unlimitedHeld`, `allDecisions`, `allDecisionsHeld`, `wave`,
//! `waveHeld`, `decision`, `decisionHeld`), `in` (`total`, `unlimited`,
//! `allDecisions`, `wave`, `decision`, and `wallets`, each a bound wallet's
//! own `in` with its `wallet`), `factor` (P69's, 10,000 while no rule
//! version defines it) and `voteWeight`, `floor(credit x factor / 10,000)`,
//! what VOTE_SET's check 15 tests. `credit = max(0, own - out.total) +
//! in.total`.

use chain_exec::decisions::credit::{self as dcredit, Rows};
use chain_exec::ptdh::credit::{Parts, Received};
use chain_exec::ptdh::{holder as hk, signer, status};
use chain_exec::typed::{self, Decision, PtdhGrant, PtdhGrantAt, PtdhHolder, PtdhScope};
use chain_state::keys::{self, family, KeyBuilder};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::hash::{address_word, word_address, B32};
use chain_tx::ptdh_ops::scope as flag;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::http::Request;
use super::json::address;
use super::reads::{self, ApiError, Ctx};
use super::routes::{after_word, data, limit_of, list_page as list, need_word, Answer};
use super::Hub;

/// The most rows a page returns.
pub const MAX_PAGE: usize = 500;

fn status_name(s: u8) -> &'static str {
    match s {
        status::PENDING => "pending",
        status::ACTIVE => "active",
        status::ENDED => "ended",
        _ => "unknown",
    }
}

fn amount(x: u64) -> J {
    json!(x.to_string())
}

fn opt<R: typed::Record>(s: &State, key: &[u8]) -> Result<Option<R>, ApiError> {
    if !records::exists(s, key)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<R, _>(s, key)?))
}

/// A holder named by a route: a principal id, or a wallet (0x and 40 hex
/// digits) as its address word.
fn holder_of(s: &str) -> Result<(u8, B32), ApiError> {
    if s.len() == 42 {
        let a = address(&s.to_ascii_lowercase())
            .ok_or_else(|| ApiError::bad(format!("{s}: a wallet is 0x and 40 hex digits")))?;
        return Ok((hk::ADDRESS, address_word(&a)));
    }
    Ok((hk::PRINCIPAL, need_word(s, "a principal id or a wallet")?))
}

fn holder_json(kind: u8, id: &B32) -> J {
    match kind {
        hk::ADDRESS => json!({
            "kind": "wallet",
            "principalId": J::Null,
            "wallet": word_address(id).map(|a| h(&a)),
        }),
        _ => json!({ "kind": "identity", "principalId": h32(id), "wallet": J::Null }),
    }
}

fn scope_json(s: &State, scope_id: &B32) -> Result<J, ApiError> {
    let Some(stored) = opt::<PtdhScope>(s, &keys::ptdh_scope(scope_id))? else {
        return Err(ApiError::new(500, "state", "a grant's scope is absent"));
    };
    let sc = &stored.scope;
    let f = sc.families();
    let ids = |v: &[B32]| v.iter().map(h32).collect::<Vec<_>>();
    let categories = sc.categories.iter().map(|c| reads::category_json(s, c)).collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "scopeId": h32(scope_id),
        "flags": sc.flags,
        "unlimited": sc.flags & flag::UNLIMITED != 0,
        "nic": sc.flags & flag::NIC != 0,
        "repAnyCategory": sc.flags & flag::REP != 0,
        "repCategories": categories,
        "waveRepAnyWave": sc.flags & flag::WAVE_REP != 0,
        "waveRepWaves": ids(&sc.rep_waves),
        "allDecisions": sc.flags & flag::DECISIONS != 0,
        "waves": ids(&sc.waves),
        "decisions": ids(&sc.decisions),
        "families": { "rep": f.rep, "nic": f.nic, "waveRep": f.wave_rep, "decisions": f.decisions },
        "grants": stored.refs,
    }))
}

/// One grant as the routes give it.
pub fn grant_json(s: &State, id: &B32, g: &PtdhGrant) -> Result<J, ApiError> {
    Ok(json!({
        "grantId": h32(id),
        "index": g.list_index,
        "grantor": h32(&g.grantor),
        "grantee": holder_json(g.grantee_kind, &g.grantee),
        "status": status_name(g.status),
        "amount": amount(g.amount),
        "held": amount(g.held),
        "used": { "rep": amount(g.used_rep), "nic": amount(g.used_nic), "waveRep": amount(g.used_wave_rep) },
        "endDay": g.end_day,
        "settleDay": g.settle_day,
        "cutDay": g.cut_day,
        "votesEnded": g.votes_ended != 0,
        "scope": scope_json(s, &g.scope_id)?,
    }))
}

fn holder_summary(kind: u8, id: &B32, x: &PtdhHolder) -> J {
    json!({
        "holder": holder_json(kind, id),
        "gave": {
            "grants": x.grants_out,
            "unlimited": amount(x.out_u),
            "unlimitedHeld": amount(x.held_u),
            "allDecisions": amount(x.out_a),
            "allDecisionsHeld": amount(x.held_a),
            "decisionPeak": amount(x.dec_peak),
            "rep": amount(x.out_rep),
            "nic": amount(x.out_nic),
            "waveRep": amount(x.out_wave_rep),
            "used": { "rep": amount(x.used_rep), "nic": amount(x.used_nic), "waveRep": amount(x.used_wave_rep) },
            "narrowKeys": x.narrow_keys,
        },
        "holds": {
            "unlimited": amount(x.in_u),
            "allDecisions": amount(x.in_a),
            "inKeys": x.in_keys,
            "receivingMask": x.receiving_mask,
        },
        "checkedDay": x.checked_day,
    })
}

fn received_json(r: &Received) -> J {
    json!({
        "total": r.total().to_string(),
        "unlimited": amount(r.unlimited),
        "allDecisions": amount(r.all_decisions),
        "wave": amount(r.wave),
        "decision": amount(r.decision),
    })
}

fn parts_json(p: &Parts, factor: u32) -> J {
    let mut held_in = received_json(&p.received);
    held_in["total"] = json!(p.received().to_string());
    held_in["wallets"] = J::Array(
        p.wallets
            .iter()
            .map(|(w, r)| {
                let mut j = received_json(r);
                j["wallet"] = json!(h(w));
                j
            })
            .collect(),
    );
    json!({
        "own": p.own.to_string(),
        "out": {
            "total": p.out().to_string(),
            "unlimited": amount(p.out_unlimited),
            "unlimitedHeld": amount(p.held_unlimited),
            "allDecisions": amount(p.out_all_decisions),
            "allDecisionsHeld": amount(p.held_all_decisions),
            "wave": amount(p.out_wave),
            "waveHeld": amount(p.held_wave),
            "decision": amount(p.out_decision),
            "decisionHeld": amount(p.held_decision),
        },
        "in": held_in,
        "factor": factor,
        "voteWeight": signer::scaled(p.credit(), factor).to_string(),
    })
}

fn credit(hub: &Hub, c: &Ctx<'_>, d_id: &B32, p: &B32) -> Result<J, ApiError> {
    let s = c.state;
    let d: Decision = opt(s, &keys::decision(d_id))?.ok_or_else(|| ApiError::not_found("no decision has that id"))?;
    if !records::exists(s, &keys::principal(p))? {
        return Err(ApiError::not_found("no identity has that principal id"));
    }
    let t = c
        .tdh
        .clone()
        .ok_or_else(|| ApiError::unavailable("this node hasn't copied the read's TDH day yet; try again"))?;
    let rules = hub
        .views()
        .and_then(|v| v.schedule.rules_at(c.at.slot.saturating_add(1)).cloned())
        .ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
    let rows = Rows::of(&rules);
    let tdh = &*t.lists;
    let mut out = json!({
        "decisionId": h32(d_id),
        "principalId": h32(p),
        "creditSource": d.config.credit_source,
        "ptdh": false,
    });
    match dcredit::ptdh_parts(s, tdh, p, d_id, &d, rows)? {
        Some((parts, factor)) => {
            out["ptdh"] = json!(true);
            out["credit"] = json!(parts.credit().to_string());
            if let (J::Object(o), J::Object(more)) = (&mut out, parts_json(&parts, factor)) {
                o.extend(more);
            }
        }
        None => out["credit"] = json!(dcredit::credit(s, tdh, p, d_id, &d, u128::MAX, rows)?.to_string()),
    }
    Ok(out)
}

/// `/v1/ptdh/...`.
pub(super) fn route(hub: &Hub, c: &Ctx<'_>, req: &Request, parts: &[&str]) -> Result<Answer, ApiError> {
    let s = c.state;
    match parts {
        ["ptdh", "grants", "by-grantor", g] => {
            let g = need_word(g, "a principal id")?;
            let x: PtdhHolder = opt(s, &keys::ptdh_holder(hk::PRINCIPAL, &g))?.unwrap_or_default();
            let start = match req.query("after").filter(|a| !a.is_empty()) {
                None => 0,
                Some(a) => a
                    .parse::<u32>()
                    .map_err(|_| ApiError::bad(format!("{a}: after is an index a page gave")))?
                    .saturating_add(1),
            };
            let limit = limit_of(req, 100)?.clamp(1, MAX_PAGE) as u32;
            let end = x.grants_out.min(start.saturating_add(limit));
            let mut rows = Vec::new();
            for i in start..end {
                let at: PtdhGrantAt = opt(s, &keys::ptdh_grant_at(&g, i))?
                    .ok_or_else(|| ApiError::new(500, "state", "a PtdhGrantAt below grantsOut is absent"))?;
                let gr: PtdhGrant = opt(s, &keys::ptdh_grant(&at.grant_id))?
                    .ok_or_else(|| ApiError::new(500, "state", "a listed grant is absent"))?;
                rows.push(grant_json(s, &at.grant_id, &gr)?);
            }
            let next = (end < x.grants_out && end > start).then(|| (end - 1).to_string());
            Ok(list(rows, next))
        }
        ["ptdh", "grants", "by-grantee", who] => {
            let (kind, id) = holder_of(who)?;
            let prefix = KeyBuilder::new(family::PTDH_BY_GRANTEE).u8(kind).b32(&id).build();
            let after = after_word(req)?.map(|g| [prefix.clone(), g.to_vec()].concat());
            let limit = limit_of(req, 100)?.clamp(1, MAX_PAGE);
            let mut found = s.range(&prefix, after.as_deref(), limit + 1)?;
            let more = found.len() > limit;
            found.truncate(limit);
            let mut rows = Vec::with_capacity(found.len());
            let mut last = None;
            for (k, _) in &found {
                let g: B32 = k
                    .get(prefix.len()..prefix.len() + 32)
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| ApiError::new(500, "state", "a short key"))?;
                let gr: PtdhGrant = opt(s, &keys::ptdh_grant(&g))?
                    .ok_or_else(|| ApiError::new(500, "state", "a PtdhByGrantee entry without its grant"))?;
                rows.push(grant_json(s, &g, &gr)?);
                last = Some(g);
            }
            Ok(list(rows, if more { last.map(|g| h32(&g)) } else { None }))
        }
        ["ptdh", "grants", id] => {
            let id = need_word(id, "a grant id")?;
            let g: PtdhGrant = opt(s, &keys::ptdh_grant(&id))?.ok_or_else(|| {
                ApiError::not_found("no grant has that id (it never existed, or it ended and settled)")
            })?;
            Ok(data(grant_json(s, &id, &g)?))
        }
        ["ptdh", "holders", who] => {
            let (kind, id) = holder_of(who)?;
            let x: PtdhHolder = opt(s, &keys::ptdh_holder(kind, &id))?.unwrap_or_default();
            Ok(data(holder_summary(kind, &id, &x)))
        }
        ["ptdh", "credit", d, p] => {
            let (d, p) = (need_word(d, "a decision id")?, need_word(p, "a principal id")?);
            Ok(data(credit(hub, c, &d, &p)?))
        }
        _ => Err(ApiError::not_found("no such pTDH route")),
    }
}
