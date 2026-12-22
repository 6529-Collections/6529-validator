//! `GET /v1/identities/{p}/keys` and `GET /v1/wallets/{W}/keys`: an
//! identity's session keys (Auto-approve) and the grant each one acts
//! under, from this node's chain state: `SessionKey[p, keyId]` (0x0201)
//! and `Capability[grantId]` (0x0301). An identity that doesn't exist is
//! 404. A wallet's route reads the identity the wallet is bound to
//! (`AddressBinding[W]`); a wallet bound to none is 404 `no_identity`.
//!
//! The grant records its grantor (the principal), never which wallet or key
//! signed the CAPABILITY_GRANT: `grantSigner` is `null` and
//! `grantSignerRecorded` is `false`. The page that needs to know which
//! device set a grant remembers it itself; this route adds no field to any
//! record.

use chain_exec::typed::{self, Capability, SessionKey};
use chain_state::keys::{self, family, KeyBuilder};
use chain_state::records;
use chain_state::{State, StateScan};
use chain_tx::hash::B32;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::ApiError;

/// The most keys one answer lists; an identity holds few.
pub const MAX_KEYS: usize = 256;

fn key_status(s: u8) -> &'static str {
    match s {
        SessionKey::ACTIVE => "active",
        SessionKey::REVOKED => "revoked",
        _ => "unknown",
    }
}

fn grant_status(s: u8) -> &'static str {
    match s {
        Capability::OFFERED => "offered",
        Capability::ACTIVE => "active",
        Capability::REJECTED => "rejected",
        Capability::REVOKED => "revoked",
        Capability::EXPIRED => "expired",
        _ => "unknown",
    }
}

/// A grant as the page reads it, live or not at `t_ms`.
pub fn grant_json(grant_id: &B32, c: &Capability, t_ms: u64) -> J {
    json!({
        "grantId": h32(grant_id),
        "version": c.version,
        "grantor": h32(&c.grantor),
        "granteeKind": c.grantee_kind,
        "grantee": h32(&c.grantee),
        "ops": c.ops,
        "flags": c.flags,
        "scopes": c.scopes.iter().map(|s| json!({ "objectKind": s.object_kind, "objectId": h32(&s.object_id) }))
            .collect::<Vec<_>>(),
        "budgets": c.budgets.iter().map(|b| json!({
            "kind": b.kind,
            "assetId": h32(&b.asset_id),
            "limit": b.limit.to_string(),
            "spent": b.spent.to_string(),
            "left": b.limit.saturating_sub(b.spent).to_string(),
        })).collect::<Vec<_>>(),
        "notBefore": c.not_before,
        "expiresAt": c.expires_at,
        "status": grant_status(c.status),
        "live": c.live_at(t_ms),
        "createdHeight": c.created_height,
        "grantSigner": J::Null,
        "grantSignerRecorded": false,
    })
}

/// The session keys of the identity `p` at `t_ms`, ascending by keyId,
/// each with its grant (`null` when the record is gone); 404 when `p` is
/// no identity.
pub fn keys_of(s: &State, p: &B32, t_ms: u64) -> Result<J, ApiError> {
    if !records::exists(s, &keys::principal(p))? {
        return Err(ApiError::not_found(format!("{}: no identity has that principal id", h32(p))));
    }
    let prefix = KeyBuilder::new(family::SESSION_KEY).b32(p).build();
    let page = s.range(&prefix, None, MAX_KEYS + 1)?;
    let more = page.len() > MAX_KEYS;
    let mut out = Vec::with_capacity(page.len().min(MAX_KEYS));
    for (k, _) in page.iter().take(MAX_KEYS) {
        let key_id: B32 =
            k.get(34..66).and_then(|x| x.try_into().ok()).ok_or_else(|| ApiError::bad("a SessionKey key"))?;
        let sk: SessionKey = typed::get(s, k)?;
        let ck = keys::capability(&sk.grant_id);
        let grant = if records::exists(s, &ck)? {
            Some(grant_json(&sk.grant_id, &typed::get::<Capability, _>(s, &ck)?, t_ms))
        } else {
            None
        };
        out.push(json!({
            "keyId": h32(&key_id),
            "keyType": sk.key_type,
            "publicKey": if sk.public_key.is_empty() { J::Null } else { json!(h(&sk.public_key)) },
            "status": key_status(sk.status),
            "addedHeight": sk.added_height,
            "revokedHeight": if sk.revoked_height == 0 { J::Null } else { json!(sk.revoked_height) },
            "lanesUsed": sk.lanes_used,
            "grantId": h32(&sk.grant_id),
            "grant": grant,
        }));
    }
    Ok(json!({ "principalId": h32(p), "timeMs": t_ms, "keys": out, "more": more }))
}

/// The identity `w` is bound to, or 404 `no_identity`.
pub fn identity_of_wallet(s: &State, w: &[u8; 20]) -> Result<B32, ApiError> {
    super::reads::principal_of_wallet(s, w)?
        .ok_or_else(|| ApiError::new(404, "no_identity", format!("{}: this wallet is in no identity", h(w))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_exec::typed::GrantBudget;
    use chain_tx::ops::Scope;

    #[test]
    fn a_grant_reads_its_budgets_left_and_whether_it_is_live() {
        let c = Capability {
            version: 1,
            grantor: [1; 32],
            grantee_kind: 1,
            grantee: [2; 32],
            ops: vec![0x0102, 0x0701],
            budgets: vec![GrantBudget { kind: 4, asset_id: [3; 32], limit: 10, spent: 4 }],
            scopes: vec![Scope { object_kind: 0x0501, object_id: [5; 32] }],
            not_before: 100,
            expires_at: 200,
            status: Capability::ACTIVE,
            created_height: 7,
            ..Capability::default()
        };
        let j = grant_json(&[9; 32], &c, 150);
        assert_eq!((j["status"].as_str(), j["live"].as_bool()), (Some("active"), Some(true)));
        assert_eq!(j["ops"], json!([0x0102, 0x0701]));
        assert_eq!(j["budgets"][0]["left"], "6");
        assert_eq!(j["scopes"][0]["objectKind"], 0x0501);
        assert_eq!((j["grantSigner"].is_null(), j["grantSignerRecorded"].as_bool()), (true, Some(false)));
        assert_eq!(grant_json(&[9; 32], &c, 200)["live"], false, "expiresAt is exclusive");
        assert_eq!(grant_json(&[9; 32], &c, 99)["live"], false, "before notBefore");
    }
}
