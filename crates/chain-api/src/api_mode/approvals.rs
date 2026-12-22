//! `GET /v1/approvals`, `GET /v1/wallets/{W}/approvals` and
//! `GET /v1/wallets/{W}/approvals/{changeId}`: contract wallets' approvals
//! read from Ethereum (P61 "6529 Approvals v2 on Ethereum: rule version
//! 18", proposed), from this node's chain state alone.
//!
//! ```text
//! /v1/approvals:
//!   { "ruleVersion", "open", "approvalsContract", "approvalFactsUntilS",
//!     "ethApprovalLifetimeMs", "ethInputFrozen" }
//! /v1/wallets/{W}/approvals:
//!   { "wallet", "timeMs", "approvals": [ approval ], "more" }
//! /v1/wallets/{W}/approvals/{changeId}:
//!   { "wallet", "timeMs", "approval": approval }
//! approval:
//!   { "changeId", "expiresMs", "live", "counts", "provenAtBlock",
//!     "approvedInBlock", "codeAtBlock", "codeLength", "codePrefix" }
//! ```
//!
//! - The gate, read from the rule set at the read's next slot: `open` when
//!   that rule set takes keyType 3 and APPROVAL_PROVE, which it does only
//!   from rule version 18 with `approvalsContract` set (`null` while it is
//!   zero, the gate closed). `approvalFactsUntilS` is the bound on H's
//!   Ethereum timestamp, in seconds; `ethApprovalLifetimeMs` how long a
//!   proven approval stays on record.
//! - A wallet's approvals are its EthApprovalProven records, ascending by
//!   changeId, at most [`MAX_APPROVALS`]; `more` when it holds more. A
//!   record stays until a transaction uses it or its APPROVAL_PROVEN_END
//!   runs, so one past its end can still be listed: `live` is false for
//!   it. `counts` is what step 8 would find for it now: live, and
//!   `ethInputFrozen` 0. A wallet with none lists none; one changeId with
//!   no record is 404.
//! - `provenAtBlock` is H, the Ethereum block the contract's slot was
//!   proven at; `approvedInBlock` B, the block the approval was made in;
//!   `codeAtBlock` G, the block the wallet's code was proven at, below B.
//!   `codeLength` and `codePrefix` are the code facts the contract stored:
//!   the caller's code length and its first three bytes. Ethereum block
//!   numbers are decimal strings; times are Unix ms numbers.

use chain_exec::typed::{self, EthApprovalProven};
use chain_state::keys::{self, KeyBuilder, ETH_APPROVAL_PROVEN_FAMILY};
use chain_state::records;
use chain_state::{State, StateScan};
use chain_tx::approvals as ap;
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::ApiError;

/// The most approvals one answer lists.
pub const MAX_APPROVALS: usize = 256;

/// The gate, the bound and the lifetime under `rules`.
pub fn gate(rules: &Rules) -> J {
    let contract = rules.approvals_contract;
    json!({
        "ruleVersion": rules.version,
        "open": ap::contract_wallets(rules) && ap::prove_open(rules),
        "approvalsContract": if contract == [0; 20] { J::Null } else { json!(h(&contract)) },
        "approvalFactsUntilS": rules.approval_facts_until,
        "ethApprovalLifetimeMs": rules.eth_approval_lifetime_ms,
        "ethInputFrozen": rules.eth_input_frozen != 0,
    })
}

/// One record of `change` at `t_ms`, under `ethInputFrozen` `frozen`.
pub fn approval_json(change: &B32, r: &EthApprovalProven, frozen: u8, t_ms: u64) -> J {
    let facts = r.facts.to_be_bytes();
    json!({
        "changeId": h32(change),
        "expiresMs": r.expires_ms,
        "live": ap::live(Some(r.expires_ms), t_ms),
        "counts": ap::eth_approved(frozen, Some(r.expires_ms), t_ms),
        "provenAtBlock": r.number.to_string(),
        "approvedInBlock": r.eth_block.to_string(),
        "codeAtBlock": r.code_at.to_string(),
        "codeLength": r.facts >> 24,
        "codePrefix": h(&facts[5..]),
    })
}

/// The approvals on record for the wallet `w` at `t_ms`, ascending by
/// changeId.
pub fn approvals_of(s: &State, w: &[u8; 20], frozen: u8, t_ms: u64) -> Result<J, ApiError> {
    let prefix = KeyBuilder::new(ETH_APPROVAL_PROVEN_FAMILY).bytes_n(w).build();
    let page = s.range(&prefix, None, MAX_APPROVALS + 1)?;
    let more = page.len() > MAX_APPROVALS;
    let mut out = Vec::with_capacity(page.len().min(MAX_APPROVALS));
    for (k, _) in page.iter().take(MAX_APPROVALS) {
        let change: B32 =
            k.get(22..54).and_then(|x| x.try_into().ok()).ok_or_else(|| ApiError::bad("an EthApprovalProven key"))?;
        let r: EthApprovalProven = typed::get(s, k)?;
        out.push(approval_json(&change, &r, frozen, t_ms));
    }
    Ok(json!({ "wallet": h(w), "timeMs": t_ms, "approvals": out, "more": more }))
}

/// The approval of `change` on record for the wallet `w` at `t_ms`; 404
/// when there is none.
pub fn approval(s: &State, w: &[u8; 20], change: &B32, frozen: u8, t_ms: u64) -> Result<J, ApiError> {
    let k = keys::eth_approval_proven(w, change);
    if !records::exists(s, &k)? {
        return Err(ApiError::not_found(format!("{}: no approval of {} is on record", h(w), h32(change))));
    }
    let r: EthApprovalProven = typed::get(s, &k)?;
    Ok(json!({ "wallet": h(w), "timeMs": t_ms, "approval": approval_json(change, &r, frozen, t_ms) }))
}
