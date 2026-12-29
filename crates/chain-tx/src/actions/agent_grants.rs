//! Two isolated fixtures for an AI agent's off-chain signatures. Neither
//! has a schedule. The ordinary clock and its operation table stay closed
//! to these grant entries. The paid fixture uses the rehearsal switch.
//!
//! AI_TICKET_SIGN has no defined effect beyond listing. The wallet still
//! names the keys in the deposit. Ticket checks never consult this grant.
use crate::{
    codes::{self, Reject},
    hash::{B32, ZERO32},
    header::TxHeader,
    ids,
    ops::{CapabilityGrant, ACCEPT_NONE, GRANTEE_KEY},
    rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION},
};
use std::sync::OnceLock;

pub const PAY_SIGN: u16 = 0x10f0;
pub const TICKET_SIGN: u16 = 0x10f1;
pub const IDENTIFY: u16 = 0x10f2;
const OPEN_NET: B32 = *b"6529.private.offline.bid.0000001";
const PAID_NET: B32 = *b"6529.private.offline.pay.0000001";
const MAX_MS: u64 = 90 * 86_400_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Bids,
    Paid,
}

impl Profile {
    fn expected(self) -> &'static Rules {
        static BIDS: OnceLock<Rules> = OnceLock::new();
        static PAID: OnceLock<Rules> = OnceLock::new();
        let record = match self {
            Self::Bids => &BIDS,
            Self::Paid => &PAID,
        };
        record.get_or_init(|| {
            // Copy the complete synthetic draft. Only this constructor
            // selects the extra grant codes. No operation is registered.
            let mut r = Rules::rule19_devnet([7; 32]);
            match self {
                Self::Bids => {
                    r.network_id = OPEN_NET;
                    r.grant_ops.extend([PAY_SIGN, IDENTIFY]);
                }
                Self::Paid => {
                    r.network_id = PAID_NET;
                    r.version = FIRST_CHAIN_SWITCH_RULE_VERSION;
                    r.min_tx_rule_version = r.version;
                    r.currency_asset = ids::asset_6529();
                    r.grant_ops.extend([PAY_SIGN, TICKET_SIGN, IDENTIFY]);
                }
            }
            r
        })
    }

    pub fn rules(self) -> Rules {
        self.expected().clone()
    }
}

pub fn profile(r: &Rules) -> Option<Profile> {
    let p = match r.network_id {
        OPEN_NET => Profile::Bids,
        PAID_NET => Profile::Paid,
        _ => return None,
    };
    (p.expected() == r).then_some(p)
}

pub fn offline(op: u16) -> bool {
    matches!(op, PAY_SIGN | TICKET_SIGN | IDENTIFY)
}

pub(crate) fn session_forbidden(net: &B32, ops: &[u16]) -> bool {
    matches!(*net, OPEN_NET | PAID_NET) && ops.iter().copied().any(offline)
}

// Fields 1 to 4 already checked the grantee and public key. The direct
// wallet header also excludes the limited grant inside a validator AUTH.
pub(crate) fn check(o: &CapabilityGrant, h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    let refuse = |field| Reject::field(codes::FIELD_RULE, field, 0);
    if h.principal == ZERO32
        || h.key_type != 1
        || h.auth_ref != ZERO32
        || h.rule_version != r.version
        || o.grantee_kind != GRANTEE_KEY
        || o.grantee_key_type != 2
    {
        return Err(refuse(5));
    }
    for (index, &op) in o.ops.iter().enumerate() {
        if !offline(op) || !r.grant_ops.contains(&op) {
            return Err(Reject::field(codes::FIELD_RULE, 5, index as u32 + 1));
        }
    }
    if o.flags != 0 {
        return Err(refuse(6));
    }
    if !o.scopes.is_empty() {
        return Err(refuse(7));
    }
    if !o.budgets.is_empty() {
        return Err(refuse(8));
    }
    let start = if o.not_before == 0 { h.not_before } else { o.not_before };
    if o.expires_at <= start || o.expires_at - start > MAX_MS.min(r.max_session_lifetime_ms) {
        return Err(refuse(10));
    }
    if o.accept_mode != ACCEPT_NONE {
        return Err(refuse(11));
    }
    Ok(())
}
