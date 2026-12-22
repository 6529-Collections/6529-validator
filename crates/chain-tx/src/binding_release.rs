//! A numbered edition's binding release and its exact pending-act cancellation.
//! Both forms require the complete paired definition and verified active rules.
use crate::codes::{self, Reject};
use crate::hash::{word_address, B32, ZERO32};
use crate::header::TxHeader;
use crate::rules::Rules;
use crate::schema::Value;

pub const OPEN: u16 = 0x1446;
pub const CANCEL: u16 = crate::ops::code::POWER_CANCEL;
pub const SLOT: u8 = 7;
pub const FORMS: [(u16, u16); 2] = [(OPEN, 1), (CANCEL, 2)];

pub fn enabled(r: &Rules) -> bool {
    r.joint_19() && r.runs(OPEN, 1) && r.runs(CANCEL, 2) && r.wallet_cosign_open()
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Action {
    Release { work: B32, class: u8, step: u8, change: u8, value: u128 },
    Cancel { work: B32, class: u8, origin: B32 },
}

pub fn check(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<Action, Reject> {
    if !enabled(r) || h.rule_version != r.version {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    if h.principal == ZERO32
        || h.auth_ref != ZERO32
        || h.key_type != 1
        || h.key_id == ZERO32
        || word_address(&h.key_id).is_none()
    {
        return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
    }
    if h.fee_mode != 3 {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    if h.sponsor_ref != ZERO32 {
        return Err(Reject::header(codes::HEADER_RULE, 12));
    }
    parse(code, body)
}

pub fn parse(code: u16, body: &Value) -> Result<Action, Reject> {
    let bad = || Reject::new(codes::MALFORMED);
    let fields = body.as_struct().ok_or_else(bad)?;
    let byte = |v: &Value| v.as_uint().and_then(|n| u8::try_from(n).ok()).ok_or_else(bad);
    let nonzero = |v: &Value, field| {
        let w = v.as_b32().ok_or_else(bad)?;
        if w == ZERO32 {
            Err(Reject::field(0x010d, field, 0))
        } else {
            Ok(w)
        }
    };
    match (code, fields) {
        (OPEN, [id, ci, s, m, x]) => {
            let work = nonzero(id, 1)?;
            let class = byte(ci)?;
            if class == 0 {
                return Err(Reject::field(0x0109, 2, 0));
            }
            let step = byte(s)?;
            if (9..=254).contains(&step) {
                return Err(Reject::field(0x0109, 3, 0));
            }
            let change = byte(m)?;
            if !(1..=3).contains(&change) {
                return Err(Reject::field(0x010a, 4, 0));
            }
            if step == 255 && change != 1 {
                return Err(Reject::field(0x010d, 4, 0));
            }
            let value = x.as_uint().ok_or_else(bad)?;
            match change {
                1 if value != 0 => return Err(Reject::field(0x010d, 5, 0)),
                2 if value > u128::from(u64::MAX) => return Err(Reject::field(0x0109, 5, 0)),
                3 if value > 21 * 10u128.pow(27) => return Err(Reject::field(0x0109, 5, 0)),
                _ => {}
            }
            Ok(Action::Release { work, class, step, change, value })
        }
        (CANCEL, [kind, id, slot, ci, creator, tx]) => {
            use crate::content_ops::{object_kind, HOLDER_PATH};
            let kind = byte(kind)?;
            if !matches!(kind, object_kind::WORK | object_kind::COLLECTION) {
                return Err(Reject::field(0x010a, 1, 0));
            }
            let work = nonzero(id, 2)?;
            if byte(slot)? != SLOT {
                return Err(Reject::field(0x010a, 3, 0));
            }
            if kind != object_kind::WORK {
                return Err(Reject::field(0x010d, 4, 0));
            }
            let class = byte(ci)?;
            if class == 0 {
                return Err(Reject::field(0x0109, 4, 0));
            }
            if byte(creator)? != HOLDER_PATH {
                return Err(Reject::field(0x010d, 5, 0));
            }
            Ok(Action::Cancel { work, class, origin: nonzero(tx, 6)? })
        }
        _ => Err(bad()),
    }
}
