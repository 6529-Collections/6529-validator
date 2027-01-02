//! The first chain's additional wallet operations and NETWORK instruction.
//! The schedule selects the complete definition at its activation slot.
//! The currency switch has its own entry.
use crate::codes::{self, Reject};
#[cfg(feature = "test-clock")]
use crate::hash::B32;
use crate::hash::{word_address, ZERO32};
use crate::header::TxHeader;
use crate::rules::Rules;
use crate::schema::{Fields, Ty, Value};
use crate::versions::{self, Definition};
#[cfg(feature = "test-clock")]
use std::sync::OnceLock;

#[cfg(feature = "test-clock")]
pub mod agent_grants;
pub mod model_panel;
pub mod nft_limits;

/// A separate clock for the signed examples.
#[cfg(feature = "test-clock")]
pub const NET: B32 = [1; 32];
pub const REGISTER_END: u16 = 0x0d07;
pub const FOLLOW: u16 = crate::standing::FOLLOW;
pub const POST: u16 = 0x1015;
pub const FAULT: u16 = 0x1034;
pub const CLAIM: u16 = 0x145b;
pub const HIGH_FILLS: &[(u16, u16)] = &[(0x140e, 2), (0x142c, 2)];
pub const DIRECT: &[u16] = &[
    FOLLOW, POST, 0x1030, 0x1031, 0x1032, FAULT, 0x1035, 0x1036, 0x1037, 0x1038, 0x1422, 0x1423, 0x1424, 0x1425,
    0x1426, 0x1428, 0x1429, 0x142a, 0x142b, 0x142c, 0x142d, 0x142e, 0x142f, 0x1435, 0x1436, 0x1447, 0x1448, 0x1449,
    0x144a, 0x1450, 0x1451, 0x1452, 0x1453, 0x1454, 0x1455, 0x1456, 0x1457, CLAIM, 0x1460, 0x1461, 0x1467, 0x1468,
];

/// Operations that have their own transaction at version one.
pub fn direct(code: u16) -> bool {
    DIRECT.contains(&code) || crate::beyond::DIRECT.contains(&code)
}

pub fn definition() -> &'static Definition {
    versions::definition(CALENDAR_ROW).expect("the first chain includes this row")
}

/// Append to the previous definition without changing the order of its
/// entries. The digest commits to the order, including signer restrictions.
pub(crate) fn open(d: &mut Definition) {
    for &code in DIRECT.iter().chain(crate::beyond::DIRECT) {
        let row = crate::devnet::row(code).unwrap();
        assert!(!d.runs(code, 1));
        d.ops.push((code, 1));
        d.wallet_only_ops.push(code);
        if row.wallet {
            d.principal_zero_ops.push(code);
            if !matches!(code, 0x1460 | 0x1461 | 0x1467 | 0x1468) {
                d.principal_zero_only_ops.push(code);
            }
        }
    }
    d.ops.extend_from_slice(crate::beyond::VERSIONS);
    d.ops.extend_from_slice(HIGH_FILLS);
}

/// The currency switch is a separate decision. A later definition must
/// opt into these operations and their accounting rules explicitly.
pub(crate) fn candidate(v: u32) -> bool {
    crate::rules::joint_version(v) == 19 && versions::allows_outbound(v) && matches!(v, CALENDAR_ROW | 21)
}

/// Rule 21 keeps the action calendar and prices of the first action row.
/// A later rule needs its own decision on carrying paid count approvals.
pub fn keeps_opening(opening: u32, service: u32) -> bool {
    matches!((opening, service), (CALENDAR_ROW, 21)) && candidate(opening) && candidate(service)
}

#[cfg(feature = "test-clock")]
pub(crate) fn predecessor(v: u32) -> bool {
    crate::rules::joint_version(v) == 19 && v.checked_add(1) == Some(CALENDAR_ROW)
}
const CALENDAR_ROW: u32 = 20;

/// The opening carries both Ethereum deadlines, the model panel limit,
/// the byte limit for a signed storage attachment and the time limits for
/// new liens and approvals. The NFT mirror slots start empty.
pub(crate) fn entry() -> Vec<crate::params::Param> {
    let mut changes =
        vec![(crate::params::SECTION_CAP_BASE + STORE_SECTION, crate::params::encode_section_cap(&STORE_CAP))];
    changes.extend(crate::glamsterdam::horizon_params());
    changes.push((crate::params::AUDIT_REF_MAX, vec![1]));
    changes.extend(crate::params::nft_agreement_entry());
    changes.extend(crate::params::nft_bridge_entry());
    changes.sort_unstable_by_key(|p| p.0);
    changes
}

/// Construct a synthetic daily schedule using the caller's genesis prices,
/// the normal parameter builders and a synthetic Ethereum start record.
#[cfg(feature = "test-clock")]
pub fn calendar(first: &Rules) -> crate::schedule::Schedule {
    use crate::schedule::{rule_entry, with_eth_start, Entry, Schedule, TEST_ETH_START};
    assert_eq!((first.network_id, first.version), (NET, 1));
    let day = first.issuance_start_day;
    let mut rows = vec![Entry::new(1, first.params(), 0, u64::from(day) * 86_400_000)];
    for v in 2..=CALENDAR_ROW {
        let prior = Schedule::action_clock(rows.clone());
        assert!(prior.check().is_empty());
        let mut row = rule_entry(&prior, v, Some(day + v - 1)).unwrap();
        // The signed examples used the section limit from their own genesis.
        if candidate(v) {
            row.params = crate::glamsterdam::horizon_params();
            row.params_hash = crate::params::params_hash(&row.params);
        }
        rows.push(if v == 13 { with_eth_start(row, &TEST_ETH_START) } else { row });
    }
    let s = Schedule::action_clock(rows);
    assert!(s.check().is_empty() && active(s.rules_at(u64::MAX).unwrap()));
    s
}

/// The optional attachment to the single paying transaction in a block.
pub const STORE_SECTION: u16 = 13;

/// Only the original synthetic schedule used position 12 for this attachment.
#[cfg(feature = "test-clock")]
pub const STORE_TRIAL_SECTION: u16 = 12;

pub fn store_section(_r: &Rules) -> u16 {
    #[cfg(feature = "test-clock")]
    if _r.network_id == NET {
        return STORE_TRIAL_SECTION;
    }
    STORE_SECTION
}

pub const STORE_CAP: crate::rules::SectionCap = crate::rules::SectionCap { max_items: 1, max_bytes: 4096, max_ru: 0 };

/// All isolated calendars start at the same synthetic rule 1. This
/// constructor never selects a price for an operation at a later slot.
#[cfg(feature = "test-clock")]
pub fn clock_genesis() -> Rules {
    Rules::v1(NET)
}

#[cfg(feature = "test-clock")]
pub fn store_calendar() -> crate::schedule::Schedule {
    let mut first = clock_genesis();
    first.section_caps[usize::from(STORE_TRIAL_SECTION - 1)] = STORE_CAP;
    calendar(&first)
}

/// A section limit on an earlier row never authorizes new bytes.
pub fn store_profile(r: &Rules) -> bool {
    if r.section_cap(store_section(r)) != STORE_CAP || !active(r) {
        return false;
    }
    #[cfg(feature = "test-clock")]
    if r.network_id == NET {
        static S: OnceLock<crate::schedule::Schedule> = OnceLock::new();
        return S.get_or_init(store_calendar).rules_at(u64::MAX) == Some(r);
    }
    r.network_id == crate::ids::NETWORK_ID_CHAIN_1
}

#[cfg(feature = "test-clock")]
pub fn rules(first: &Rules) -> Rules {
    calendar(first).rules_at(u64::MAX).unwrap().clone()
}

/// Equality of the entire profile, never just the network ID or op count.
/// The caller also enforces the usual parameter and currency conditions.
pub(crate) fn shape(r: &Rules) -> bool {
    if !candidate(r.version) || !definition().held_by(r) {
        return false;
    }
    #[cfg(feature = "test-clock")]
    if r.action_fixture || r.action_prefix {
        return r.action_fixture && !r.action_prefix && r.network_id == NET && matches!(r.version, CALENDAR_ROW);
    }
    r.network_id == crate::ids::NETWORK_ID_CHAIN_1
}

pub fn active(r: &Rules) -> bool {
    if !candidate(r.version) || !r.joint_19() {
        return false;
    }
    #[cfg(feature = "test-clock")]
    if r.action_fixture || r.action_prefix || r.nft_limits.is_some() || r.model_panel.is_some() {
        return r.action_fixture
            && r.network_id == NET
            && shape(r)
            && r.nft_limits.is_none_or(|limits| limits.matches(r));
    }
    r.network_id == crate::ids::NETWORK_ID_CHAIN_1
}

pub fn fields(code: u16) -> Option<Fields> {
    use Ty::{Bytes as V, BytesN as B, Uint as U};
    Some(match code {
        FOLLOW => vec![("storeId", B(32)), ("signedLeaf", V(2492)), ("inclusion", V(1068))],
        POST => vec![("requestId", B(32)), ("requestDigest", B(32)), ("requestCid", V(64)), ("expiresAt", U(64))],
        FAULT => vec![("kind", U(8)), ("objectA", V(2048)), ("sigA", V(64)), ("objectB", V(2048)), ("sigB", V(64))],
        CLAIM => vec![
            ("holdId", B(32)),
            ("role", U(8)),
            ("round", U(32)),
            ("receiptHash", B(32)),
            ("lockedHash", B(32)),
            ("entitled", B(32)),
            ("originalWallet", B(32)),
            ("destination", B(32)),
            ("cycle", U(32)),
        ],
        _ => return crate::beyond::fields(code),
    })
}

/// Maximum work and additional bytes reserved at admission.
pub(crate) fn bounds(code: u16) -> Option<(u64, u64)> {
    Some(match code {
        FOLLOW => (1_200_000, 8192),
        POST => (80_000, 2048),
        FAULT => (250_000, 2048),
        CLAIM => (600_000, 8192),
        _ => return crate::beyond::bounds(code),
    })
}

pub(crate) fn check(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    if !active(r) || !direct(code) || h.rule_version != r.version {
        return Err(Reject::new(codes::UNKNOWN_OP));
    }
    if h.key_type != 1
        || h.auth_ref != ZERO32
        || h.principal == ZERO32
        || h.key_id == ZERO32
        || word_address(&h.key_id).is_none()
    {
        return Err(Reject::new(codes::WALLET_ONLY_OP));
    }
    if h.fee_mode != 3 || h.sponsor_ref != ZERO32 {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    let bad = |field| Reject::field(0x109, field, 0);
    let v = body.as_struct().ok_or_else(|| bad(1))?;
    if v.len() != fields(code).ok_or_else(|| bad(1))?.len() {
        return Err(bad(1));
    }
    if crate::beyond::DIRECT.contains(&code) {
        return crate::beyond::check(code, body, h, r);
    }
    let id = |i: usize| v[i].as_b32().filter(|p| *p != ZERO32).ok_or_else(|| bad(i as u32 + 1));
    let data = |i: usize| v[i].as_bytes().filter(|p| !p.is_empty()).ok_or_else(|| bad(i as u32 + 1));
    let num = |i: usize| v[i].as_uint().ok_or_else(|| bad(i as u32 + 1));
    match code {
        FOLLOW => {
            let encoding = |field| Reject::field(0x010d, field, 0);
            id(0).map_err(|_| encoding(1))?;
            let leaf = data(1).map_err(|_| encoding(2))?;
            // 168 fixed bytes, variable CID and version, two hashes,
            // tickets and the fixed 96-byte committee signature.
            let word = |p: &[u8], i: usize| -> Option<usize> {
                Some(u32::from_be_bytes(p.get(i..i + 4)?.try_into().ok()?) as usize)
            };
            let cid = word(leaf, 168).filter(|n| *n <= 64).ok_or_else(|| encoding(2))?;
            let end = 168 + 4 + cid + 32 + 8;
            let n = word(leaf, end + 64).filter(|n| *n <= 2048).ok_or_else(|| encoding(2))?;
            let sig = end + 64 + 4 + n;
            if word(leaf, sig) != Some(96) || leaf.len() != sig + 4 + 96 {
                return Err(encoding(2));
            }
            crate::standing::frozen(&leaf[168..end]).map_err(|_| Reject::field(0x2b12, 2, 0))?;
            let path = data(2).map_err(|_| encoding(3))?;
            let count = word(path, 40).filter(|m| *m <= 32).ok_or_else(|| encoding(3))?;
            if path.len() != 44 + 32 * count {
                return Err(encoding(3));
            }
        }
        POST => {
            id(0)?;
            id(1)?;
            data(2)?;
            if num(3)? == 0 {
                return Err(bad(4));
            }
        }
        FAULT => {
            if !matches!(num(0)?, 1 | 2) {
                return Err(bad(1));
            }
            data(1)?;
            data(3)?;
            for i in [2, 4] {
                if data(i)?.len() != 64 {
                    return Err(bad(i as u32 + 1));
                }
            }
        }
        CLAIM => {
            id(0)?;
            let role = num(1)?;
            if !(3..=6).contains(&role) {
                return Err(bad(2));
            }
            if (role == 3) != (num(2)? == 0) {
                return Err(bad(3));
            }
            id(3)?;
            let locked = v[4].as_b32().ok_or_else(|| bad(5))?;
            if (role == 6) != (locked != ZERO32) {
                return Err(bad(5));
            }
            if id(5)? != h.principal {
                return Err(bad(6));
            }
            if word_address(&id(6)?).is_none() {
                return Err(bad(7));
            }
            let to = id(7)?;
            if word_address(&to).is_none() && (to != h.principal || num(8)? != 0) {
                return Err(bad(8));
            }
        }
        _ => return Err(Reject::new(codes::UNKNOWN_OP)),
    }
    Ok(())
}

#[cfg(feature = "test-clock")]
pub mod gateway;
