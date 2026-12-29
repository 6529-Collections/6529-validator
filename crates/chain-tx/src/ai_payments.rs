//! Test-only payment bodies, including the ticket a provider can redeem.
use crate::{
    ai_channels,
    codes::{self, Reject},
    hash::{keccak256, keccak256_parts, Abi, B32},
    header::TxHeader,
    rules::{Rules, SUPPLY_CAP},
    schema::{Fields, Registry, Ty, Value},
};
use std::sync::OnceLock;
use Ty::{BytesN as B, Uint as U};
/// Isolated rehearsal only. The handler and step 9 use one scope.
#[cfg(feature = "test-clock")]
pub const INDEX_NETWORK: B32 = *b"AI-payments-legacy-rehearsal-v01";
/// The joint payment cohort admits channel posts only under the registered extension.
/// A partial dependency set never opens it.
pub fn extended(r: &Rules) -> bool {
    r.joint_19()
        && matches!(r.joint_version(), 19 | 20)
        && [0x1006, 0x1007, 0x1008, 0x1010, 0x1011, 0x1012, 0x1013, 0x1016, 0x1018, 0x1019, 0x101a, 0x1014, 0x101b]
            .iter()
            .all(|&code| r.runs(code, 1))
        // The dormant switch carries POST's number but only the registered
        // action set can admit a request. Earlier channel operations remain open.
        && (!r.runs(crate::actions::POST, 1)
            || crate::actions::active(r)
            || (r.version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION
                && !r.accepts_op(crate::actions::POST, 1)))
        && r.runs(crate::champion_anchor::CODE, 1)
}

pub fn accounting(r: &Rules) -> bool {
    preview(r) || extended(r)
}

pub fn index_enabled(r: &Rules) -> bool {
    if extended(r) {
        return true;
    }
    #[cfg(feature = "test-clock")]
    if r.network_id == INDEX_NETWORK && preview(r) && r.runs(0x1006, 1) {
        return true;
    }
    r.joint_19()
        && !preview(r)
        && [0x1010, 0x1012, 0x1013].iter().all(|&op| r.runs(op, 1))
        && [0x1006, 0x1011, 0x1014, 0x1018].iter().all(|&op| !r.runs(op, 1))
}
pub fn index_hold(r: &Rules) -> bool {
    r.joint_version() == 19 && r.currency_asset == crate::ids::asset_fake6529() && index_enabled(r)
}

/// The ordinary row has only the original channel operations. Keep
/// its lifecycle independent of ticket keys and provider collateral.
pub fn channel_cap(r: &Rules) -> bool {
    index_hold(r) && !preview(r)
}

pub fn preview(r: &Rules) -> bool {
    if !matches!(r.joint_version(), 19 | 20) || r.rule_set.is_l() {
        return false;
    }
    r.private_base_19() || r.private_full_19()
}
pub fn nested() -> Vec<(&'static str, Fields)> {
    vec![
        (
            "PayKeyAdd",
            vec![("keyType", U(8)), ("key", B(32)), ("expiresAt", U(64)), ("cap", U(128)), ("expiresAtSeconds", U(64))],
        ),
        (
            "TicketItem",
            vec![
                ("depositId", B(32)),
                ("provider", B(32)),
                ("faceValue", U(128)),
                ("minPaid", U(128)),
                ("winProb", U(64)),
                ("nonce", U(64)),
                ("expiresAt", U(64)),
                ("receiptRef", B(32)),
                ("providerRand", B(32)),
                ("keyIndex", U(8)),
                ("sig", Ty::Bytes(65)),
            ],
        ),
    ]
}
pub fn fields(code: u16) -> Option<Fields> {
    let list = |t, n| Ty::List(Box::new(t), n);
    let keys = || list(Ty::Struct("PayKeyAdd"), 4);
    Some(match code {
        0x1006 | 0x1008 => vec![("amount", U(128))],
        0x1007 => vec![],
        0x1011 => {
            vec![("channelId", B(32)), ("amount", U(128)), ("newExpiresAt", U(64)), ("newExpiresAtSeconds", U(64))]
        }
        0x1014 => vec![("channelId", B(32))],
        0x1016 => vec![("objectKind", U(8)), ("objectId", B(32)), ("addKeys", keys()), ("removeKeys", list(U(8), 8))],
        0x1018 => vec![
            ("depositId", B(32)),
            ("assetId", B(32)),
            ("funds", U(128)),
            ("reserve", U(128)),
            ("keys", keys()),
            ("providerScope", Ty::Set(Box::new(B(32)), 8)),
        ],
        0x1019 | 0x101a => vec![("depositId", B(32))],
        0x101b => vec![("items", list(Ty::Struct("TicketItem"), 10))],
        _ => return None,
    })
}
fn registry() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(|| {
        let mut types = nested();
        types.push((
            "AiTicket",
            vec![
                ("depositId", B(32)),
                ("provider", B(32)),
                ("networkId", B(32)),
                ("faceValue", U(128)),
                ("winProb", U(64)),
                ("providerRandHash", B(32)),
                ("nonce", U(64)),
                ("expiresAt", U(64)),
                ("expiresAtSeconds", U(64)),
                ("receiptRef", B(32)),
            ],
        ));
        Registry::with_structs(types)
    })
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub kind: u8,
    pub key: B32,
    pub expires: u64,
    pub cap: u128,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket {
    pub id: B32,
    pub provider: B32,
    pub face: u128,
    pub minimum: u128,
    pub prob: u64,
    pub nonce: u64,
    pub expires: u64,
    pub receipt: B32,
    pub rand: B32,
    pub index: u8,
    pub sig: Vec<u8>,
}
impl Ticket {
    pub fn digest(&self, network: &B32) -> B32 {
        let v = Value::Struct(vec![
            Value::b32(&self.id),
            Value::b32(&self.provider),
            Value::b32(network),
            Value::Uint(self.face),
            Value::Uint(self.prob.into()),
            Value::b32(&keccak256(&self.rand)),
            Value::Uint(self.nonce.into()),
            Value::Uint(self.expires.into()),
            Value::Uint((self.expires / 1000).into()),
            Value::b32(&self.receipt),
        ]);
        let h = registry().hash_struct("AiTicket", &v).expect("fixed ticket fields");
        keccak256_parts(&[b"\x19\x01", &crate::ai_ops::grant_domain_separator(), &h])
    }
    pub fn wins(&self) -> bool {
        let h = Abi::tagged("6529.AI.TicketWin.v1").bytes32(&keccak256(&self.sig)).bytes32(&self.rand).hash();
        u64::from_be_bytes(h[24..].try_into().expect("eight bytes")) < self.prob
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Payment {
    Bond(u128),
    Exit,
    WithdrawBond(u128),
    Topup(B32, u128, u64),
    Close(B32),
    Keys(u8, B32, Vec<Key>, Vec<u8>),
    Fund(B32, u128, u128, Vec<Key>, Vec<B32>),
    Unlock(B32),
    Withdraw(B32),
    Redeem(Vec<Ticket>),
}
const BAD: Reject = Reject::new(codes::MALFORMED);
fn word(v: &Value) -> Result<B32, Reject> {
    v.as_b32().ok_or(BAD)
}
fn num<T: TryFrom<u128>>(v: &Value) -> Result<T, Reject> {
    v.as_uint().ok_or(BAD)?.try_into().map_err(|_| BAD)
}
fn list(v: &Value) -> Result<&[Value], Reject> {
    v.as_list().ok_or(BAD)
}
fn rule(field: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, field, 0)
}
fn bound(field: u32) -> Reject {
    Reject::field(codes::FIELD_BOUND, field, 0)
}
fn nonzero(v: &Value, field: u32) -> Result<B32, Reject> {
    let w = word(v)?;
    if w == [0; 32] {
        Err(rule(field))
    } else {
        Ok(w)
    }
}
fn keys(values: &[Value], field: u32, deposit: bool) -> Result<Vec<Key>, Reject> {
    let mut out: Vec<Key> = vec![];
    for (i, v) in values.iter().enumerate() {
        let k = v.as_struct().ok_or(BAD)?;
        let key = Key { kind: num(&k[0])?, key: word(&k[1])?, expires: num(&k[2])?, cap: num(&k[3])? };
        let fail = |c| Reject::field(c, field, (i + 1) as u32);
        if !matches!(key.kind, 1 | 2) {
            return Err(fail(codes::BAD_ENUM));
        }
        if !ai_channels::is_voucher_key(key.kind, &key.key)
            || out.iter().any(|old| old.kind == key.kind && old.key == key.key)
        {
            return Err(fail(codes::FIELD_RULE));
        }
        out.push(key);
    }
    // A malformed key anywhere in the list takes precedence over its terms.
    for (i, (key, v)) in out.iter().zip(values).enumerate() {
        let k = v.as_struct().ok_or(BAD)?;
        let fail = |c| Reject::field(c, field, (i + 1) as u32);
        if deposit && !(1..=SUPPLY_CAP).contains(&key.cap) {
            return Err(fail(codes::FIELD_BOUND));
        }
        if (!deposit && (key.cap != 0 || key.expires != 0)) || num::<u64>(&k[4])? != key.expires / 1000 {
            return Err(fail(codes::FIELD_RULE));
        }
    }
    Ok(out)
}
fn ticket(v: &Value, signer: B32, i: u32) -> Result<Ticket, Reject> {
    let f = v.as_struct().ok_or(BAD)?;
    let t = Ticket {
        id: word(&f[0])?,
        provider: word(&f[1])?,
        face: num(&f[2])?,
        minimum: num(&f[3])?,
        prob: num(&f[4])?,
        nonce: num(&f[5])?,
        expires: num(&f[6])?,
        receipt: word(&f[7])?,
        rand: word(&f[8])?,
        index: num(&f[9])?,
        sig: f[10].as_bytes().ok_or(BAD)?.to_vec(),
    };
    let fail = |c| Reject::field(c, 1, i);
    if t.id == [0; 32] || t.provider != signer {
        return Err(fail(codes::FIELD_RULE));
    }
    if !(1..=SUPPLY_CAP).contains(&t.face) || t.minimum > t.face || !(1..=1 << 62).contains(&t.prob) {
        return Err(fail(codes::FIELD_BOUND));
    }
    ai_channels::check_sig_form(&t.sig, 1).map_err(|e| fail(e.code))?;
    if t.sig.len() == 64 {
        let r = curve25519_dalek::edwards::CompressedEdwardsY(t.sig[..32].try_into().map_err(|_| BAD)?);
        if r.decompress().is_none_or(|p| p.compress() != r) {
            return Err(fail(codes::FIELD_RULE));
        }
    }
    Ok(t)
}
pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    parse(code, body, h, rules).map(|_| ())
}
pub fn parse(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<Payment, Reject> {
    if !accounting(rules) || h.rule_version != rules.version || (!preview(rules) && !rules.runs(code, 1)) {
        return Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED));
    }
    if h.principal != [0; 32] || h.auth_ref != [0; 32] || h.key_type != 1 || !ai_channels::is_address_word(&h.key_id) {
        return Err(Reject::new(codes::HEADER_RULE));
    }
    let types = fields(code).ok_or(Reject::new(codes::UNKNOWN_OP))?;
    let f = body.as_struct().ok_or(BAD)?;
    if f.len() != types.len() {
        return Err(BAD);
    }
    let mut encoded = Vec::new();
    for ((_, ty), v) in types.iter().zip(f) {
        registry().encode(ty, v, &mut encoded).map_err(|_| BAD)?;
    }
    use Payment::*;
    Ok(match code {
        0x1006 | 0x1008 => {
            let n = num(&f[0])?;
            if !(1..=SUPPLY_CAP).contains(&n) {
                return Err(bound(1));
            }
            if code == 0x1006 {
                Bond(n)
            } else {
                WithdrawBond(n)
            }
        }
        0x1007 => Exit,
        0x1011 => {
            let id = nonzero(&f[0], 1)?;
            let amount = num(&f[1])?;
            let expires = num::<u64>(&f[2])?;
            if amount > SUPPLY_CAP {
                return Err(bound(2));
            }
            if num::<u64>(&f[3])? != expires / 1000 {
                return Err(rule(4));
            }
            Topup(id, amount, expires)
        }
        0x1014 => Close(nonzero(&f[0], 1)?),
        0x1016 => {
            let kind = num::<u8>(&f[0])?;
            if !matches!(kind, 1 | 2) {
                return Err(Reject::field(codes::BAD_ENUM, 1, 0));
            }
            let id = nonzero(&f[1], 2)?;
            let add = keys(list(&f[2])?, 3, kind == 2)?;
            let remove = list(&f[3])?.iter().map(num).collect::<Result<Vec<u8>, _>>()?;
            if add.is_empty() && remove.is_empty() {
                return Err(rule(3));
            }
            for (i, k) in remove.iter().enumerate() {
                if remove[..i].contains(k) {
                    return Err(Reject::field(codes::FIELD_RULE, 4, (i + 1) as u32));
                }
            }
            Keys(kind, id, add, remove)
        }
        0x1018 => {
            let id = word(&f[0])?;
            if word(&f[1])? != rules.currency_asset {
                return Err(rule(2));
            }
            let funds = num::<u128>(&f[2])?;
            let reserve = num::<u128>(&f[3])?;
            if funds > SUPPLY_CAP {
                return Err(bound(3));
            }
            if reserve > SUPPLY_CAP {
                return Err(bound(4));
            }
            if funds + reserve == 0 {
                return Err(rule(3));
            }
            let add = list(&f[4])?;
            let scope = list(&f[5])?.iter().map(word).collect::<Result<Vec<_>, _>>()?;
            if id == [0; 32] {
                if funds + reserve < rules.ch_min_deposit {
                    return Err(bound(3));
                }
                if add.is_empty() {
                    return Err(rule(5));
                }
            } else {
                if !add.is_empty() {
                    return Err(rule(5));
                }
                if !scope.is_empty() {
                    return Err(rule(6));
                }
            }
            let add = keys(add, 5, true)?;
            if id == [0; 32] && scope.is_empty() {
                return Err(bound(6));
            }
            for (i, p) in scope.iter().enumerate() {
                if !ai_channels::is_address_word(p) || *p == h.key_id || i > 0 && scope[i - 1] >= *p {
                    return Err(Reject::field(codes::FIELD_RULE, 6, (i + 1) as u32));
                }
            }
            Fund(id, funds, reserve, add, scope)
        }
        0x1019 => Unlock(nonzero(&f[0], 1)?),
        0x101a => Withdraw(nonzero(&f[0], 1)?),
        0x101b => {
            let items = list(&f[0])?;
            if items.is_empty() {
                return Err(bound(1));
            }
            Redeem(
                items.iter().enumerate().map(|(i, t)| ticket(t, h.key_id, (i + 1) as u32)).collect::<Result<_, _>>()?,
            )
        }
        _ => return Err(Reject::new(codes::UNKNOWN_OP)),
    })
}
// Reserve for all slots, all ten signatures and the queue entries each item can add.
pub fn op_work(code: u16) -> Option<u64> {
    op_work_at(code, crate::work::TrialQuotes::W1)
}

pub(crate) fn op_work_at(code: u16, quotes: crate::work::TrialQuotes) -> Option<u64> {
    // The retirement walk reads a marker and, on first use, its head.
    // A ticket batch touches at most ten deposits, ten totals and ten digests.
    let writes = match code {
        0x1006..=0x1008 | 0x1016 | 0x1019 | 0x101a => 1,
        0x1011 | 0x1014 => 3,
        0x1018 => 2,
        0x101b => 30,
        _ => return None,
    };
    let base = match code {
        0x1006 | 0x1008 => 80_000,
        0x1007 => 1_200_000,
        0x1011 | 0x1014 | 0x1019 | 0x101a => 120_000,
        0x1016 | 0x1018 => 320_000,
        0x101b => 1_400_000,
        _ => return None,
    };
    Some(base + writes * quotes.retirement_write)
}
// Includes retirement markers (up to 242 bytes each). At most three
// keys outside redemption. Redemption adds at most ten digests and one
// settlement, the deposits and totals being present at that point.
pub fn state_bytes(code: u16) -> Option<u64> {
    Some(match code {
        0x1006 | 0x1008 => 4096,
        0x1007 => 32_768,
        0x1011 | 0x1016 | 0x1018 => 8192,
        // Closing can create a channel sidecar and its marker, an expiry
        // entry, or the buyer balance. Existing positions only shrink.
        0x1014 => 4096,
        // Unlock changes two fixed-width fields. Withdrawal deletes the
        // deposit, can restore a balance (151) and update the total.
        // Include a first retirement marker and head (242) in both.
        0x1019 | 0x101a => 512,
        0x101b => 40_960,
        _ => return None,
    })
}
