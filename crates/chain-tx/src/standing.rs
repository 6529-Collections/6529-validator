//! Standing payments and stores. Direct-wallet profile only.
//! Body order and limits follow the transaction catalogue, ST.3 and ST.6.

use crate::codes::Reject;
use crate::hash::{B32, ZERO32};
use crate::header::TxHeader;
use crate::rules::Rules;
use crate::schema::{Fields, Ty, Value};

pub const OPEN: u16 = 0x0b10;
pub const TOPUP: u16 = 0x0b11;
pub const STOP: u16 = 0x0b12;
pub const JOIN: u16 = 0x0b13;
pub const PROVE: u16 = 0x0b14;
pub const CLAIM: u16 = 0x0b15;
pub const LEAVE: u16 = 0x0b16;
pub const CREATE: u16 = 0x0b17;
pub const MOVE: u16 = 0x0b18;
pub const FOLLOW: u16 = 0x0b19;

pub fn enabled(r: &Rules) -> bool {
    r.joint_19()
        && (OPEN..=MOVE).all(|op| r.runs(op, 1))
        // The dormant currency switch inherits the table but keeps FOLLOW closed.
        && (!r.runs(FOLLOW, 1)
            || crate::actions::active(r)
            || (r.version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION
                && !r.accepts_op(FOLLOW, 1)))
}
const MAX: u128 = 21_000_000_000_000_000_000_000_000_000;

fn list(ty: Ty) -> Ty {
    Ty::List(Box::new(ty), 16)
}

pub fn nested() -> Vec<(&'static str, Fields)> {
    use Ty::*;
    vec![
        ("ConditionNode", vec![("op", Uint(8)), ("inputs", list(Uint(8))), ("arg", Bytes(74))]),
        ("ClaimItem", vec![("standingId", BytesN(32)), ("day", Uint(32))]),
    ]
}

pub fn fields(code: u16) -> Option<Fields> {
    use Ty::*;
    let id = ("standingId", BytesN(32));
    let store = ("storeId", BytesN(32));
    let root = ("storeRoot", BytesN(32));
    let cid = ("cid", Bytes(64));
    let len = ("storeBytes", Uint(64));
    let evidence = ("evidence", Bytes(32868));
    Some(match code {
        OPEN => vec![
            ("assetId", BytesN(32)),
            ("rate", Uint(128)),
            ("seats", Uint(16)),
            ("mode", Uint(8)),
            ("deposit", Uint(128)),
            store,
            ("newStore", Bytes(108)),
            ("flags", Uint(8)),
            ("condition", list(Struct("ConditionNode"))),
            ("watchers", list(BytesN(32))),
            ("note", BytesN(32)),
        ],
        TOPUP => vec![id, ("amount", Uint(128))],
        STOP => vec![id],
        JOIN => vec![
            id,
            ("act", Uint(8)),
            ("seat", Uint(16)),
            ("subject", BytesN(32)),
            ("serves", Uint(8)),
            ("serveDoc", BytesN(32)),
            ("proof", Bytes(2429)),
            evidence,
        ],
        PROVE => vec![("items", Bytes(14578))],
        CLAIM => vec![("items", list(Struct("ClaimItem"))), evidence],
        LEAVE => vec![("standingIds", list(BytesN(32)))],
        CREATE => vec![
            cid,
            root,
            len,
            ("auditDays", Uint(8)),
            ("openToAll", Uint(8)),
            ("follows", BytesN(32)),
            ("leafHash", BytesN(32)),
            ("wakeSeq", Uint(64)),
        ],
        MOVE => vec![store, cid, root, len],
        _ => return None,
    })
}

// Conservative admission caps. Claim and leave include sixteen reads and settlements.
pub fn op_work(code: u16) -> Option<u64> {
    op_work_at(code, crate::work::TrialQuotes::W1)
}

pub(crate) fn op_work_at(code: u16, quotes: crate::work::TrialQuotes) -> Option<u64> {
    Some(match code {
        OPEN => 41600,
        TOPUP => quotes.standing_topup,
        STOP => 14200,
        JOIN => 95000,
        PROVE => 160000,
        CLAIM => 1050000,
        LEAVE => 300000,
        CREATE => 18200,
        MOVE => 23700,
        _ => return None,
    })
}
pub fn state_bytes(code: u16) -> Option<u64> {
    Some(match code {
        OPEN => crate::work::TrialQuotes::W1.standing_open_bytes,
        TOPUP => 151,
        STOP => 600,
        JOIN => 1350,
        PROVE => 900,
        CLAIM => 151,
        LEAVE => 151,
        CREATE => 900,
        MOVE => 128,
        _ => return None,
    })
}

fn field(code: u16, f: u32) -> Reject {
    Reject::field(code, f, 0)
}
fn bad(f: u32) -> Reject {
    field(0x010d, f)
}
fn bound(ok: bool, f: u32) -> Result<(), Reject> {
    if ok {
        Ok(())
    } else {
        Err(field(0x0109, f))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub cid: [u8; 36],
    pub root: B32,
    pub size: u64,
}

fn version(cid: &[u8], root: B32, size: u128, f: u32) -> Result<Version, Reject> {
    let invalid = |i| field(0x2b12, if f == 7 { 7 } else { f + i });
    if cid.len() != 36 || !matches!(cid[..4], [1, 0x55 | 0x70, 0x12, 0x20]) {
        return Err(invalid(0));
    }
    if root == ZERO32 {
        return Err(invalid(1));
    }
    if !(1 << 20..=1 << 41).contains(&size) {
        return Err(invalid(2));
    }
    Ok(Version { cid: cid.try_into().map_err(|_| invalid(0))?, root, size: size as u64 })
}

pub fn frozen(b: &[u8]) -> Result<Version, Reject> {
    if b.len() != 80 || b[..4] != 36u32.to_be_bytes() {
        return Err(bad(7));
    }
    version(
        &b[4..40],
        b[40..72].try_into().map_err(|_| bad(7))?,
        u64::from_be_bytes(b[72..].try_into().map_err(|_| bad(7))?) as u128,
        7,
    )
}

pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if code == FOLLOW && crate::actions::active(rules) {
        return crate::actions::check(code, body, h, rules);
    }
    if rules.joint_19() {
        if !enabled(rules) || !(OPEN..=MOVE).contains(&code) || h.rule_version != rules.version {
            return Err(Reject::new(0x0106));
        }
        if h.key_type != 1 || h.auth_ref != ZERO32 {
            return Err(field(0x020d, 3));
        }
    }
    if h.principal == ZERO32 {
        return Err(field(0x020c, 2));
    }
    if !crate::devnet::wallet_entry(code, h, rules) {
        return Err(field(0x020d, 3));
    }
    if code == CLAIM && matches!(h.fee_mode, 1 | 2) {
        return Err(Reject::header(0x0309, 11));
    }
    let schema = fields(code).ok_or_else(|| Reject::new(0x0106))?;
    let mut types = nested();
    types.push(("StandingBody", schema.clone()));
    crate::schema::Registry::with_structs(types).encode_vec(&Ty::Struct("StandingBody"), body).map_err(|_| bad(0))?;
    let f = body.as_struct().filter(|a| a.len() == schema.len()).ok_or_else(|| bad(0))?;
    let id = |i: usize| f[i].as_b32().ok_or_else(|| bad(i as u32 + 1));
    let n = |i: usize| f[i].as_uint().ok_or_else(|| bad(i as u32 + 1));
    let bytes = |i: usize| f[i].as_bytes().ok_or_else(|| bad(i as u32 + 1));
    let count = |i: usize| f[i].as_list().filter(|x| x.len() <= 16).ok_or_else(|| field(0x0109, i as u32 + 1));
    if matches!(code, TOPUP | STOP | JOIN | MOVE) && id(0)? == ZERO32 {
        return Err(bad(1));
    }
    match code {
        OPEN => {
            if id(0)? != rules.currency_asset {
                return Err(bad(1));
            }
            let (rate, seats, mode, deposit) = (n(1)?, n(2)?, n(3)?, n(4)?);
            bound((1..=MAX).contains(&rate), 2)?;
            bound((1..=64).contains(&seats), 3)?;
            bound((1..=4).contains(&mode), 4)?;
            bound((1..=MAX).contains(&deposit), 5)?;
            if deposit < rate * seats * 7 {
                return Err(field(0x2b10, 5));
            }
            let fresh = bytes(6)?;
            let has_store = id(5)? != ZERO32 || !fresh.is_empty();
            if !fresh.is_empty() {
                if id(5)? != ZERO32 {
                    return Err(bad(7));
                }
                frozen(fresh)?;
            }
            let flags = n(7)?;
            if flags > 3 || !has_store && flags != 0 {
                return Err(bad(8));
            }
            let nodes = count(8)?;
            bound(!nodes.is_empty(), 9)?;
            let watchers = count(9)?;
            check_nodes(nodes, has_store, flags, watchers.len())?;
            let mut prior = ZERO32;
            for (i, w) in watchers.iter().enumerate() {
                let w = w.as_b32().ok_or_else(|| bad(10))?;
                if w <= prior || w == h.principal {
                    return Err(Reject::field(0x010d, 10, i as u32));
                }
                prior = w;
            }
            id(10)?;
        }
        TOPUP => bound((1..=MAX).contains(&n(1)?), 2)?,
        STOP => (),
        JOIN => {
            let act = n(1)?;
            if !(1..=5).contains(&act) {
                return Err(field(0x010a, 2));
            }
            if (matches!(act, 2 | 5) || act == 4 && id(3)? != ZERO32) && n(2)? != 0 {
                return Err(bad(3));
            }
            if act != 4 && id(3)? != ZERO32 {
                return Err(bad(4));
            }
            bound(n(4)? <= 2, 5)?;
            if matches!(act, 2 | 4) && n(4)? != 0 {
                return Err(bad(5));
            }
            if (n(4)? == 0) != (id(5)? == ZERO32) {
                return Err(bad(6));
            }
            if !bytes(6)?.is_empty() {
                if matches!(act, 2 | 4) {
                    return Err(bad(7));
                }
                proofs(bytes(6)?, true)?;
            }
            let entries = evidence(bytes(7)?)?;
            if act == 4 && !entries.is_empty() {
                return Err(bad(8));
            }
        }
        PROVE => {
            proofs(bytes(0)?, false)?;
        }
        CLAIM | LEAVE => {
            let items = count(0)?;
            bound(!items.is_empty(), 1)?;
            let mut prev = (ZERO32, 0);
            for (i, item) in items.iter().enumerate() {
                let fail = || Reject::field(0x010d, 1, i as u32);
                let pair = if code == CLAIM {
                    let [who, day] = item.as_struct().ok_or_else(fail)? else { return Err(fail()) };
                    (who.as_b32().ok_or_else(fail)?, day.as_uint().filter(|d| *d <= u32::MAX as u128).ok_or_else(fail)?)
                } else {
                    (item.as_b32().ok_or_else(fail)?, 0)
                };
                if pair.0 == ZERO32 || pair <= prev {
                    return Err(fail());
                }
                prev = pair;
            }
            if code == CLAIM {
                entries(bytes(1)?, items.len(), 2)?;
            }
        }
        CREATE | MOVE => {
            let start = usize::from(code == MOVE);
            let (cid, root, size) = (bytes(start)?, id(start + 1)?, n(start + 2)?);
            if code == MOVE && size == 0 {
                if !cid.is_empty() {
                    return Err(bad(2));
                }
                if root != ZERO32 {
                    return Err(bad(3));
                }
            } else {
                version(cid, root, size, start as u32 + 1)?;
            }
            if code == CREATE {
                bound((1..=14).contains(&n(3)?), 4)?;
                bound(n(4)? <= 1, 5)?;
                if id(5)? != ZERO32 {
                    return Err(bad(6));
                }
                if id(6)? != ZERO32 {
                    return Err(bad(7));
                }
                if n(7)? != 0 {
                    return Err(bad(8));
                }
            }
        }
        _ => return Err(Reject::new(0x0106)),
    }
    Ok(())
}

/// Hash a whitened segment, a path node or the store root.
pub fn sha(bytes: &[u8]) -> B32 {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

// This preview reads live TDH and storage. Unknown condition kinds cannot grant a seat.
fn check_nodes(nodes: &[Value], store: bool, flags: u128, watchers: usize) -> Result<(), Reject> {
    let mut signers = 0usize;
    let mut named = false;
    let mut used = [false; 16];
    let mut depth = [1u8; 16];
    let mut storage = None;
    let mut costs = [false; 16];
    for (i, v) in nodes.iter().enumerate() {
        let fail = || Reject::field(0x2b11, 9, i as u32);
        let [op, list, arg] = v.as_struct().ok_or_else(fail)? else { return Err(fail()) };
        let op = op.as_uint().ok_or_else(fail)?;
        let inputs = list.as_list().ok_or_else(fail)?;
        let a = arg.as_bytes().ok_or_else(fail)?;
        if matches!(op, 2..=4) {
            if inputs.is_empty() || inputs.len() > 16 {
                return Err(fail());
            }
            if op == 4 {
                if a.len() != 1 || a[0] == 0 || a[0] as usize > inputs.len() {
                    return Err(fail());
                }
            } else if !a.is_empty() {
                return Err(fail());
            }
            let mut last = None;
            for x in inputs {
                let j = x.as_uint().filter(|v| *v < i as u128).ok_or_else(fail)? as usize;
                if used[j] || last.is_some_and(|k| k >= j) {
                    return Err(fail());
                }
                used[j] = true;
                last = Some(j);
                depth[i] = depth[i].max(depth[j] + 1);
            }
            if depth[i] > 4 {
                return Err(fail());
            }
        } else {
            if !inputs.is_empty() {
                return Err(fail());
            }
            match op {
                32 if a.is_empty() && storage.is_none() => storage = Some(i),
                33 if a.len() == 8 && a != [0; 8] => costs[i] = true,
                35 | 36 if a.len() == if op == 35 { 44 } else { 12 } => {
                    let n = a.len();
                    if a[n - 12..n - 4] == [0; 8] {
                        return Err(fail());
                    }
                    costs[i] = u32::from_be_bytes(a[n - 4..].try_into().map_err(|_| fail())?) >= 2;
                }
                37 if a.len() == 41
                    && (matches!(a[0], 1 | 2) && a[1..] == [0; 40] || a[0] == 3 && a[33..] == [0; 8]) => {}
                40 if a.len() == 74
                    && (a[40] == 1 && (1..=16).contains(&a[41]) && a[42..] == [0; 32]
                        || a[40] == 2 && a[41] == 0 && a[42..] != [0; 32]) => {}
                39 if a.len() == 47 && (1..=16).contains(&a[45]) && a[46] <= 1 => {
                    let k = usize::from(a[45]);
                    signers += k;
                    if signers > 16 {
                        return Err(fail());
                    }
                    match a[0] {
                        1 if a[1..45] == [0; 44] && k <= watchers => named = true,
                        2 => {}
                        3 if a[1..33] == [0; 32] && a[41..45] == [0; 4] => {}
                        _ => return Err(fail()),
                    }
                }
                38 if a.len() == 36 && a[32..] != [0; 4] => costs[i] = true,
                _ => return Err(fail()),
            }
        }
    }
    let invalid = Reject::field(0x2b11, 9, 0);
    if !named && watchers > 0 {
        return Err(invalid);
    }
    let root = nodes.len() - 1;
    if used[..root].contains(&false) || storage.is_some() != store {
        return Err(invalid);
    }
    if let Some(k) = storage {
        let r = nodes[root].as_struct().ok_or(invalid)?;
        let inputs = r[1].as_list().ok_or(invalid)?;
        let direct = |j: usize| inputs.iter().any(|x| x.as_uint() == Some(j as u128));
        if k != root && (r[0].as_uint() != Some(2) || !direct(k)) {
            return Err(invalid);
        }
        if flags & 2 == 0 && !(0..root).any(|j| costs[j] && direct(j)) {
            return Err(invalid);
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub segment: [u8; 64],
    pub path: Vec<B32>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub store: B32,
    pub day: u32,
    pub seq: u32,
    pub kind: u8,
    pub openings: Vec<Opening>,
}
/// A join supplies at most one entry per node, in ascending order.
pub fn evidence(bytes: &[u8]) -> Result<Vec<(u8, &[u8])>, Reject> {
    Ok(entries(bytes, 1, 8)?.into_iter().map(|(_, node, d)| (node, d)).collect())
}

pub type Entry<'a> = (u8, u8, &'a [u8]);
pub fn entries(mut bytes: &[u8], items: usize, field: u32) -> Result<Vec<Entry<'_>>, Reject> {
    let mut out = vec![];
    if bytes.is_empty() {
        return Ok(out);
    }
    let err = bad(field);
    let (count, rest) = bytes.split_at_checked(4).ok_or(err)?;
    let n = u32::from_be_bytes(count.try_into().map_err(|_| err)?);
    if !(1..=16).contains(&n) {
        return Err(err);
    }
    bytes = rest;
    let mut prev = None;
    for _ in 0..n {
        let (header, rest) = bytes.split_at_checked(6).ok_or(err)?;
        let node = header[1];
        let len = u32::from_be_bytes(header[2..].try_into().map_err(|_| err)?) as usize;
        let key = (header[0], node);
        if key.0 as usize >= items || node >= 16 || prev.is_some_and(|i| i >= key) || len > 2048 {
            return Err(err);
        }
        let (proof, tail) = rest.split_at_checked(len).ok_or(err)?;
        bytes = tail;
        out.push((key.0, node, proof));
        prev = Some(key)
    }
    if !bytes.is_empty() {
        return Err(err);
    }
    Ok(out)
}
/// Price the maximum possible number of watcher signatures before state reads.
/// No other evidence, including an allowlist path, can trigger a recovery.
pub fn evidence_work(code: u16, body: &Value) -> u64 {
    let (i, n, f) = match code {
        JOIN => (7, 1, 8),
        CLAIM => (1, 16, 2),
        _ => return 0,
    };
    let Some(data) = body.as_struct().and_then(|s| s.get(i)).and_then(Value::as_bytes) else { return 0 };
    let Ok(parts) = entries(data, n, f) else { return 0 };
    parts
        .into_iter()
        .map(|(_, _, d)| {
            let Some((count, t)) = d.split_at_checked(4) else { return 0 };
            let k = t.len() / 109;
            if t.len() == 109 * k && (1..=16).contains(&k) && count == (k as u32).to_be_bytes() {
                120000 * k as u64
            } else {
                0
            }
        })
        .sum()
}
struct Input<'a>(&'a [u8]);
impl Input<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (a, b) = self.0.split_at_checked(N)?;
        self.0 = b;
        a.try_into().ok()
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take()?))
    }
    fn proof(&mut self, join: bool) -> Option<Proof> {
        let store = self.take()?;
        let day = self.u32()?;
        let seq = self.u32()?;
        let kind = self.take::<1>()?[0];
        if store == ZERO32 || !(1..=4).contains(&kind) || join != (kind == 1) {
            return None;
        }
        let n = self.u32()?;
        if n != if kind <= 2 { 2 } else { 1 } {
            return None;
        }
        let mut openings = Vec::new();
        for _ in 0..n {
            if self.u32()? != 64 {
                return None;
            }
            let segment = self.take()?;
            let m = self.u32()?;
            if m > 35 {
                return None;
            }
            let path = (0..m).map(|_| self.take()).collect::<Option<Vec<_>>>()?;
            openings.push(Opening { segment, path });
        }
        Some(Proof { store, day, seq, kind, openings })
    }
}

pub fn proofs(bytes: &[u8], join: bool) -> Result<Vec<Proof>, Reject> {
    let mut r = Input(bytes);
    let f = if join { 7 } else { 1 };
    let count = if join { 1 } else { r.u32().ok_or_else(|| bad(f))? };
    bound((1..=6).contains(&count), f)?;
    let mut prev = (ZERO32, 0);
    let mut out = Vec::new();
    for i in 0..count {
        let err = Reject::field(0x010d, f, i);
        let p = r.proof(join).ok_or(err)?;
        if (p.store, p.day) <= prev {
            return Err(err);
        }
        prev = (p.store, p.day);
        out.push(p);
    }
    if !r.0.is_empty() {
        return Err(bad(f));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Reader, Registry};
    #[test]
    fn ce_claim() {
        let mut names = nested();
        names.push(("StandingClaimBody", fields(CLAIM).unwrap()));
        let r = Registry::with_structs(names);
        let item = Value::Struct(vec![Value::b32(&[9; 32]), Value::Uint(1)]);
        let b = Value::Struct(vec![Value::List(vec![item.clone()]), Value::Bytes(vec![])]);
        let ty = Ty::Struct("StandingClaimBody");
        let bytes = r.encode_vec(&ty, &b).unwrap();
        assert_eq!(bytes, [&1u32.to_be_bytes()[..], &[9; 32], &1u32.to_be_bytes(), &0u32.to_be_bytes()].concat());
        assert_eq!(r.decode(&ty, &mut Reader::new(&bytes)).unwrap(), b);
        assert_eq!(
            r.encode_type("StandingClaimBody"),
            "StandingClaimBody(ClaimItem[] items,bytes evidence)ClaimItem(bytes32 standingId,uint32 day)"
        );
        let h = TxHeader { principal: [1; 32], key_type: 1, ..Default::default() };
        let dup = Value::Struct(vec![Value::List(vec![item.clone(), item]), Value::Bytes(vec![])]);
        assert_eq!(check(CLAIM, &dup, &h, &Rules::with_later_ops([1; 32])), Err(Reject::field(0x010d, 1, 1)));
    }
    #[test]
    fn proof_bounds() {
        let mut b = [
            &1u32.to_be_bytes()[..],
            &[1; 32],
            &2u32.to_be_bytes(),
            &1u32.to_be_bytes(),
            &[3],
            &1u32.to_be_bytes(),
            &64u32.to_be_bytes(),
            &[3; 64],
            &14u32.to_be_bytes(),
            &[4; 448],
        ]
        .concat();
        assert_eq!(proofs(&b, false).unwrap()[0].openings[0].path.len(), 14);
        for i in 0..b.len() {
            assert!(proofs(&b[..i], false).is_err())
        }
        b.push(0);
        assert!(proofs(&b, false).is_err());
    }
}
