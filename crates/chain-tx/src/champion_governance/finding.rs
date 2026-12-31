//! A review is one signed request for one completed act. All unused
//! fields have a single encoding. Neither the payer nor the filer can
//! supply a reviewer, a recipient of a penalty, a draw or an amount to pay.
use super::{codes, Fields, Reject, Ty, Value, B32, ZERO32};
use crate::{hash::Abi, schema::Reader};

pub const CODE: u16 = 0x1114;
pub const MAX_PATH: u32 = 20;
pub const JOIN: u8 = 1;
pub const LEAVE: u8 = 2;
pub const REQUEST: u8 = 3;
pub const NEXT: u8 = 4;
pub const REVOKE: u8 = 5;
pub const FILE: u8 = 6;
pub const WAKE: u8 = 1;
pub const RECHECK: u8 = 2;
pub const PLANT: u8 = 3;
pub const APPROVE: u8 = 1;
pub const REJECT: u8 = 2;
pub const BREACH: u8 = 3;

pub fn fields() -> Fields {
    use Ty::{Bytes, BytesN, Uint};
    vec![
        ("championId", BytesN(32)),
        ("action", Uint(8)),
        ("source", Uint(8)),
        ("actDigest", BytesN(32)),
        ("requestId", BytesN(32)),
        ("sampleBps", Uint(16)),
        ("quantity", Uint(8)),
        ("maxCost", Uint(128)),
        ("expiresAt", Uint(64)),
        ("evidence", Bytes(1024)),
    ]
}

#[derive(Debug)]
pub struct Request {
    pub asset: B32,
    pub version: u32,
    pub number: u64,
    pub position: u16,
    pub recipient: B32,
    pub amount: u128,
    pub memory: B32,
    pub mandate: u32,
    pub act_expiry: u64,
    pub poster: B32,
    pub index: u32,
    pub path: Vec<B32>,
}
#[derive(Debug, Clone)]
pub struct Report {
    pub verdict: u8,
    pub reasons: B32,
    pub signatures: Vec<[u8; 64]>,
}
#[derive(Debug)]
pub struct Form {
    pub champion: B32,
    pub action: u8,
    pub source: u8,
    pub digest: B32,
    pub request: B32,
    pub rate: u16,
    pub max_cost: u128,
    pub expires: u64,
    pub key_index: Option<u16>,
    pub terms: Option<Request>,
    pub report: Option<Report>,
}
fn bad() -> Reject {
    Reject::field(codes::FIELD_RULE, 10, 0)
}
fn malformed(_: u16) -> Reject {
    Reject::new(codes::MALFORMED)
}
fn terms(r: &mut Reader<'_>) -> Result<Request, Reject> {
    let mut t = Request {
        asset: r.b32().map_err(malformed)?,
        version: r.u32().map_err(malformed)?,
        number: r.u64().map_err(malformed)?,
        position: r.u16().map_err(malformed)?,
        recipient: r.b32().map_err(malformed)?,
        amount: r.u128().map_err(malformed)?,
        memory: r.b32().map_err(malformed)?,
        mandate: r.u32().map_err(malformed)?,
        act_expiry: r.u64().map_err(malformed)?,
        poster: r.b32().map_err(malformed)?,
        index: r.u32().map_err(malformed)?,
        path: vec![],
    };
    if [t.recipient, t.memory, t.poster].contains(&ZERO32)
        || t.poster[..12] != [0; 12]
        || t.amount == 0
        || t.version == 0
        || t.index >= 1 << MAX_PATH
    {
        return Err(bad());
    }
    while r.remaining() != 0 {
        if t.path.len() >= MAX_PATH as usize {
            return Err(bad());
        }
        t.path.push(r.b32().map_err(malformed)?)
    }
    Ok(t)
}
fn report(r: &mut Reader<'_>, source: u8) -> Result<Report, Reject> {
    let verdict = r.u8().map_err(malformed)?;
    let reasons = r.b32().map_err(malformed)?;
    if reasons == ZERO32 || !matches!(verdict, APPROVE | REJECT | BREACH) || (source != WAKE && verdict == BREACH) {
        return Err(bad());
    }
    let mut signatures = Vec::new();
    for _ in 0..if source == RECHECK { 2 } else { 1 } {
        let sig: [u8; 64] = r.take(64).map_err(malformed)?.try_into().map_err(|_| bad())?;
        if sig == [0; 64] || signatures.contains(&sig) {
            return Err(bad());
        }
        signatures.push(sig)
    }
    Ok(Report { verdict, reasons, signatures })
}
pub fn parse(body: &Value) -> Result<Form, Reject> {
    let Some([id, action, source, digest, request, bps, quantity, cost, expiry, evidence]) = body.as_struct() else {
        return Err(Reject::new(codes::MALFORMED));
    };
    let byte = |v: &Value| v.as_uint().and_then(|n| u8::try_from(n).ok()).ok_or_else(bad);
    let mut f = Form {
        champion: id.as_b32().filter(|id| *id != ZERO32).ok_or_else(bad)?,
        action: byte(action)?,
        source: byte(source)?,
        digest: digest.as_b32().ok_or_else(bad)?,
        request: request.as_b32().ok_or_else(bad)?,
        rate: bps.as_uint().and_then(|n| u16::try_from(n).ok()).ok_or_else(bad)?,
        max_cost: cost.as_uint().ok_or_else(bad)?,
        expires: expiry.as_uint().and_then(|n| u64::try_from(n).ok()).ok_or_else(bad)?,
        key_index: None,
        terms: None,
        report: None,
    };
    let mut r = Reader::new(evidence.as_bytes().filter(|b| b.len() <= 1024).ok_or_else(bad)?);
    if !(JOIN..=FILE).contains(&f.action) {
        return Err(bad());
    }
    if f.action <= LEAVE {
        if f.source != 0 || f.digest != ZERO32 || f.request != ZERO32 {
            return Err(bad());
        }
    } else if !matches!(f.source, WAKE | RECHECK | PLANT)
        || f.digest == ZERO32
        || (f.action == REQUEST) != (f.request == ZERO32)
    {
        return Err(bad());
    }
    if f.action == REQUEST {
        if !(1..=10_000).contains(&f.rate) || byte(quantity)? != 1 || f.max_cost == 0 || f.expires == 0 {
            return Err(bad());
        }
        f.terms = Some(terms(&mut r)?);
    } else if f.rate != 0 || byte(quantity)? != 0 || f.max_cost != 0 || f.expires != 0 {
        return Err(bad());
    }
    if f.action == JOIN {
        f.key_index = Some(r.u16().map_err(malformed)?);
    }
    if f.action == FILE {
        f.report = Some(report(&mut r, f.source)?)
    }
    r.finish().map_err(malformed)?;
    Ok(f)
}

/// W1 prices the wallet envelope and the same ordinary decode as a
/// Champion list change. The driver prices the outer signature separately.
pub(crate) const BASE: u64 = crate::work::V6Signer::Wallet
    .envelope(crate::work::COLD_PRESENT_READ, crate::work::COLD_ABSENT_READ)
    + crate::work::champions::LIST_COMPUTE;

/// One command, bounded by its signed shape. The point-read adapter and
/// driver separately charge actual reads, embedded signatures and growth.
/// HASH is the existing AI voucher hash price, including its domain.
pub fn command_work(f: &Form, prices: &crate::work::Prices) -> Option<u64> {
    use crate::work::{ai_channels::HASH, champions::LIST_COMPUTE};
    const SEATS: u64 = crate::champion_keys::JOINT_SEATS as u64;
    const _: () = assert!(SEATS == 32);
    // Two retained setup lists. Each validator ID hashes the public key
    // and its tagged ID. Count one hash per 136-byte chunk of each
    // checksummed page, including its 31-byte domain and final pad.
    const PAGE: u64 = 150 + SEATS * (1 + 48 + 32 + 8 + 2);
    const SETUP: u64 = 2 * (2 * SEATS + (PAGE + 31 + 1).div_ceil(136));
    const LISTS: u64 = 2 * LIST_COMPUTE + SETUP * HASH;
    // Each eligible row derives its key and hashes the seat and accumulator.
    const ROWS: u64 = 8;
    const PAGE_HASHES: u64 = ROWS * 3;
    let (writes, hashes, setup) = match f.action {
        // Forward, reverse and head. Removal can move the last row.
        JOIN => (3, 0, 0),
        LEAVE => (5, 0, 0),
        REQUEST => {
            let path = u64::try_from(f.terms.as_ref()?.path.len()).ok()?;
            // Seven scoped keys (two grant, payer and shared references
            // each and one roster seed), act, leaf, root and roster hash.
            (ROWS + 3, PAGE_HASHES + 7 + 4 + path, LISTS)
        }
        // Five scoped keys across ticket lookup and snapshot update.
        NEXT => (ROWS + 2, PAGE_HASHES + 5, LISTS),
        REVOKE => (1, 4, 0),
        FILE => {
            let seats = if f.source == RECHECK { 2 } else { 1 };
            // Five scope hashes for load/store, scope and draw, eight
            // trials per offset (rate and seats), row keys, messages
            // and a separate invalid-payment challenge for a plant.
            let hashes = 5 + 2 + 8 * (1 + seats) + 2 * seats + u64::from(f.source == PLANT);
            // Nullifier, bar and pause/watch or second bar, result and
            // the two completion records. Never more than seven.
            (7, hashes, LISTS)
        }
        _ => return None,
    };
    prices.commit().checked_mul(writes)?.checked_add(hashes * HASH + setup)
}

/// Reserve a bounded page before admission. Execution charges just the
/// point reads and reviewer signatures actually reached, even on rejection.
/// Each owner can require two binding probes and two principal probes.
/// A service seat checks its principal, binding, owner, registration,
/// global and scoped bars (up to eight aliases under 0x061A), provider,
/// bond, serving key and key owner. Each roster member has two indexes.
pub(crate) fn admission_extra(body: &Value, prices: &crate::work::Prices) -> Option<u64> {
    const OWNER: u64 = 4;
    const SEAT: u64 = 1 + 1 + OWNER + 1 + 1 + (1 + 2 + 8) + 4;
    // Release, wake, founder, two prior records, current head validation
    // and both retained setups. Each of the two terms has at most 32
    // holders. Account for an authenticated live lookup per holder.
    const CONFLICTS: u64 = 13 + 2 * 32 * (2 * OWNER + 1) + 5 * OWNER;
    const PAGE: u64 = 8 * (2 + SEAT);
    const AUTH: u64 = 2;
    const ACTIVE: u64 = AUTH + 3 + 1 + 1 + OWNER;
    let f = parse(body).ok()?;
    // A second review also excludes the first reviewer's original
    // account, even if it has become another principal's second wallet.
    let conflicts = CONFLICTS + if f.source == RECHECK { OWNER } else { 0 };
    let (reads, signatures) = match f.action {
        JOIN => (AUTH + 2 + SEAT, 0),
        LEAVE => (AUTH + 2 + 2 * 2, 0),
        REQUEST => (AUTH + 8 + conflicts + PAGE, 0),
        NEXT => (ACTIVE + conflicts + PAGE, 0),
        REVOKE => (AUTH + 3, 0),
        FILE => {
            let n = if f.source == RECHECK { 2 } else { 1 };
            // Epoch mix, roster and authority, outcome, nullifier and both bars.
            (ACTIVE + 2 + n * (1 + SEAT) + conflicts + 4, n)
        }
        _ => return None,
    };
    reads
        .checked_mul(prices.read())?
        .checked_add(signatures * crate::work::ED25519_SIG_WORK)?
        .checked_add(command_work(&f, prices)?)
}

pub fn leaf(network: &B32, id: &B32, number: u64, digest: &B32, memory: &B32) -> B32 {
    Abi::tagged("6529.AI.ChampionWake.v1")
        .bytes32(network)
        .bytes32(id)
        .uint(number.into())
        .bytes32(digest)
        .bytes32(memory)
        .hash()
}
impl Report {
    /// A planted approval binds a test challenge with an impossible zero
    /// payment. It is never a payment signature or an executable act.
    pub fn message(&self, network: &B32, version: u32, f: &Form, draw: &B32, who: &B32, seat: usize) -> B32 {
        let mut challenge = Abi::tagged("6529.AI.ChampionFinding.v1")
            .bytes32(network)
            .uint(version.into())
            .bytes32(&f.champion)
            .bytes32(&f.digest)
            .bytes32(&f.request)
            .bytes32(draw)
            .uint(f.source.into())
            .uint(self.verdict.into())
            .bytes32(&self.reasons)
            .bytes32(who)
            .uint(seat as u128);
        if f.source == PLANT {
            challenge = challenge.bytes32(
                &Abi::tagged("6529.AI.ChampionInvalidPayment.v1")
                    .bytes32(&f.digest)
                    .bytes32(draw)
                    .bytes32(&ZERO32)
                    .uint(0)
                    .hash(),
            );
        }
        challenge.hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{header::TxHeader, ids, rules::Rules, versions, work::base_op_work_in};
    fn joined() -> Value {
        use Value::{Bytes, Struct, Uint as U};
        Struct(vec![
            Value::b32(&[1; 32]),
            U(1),
            U(0),
            Value::b32(&ZERO32),
            Value::b32(&ZERO32),
            U(0),
            U(0),
            U(0),
            U(0),
            Bytes(vec![0, 0]),
        ])
    }
    #[test]
    fn a_full_proof_and_two_terms_fit_the_first_chain_w1_budget() {
        use crate::work::{ENVELOPE_STATE_BYTES, SECP256K1_SIG_WORK};
        use Value::{Bytes, Struct, Uint as U};
        let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
        for n in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            rules.version = n;
            rules.define(versions::definition(n).unwrap());
            if let Some(p) = versions::entry_params(n) {
                rules.apply_params(&p).unwrap();
            }
            if n < 19 {
                continue;
            }
            if n == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                rules.currency_asset = ids::asset_6529();
                rules.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            }
            let mut evidence = vec![1; 174];
            evidence[138..150].fill(0);
            evidence[170..].fill(0);
            evidence.extend(vec![1; MAX_PATH as usize * 32]);
            let b = Struct(vec![
                Value::b32(&[1; 32]),
                U(REQUEST.into()),
                U(RECHECK.into()),
                Value::b32(&[2; 32]),
                Value::b32(&ZERO32),
                U(1),
                U(1),
                U(1),
                U(1),
                Bytes(evidence),
            ]);
            let reserve = admission_extra(&b, rules.prices()).unwrap();
            let price = command_work(&parse(&b).unwrap(), rules.prices()).unwrap();
            assert_eq!(reserve, price + 823 * rules.prices().read());
            let bytes = ENVELOPE_STATE_BYTES + super::super::state_bytes(CODE).unwrap();
            let op = BASE + reserve;
            let all = op + SECP256K1_SIG_WORK + bytes * u64::from(rules.state_ru_per_byte);
            assert!(all <= rules.max_tx_work, "{all} > {}", rules.max_tx_work);
            eprintln!("worst 1114 request v{n} base={BASE} command={price} op={op} all={all}");
        }
    }

    #[test]
    fn only_the_joint_wallet_profile_can_run_findings() {
        let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
        for version in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            rules.version = version;
            rules.define(versions::definition(version).unwrap());
            if let Some(p) = versions::entry_params(version) {
                rules.apply_params(&p).unwrap();
            }
            if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                rules.currency_asset = ids::asset_6529();
                rules.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            }
            assert_eq!(rules.accepts_op(CODE, 1), version >= 19);
            assert_eq!(base_op_work_in(CODE, &rules).is_some(), version >= 19);
            if version < 19 {
                continue;
            }
            let h = TxHeader {
                rule_version: version,
                key_type: 1,
                key_id: [2; 32],
                principal: [3; 32],
                fee_mode: 3,
                ..Default::default()
            };
            super::super::check(CODE, &joined(), &h, &rules).unwrap();
            for wrong in [
                TxHeader { principal: ZERO32, ..h.clone() },
                TxHeader { key_id: ZERO32, ..h.clone() },
                TxHeader { key_type: 2, ..h.clone() },
                TxHeader { rule_version: version - 1, ..h.clone() },
                TxHeader { auth_ref: [1; 32], ..h.clone() },
                TxHeader { sponsor_ref: [1; 32], ..h.clone() },
                TxHeader { fee_mode: 1, ..h.clone() },
            ] {
                assert!(super::super::check(CODE, &joined(), &wrong, &rules).is_err());
            }
            for case in 0..=7 {
                let mut wrong = rules.clone();
                match case {
                    0 => wrong.ops.retain(|&(op, _)| op != crate::champion_anchor::CODE),
                    1 => wrong.wallet_only_ops.retain(|&op| op != CODE),
                    2 => wrong.grant_ops.push(CODE),
                    3 => wrong.principal_zero_ops.push(CODE),
                    4 => wrong.principal_zero_only_ops.push(CODE),
                    5 => wrong.price_table = crate::rules::PriceTable::L,
                    6 => wrong.max_merged_aliases = 9,
                    _ => wrong.ops.retain(|&(op, _)| op != CODE),
                };
                assert!(!wrong.accepts_op(CODE, 1));
                assert!(base_op_work_in(CODE, &wrong).is_none());
                assert!(super::super::check(CODE, &joined(), &h, &wrong).is_err());
            }
        }
        let other = Rules::rule19_preview([3; 32]);
        assert!(!other.accepts_op(CODE, 1));
        assert!(base_op_work_in(CODE, &other).is_none());
    }
}
