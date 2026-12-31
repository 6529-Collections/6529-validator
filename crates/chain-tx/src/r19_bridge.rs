//! Bridge actions for the test rules. A NETWORK action has no signed envelope of its own.

use crate::bridge::AMOUNT_MAX;
use crate::codes::Reject;
use crate::hash::{word_address, B32, ZERO32};
use crate::rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION};
use crate::schema::{Fields, Ty, Value};
use Ty::{Address, BytesN, Uint};

pub const LIMIT: u16 = 0x0D05;
pub const REGISTER: u16 = 0x0D07;
pub const SET: u16 = 0x1305;
pub const MOVE: u16 = 0x1306;
pub const INVALID: Reject = Reject::new(0x0107);

pub fn network_structs() -> Vec<(&'static str, Fields)> {
    vec![(
        "LineSetting",
        vec![
            ("index", Uint(16)),
            ("kind", Uint(8)),
            ("remoteToken", BytesN(32)),
            ("contracts", Ty::List(Box::new(BytesN(32)), 3)),
            ("decimals", Uint(8)),
            ("symbol", Ty::Str(11)),
            ("cap", Uint(128)),
            ("minAmount", Uint(128)),
            ("status", Uint(8)),
        ],
    )]
}
pub fn network_fields(code: u16) -> Option<Fields> {
    Some(match code {
        CALL | VOID => return fields(code),
        LIMIT => vec![("line", Address), ("limit", Uint(8)), ("value", Uint(128))],
        REGISTER => vec![("registerLine", Uint(16)), ("register", Address), ("clear", Uint(8)), ("endAtSec", Uint(64))],
        SET => vec![("setting", Ty::Struct("LineSetting")), ("openRegister", Uint(16))],
        MOVE => vec![
            ("lineId", BytesN(32)),
            ("successor", BytesN(32)),
            ("registerLine", Uint(16)),
            ("withdraw", Uint(8)),
            ("openRegister", Uint(16)),
        ],
        _ => return None,
    })
}
/// A pending notice survives the currency change. The switch can finish
/// notices from its immediate predecessor, but cannot create or clear one
/// through a new proposal. Admission remains with `network::listed`.
pub fn registered_ends(r: &Rules) -> bool {
    r.network_id == crate::ids::NETWORK_ID_CHAIN_1
        && (crate::actions::active(r)
            || (r.version == FIRST_CHAIN_SWITCH_RULE_VERSION
                && crate::actions::candidate(r.version - 1)
                && r.joint_19()))
}

/// A bridge and its outstanding copies survive a currency change (NF6.10).
/// Use this for existing obligations only. New bridges and exports still
/// require the active settings and an admitted operation.
pub fn registered_mirrors(r: &Rules) -> bool {
    r.nft_bridge_settings()
        || (r.version == FIRST_CHAIN_SWITCH_RULE_VERSION
            && r.holds_key(crate::params::MAX_NFT_BRIDGES)
            && registered_ends(r))
}

/// At the dormant currency switch, only the exits of an existing pair
/// survive (NF6.10). The schedule forbids adding or replacing a pair at
/// this point. Its definition, the currency and the minimum accepted
/// header version are checked by registered_mirrors through joint_19.
pub fn prior_mirror_exit(code: u16, r: &Rules) -> bool {
    matches!(code, RETURN | RECLAIM)
        && r.version == FIRST_CHAIN_SWITCH_RULE_VERSION
        && registered_mirrors(r)
        && r.nft_bridges.iter().any(Option::is_some)
        && r.nft_bridge_faults().is_empty()
}

/// A first decision writes both RegisterEnd and HeldRegisters. Each new
/// row counts its key, its complete framed value and the 64-byte overhead.
pub fn network_work_in(code: u16, r: &Rules) -> Option<(u64, u64)> {
    let (work, bytes) = network_work(code)?;
    if code == REGISTER && registered_ends(r) {
        return Some((work, (4 + 12 + 64) + (2 + 8 + 64)));
    }
    Some((work, bytes))
}

/// Includes room for eight line reads, their contract windows, record edits and an expiry.
pub fn network_work(code: u16) -> Option<(u64, u64)> {
    match code {
        CALL => Some((102400, 945)),
        VOID => Some((95500, 805)),
        LIMIT => Some((500_000, 2048)),
        REGISTER => Some((300_000, 128)),
        SET => Some((500_000, 4096)),
        MOVE => Some((350_000, 2048)),
        _ => None,
    }
}
fn require(ok: bool, code: u16, field: u32) -> Result<(), Reject> {
    if ok {
        Ok(())
    } else {
        Err(Reject::field(code, field, 0))
    }
}
fn valid(b: bool, f: u32) -> Result<(), Reject> {
    require(b, 0x010D, f)
}
fn range(b: bool, f: u32) -> Result<(), Reject> {
    require(b, 0x0109, f)
}
fn variant(b: bool, f: u32) -> Result<(), Reject> {
    require(b, 0x010A, f)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    pub index: u16,
    pub kind: u8,
    pub remote: B32,
    pub contracts: Vec<B32>,
    pub decimals: u8,
    pub symbol: String,
    pub cap: u128,
    pub minimum: u128,
    pub status: u8,
    pub open: u16,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Lower { line: [u8; 20], limit: u8, value: u128 },
    End { register: u16, account: [u8; 20], clear: bool, at: u64 },
    Set(Setting),
    Move { line: B32, successor: B32, register: u16, withdraw: bool, open: u16 },
}
fn structure(v: &Value, len: usize) -> Result<&[Value], Reject> {
    v.as_struct().filter(|x| x.len() == len).ok_or(INVALID)
}
fn uint<T: TryFrom<u128>>(v: &Value) -> Result<T, Reject> {
    v.as_uint().and_then(|x| T::try_from(x).ok()).ok_or(INVALID)
}
fn word(v: &Value) -> Result<B32, Reject> {
    v.as_b32().ok_or(INVALID)
}
fn addr(v: &Value, f: u32) -> Result<[u8; 20], Reject> {
    let a: [u8; 20] = v.as_bytes().and_then(|b| b.try_into().ok()).ok_or(INVALID)?;
    valid(a != [0; 20], f)?;
    Ok(a)
}
fn address(w: &B32) -> bool {
    *w != ZERO32 && word_address(w).is_some()
}
pub fn network_action(code: u16, body: &Value) -> Result<Action, Reject> {
    Ok(match code {
        LIMIT => {
            let a = structure(body, 3)?;
            let line = addr(&a[0], 1)?;
            let limit = uint(&a[1])?;
            variant((1..=3).contains(&limit), 2)?;
            Action::Lower { line, limit, value: uint(&a[2])? }
        }
        REGISTER => {
            let a = structure(body, 4)?;
            let register = uint(&a[0])?;
            valid(register != 0, 1)?;
            let account = addr(&a[1], 2)?;
            let clear: u8 = uint(&a[2])?;
            variant(clear <= 1, 3)?;
            let at = uint(&a[3])?;
            valid((clear == 1) == (at != 0), 4)?;
            Action::End { register, account, clear: clear == 1, at }
        }
        SET => {
            let a = structure(body, 2)?;
            let b = structure(&a[0], 9)?;
            let kind = uint(&b[1])?;
            let status = uint(&b[8])?;
            variant(matches!(kind, 1 | 2) && matches!(status, 1 | 2), 1)?;
            let cap = uint(&b[6])?;
            let minimum = uint(&b[7])?;
            let list = b[3].as_list().ok_or(INVALID)?;
            range((1..=AMOUNT_MAX).contains(&cap) && minimum > 0 && (1..=3).contains(&list.len()), 1)?;
            let symbol = b[5].as_str().ok_or(INVALID)?;
            range(symbol.len() <= 11, 1)?;
            require(symbol.bytes().all(|c| c.is_ascii_alphanumeric()), 0x010B, 1)?;
            let remote = word(&b[2])?;
            let contracts = list.iter().map(word).collect::<Result<Vec<_>, _>>()?;
            valid((remote == ZERO32 || address(&remote)) && contracts.iter().all(address), 1)?;
            Action::Set(Setting {
                index: uint(&b[0])?,
                kind,
                remote,
                contracts,
                decimals: uint(&b[4])?,
                symbol: symbol.to_owned(),
                cap,
                minimum,
                status,
                open: uint(&a[1])?,
            })
        }
        MOVE => {
            let a = structure(body, 5)?;
            let line = word(&a[0])?;
            valid(line != ZERO32, 1)?;
            let successor = word(&a[1])?;
            valid(address(&successor), 2)?;
            let register = uint(&a[2])?;
            valid(register != 0, 3)?;
            let withdraw: u8 = uint(&a[3])?;
            variant(withdraw <= 1, 4)?;
            let open = uint(&a[4])?;
            valid((withdraw == 1) == (open == 0), 5)?;
            Action::Move { line, successor, register, withdraw: withdraw == 1, open }
        }
        _ => return Err(INVALID),
    })
}
pub fn network_check(code: u16, body: &Value) -> Result<(), Reject> {
    if matches!(code, CALL | VOID) {
        return parse_ethereum(code, body, None).map(drop);
    }
    network_action(code, body).map(drop)
}

#[cfg(test)]
mod network_tests {
    use super::*;
    use crate::hash::address_word;
    use crate::schema::Registry;
    #[test]
    fn proposal_bytes_are_canonical() {
        let mut types = network_structs();
        types.push(("BridgeLineMoveBody", network_fields(MOVE).unwrap()));
        let schema = Registry::with_structs(types);
        let to = address_word(&[0x55; 20]);
        let fields = vec![Value::b32(&[0x44; 32]), Value::b32(&to), Value::Uint(9), Value::Uint(0), Value::Uint(7)];
        let body = Value::Struct(fields.clone());
        assert!(network_check(MOVE, &body).is_ok());
        let bytes = schema.encode_vec(&Ty::Struct("BridgeLineMoveBody"), &body).unwrap();
        assert_eq!(bytes, [[0x44; 32].as_slice(), to.as_slice(), &[0, 9, 0, 0, 7]].concat());
        for (i, x, f) in
            [(0, Value::b32(&ZERO32), 1), (1, Value::b32(&[2; 32]), 2), (2, Value::Uint(0), 3), (3, Value::Uint(1), 5)]
        {
            let mut a = fields.clone();
            a[i] = x;
            assert_eq!(network_check(MOVE, &Value::Struct(a)), Err(Reject::field(0x010d, f, 0)));
        }
        assert!(network_fields(0x0d06).is_none());
        assert!(network_action(MOVE, &Value::Struct(vec![])).is_err());
    }
}

use crate::header::TxHeader;
pub const CREATE: u16 = 0x0b06;
pub const CLAIM: u16 = 0x0b07;
pub const REFUND: u16 = 0x0b08;
pub const HASHLOCK_END: u16 = 0x0f43;
pub const MIN_MS: u64 = 600_000;
pub const MAX_MS: u64 = 604_800_000;
pub const GRACE_MS: u64 = 3_600_000;

pub fn fields(code: u16) -> Option<Fields> {
    Some(match code {
        EXPORT => vec![
            ("bridge", Uint(8)),
            ("workId", BytesN(32)),
            ("classIndex", Uint(8)),
            ("serial", Uint(64)),
            ("quantity", Uint(64)),
            ("recipient", BytesN(32)),
        ],
        RETURN => vec![
            ("bridge", Uint(8)),
            ("workId", BytesN(32)),
            ("classIndex", Uint(8)),
            ("serial", Uint(64)),
            ("recipientKind", Uint(8)),
            ("recipient", BytesN(32)),
            ("sender", BytesN(32)),
            ("quantity", Uint(64)),
            ("fee", Uint(128)),
            ("minBasis", Uint(128)),
            ("countOf", BytesN(32)),
        ],
        OPEN => vec![("index", Uint(8))],
        RECLAIM => vec![("bridge", Uint(8)), ("n", Uint(64))],
        CALL => vec![
            ("line", Address),
            ("from", Address),
            ("target", Address),
            ("targetCodeHash", BytesN(32)),
            ("value", Uint(128)),
            ("operation", Uint(8)),
            ("gasLimit", Uint(64)),
            ("callDataHash", BytesN(32)),
            ("data", Ty::Bytes(2500)),
            ("notBefore", Uint(64)),
            ("noticeSec", Uint(32)),
            ("windowSec", Uint(32)),
            ("seq", Uint(64)),
        ],
        VOID => vec![("targetIndex", Uint(64)), ("targetEntryId", BytesN(32))],
        CREATE => vec![
            ("assetId", BytesN(32)),
            ("amount", Uint(128)),
            ("recipient", BytesN(32)),
            ("hash", BytesN(32)),
            ("timeoutMs", Uint(64)),
        ],
        CLAIM => vec![("lockId", BytesN(32)), ("preimage", BytesN(32))],
        REFUND => vec![("lockId", BytesN(32))],
        _ => return None,
    })
}
pub fn op_work(code: u16) -> Option<u64> {
    match code {
        EXPORT => Some(843800),
        RETURN => Some(67500),
        OPEN => Some(16200),
        RECLAIM => Some(39900),
        CALL => Some(107_400),
        VOID => Some(95_500),
        CREATE => Some(125_100),
        CLAIM => Some(16_800),
        REFUND => Some(22_600),
        _ => None,
    }
}
pub fn state_bytes(code: u16) -> Option<u64> {
    match code {
        EXPORT => Some(1998),
        RETURN => Some(5683),
        OPEN => Some(473),
        RECLAIM => Some(851),
        CALL => Some(945),
        VOID => Some(805),
        CREATE => Some(721),
        CLAIM => Some(564),
        REFUND => Some(151),
        _ => None,
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Transfer {
    Lock { asset: B32, amount: u128, recipient: B32, hash: B32, timeout: u64 },
    Claim { lock: B32, secret: B32 },
    Refund { lock: B32 },
}
pub fn secret_hash(secret: &B32) -> B32 {
    use sha2::{Digest, Sha256};
    Sha256::digest(secret).into()
}
/// Joint escrow and the separately scoped historical rehearsal.
pub fn personal_open(r: &Rules) -> bool {
    if person_locks(r) {
        return true;
    }
    if delivery_domain(&r.network_id) {
        return delivery_profile(r);
    }
    r.joint_version() == 19
        && r.private_full_19()
        && Some(r.network_id)
            == crate::hash::unhex32("27adc9e144ea72b00b186fd71e43da6dcf433ee0197b4987bf3cbcfa1193045c")
        && [CREATE, CLAIM, REFUND].into_iter().all(|code| r.runs(code, 1))
}

pub const fn hashlock_other_asset() -> u64 {
    crate::work::TrialQuotes::W1.hashlock_other_asset
}
pub(crate) fn other_asset(code: u16, body: &Value, r: &Rules) -> bool {
    code == CREATE && body.as_struct().and_then(|a| a.first()).and_then(|v| word(v).ok()) != Some(r.currency_asset)
}
pub fn asset_work(code: u16, body: &Value, r: &Rules) -> u64 {
    if other_asset(code, body, r) {
        hashlock_other_asset()
    } else {
        0
    }
}
pub fn transfer(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<Transfer, Reject> {
    if !matches!(code, CREATE | CLAIM | REFUND) {
        return Err(INVALID);
    }
    wallet(h, code, r)?;
    if r.joint_19() {
        if h.rule_version != r.version || !r.accepts_op(code, 1) {
            return Err(INVALID);
        }
        if h.key_type != 1 {
            return Err(Reject::new(0x020d));
        }
        if code != REFUND && h.principal != ZERO32 && !person_locks(r) {
            return Err(Reject::new(0x2101));
        }
        if code == CREATE && (h.principal == ZERO32) == other_asset(CREATE, body, r) {
            return Err(Reject::new(0x2101));
        }
    }
    Ok(match code {
        CREATE => {
            let a = structure(body, 5)?;
            let asset = word(&a[0])?;
            valid(
                asset != ZERO32
                    && (asset == r.currency_asset
                        || ((!r.joint_19() || (person_locks(r) && asset != crate::ids::asset_6529()))
                            && h.principal != ZERO32
                            && asset != crate::ids::asset_fake6529())),
                1,
            )?;
            let amount = uint(&a[1])?;
            range((1..=AMOUNT_MAX).contains(&amount), 2)?;
            let recipient = word(&a[2])?;
            valid(address(&recipient), 3)?;
            let hash = word(&a[3])?;
            let timeout: u64 = uint(&a[4])?;
            valid(
                timeout > h.not_before && timeout - h.not_before <= MAX_MS && timeout.checked_add(GRACE_MS).is_some(),
                5,
            )?;
            Transfer::Lock { asset, amount, recipient, hash, timeout }
        }
        CLAIM => {
            let a = structure(body, 2)?;
            let lock = word(&a[0])?;
            valid(lock != ZERO32, 1)?;
            Transfer::Claim { lock, secret: word(&a[1])? }
        }
        _ => {
            let a = structure(body, 1)?;
            let lock = word(&a[0])?;
            valid(lock != ZERO32, 1)?;
            Transfer::Refund { lock }
        }
    })
}
pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if matches!(code, CALL | VOID) {
        return ethereum(code, body, h, rules).map(drop);
    }
    if matches!(code, EXPORT | RETURN | OPEN | RECLAIM) {
        return nft(code, body, h, rules).map(drop);
    }
    transfer(code, body, h, rules).map(drop)
}
#[cfg(test)]
mod hashlock_vectors {
    use super::*;
    use crate::hash::address_word;
    #[test]
    fn zero_preimage_and_ce() {
        let r = Rules::with_later_ops([3; 32]);
        let h = TxHeader { key_type: 1, fee_mode: 3, ..Default::default() };
        let hash = secret_hash(&ZERO32);
        assert_eq!(
            hash,
            [
                0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77, 0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f, 0x8e, 0x20, 0x08,
                0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3, 0x90, 0x2a, 0x59, 0x1d, 0x0d, 0x5f, 0x29, 0x25
            ]
        );
        let mut v = vec![
            Value::b32(&r.currency_asset),
            Value::Uint(1),
            Value::b32(&address_word(&[2; 20])),
            Value::b32(&hash),
            Value::Uint(MAX_MS.into()),
        ];
        let body = Value::Struct(v.clone());
        let reg = crate::schema::Registry::with_structs(vec![("HashlockCreateBody", fields(CREATE).unwrap())]);
        let encoded = reg.encode_vec(&Ty::Struct("HashlockCreateBody"), &body).unwrap();
        assert_eq!(encoded.len(), 120);
        assert_eq!(&encoded[80..112], &hash);
        assert!(check(CREATE, &body, &h, &r).is_ok());
        v[4] = Value::Uint(MAX_MS as u128 + 1);
        assert_eq!(check(CREATE, &Value::Struct(v), &h, &r), Err(Reject::field(0x010d, 5, 0)));
        assert!(check(CREATE, &body, &TxHeader { key_type: 2, ..h }, &r).is_err());
    }
}

pub const CALL: u16 = 0x0d03;
pub const VOID: u16 = 0x0d04;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub line: [u8; 20],
    pub from: [u8; 20],
    pub target: [u8; 20],
    pub code_hash: B32,
    pub value: u128,
    pub gas: u64,
    pub data_hash: B32,
    pub after: u64,
    pub notice: u32,
    pub window: u32,
    pub seq: u64,
}
impl Call {
    pub fn payload(&self, previous: u64) -> B32 {
        crate::hash::Abi::tagged("6529.OutboxCall.v1")
            .address(&self.from)
            .address(&self.target)
            .bytes32(&self.code_hash)
            .uint(self.value)
            .uint(0)
            .uint(self.gas.into())
            .bytes32(&self.data_hash)
            .uint(previous.into())
            .hash()
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ethereum {
    Approve(Call),
    Void(u64, B32),
}
pub fn ethereum(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<Ethereum, Reject> {
    if h.principal == ZERO32 {
        return Err(Reject::new(0x020c));
    }
    if h.key_type != 1 || h.auth_ref != ZERO32 {
        return Err(Reject::new(0x020d));
    }
    if h.fee_mode != 3 {
        return Err(Reject::header(0x0309, 11));
    }
    if h.eth_ref_number != 0 || h.eth_ref_hash != ZERO32 {
        return Err(Reject::header(0x010e, 10));
    }
    ethereum_body(code, body, r)
}
pub fn ethereum_body(code: u16, body: &Value, r: &Rules) -> Result<Ethereum, Reject> {
    parse_ethereum(code, body, Some(r))
}
fn parse_ethereum(code: u16, body: &Value, r: Option<&Rules>) -> Result<Ethereum, Reject> {
    if code == VOID {
        let a = structure(body, 2)?;
        let index = uint(&a[0])?;
        let target = word(&a[1])?;
        valid(target != ZERO32, 2)?;
        return Ok(Ethereum::Void(index, target));
    }
    if code != CALL {
        return Err(INVALID);
    }
    let a = structure(body, 13)?;
    let line = addr(&a[0], 1)?;
    let from = addr(&a[1], 2)?;
    let target = addr(&a[2], 3)?;
    let code_hash = word(&a[3])?;
    let value = uint(&a[4])?;
    variant(uint::<u8>(&a[5])? == 0, 6)?;
    let gas = uint(&a[6])?;
    range((1..=16_000_000).contains(&gas), 7)?;
    let data_hash = word(&a[7])?;
    valid(data_hash != ZERO32, 8)?;
    let data = a[8].as_bytes().ok_or(INVALID)?;
    range(data.len() <= 2500, 9)?;
    valid(data.is_empty() || crate::hash::keccak256(data) == data_hash, 9)?;
    let after = uint(&a[9])?;
    let notice = uint(&a[10])?;
    let window = uint(&a[11])?;
    range(r.is_none_or(|r| notice <= r.outbox_notice_max_sec), 11)?;
    range(window > 0 && r.is_none_or(|r| (r.outbox_window_min_sec..=r.outbox_window_max_sec).contains(&window)), 12)?;
    Ok(Ethereum::Approve(Call {
        line,
        from,
        target,
        code_hash,
        value,
        gas,
        data_hash,
        after,
        notice,
        window,
        seq: uint(&a[12])?,
    }))
}

#[cfg(test)]
mod call_vectors {
    use super::*;
    #[test]
    fn reject_other_operation_and_changed_calldata() {
        let mut r = Rules::with_later_ops([8; 32]);
        crate::delivery::set_entry_values(&mut r);
        let h = TxHeader { principal: [7; 32], key_type: 1, fee_mode: 3, ..Default::default() };
        let a = vec![
            Value::Bytes(vec![2; 20]),
            Value::Bytes(vec![3; 20]),
            Value::Bytes(vec![4; 20]),
            Value::b32(&ZERO32),
            Value::Uint(0),
            Value::Uint(0),
            Value::Uint(30_000),
            Value::b32(&crate::hash::keccak256(&[10, 20])),
            Value::Bytes(vec![10, 20]),
            Value::Uint(0),
            Value::Uint(0),
            Value::Uint(86_400),
            Value::Uint(1),
        ];
        assert!(check(CALL, &Value::Struct(a.clone()), &h, &r).is_ok());
        for (i, x, c) in [
            (5, Value::Uint(1), 0x010a),
            (6, Value::Uint(0), 0x0109),
            (8, Value::Bytes(vec![20, 10]), 0x010d),
            (11, Value::Uint(1), 0x0109),
        ] {
            let mut fields = a.clone();
            fields[i] = x;
            assert_eq!(check(CALL, &Value::Struct(fields), &h, &r), Err(Reject::field(c, i as u32 + 1, 0)));
        }
        assert_eq!(check(CALL, &Value::Struct(a), &TxHeader::default(), &r), Err(Reject::new(0x020c)));
    }
}

fn wallet(h: &TxHeader, code: u16, r: &Rules) -> Result<(), Reject> {
    if h.eth_ref_hash != ZERO32 || h.eth_ref_number != 0 {
        return Err(Reject::header(0x010e, 10));
    }
    if h.auth_ref != ZERO32 || (h.key_type != 1 && !crate::wallet_delegates::wallet_signer(h.key_type, code, r)) {
        return Err(Reject::new(0x020d));
    }
    if h.fee_mode != 3 {
        return Err(Reject::header(0x0309, 11));
    }
    Ok(())
}
pub const EXPORT: u16 = 0x1460;
pub const RETURN: u16 = 0x1461;
pub const OPEN: u16 = 0x1467;
pub const RECLAIM: u16 = 0x1468;

#[derive(Debug, PartialEq, Eq)]
pub struct Units {
    pub bridge: u8,
    pub work: B32,
    pub class: u8,
    pub serial: u64,
    pub quantity: u64,
    pub recipient: B32,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Nft {
    Open(u8),
    Reclaim(u8, u64),
    Export(Units),
    Return { units: Units, kind: u8, sender: B32, fee: u128, min_basis: u128, count_of: B32 },
}
pub fn nft(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<Nft, Reject> {
    wallet(h, code, r)?;
    let a = structure(
        body,
        match code {
            OPEN => 1,
            RECLAIM => 2,
            EXPORT => 6,
            RETURN => 11,
            _ => return Err(INVALID),
        },
    )?;
    let bridge = uint(&a[0])?;
    range((1..=3).contains(&bridge), 1)?;
    if code == OPEN {
        return Ok(Nft::Open(bridge));
    }
    if code == RECLAIM {
        let n = uint(&a[1])?;
        range(n > 0, 2)?;
        return Ok(Nft::Reclaim(bridge, n));
    }
    let work = word(&a[1])?;
    valid(work != ZERO32, 2)?;
    let class = uint(&a[2])?;
    range(class != 0, 3)?;
    let serial = uint(&a[3])?;
    let recipient = word(&a[5])?;
    let kind = if code == RETURN {
        let k = uint(&a[4])?;
        variant(matches!(k, 1 | 2), 5)?;
        valid(recipient != ZERO32, 6)?;
        k
    } else {
        0
    };
    let sender = if code == RETURN {
        let s = word(&a[6])?;
        valid(address(&s), 7)?;
        s
    } else {
        ZERO32
    };
    let field = if code == EXPORT { 5 } else { 8 };
    let quantity = uint(&a[field - 1])?;
    range((1..=i64::MAX as u64).contains(&quantity), field as u32)?;
    valid(serial == 0 || quantity == 1, field as u32)?;
    let units = Units { bridge, work, class, serial, quantity, recipient };
    if code == EXPORT {
        valid(address(&recipient), 6)?;
        return Ok(Nft::Export(units));
    }
    let fee = uint(&a[8])?;
    range(fee <= AMOUNT_MAX, 9)?;
    let min_basis = uint(&a[9])?;
    range(min_basis <= AMOUNT_MAX, 10)?;
    let count_of = word(&a[10])?;
    valid(serial == 0 || count_of == ZERO32, 11)?;
    Ok(Nft::Return { units, kind, sender, fee, min_basis, count_of })
}
#[cfg(test)]
mod nft_vectors {
    use super::*;
    #[test]
    fn require_backing_shape() {
        let r = Rules::with_later_ops([3; 32]);
        let h = TxHeader { key_type: 1, fee_mode: 3, ..Default::default() };
        let mut a = vec![
            Value::Uint(1),
            Value::b32(&[1; 32]),
            Value::Uint(1),
            Value::Uint(1),
            Value::Uint(2),
            Value::b32(&crate::hash::address_word(&[1; 20])),
        ];
        assert_eq!(nft(EXPORT, &Value::Struct(a.clone()), &h, &r), Err(Reject::field(0x010d, 5, 0)));
        a[4] = Value::Uint(1);
        assert!(nft(EXPORT, &Value::Struct(a.clone()), &h, &r).is_ok());
        a.extend([a[5].clone(), Value::Uint(1), Value::Uint(0), Value::Uint(0), Value::b32(&ZERO32)]);
        assert!(nft(RETURN, &Value::Struct(a.clone()), &h, &r).is_ok());
        a[10] = Value::b32(&[1; 32]);
        assert!(nft(RETURN, &Value::Struct(a), &h, &r).is_err());
    }
}

pub fn delivery_domain(id: &B32) -> bool {
    cfg!(feature = "test-clock")
        && *id
            == [
                10, 8, 227, 6, 68, 72, 40, 131, 122, 139, 26, 156, 126, 46, 72, 161, 97, 131, 214, 26, 74, 162, 194,
                31, 220, 147, 71, 174, 139, 199, 242, 8,
            ]
}
pub fn person_locks(r: &Rules) -> bool {
    r.joint_19() && r.runs(REFUND, 2) && [CREATE, CLAIM, REFUND].into_iter().all(|code| r.runs(code, 1))
}
pub fn delivery_profile(r: &Rules) -> bool {
    if person_locks(r) {
        return true;
    }
    delivery_domain(&r.network_id)
        && r.joint_version() == 19
        && r.private_full_19()
        && [CREATE, CLAIM, REFUND].into_iter().all(|c| r.runs(c, 1))
        && r.runs(REFUND, 2)
}
pub fn delivery_header(h: &TxHeader) -> bool {
    h.joint_version() == 19 && direct_header(h)
}
pub fn delivery_header_in(h: &TxHeader, r: &Rules) -> bool {
    h.rule_version == r.version && delivery_profile(r) && direct_header(h)
}
fn direct_header(h: &TxHeader) -> bool {
    h.key_type == 1
        && h.principal == ZERO32
        && h.fee_mode == 3
        && h.nonce_lane == 0
        && h.sponsor_ref == ZERO32
        && h.auth_ref == ZERO32
        && h.tip_per_ru == 0
        && h.eth_ref_number == 0
        && h.eth_ref_hash == ZERO32
}
mod delivery;
pub use delivery::{check_delivery, parse_delivery};

pub fn bound_id(body: &Value) -> Option<B32> {
    word(body.as_struct()?.first()?).ok()
}
