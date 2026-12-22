//! The bridge, which opens at rule version 18 (P61 1.26, "Bridge", and 1.27,
//! the reference): bridge lines made by a release's rule entry,
//! BRIDGE_LOCK (0x1301), BRIDGE_BURN (0x1302) and BRIDGE_REFUND (0x1304), the
//! gateway's and the escrows' events, limit reports and the outbox hook. The
//! handlers are chain-exec's (`bridge`); the bodies and step 6 are
//! `bridge_ops`'.
//!
//! - **The switch**: `Rules::bridge`, "runs BRIDGE_LOCK", which `open` adds
//!   with BRIDGE_BURN and BRIDGE_REFUND. It needs the listed contracts
//!   (`Rules::eth_lines`) and the outbox's keys (`params::KEYS_OUTBOX`): a
//!   rule set with the bridge and without either is invalid
//!   (`Rules::faults`).
//! - **Signers**: all three are wallet-only (a session key fails 0x020D at
//!   step 5, no grant lists them). BRIDGE_LOCK and BRIDGE_BURN take
//!   principal zero alone (0x020C header field 2 with a principal);
//!   BRIDGE_REFUND principal zero or a bound wallet's p.
//! - **The keys**: bridgeWindowSec (0x0F20), maxBridgeLines (0x0F21),
//!   maxLineContracts (0x0F22), bridgeMinDivisor (0x0F26), and for lines 1
//!   to 8 bridgeLine.<i> (0x0F61-0x0F68) and bridgeLineContracts.<i>
//!   (0x0F71-0x0F78), unset (zero bytes) by the entry.
//! - `minTxRuleVersion` stays: the rule version only admits what earlier
//!   ones refused at step 1 (0x0107). BRIDGE_CLAIM, 0x1303, stays reserved.

use crate::hash::{keccak256, Abi, B32, ZERO32};
use crate::ids;
use crate::ops::code;
use crate::params::{self, Param, BRIDGE_CONTRACTS_BASE, BRIDGE_LINES, BRIDGE_LINE_BASE, KEYS_BRIDGE};
use crate::rules::Rules;
use crate::versions::Definition;

/// The three operations, in the order `open` adds them.
pub const OPS: [u16; 3] = [code::BRIDGE_LOCK, code::BRIDGE_BURN, code::BRIDGE_REFUND];

/// The two that take principal zero alone.
pub const PRINCIPAL_ZERO_ONLY_OPS: [u16; 2] = [code::BRIDGE_LOCK, code::BRIDGE_BURN];

/// Puts the bridge's operations into `d`: each at opVersion 1,
/// wallet-only; BRIDGE_LOCK and BRIDGE_BURN at principal zero alone,
/// BRIDGE_REFUND at principal zero or p. Adding them twice changes
/// nothing. The rule set it makes needs the listed contracts and the
/// outbox's keys (`Rules::faults`).
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.wallet_only_ops, c);
        add(&mut d.principal_zero_ops, c);
    }
    for c in PRINCIPAL_ZERO_ONLY_OPS {
        add(&mut d.principal_zero_only_ops, c);
    }
}

/// The entry's values for the four integer keys, ascending.
pub const ENTRY: [(u16, u128); 4] = [
    (params::BRIDGE_WINDOW_SEC, 604_800),
    (params::MAX_BRIDGE_LINES, 3),
    (params::MAX_LINE_CONTRACTS, 1),
    (params::BRIDGE_MIN_DIVISOR, 1_000),
];

/// The row's entry params (3.3), keys ascending: the four values, then
/// every bridgeLine and bridgeLineContracts key at zero bytes, which make
/// no line.
pub fn entry_params() -> Vec<Param> {
    let mut out: Vec<Param> = ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = params::key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect();
    out.extend((1..=BRIDGE_LINES).map(|i| (BRIDGE_LINE_BASE + i, vec![0u8; BridgeLineKey::LEN])));
    out.extend((1..=BRIDGE_LINES).map(|i| (BRIDGE_CONTRACTS_BASE + i, vec![0u8; BridgeContractsKey::LEN])));
    debug_assert!(out.iter().map(|(k, _)| *k).eq(KEYS_BRIDGE));
    out
}

/// Puts the entry's values in force on `r` in place (`Rules::bridge_preview`).
pub fn set_entry_values(r: &mut Rules) {
    r.bridge_window_sec = 604_800;
    r.max_bridge_lines = 3;
    r.max_line_contracts = 1;
    r.bridge_min_divisor = 1_000;
    r.bridge_line_keys = [BridgeLineKey::ZERO; 8];
    r.bridge_contracts_keys = [BridgeContractsKey::ZERO; 8];
}

// ------------------------------------------------------------ the keys

/// `bridgeLine.<i>`'s value: a line's setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BridgeLineKey {
    pub kind: u8,
    pub status: u8,
    pub decimals: u8,
    pub remote_token: [u8; 20],
    pub symbol_length: u8,
    pub symbol: [u8; 11],
    pub cap: u128,
    /// A uint96.
    pub min_amount: u128,
}

impl BridgeLineKey {
    pub const LEN: usize = 63;
    pub const ZERO: BridgeLineKey = BridgeLineKey {
        kind: 0,
        status: 0,
        decimals: 0,
        remote_token: [0; 20],
        symbol_length: 0,
        symbol: [0; 11],
        cap: 0,
        min_amount: 0,
    };

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = self.kind;
        out[1] = self.status;
        out[2] = self.decimals;
        out[3..23].copy_from_slice(&self.remote_token);
        out[23] = self.symbol_length;
        out[24..35].copy_from_slice(&self.symbol);
        out[35..51].copy_from_slice(&self.cap.to_be_bytes());
        out[51..63].copy_from_slice(&self.min_amount.to_be_bytes()[4..]);
        out
    }

    pub fn decode(b: &[u8]) -> Option<BridgeLineKey> {
        if b.len() != Self::LEN {
            return None;
        }
        let mut min = [0u8; 16];
        min[4..].copy_from_slice(&b[51..63]);
        Some(BridgeLineKey {
            kind: b[0],
            status: b[1],
            decimals: b[2],
            remote_token: b[3..23].try_into().ok()?,
            symbol_length: b[23],
            symbol: b[24..35].try_into().ok()?,
            cap: u128::from_be_bytes(b[35..51].try_into().ok()?),
            min_amount: u128::from_be_bytes(min),
        })
    }

    /// Whether the key is set: any byte not zero.
    pub fn is_set(&self) -> bool {
        *self != Self::ZERO
    }

    /// The symbol's bytes, `symbolLength` of them, or `None` when the
    /// length passes 11 or a byte after it is not zero (the reference
    /// reads it so: such a setting fails rule 6, never a cut).
    pub fn symbol_bytes(&self) -> Option<&[u8]> {
        let n = usize::from(self.symbol_length);
        let (sym, rest) = (self.symbol.get(..n)?, self.symbol.get(n..)?);
        rest.iter().all(|b| *b == 0).then_some(sym)
    }
}

/// `bridgeLineContracts.<i>`'s value: three addresses, a zero address an
/// empty place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BridgeContractsKey {
    pub c: [[u8; 20]; 3],
}

impl BridgeContractsKey {
    pub const LEN: usize = 60;
    pub const ZERO: BridgeContractsKey = BridgeContractsKey { c: [[0; 20]; 3] };

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        for (i, a) in self.c.iter().enumerate() {
            out[20 * i..20 * i + 20].copy_from_slice(a);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Option<BridgeContractsKey> {
        if b.len() != Self::LEN {
            return None;
        }
        let mut c = [[0u8; 20]; 3];
        for (i, a) in c.iter_mut().enumerate() {
            a.copy_from_slice(&b[20 * i..20 * i + 20]);
        }
        Some(BridgeContractsKey { c })
    }

    pub fn is_set(&self) -> bool {
        *self != Self::ZERO
    }
}

// ------------------------------------------------------------ enumerations

/// A line's kind.
pub mod kind {
    pub const LOCKED: u8 = 1;
    pub const ESCROWED: u8 = 2;
}

/// A line's status.
pub mod status {
    pub const ACTIVE: u8 = 1;
    pub const CLOSING: u8 = 2;
    pub const RETIRED: u8 = 3;
    pub const CHANGED: u8 = 4;
}

/// Why a deposit was skipped.
pub mod skip {
    pub const DEADLINE: u8 = 1;
    pub const RECIPIENT: u8 = 2;
    pub const LIMIT: u8 = 3;
    pub const REGISTER: u8 = 4;
    pub const CHANGED: u8 = 5;
    /// A record with a word out of its type, or a zero sender (P61 1.24, "Event
    /// words"), checked first.
    pub const MALFORMED: u8 = 6;
}

/// A `LimitSet`'s limit.
pub mod limit {
    pub const DEPOSIT_CAP: u8 = 1;
    pub const MINT_TOTAL_CAP: u8 = 3;
    pub const RECORD_MIN: u8 = 5;
}

/// A `Burned`'s class.
pub mod burn_class {
    pub const RETURN: u8 = 2;
    pub const DESTROY: u8 = 3;
}

/// A recipient kind on Ethereum's side: an address.
pub const RECIPIENT_ADDRESS: u8 = 2;

/// Asset kind 3 WRAPPED (P31 §4.6): a bridged asset.
pub const ASSET_WRAPPED: u8 = 3;

/// The most of any amount here: 2.1e28.
pub const AMOUNT_MAX: u128 = 21 * 10u128.pow(27);

/// The divisor in the contracts' code, below which bridgeMinDivisor never
/// goes (the gateway's own least burn).
pub const CODE_DIVISOR: u128 = 1_000;

/// Holder kind 21 BRIDGE_LOCK, the holder a lineId (1.6's table gains its
/// row).
pub const HOLDER_BRIDGE_LOCK: u8 = 21;

// ------------------------------------------------------------ ids

/// `lineId = DerivedId(0, i, 0x1601)`, i the line's number from 1. It is
/// also the line's protocol account, its outbox entries' issuer.
pub fn line_id(i: u16) -> B32 {
    ids::derived_id(&ZERO32, i.into(), FAMILY_BRIDGE_LINE)
}

/// BridgeLine's family number, the lineId's kind.
pub const FAMILY_BRIDGE_LINE: u16 = 0x1601;

/// An ESCROWED line's asset: `DerivedId(lineId, 0, 0x0902)`.
pub fn asset_of(line_id: &B32) -> B32 {
    ids::derived_id(line_id, 0, ids::kind::ASSET)
}

/// Every outbox entry's `policyHash`: `H("6529.ProtocolRule.v1", bytes32
/// keccak256("BRIDGE_LINE"), bytes32 0)`. No account's policy authorizes a
/// transfer; the section's rules do.
pub fn policy_hash() -> B32 {
    Abi::tagged("6529.ProtocolRule.v1").bytes32(&keccak256(b"BRIDGE_LINE")).bytes32(&ZERO32).hash()
}

pub const MINT_TAG: &str = "6529.OutboxMint.v1";
pub const WITHDRAW_TAG: &str = "6529.OutboxWithdraw.v1";

/// An entry's `dataHash`: `H(tag, bytes32 lineId, uint64 n, address
/// recipient, uint128 amount)`, the tag MINT's or WITHDRAW's.
pub fn data_hash(withdraw: bool, line_id: &B32, n: u64, recipient: &[u8; 20], amount: u128) -> B32 {
    Abi::tagged(if withdraw { WITHDRAW_TAG } else { MINT_TAG })
        .bytes32(line_id)
        .uint(n.into())
        .address(recipient)
        .uint(amount)
        .hash()
}

// ------------------------------------------------------------ rules

/// A line's counters and limits that `min_now` reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Minimums {
    pub min_amount: u128,
    pub cap: u128,
    pub remote_min: u128,
    pub in_: u128,
    pub executed: u128,
}

/// `minNow` (the section's "Minimums and caps"): for a lock on a LOCKED
/// line `max(min(m, inBound), min(g, gateBound))`; for a withdrawal on an
/// ESCROWED line `min(m, exitBound, r)`.
pub fn min_now(kind_: u8, m: &Minimums, divisor: u32) -> u128 {
    let d = u128::from(divisor.max(1));
    let in_bound = (m.cap / d).max(1);
    if kind_ == kind::LOCKED {
        let gate_bound = (m.cap / CODE_DIVISOR).max(1);
        let g = if m.remote_min == 0 { gate_bound } else { m.remote_min };
        return m.min_amount.min(in_bound).max(g.min(gate_bound));
    }
    let held = m.in_.saturating_sub(m.executed);
    let exit_bound = (m.cap.min(held) / d).max(1);
    let r = if m.remote_min == 0 { in_bound } else { m.remote_min };
    m.min_amount.min(exit_bound).min(r)
}

/// Rule 6's symbol test: 2 to 11 bytes of `[A-Za-z0-9]` with at least one
/// lower-case letter, not containing "6529".
pub fn symbol_ok(s: &[u8]) -> bool {
    (2..=11).contains(&s.len())
        && s.iter().all(u8::is_ascii_alphanumeric)
        && s.iter().any(u8::is_ascii_lowercase)
        && !s.windows(4).any(|w| w == b"6529")
}

/// The records' sizes with 4.1's 64 bytes (the section's "Sizes").
pub mod size {
    pub const BRIDGE_LINE_ONE: u64 = 503;
    pub const BRIDGE_TRANSFER: u64 = 175;
    pub const BRIDGE_CONTRACT: u64 = 148;
    pub const BRIDGE_STATE: u64 = 86;
    pub const BRIDGE_SKIP: u64 = 112;
    /// A first Balance; a first Balance and an ADDRESS number.
    pub const BALANCE: u64 = 151;
    pub const BALANCE_AND_NUMBER: u64 = 453;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table's row that runs BRIDGE_LOCK, where it has one.
    fn bridge_row() -> Option<u32> {
        (1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)
            .find(|v| crate::versions::definition(*v).unwrap().runs(code::BRIDGE_LOCK, 1))
    }

    #[test]
    fn open_adds_the_three_and_nothing_else() {
        // The row before the bridge's, or the table's last when it has none.
        let before = bridge_row().map_or(crate::versions::FIRST_CHAIN.len() as u32, |r| r - 1);
        let last = crate::versions::definition(before).expect("a row of the table");
        let mut d = last.clone();
        open(&mut d);
        for c in OPS {
            assert!(d.runs(c, 1) && !last.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c) && d.principal_zero_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}");
        }
        assert!(d.principal_zero_only_ops.contains(&code::BRIDGE_LOCK));
        assert!(d.principal_zero_only_ops.contains(&code::BRIDGE_BURN));
        assert!(!d.principal_zero_only_ops.contains(&code::BRIDGE_REFUND));
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d);
        // Only the bridge's row and the rows after it run it.
        let row = bridge_row();
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let runs = crate::versions::definition(v).unwrap().runs(code::BRIDGE_LOCK, 1);
            assert_eq!(runs, row.is_some_and(|r| v >= r), "{v}");
        }
    }

    #[test]
    fn the_keys_and_the_entry() {
        assert_eq!(KEYS_BRIDGE[..4], [0x0F20, 0x0F21, 0x0F22, 0x0F26]);
        assert_eq!(
            (KEYS_BRIDGE[4], KEYS_BRIDGE[11], KEYS_BRIDGE[12], KEYS_BRIDGE[19]),
            (0x0F61, 0x0F68, 0x0F71, 0x0F78)
        );
        assert!(KEYS_BRIDGE.windows(2).all(|w| w[0] < w[1]));
        let p = entry_params();
        assert_eq!(p.len(), 20);
        assert_eq!(params::key_name_type(0x0F63).map(|n| n.0), Some("bridgeLine.3".into()));
        assert_eq!(params::key_name_type(0x0F78).map(|n| n.0), Some("bridgeLineContracts.8".into()));
        // Only the row that registers them, and the rows after it.
        let row = crate::versions::FIRST_CHAIN.iter().position(|r| r.keys_added.contains(&KEYS_BRIDGE[0]));
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            for k in KEYS_BRIDGE {
                let held = row.is_some_and(|i| v > i as u32);
                assert_eq!(params::is_registered(v, k), held, "rule version {v}, 0x{k:04X}");
            }
        }
    }

    #[test]
    fn the_preview_and_its_needs() {
        let start = crate::rules::EthStart { number: 23_000_000, hash: [0x5a; 32], timestamp: 1_760_000_000 };
        let r = Rules::bridge_preview([1; 32], start);
        assert!(r.bridge() && r.eth_lines() && r.eth_input());
        assert_eq!(r.bridge_family_faults_test_only(), Vec::<String>::new());
        for (k, v) in entry_params() {
            assert_eq!(r.param(k).as_ref(), Some(&v), "0x{k:04X}");
        }
        // A row that opens the bridge without the listed contracts fails.
        let alone = Rules::eth_input_preview([1; 32], start).into_bridge_preview();
        assert!(alone.bridge() && !alone.eth_lines());
        let faults = alone.bridge_family_faults_test_only();
        assert!(faults.iter().any(|f| f.contains("the bridge only with the listed contracts")), "{faults:?}");
        // Nor without rule version 12's created assets, whose BALANCE_TRANSFER
        // carries a bridged asset.
        let mut no_assets = Rules::eth_lines_preview([1; 32], start);
        let mut d = crate::versions::Definition::of(&no_assets);
        open(&mut d);
        no_assets.define(&d);
        crate::outbox::set_entry_values(&mut no_assets);
        set_entry_values(&mut no_assets);
        assert!(no_assets.bridge() && no_assets.eth_lines() && !no_assets.assets());
        let faults = no_assets.bridge_family_faults_test_only();
        assert!(faults.iter().any(|f| f.ends_with("the outbox and created assets")), "{faults:?}");
        assert!(r.assets());
        // Each value rule alone.
        for (bad, want) in [
            (Rules { bridge_window_sec: 86_399, ..r.clone() }, "bridgeWindowSec from 86,400 to 7,776,000"),
            (Rules { max_bridge_lines: 9, ..r.clone() }, "maxBridgeLines at most 8"),
            (Rules { max_line_contracts: 2, ..r.clone() }, "maxLineContracts is 1"),
            (Rules { bridge_min_divisor: 999, ..r.clone() }, "bridgeMinDivisor at least 1,000"),
            (Rules { outbox_end_tries: 7, ..r.clone() }, "outboxEndTries is at most 6"),
            (Rules { outbox_value_register: 3, ..r.clone() }, "outboxValueRegister is 0 or names a set line of role 6"),
        ] {
            assert!(
                bad.bridge_family_faults_test_only().contains(&want.to_string()),
                "{want}: {:?}",
                bad.bridge_family_faults_test_only()
            );
        }
        // outboxEndTries' cap: 6 is accepted, 7 refused.
        let at = |t: u8| Rules { outbox_end_tries: t, ..r.clone() }.bridge_family_faults_test_only();
        assert!(!at(6).iter().any(|f| f.starts_with("outboxEndTries")), "{:?}", at(6));
        assert!(at(7).contains(&"outboxEndTries is at most 6".to_string()), "{:?}", at(7));
    }

    /// Rule (1) of the outbox's keys (P61 1.25): outboxValueRegister is 0
    /// or names a set line of role 6. Line 32, the last, set as a register,
    /// passes; a line not set fails, and so does a value past the 32 lines,
    /// up to 65,535, whose key would lie past 2^16: the rule's fault, never
    /// a panic, so no schedule entry can stop the check.
    #[test]
    fn an_outbox_value_register_past_the_lines_is_its_fault() {
        use crate::eth_lines::{EthLineParam, EthLineRole};
        let start = crate::rules::EthStart { number: 23_000_000, hash: [0x5a; 32], timestamp: 1_760_000_000 };
        let mut r = Rules::bridge_preview([1; 32], start);
        r.eth_line_params[31] = EthLineParam {
            account: [0x66; 20],
            code_hash: [0x67; 32],
            role: EthLineRole::CONSUMPTION_REGISTER,
            rank: 1,
            share: 1,
            last_block: 0,
        };
        let faults = |v: u16| Rules { outbox_value_register: v, ..r.clone() }.bridge_family_faults_test_only();
        assert_eq!(faults(0), Vec::<String>::new());
        assert_eq!(faults(32), Vec::<String>::new(), "line 32, a set register");
        let want = "outboxValueRegister is 0 or names a set line of role 6".to_string();
        let last = u16::MAX - crate::params::ETH_LINE_BASE;
        for v in [1, 31, 33, 0x0100, last, last + 1, u16::MAX - 1, u16::MAX] {
            assert!(faults(v).contains(&want), "{v}: {:?}", faults(v));
        }
    }

    #[test]
    fn the_line_keys_round_trip() {
        let k = BridgeLineKey {
            kind: kind::ESCROWED,
            status: status::ACTIVE,
            decimals: 18,
            remote_token: [7; 20],
            symbol_length: 4,
            symbol: *b"wETH\0\0\0\0\0\0\0",
            cap: AMOUNT_MAX,
            min_amount: (1u128 << 96) - 1,
        };
        assert_eq!(BridgeLineKey::decode(&k.encode()), Some(k));
        assert_eq!(k.symbol_bytes(), Some(&b"wETH"[..]));
        assert_eq!(BridgeLineKey { symbol_length: 12, ..k }.symbol_bytes(), None);
        // A byte after the length: no symbol (rule 6 fails).
        assert_eq!(BridgeLineKey { symbol_length: 3, ..k }.symbol_bytes(), None);
        let c = BridgeContractsKey { c: [[1; 20], [0; 20], [0; 20]] };
        assert_eq!(BridgeContractsKey::decode(&c.encode()), Some(c));
        assert!(!BridgeLineKey::ZERO.is_set() && !BridgeContractsKey::ZERO.is_set());
    }

    #[test]
    fn symbols() {
        assert!(symbol_ok(b"wETH") && symbol_ok(b"wUSDC"));
        assert!(!symbol_ok(b"WETH"), "no lower-case letter");
        assert!(!symbol_ok(b"w") && !symbol_ok(b"wABCDEFGHIJK"));
        assert!(!symbol_ok(b"w6529") && !symbol_ok(b"w-ETH"));
    }

    #[test]
    fn minimums() {
        // A LOCKED line: never below the gateway's own least burn.
        let m = Minimums { min_amount: 1, cap: 1_000_000, remote_min: 0, in_: 0, executed: 0 };
        assert_eq!(min_now(kind::LOCKED, &m, 1_000), 1_000);
        let m = Minimums { remote_min: 10, ..m };
        assert_eq!(min_now(kind::LOCKED, &m, 1_000), 10);
        // An ESCROWED line: a share of what is outstanding.
        let e = Minimums { min_amount: 500, cap: 1_000_000, remote_min: 0, in_: 20_000, executed: 0 };
        assert_eq!(min_now(kind::ESCROWED, &e, 1_000), 20);
        let e = Minimums { in_: 0, ..e };
        assert_eq!(min_now(kind::ESCROWED, &e, 1_000), 1);
    }
}
