//! Founder-run champions (P61 "Founder-run champions: rule version 17",
//! proposed; 6529 AI's champions page, the minimal set, at the AI client
//! draft A). A founder marks an identity it runs as a champion. The chain
//! caps what the champion sends in a UTC day, fees included, refuses its
//! transactions while it is frozen or paused, and keeps the roots of its
//! knowledge stores. What the champions put in a rule version's definition
//! (`open`), their three operations' bodies and step 6's rules, the
//! consent's digest, and the freeze and the daily cap as pure rules on a
//! record's fields. Rule version 17's row (`versions::FIRST_CHAIN`) opens
//! it, with `open` over row 16's definition, after delayed large payments
//! and before co-signing. Tests run it under `Rules::champions_preview`,
//! the same opening over row 16 alone.
//!
//! - **Operations**, each at opVersion 1, in the champions' module 0x11:
//!   CHAMPION_CREATE (0x1101), STORE_ROOT_SET (0x1134) and CHAMPION_UPDATE
//!   (0x1135). Each is wallet-only, signed with principal p (header row 2
//!   refuses principal zero, 0x020C), and no grant lists them. The founder
//!   signs CHAMPION_CREATE and CHAMPION_UPDATE for itself; the champion's
//!   one wallet signs STORE_ROOT_SET for the champion.
//! - **Records**: `Champion[champion]` (family 0x1401),
//!   `ChampionStore[(champion, store)]` (0x1423), `ChampionAt[i]` (0x1425)
//!   and `ChampionScan` (0x1426), in the app tree; the champion's
//!   Principal, written at schemaVersion 2 with `flags` bit 0
//!   (`PRINCIPAL_CHAMPION`), its founder's with bit 1
//!   (`PRINCIPAL_FOUNDER`), and its one wallet's Receivable, at
//!   schemaVersion 2 with `flags` bit 0 (`RECEIVABLE_CHAMPION_WALLET`), so
//!   the reads steps 8 and 9 and the envelope already make find a
//!   champion's transaction with no added read; the wallet's champion is
//!   its AddressBinding's principal. Every other Principal and Receivable
//!   stays version 1, but from rule version 18 a contract wallet's
//!   Receivable, at schemaVersion 2 with `flags` bit 1
//!   (`approvals::RECEIVABLE_APPROVAL_SIGNER`), which no champion check
//!   reads. A version 2 value whose `flags` are 0 or set a bit no rule
//!   defines (`PRINCIPAL_FLAGS`, `RECEIVABLE_FLAGS`) is malformed.
//! - **Keys**: none. The page's three parameters are constants here
//!   (`UNFREEZE_WAIT_MS`, `MAX_STORES`, `STORE_GAP_MS`).
//! - **The freeze** (`Freeze`): frozen at `t` while `frozenSinceMs` is not
//!   0 and either `clearAtMs` is 0 or `t` is before it. The rule moves it
//!   on the champion's score, REP + TDH on the current TDH day, the value
//!   LEVEL is applied to: a level itself is never below zero.
//! - **The daily cap** (`out_today`, `within_cap`): the UTC day's
//!   `outToday`, plus the header's `maxFee`, plus the handler's net fall of
//!   the champion's wallet's and its own balances, at most `dailyOutCap`.
//! - **Gate**: the definition's flag (`Definition::champions`,
//!   `Rules::champions`). Row 17 is the first row of the table that sets
//!   it, and the switch after it keeps it: rule versions 1 to 16 run as
//!   before.

use crate::codes::{self, Reject};
use crate::hash::{keccak256_parts, B32, ZERO32};
use crate::header::TxHeader;
use crate::ops::{code, Op};
use crate::params::Param;
use crate::schema::{registry, Value};
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField};

/// The rule version founder-run champions' vectors (vectors-champions.json)
/// give them, 17, as the spec at the release opens them, and the row of the
/// table that opens them. A guard the tests hold the table to; no rule
/// reads it.
pub const RULE_VERSION: u32 = 17;

/// The three operations, in the order `open` adds them.
pub const OPS: [u16; 3] = [code::CHAMPION_CREATE, code::STORE_ROOT_SET, code::CHAMPION_UPDATE];

/// The Champion family (4.3), keyed by the champion's principal id.
pub const CHAMPION_FAMILY: u16 = 0x1401;
/// The ChampionStore family (4.3), keyed by the champion and a store.
pub const STORE_FAMILY: u16 = 0x1423;

/// A UTC day, in ms.
pub const DAY_MS: u64 = 86_400_000;
/// The time a frozen champion's score must stay at 0 or above before the
/// freeze ends: 7 days.
pub const UNFREEZE_WAIT_MS: u64 = 7 * DAY_MS;
/// The stores one champion keeps, numbered 0 to 3.
pub const MAX_STORES: u8 = 4;
/// The least time between two roots of one store: an hour.
pub const STORE_GAP_MS: u64 = 3_600_000;

/// The consent's CE maximum, a keyType 1 signature's 65 bytes: step 1
/// refuses a longer one (0x0109, detail 0).
pub const CONSENT_MAX: u32 = 65;
/// A store root's CID's CE maximum, 64 bytes.
pub const CID_MAX: u32 = 64;

/// A ChampionStore's `flags`: bit 0, the store's files are encrypted. Fixed
/// by the store's first root.
pub const STORE_ENCRYPTED: u8 = 1;

/// CHAMPION_UPDATE's `fields` bits: which of the three it writes.
pub const UPDATE_CHARTER: u8 = 1;
pub const UPDATE_CAP: u8 = 2;
pub const UPDATE_PAUSED: u8 = 4;

/// `Principal.flags` at schemaVersion 2: bit 0, the principal is a
/// champion. Only CHAMPION_CREATE sets it, and nothing clears it.
pub const PRINCIPAL_CHAMPION: u8 = 1;
/// `Principal.flags` bit 1, FOUNDER: the principal has founded a
/// champion. CHAMPION_CREATE sets it on its founder, and nothing clears
/// it. IDENTITY_MERGE refuses a founder as the identity merged away.
pub const PRINCIPAL_FOUNDER: u8 = 2;
/// The Principal flags a rule defines.
pub const PRINCIPAL_FLAGS: u8 = PRINCIPAL_CHAMPION | PRINCIPAL_FOUNDER;
/// The Principal schema version a champion's record is written at.
pub const PRINCIPAL_SCHEMA_VERSION: u16 = 2;
/// `Receivable.flags` at schemaVersion 2: bit 0, the address is a
/// champion's one wallet. Only CHAMPION_CREATE sets it, and nothing
/// clears it.
pub const RECEIVABLE_CHAMPION_WALLET: u8 = 1;
/// The Receivable flags a rule defines: bit 0, and rule version 18's bit 1,
/// APPROVAL_SIGNER, which no rule writes before it, so a decoder takes it
/// at every rule version.
pub const RECEIVABLE_FLAGS: u8 = RECEIVABLE_CHAMPION_WALLET | crate::approvals::RECEIVABLE_APPROVAL_SIGNER;

/// Puts the champions' operations into `d`, over the definition before
/// it: each at opVersion 1, wallet-only, never at principal zero, in no
/// grant's list; and the definition's flag. It only adds, and opening them
/// twice changes nothing.
pub fn open(d: &mut Definition) {
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        if !d.wallet_only_ops.contains(&c) {
            d.wallet_only_ops.push(c);
        }
    }
    d.champions = true;
}

/// `r` with `open` put in force over its definition, whose price table it
/// keeps; its rule version and values stay as they were. A test chain
/// opens the champions with it over a rule set that runs none of them.
/// Test-only, as `champion_keys::opened` is.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: crate::rules::Rules) -> crate::rules::Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r
}

/// The keys the row that opens the champions registers: none.
pub const KEYS: [u16; 0] = [];

/// The opening row's entry params (3.3): none, since it registers no key.
pub fn entry_params() -> Vec<Param> {
    Vec::new()
}

body! {
    /// CHAMPION_CREATE (0x1101): the founder, the header's principal, marks
    /// identity `champion` as its champion, with the champion's wallet's
    /// consent.
    ChampionCreate {
        /// The identity to mark.
        champion: B32 = "champion",
        /// SHA-256 of the charter document.
        charter_hash: B32 = "charterHash",
        /// The most the champion sends in one UTC day, fees included.
        daily_out_cap: u128 = "dailyOutCap",
        /// The champion's wallet's keyType 1 signature over the
        /// ChampionConsent (`consent_digest`).
        consent: Vec<u8> = "consent",
    }
}

body! {
    /// STORE_ROOT_SET (0x1134): the champion sets the root of one of its
    /// knowledge stores.
    StoreRootSet {
        /// The store, 0 to `MAX_STORES - 1`.
        store: u8 = "store",
        /// Bit 0 `STORE_ENCRYPTED`; no other bit.
        flags: u8 = "flags",
        /// 1 for the store's first root, then the last plus 1.
        version: u32 = "version",
        /// The root's CID.
        cid: Vec<u8> = "cid",
        /// The root's size in bytes.
        size_bytes: u64 = "sizeBytes",
    }
}

body! {
    /// CHAMPION_UPDATE (0x1135): the founder changes its champion's
    /// charter, cap or pause, the ones `fields` names.
    ChampionUpdate {
        champion: B32 = "champion",
        /// Bit 0 `charterHash`, bit 1 `dailyOutCap`, bit 2 `paused`.
        fields: u8 = "fields",
        /// The new charter's hash with bit 0; zero without it.
        charter_hash: B32 = "charterHash",
        /// The new cap with bit 1; zero without it.
        daily_out_cap: u128 = "dailyOutCap",
        /// 1 to pause, 0 to unpause, with bit 2; 0 without it.
        paused: u8 = "paused",
    }
}

/// CHAMPION_CREATE's step 6, in field order, naming the field:
/// 1. `champion` zero or the header's principal, the founder (0x010D);
/// 2. `charterHash` zero (0x010D);
/// 3. `dailyOutCap` zero (0x010D);
/// 4. `consent` other than 65 bytes (0x0109).
///
/// A `consent` over 65 bytes has failed step 1 (0x0109, detail 0). One
/// that doesn't recover to the champion's wallet is the handler's 0x3143
/// CONSENT, field 4.
pub fn check_create(o: &ChampionCreate, h: &TxHeader) -> Result<(), Reject> {
    if o.champion == ZERO32 || o.champion == h.principal {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.charter_hash == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 2, 0));
    }
    if o.daily_out_cap == 0 {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    if o.consent.len() != CONSENT_MAX as usize {
        return Err(Reject::field(codes::FIELD_BOUND, 4, 0));
    }
    Ok(())
}

/// STORE_ROOT_SET's step 6, in field order:
/// 1. `store` below `MAX_STORES` (0x010D, field 1);
/// 2. `flags` with no bit but `STORE_ENCRYPTED` (0x010D, field 2);
/// 3. `version` not 0 (0x010D, field 3);
/// 4. `cid` a CID (P40 5.2, `ids::is_cid`; 0x0111, field 4).
pub fn check_store(o: &StoreRootSet) -> Result<(), Reject> {
    if o.store >= MAX_STORES {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.flags & !STORE_ENCRYPTED != 0 {
        return Err(Reject::field(codes::FIELD_RULE, 2, 0));
    }
    if o.version == 0 {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    if !crate::ids::is_cid(&o.cid) {
        return Err(Reject::field(codes::BAD_CID, 4, 0));
    }
    Ok(())
}

/// CHAMPION_UPDATE's step 6, in field order, 0x010D naming the field:
/// 1. `champion` not zero;
/// 2. `fields` from 1 to 7;
/// 3. `charterHash` not zero exactly when bit 0 is set;
/// 4. `dailyOutCap` not zero exactly when bit 1 is set;
/// 5. `paused` 0 or 1, and 0 when bit 2 is clear.
pub fn check_update(o: &ChampionUpdate) -> Result<(), Reject> {
    if o.champion == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if !(1..=7).contains(&o.fields) {
        return Err(Reject::field(codes::FIELD_RULE, 2, 0));
    }
    if (o.charter_hash != ZERO32) != (o.fields & UPDATE_CHARTER != 0) {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    if (o.daily_out_cap != 0) != (o.fields & UPDATE_CAP != 0) {
        return Err(Reject::field(codes::FIELD_RULE, 4, 0));
    }
    if o.paused > 1 || (o.paused == 1 && o.fields & UPDATE_PAUSED == 0) {
        return Err(Reject::field(codes::FIELD_RULE, 5, 0));
    }
    Ok(())
}

/// Whether a CHAMPION_UPDATE is a pause alone: `fields` names `paused`
/// only, and sets it to 1. Its class for a wallet with a policy is STOP
/// (1.29), as POLICY_CANCEL's; every other update's is POLICY.
pub fn pause_alone(o: &ChampionUpdate) -> bool {
    o.fields == UPDATE_PAUSED && o.paused == 1
}

// ------------------------------------------------------------ the consent

/// The ChampionConsent message: the champion, its founder (the
/// CHAMPION_CREATE's principal), the charter's hash and the cap.
pub fn consent_message(champion: &B32, founder: &B32, charter_hash: &B32, daily_out_cap: u128) -> Value {
    Value::Struct(vec![Value::b32(champion), Value::b32(founder), Value::b32(charter_hash), Value::Uint(daily_out_cap)])
}

/// The digest the champion's wallet signs to consent:
/// `keccak256(0x1901 || domainSeparator || hashStruct(ChampionConsent))`
/// in the transactions' "6529 Network" domain of `network_id`. Its
/// primary type is never a transaction's, so no transaction's signature
/// can stand for it. `None` only if the message doesn't fit its type,
/// which these fixed fields can't do.
pub fn consent_digest(
    network_id: &B32,
    champion: &B32,
    founder: &B32,
    charter_hash: &B32,
    daily_out_cap: u128,
) -> Option<B32> {
    let msg = consent_message(champion, founder, charter_hash, daily_out_cap);
    let h = registry().hash_struct("ChampionConsent", &msg).ok()?;
    Some(keccak256_parts(&[b"\x19\x01", &crate::envelope::domain_separator(network_id), &h]))
}

/// The address a consent recovers to by keyType 1's rules: 65 bytes, `v`
/// 27 or 28, `s` at most n/2, `r` and `s` in range. `None` for any other
/// length or a signature that recovers nothing: never an error.
pub fn consent_signer(v: &impl crate::sig::Verifier, digest: &B32, consent: &[u8]) -> Option<[u8; 20]> {
    let s = <&[u8; 65]>::try_from(consent).ok()?;
    v.recover_secp256k1(digest, s).ok()
}

// ------------------------------------------------------------- the freeze

/// A champion's freeze as its record holds it: `frozenSinceMs`, 0 when
/// not frozen, and `clearAtMs`, 0 or the block time at which a frozen
/// champion unfreezes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Freeze {
    pub frozen_since_ms: u64,
    pub clear_at_ms: u64,
}

impl Freeze {
    /// Whether the champion is frozen at `t_ms`: `frozenSinceMs` not 0 and
    /// either `clearAtMs` 0 or `t_ms` before it. It reads the record and
    /// the time and writes nothing, so a freeze ends with no transaction.
    pub fn at(self, t_ms: u64) -> bool {
        self.frozen_since_ms != 0 && (self.clear_at_ms == 0 || t_ms < self.clear_at_ms)
    }

    /// The freeze after the rule runs at `t_ms` on a score that is
    /// `negative` or not:
    /// 1. below 0 and not frozen at `t_ms`: frozen since `t_ms`, no clear
    ///    time;
    /// 2. below 0 and frozen: the clear time goes back to 0, so the wait
    ///    starts again when the score next comes back;
    /// 3. 0 or above, frozen, and no clear time: it clears at `t_ms` plus
    ///    `UNFREEZE_WAIT_MS`.
    ///
    /// Otherwise it stays. A block time of 0, which no block has, would
    /// read as no freeze, so the start is at least 1.
    pub fn step(self, negative: bool, t_ms: u64) -> Freeze {
        let frozen = self.at(t_ms);
        match (negative, frozen) {
            (true, false) => Freeze { frozen_since_ms: t_ms.max(1), clear_at_ms: 0 },
            (true, true) => Freeze { clear_at_ms: 0, ..self },
            (false, true) if self.clear_at_ms == 0 => {
                Freeze { clear_at_ms: t_ms.saturating_add(UNFREEZE_WAIT_MS), ..self }
            }
            _ => self,
        }
    }
}

/// Whether a champion's score is below zero: REP + TDH on the current TDH
/// day, the value LEVEL is applied to (LEVEL itself is 0 for any negative
/// input). `rep` is `RatingTotal[(1, c, 1 REP, ALL)].sum`, `tdh` the
/// champion's capped TDH; the sum is taken in i128, which neither can pass.
pub fn score_negative(rep: i128, tdh: u128) -> bool {
    match i128::try_from(tdh) {
        Ok(t) => rep.saturating_add(t) < 0,
        // A TDH past i128 is no TDH the chain holds; it can't make the
        // score negative.
        Err(_) => false,
    }
}

// ---------------------------------------------------------- the daily cap

/// The UTC day of `t_ms`, as `outDay` counts it: `t_ms / DAY_MS`. Past
/// 2^32 - 1 days, which no block time reaches, it holds at the last.
pub fn utc_day(t_ms: u64) -> u32 {
    u32::try_from(t_ms / DAY_MS).unwrap_or(u32::MAX)
}

/// What the champion has sent on `t_ms`'s UTC day: `outToday` when `outDay`
/// is that day, else 0.
pub fn out_today(out_day: u32, out_today: u128, t_ms: u64) -> u128 {
    if out_day == utc_day(t_ms) {
        out_today
    } else {
        0
    }
}

/// The daily cap: `out` (the day's `outToday`) plus `max_fee` plus
/// `amount` at most `cap`. A sum past 2^128 - 1 passes any cap.
pub fn within_cap(out: u128, max_fee: u128, amount: u128, cap: u128) -> bool {
    out.checked_add(max_fee).and_then(|x| x.checked_add(amount)).is_some_and(|x| x <= cap)
}

/// What admission adds to `outToday`: `max_fee` and `amount`, held at
/// 2^128 - 1, which `within_cap` has kept it below.
pub fn out_after(out: u128, max_fee: u128, amount: u128) -> u128 {
    out.saturating_add(max_fee).saturating_add(amount)
}

/// What a transaction's body sends out of the champion's accounts, which
/// the cap counts beside `maxFee`: BALANCE_TRANSFER's `amount` in the
/// currency, `currency`; 0 for every other operation and asset.
pub fn out_amount(op: &Op, currency: &B32) -> u128 {
    match op {
        Op::BalanceTransfer(t) if t.asset_id == *currency => t.amount,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hex;
    use crate::rules::Rules;

    /// The three primary types and their type hashes, as 6529 AI's
    /// vectors give them (`tx.typeHash`).
    #[test]
    fn the_primary_types_are_the_pages() {
        let r = registry();
        for (c, name, body) in [
            (
                code::CHAMPION_CREATE,
                "ChampionCreate",
                "ChampionCreateBody(bytes32 champion,bytes32 charterHash,uint128 dailyOutCap,bytes consent)",
            ),
            (
                code::STORE_ROOT_SET,
                "StoreRootSet",
                "StoreRootSetBody(uint8 store,uint8 flags,uint32 version,bytes cid,uint64 sizeBytes)",
            ),
            (
                code::CHAMPION_UPDATE,
                "ChampionUpdate",
                "ChampionUpdateBody(bytes32 champion,uint8 fields,bytes32 charterHash,uint128 dailyOutCap,\
                 uint8 paused)",
            ),
        ] {
            let o = r.op(c).unwrap();
            assert_eq!(o.primary, Some(name));
            let t = r.encode_type(name);
            assert!(t.starts_with(&format!("{name}(TxHeader header,{name}Body body){body}TxHeader(")), "{t}");
        }
        let th = |n: &str| hex(&r.type_hash(n));
        assert_eq!(th("ChampionCreate"), "0x4b2461d35dfd8eab9a3cb6146b6330824aa4b597d7cd1047a005c590d2befa11");
        assert_eq!(th("StoreRootSet"), "0x9cc0a5c7898808d8c11aa1ad08a293b4bef39475d8edd52b7b9bbf48e356a971");
        assert_eq!(th("ChampionUpdate"), "0x46ee04cb32dfa22fb191f17b6fdf723487ab7cce6f3f014e6a7d5a2d48d7fb29");
        assert_eq!(
            r.encode_type("ChampionConsent"),
            "ChampionConsent(bytes32 champion,bytes32 founder,bytes32 charterHash,uint128 dailyOutCap)"
        );
        assert!(r.ops().iter().all(|o| o.primary != Some("ChampionConsent")), "no transaction's type");
    }

    #[test]
    fn open_adds_the_three_operations_and_the_flag_and_nothing_else() {
        let r = Rules::market_preview([1; 32]);
        let b = crate::versions::Definition::of(&r);
        assert!(!b.champions);
        let mut d = b.clone();
        open(&mut d);
        for c in OPS {
            assert!(d.runs(c, 1) && !b.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.principal_zero_ops.contains(&c) && !d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}: no grant lists it");
        }
        let kept = Definition {
            ops: b.ops.clone(),
            wallet_only_ops: b.wallet_only_ops.clone(),
            champions: false,
            ..d.clone()
        };
        assert_eq!(kept, b, "nothing else moves");
        assert_ne!(d.digest(), b.digest());
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
    }

    /// Row 17 is the row that opens the champions: no row before it runs a
    /// champion operation or sets the flag, so every rule version before
    /// the champions' is as it was; row 17, and the switch after it, which
    /// keeps the last row's definition (3.6), run the three and set it.
    #[test]
    fn row_17_opens_the_champions() {
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let d = crate::versions::definition(v).unwrap();
            assert_eq!(d.champions, v >= RULE_VERSION, "rule version {v}");
            for c in OPS {
                assert_eq!(d.ops.iter().any(|(op, _)| *op == c), v >= RULE_VERSION, "rule version {v}, 0x{c:04X}");
                assert_eq!(d.wallet_only_ops.contains(&c), v >= RULE_VERSION, "rule version {v}, 0x{c:04X}");
            }
        }
        assert!(KEYS.is_empty() && entry_params().is_empty());
        assert!(!Definition::later().champions, "rule set L");
    }

    #[test]
    fn the_preview_runs_the_champions() {
        let r = Rules::champions_preview([3; 32]);
        assert_eq!(r.version, RULE_VERSION);
        assert!(r.champions());
        for c in OPS {
            assert!(r.runs(c, 1), "0x{c:04X}");
        }
        assert_eq!(known(&r).faults(), Vec::<String>::new());
        assert_eq!(r.min_tx_rule_version, 1, "the chain's minTxRuleVersion stays");
        let row16 = crate::versions::definition(RULE_VERSION - 1).unwrap();
        let mut d = row16.clone();
        open(&mut d);
        assert_eq!(Definition::of(&r), d, "row 16 with the champions");
        let row16_keys = crate::params::registered_keys(RULE_VERSION - 1);
        assert_eq!(r.registered(), row16_keys, "no key of their own");
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            assert!(!Rules { version: v, ..Rules::v1([3; 32]) }.champions(), "rule version {v}");
        }
        assert!(!Rules::with_later_ops([3; 32]).champions(), "rule set L");
    }

    /// The preview at a rule version the table knows, with the champions'
    /// definition. 3.2's commit count, and the faults that read it, take
    /// the joint count only at a rule version this crate knows
    /// (`Rules::system_commit_records`), which is the switch's at most, 18:
    /// the champions' own, 17, is below it, so this is the preview itself.
    fn known(r: &Rules) -> Rules {
        Rules { version: RULE_VERSION.min(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION), ..r.clone() }
    }

    /// 3.2's commit count with the champions open: the daily champion pass
    /// is a budget-drawing step, its first unit's Champion in the free part
    /// and ChampionScan once among the shared records, its later units in
    /// the fill at 1 record for 13,100 RU, sparser than every kind the fill
    /// takes, so it doesn't move. Row 16, the champions shut, keeps 8,022;
    /// row 17's definition, which opens them with delayed large payments
    /// and co-signing, neither of which the count reads, counts as the
    /// preview; and the commit rule holds with them.
    #[test]
    fn the_champion_scan_in_the_commit_count() {
        let r = Rules::champions_preview([3; 32]);
        let k = known(&r);
        assert!(k.champions());
        let mut before = k.clone();
        before.define(crate::versions::definition(RULE_VERSION - 1).unwrap());
        assert!(!before.champions());
        assert_eq!(before.system_commit_records().0, 8_022, "row 16's, before them");
        assert_eq!(crate::commit_joint::joint_commit_records(&before, false).0, 8_022);
        let (with, parts) = crate::commit_joint::joint_commit_records(&k, false);
        let (_, without) = crate::commit_joint::joint_commit_records(&before, false);
        assert_eq!((parts.free, parts.shared, parts.fill), (without.free + 1, without.shared + 1, without.fill));
        assert_eq!(with, 8_024);
        assert_eq!(k.system_commit_records().0, with);
        assert_eq!(crate::commit_joint::joint_commit_records(&r, false).0, with, "the preview's own rule version");
        let mut row17 = k.clone();
        row17.define(crate::versions::definition(RULE_VERSION).unwrap());
        assert!(row17.champions() && row17.payments_held() && row17.wallet_cosign_open());
        assert_eq!(crate::commit_joint::joint_commit_records(&row17, false).0, with, "row 17's");
        assert!(k.commit_rule_holds());
    }

    fn header(principal: B32) -> TxHeader {
        TxHeader { principal, ..TxHeader::default() }
    }

    fn create() -> ChampionCreate {
        ChampionCreate { champion: [2; 32], charter_hash: [3; 32], daily_out_cap: 1, consent: vec![0; 65] }
    }

    /// Step 6's refusals, each at its edge.
    #[test]
    fn create_step_6() {
        let h = header([1; 32]);
        let code = |o: ChampionCreate| check_create(&o, &h).map_err(|e| (e.code, e.detail));
        assert_eq!(code(create()), Ok(()));
        assert_eq!(code(ChampionCreate { champion: ZERO32, ..create() }), Err((0x010D, 0x1_0000)));
        assert_eq!(code(ChampionCreate { champion: [1; 32], ..create() }), Err((0x010D, 0x1_0000)), "the founder");
        assert_eq!(code(ChampionCreate { charter_hash: ZERO32, ..create() }), Err((0x010D, 0x2_0000)));
        assert_eq!(code(ChampionCreate { daily_out_cap: 0, ..create() }), Err((0x010D, 0x3_0000)));
        assert_eq!(code(ChampionCreate { daily_out_cap: u128::MAX, ..create() }), Ok(()));
        // A consent of other than 65 bytes, field 4.
        assert_eq!(code(ChampionCreate { consent: vec![], ..create() }), Err((0x0109, 0x4_0000)));
        assert_eq!(code(ChampionCreate { consent: vec![0; 64], ..create() }), Err((0x0109, 0x4_0000)));
        let first = ChampionCreate { consent: vec![], daily_out_cap: 0, ..create() };
        assert_eq!(code(first), Err((0x010D, 0x3_0000)), "in field order");
    }

    fn cid() -> Vec<u8> {
        let mut c = vec![0x01, 0x55, 0x12, 0x20];
        c.extend([7; 32]);
        c
    }

    #[test]
    fn store_step_6() {
        let ok = StoreRootSet { store: 0, flags: 0, version: 1, cid: cid(), size_bytes: 1 };
        let code = |o: StoreRootSet| check_store(&o).map_err(|e| (e.code, e.detail));
        assert_eq!(code(ok.clone()), Ok(()));
        assert_eq!(code(StoreRootSet { store: 3, flags: 1, ..ok.clone() }), Ok(()));
        assert_eq!(code(StoreRootSet { store: 4, ..ok.clone() }), Err((0x010D, 0x1_0000)), "the page's vector");
        assert_eq!(code(StoreRootSet { store: 255, ..ok.clone() }), Err((0x010D, 0x1_0000)));
        assert_eq!(code(StoreRootSet { flags: 2, ..ok.clone() }), Err((0x010D, 0x2_0000)));
        assert_eq!(code(StoreRootSet { flags: 3, ..ok.clone() }), Err((0x010D, 0x2_0000)));
        assert_eq!(code(StoreRootSet { version: 0, ..ok.clone() }), Err((0x010D, 0x3_0000)));
        assert_eq!(code(StoreRootSet { version: u32::MAX, ..ok.clone() }), Ok(()));
        assert_eq!(code(StoreRootSet { cid: vec![], ..ok.clone() }), Err((0x0111, 0x4_0000)));
        assert_eq!(code(StoreRootSet { cid: cid()[..35].to_vec(), ..ok.clone() }), Err((0x0111, 0x4_0000)));
        assert_eq!(code(StoreRootSet { size_bytes: 0, ..ok }), Ok(()), "a size is not checked");
    }

    #[test]
    fn update_step_6() {
        let ok = ChampionUpdate { champion: [2; 32], fields: 7, charter_hash: [3; 32], daily_out_cap: 5, paused: 1 };
        let code = |o: ChampionUpdate| check_update(&o).map_err(|e| (e.code, e.detail));
        assert_eq!(code(ok.clone()), Ok(()));
        assert_eq!(code(ChampionUpdate { paused: 0, ..ok.clone() }), Ok(()), "an unpause");
        let pause_only = ChampionUpdate { fields: 4, charter_hash: ZERO32, daily_out_cap: 0, ..ok.clone() };
        assert_eq!(code(pause_only.clone()), Ok(()));
        assert_eq!(code(ChampionUpdate { champion: ZERO32, ..ok.clone() }), Err((0x010D, 0x1_0000)));
        for f in [0, 8, 255] {
            assert_eq!(code(ChampionUpdate { fields: f, ..ok.clone() }), Err((0x010D, 0x2_0000)), "{f}");
        }
        assert_eq!(code(ChampionUpdate { charter_hash: ZERO32, ..ok.clone() }), Err((0x010D, 0x3_0000)));
        assert_eq!(code(ChampionUpdate { fields: 6, ..ok.clone() }), Err((0x010D, 0x3_0000)));
        assert_eq!(code(ChampionUpdate { daily_out_cap: 0, ..ok.clone() }), Err((0x010D, 0x4_0000)));
        assert_eq!(code(ChampionUpdate { fields: 5, ..ok.clone() }), Err((0x010D, 0x4_0000)));
        assert_eq!(code(ChampionUpdate { paused: 2, ..ok.clone() }), Err((0x010D, 0x5_0000)));
        let no_pause_bit = ChampionUpdate { fields: 3, ..ok.clone() };
        assert_eq!(code(no_pause_bit.clone()), Err((0x010D, 0x5_0000)));
        assert_eq!(code(ChampionUpdate { paused: 0, ..no_pause_bit }), Ok(()));
    }

    /// The freeze's three rules, and its end and a millisecond before it.
    #[test]
    fn the_freeze() {
        let t = 1_800_582_900_000;
        let none = Freeze::default();
        assert!(!none.at(t));
        assert_eq!(none.step(false, t), none, "a score at 0 or above leaves no freeze");
        let f = none.step(true, t);
        assert_eq!(f, Freeze { frozen_since_ms: t, clear_at_ms: 0 }, "rule 1");
        assert!(f.at(t) && f.at(u64::MAX));
        let later = t + 3_600_000;
        let c = f.step(false, later);
        assert_eq!(c, Freeze { frozen_since_ms: t, clear_at_ms: later + UNFREEZE_WAIT_MS }, "rule 3");
        assert_eq!(c.clear_at_ms, 1_801_191_300_000, "the page's vector");
        assert!(c.at(later + UNFREEZE_WAIT_MS - 1), "a millisecond before its end");
        assert!(!c.at(later + UNFREEZE_WAIT_MS), "at its end");
        assert_eq!(c.step(false, later + 1), c, "a second rating at 0 or above keeps the clear time");
        assert_eq!(
            c.step(true, later + 1),
            Freeze { frozen_since_ms: t, clear_at_ms: 0 },
            "rule 2: the wait starts again"
        );
        // Past the clear time a negative score starts a new freeze.
        let end = later + UNFREEZE_WAIT_MS;
        assert_eq!(c.step(true, end), Freeze { frozen_since_ms: end, clear_at_ms: 0 });
        assert_eq!(c.step(false, end), c, "unfrozen: nothing moves");
        // A clear time past 2^64 - 1 holds at the last.
        assert_eq!(f.step(false, u64::MAX).clear_at_ms, u64::MAX);
        assert_eq!(none.step(true, 0), Freeze { frozen_since_ms: 1, clear_at_ms: 0 });
    }

    #[test]
    fn the_score() {
        assert!(!score_negative(0, 0), "a new champion's score is 0");
        assert!(score_negative(-1, 0));
        assert!(!score_negative(-1, 1));
        assert!(score_negative(-9_000 + 8_000, 0));
        assert!(!score_negative(i128::MIN, u128::MAX), "no TDH the chain holds");
        assert!(score_negative(i128::MIN, 0));
        assert!(!score_negative(i128::MAX, u128::from(u64::MAX)));
    }

    /// The cap at its equality and one base unit past it, and the day's
    /// turn.
    #[test]
    fn the_daily_cap() {
        let e18 = 10u128.pow(18);
        let fee = e18 / 2;
        // The page's vectors: 16 sent today, a cap of 50.
        let out = 16 * e18;
        assert!(within_cap(out, fee, 33 * e18 + e18 / 2, 50 * e18), "exactly 50 with maxFee");
        assert!(!within_cap(out, fee, 33 * e18 + e18 / 2 + 1, 50 * e18), "a base unit more");
        assert!(!within_cap(50 * e18, fee, 0, 50 * e18), "the cap reached: maxFee alone passes it");
        assert!(within_cap(0, 0, 0, 1));
        assert!(!within_cap(u128::MAX, 1, 0, u128::MAX), "a sum past 2^128 - 1");
        assert_eq!(out_after(out, fee, 1), out + fee + 1);
        assert_eq!(out_after(u128::MAX, 1, 1), u128::MAX);
        // Day 20,839 starts at 1,800,489,600,000.
        let t = 1_800_492_300_000;
        let day = utc_day(t);
        assert_eq!(day, 20_839);
        assert_eq!(out_today(day, out, t), out);
        assert_eq!(out_today(day, out, (u64::from(day) + 1) * DAY_MS), 0, "the next UTC day");
        assert_eq!(out_today(day, out, u64::from(day) * DAY_MS), out, "the day's first millisecond");
        assert_eq!(out_today(day - 1, out, t), 0);
        assert_eq!(utc_day(u64::MAX), u32::MAX);
    }

    #[test]
    fn the_amount_out() {
        let currency = [9; 32];
        let t = |asset_id, amount| {
            Op::BalanceTransfer(crate::ops::BalanceTransfer {
                asset_id,
                amount,
                recipient_kind: 1,
                recipient: [1; 32],
                memo: ZERO32,
            })
        };
        assert_eq!(out_amount(&t(currency, 7), &currency), 7);
        assert_eq!(out_amount(&t([8; 32], 7), &currency), 0, "another asset");
        let store = Op::StoreRootSet(StoreRootSet { store: 0, flags: 0, version: 1, cid: cid(), size_bytes: 1 });
        assert_eq!(out_amount(&store, &currency), 0);
    }

    /// The consent digest is the transactions' domain over ChampionConsent,
    /// and a signature of another length recovers nothing.
    #[test]
    fn the_consent() {
        let net = [5; 32];
        let d = consent_digest(&net, &[1; 32], &[2; 32], &[3; 32], 9).unwrap();
        let h = registry().hash_struct("ChampionConsent", &consent_message(&[1; 32], &[2; 32], &[3; 32], 9)).unwrap();
        assert_eq!(d, keccak256_parts(&[b"\x19\x01", &crate::envelope::domain_separator(&net), &h]));
        assert_ne!(d, consent_digest(&[6; 32], &[1; 32], &[2; 32], &[3; 32], 9).unwrap(), "another network");
        assert_ne!(d, consent_digest(&net, &[1; 32], &[4; 32], &[3; 32], 9).unwrap(), "another founder");
        let v = crate::sig::Native;
        assert_eq!(consent_signer(&v, &d, &[0; 64]), None);
        assert_eq!(consent_signer(&v, &d, &[0; 66]), None);
        assert_eq!(consent_signer(&v, &d, &[0; 65]), None, "v 0");
    }

    /// 6529 AI's vector "CHAMPION_CREATE by founder A of identity K": K's
    /// wallet's consent recovers to K's wallet over the page's digest.
    #[test]
    fn the_pages_consent_recovers_to_the_champions_wallet() {
        let b = |s: &str| crate::hash::unhex32(s).unwrap();
        let net = b("0x53929f81f84ac199d1155e0cff0ae25cc43ca45d7434abdabf675c583f1c02b5");
        let champion = b("0x4e6a2c01287f9b79a2a2046cc0306c3369c4c1e82f60f74a035d4a187be8e517");
        let founder = b("0xd099baecfd53be42220bcf27aefbd57da39377362345e589dc9066363384caf3");
        let charter = b("0xdc1f3633f45e0d3804744661df35213ebe623384e49b1eb2ba5b1b998441c92a");
        let consent = crate::hash::unhex(
            "0x90f3f5a2acb179edc7298436395dd83fb03d150e8ea60525ccfc8e8eb9736017\
             573f92f4667e39bb229796d55bb2d7ef202ce88f400951ce99822a051d0c14491c",
        )
        .unwrap();
        let d = consent_digest(&net, &champion, &founder, &charter, 50 * 10u128.pow(18)).unwrap();
        let w = consent_signer(&crate::sig::Native, &d, &consent).unwrap();
        assert_eq!(hex(&w), "0x14dc79964da2c08b23698b3d3cc7ca32193d9955");
    }
}
