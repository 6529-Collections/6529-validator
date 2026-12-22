//! Identity merges (P61, "Identity merges: rule version 10 (Fri 4 Dec)"):
//! IDENTITY_MERGE (0x0113) merges the identity `from`, q, into the
//! transaction's principal, p; IDENTITY_MERGE_STEP (0x0114) runs more of a
//! merge under way. What they put in a rule version's definition (`open`),
//! the params a row that opens them carries (`entry_params`), their bodies,
//! their step-5, step-6 and step-8 rules, step 9's test of who signed, and
//! the figures their handlers and admission read. No table row holds them
//! yet: the row that opens them calls `open` from its `define` and takes
//! `params::KEYS_MERGES` as its `keys_added`.
//!
//! - **Operations**, each at opVersion 1, both wallet-only (a session key
//!   signing one fails 0x020D at step 5); IDENTITY_MERGE_STEP may have
//!   principal zero (1.3's header row 2), IDENTITY_MERGE never.
//! - **Signers** (the F2/F3 lead's ruling, in place of the draft's
//!   majority): entry 0, a wallet bound to p, role 0; then p's other
//!   wallets as role 2 COSIGNER entries, ascending by address; then one or
//!   more role 5 MERGE_SOURCE entries (`header::ROLE_MERGE_SOURCE`), each a
//!   wallet bound to q, ascending by address. No address twice, at most 16
//!   entries, every entry keyType 1. A side with no identity policy needs
//!   EVERY wallet bound to it to sign, else step 9 fails 0x2115
//!   MERGE_NOT_ALL_SIGNED, inadmissible and free (`all_signed`). A side
//!   with a policy in force, in a rule version with identity policies,
//!   signs by its POLICY rule under 1.9's minimal-set rule over its own
//!   entries (`side_signed`; chain-exec's `signer::merge_policy_side`).
//! - **The P65 unit** (5.7's item 7), with P65's row: priced before it runs
//!   at `p65_unit`, with its own room in a transaction (`p65_room`), and
//!   counted as `p65_weight` units in U and the reserve's payments.
//! - **Step 5** (`check_list`), **step 6** (`check_merge`, `check_step`)
//!   and **step 8**'s order pass (`check_order`), each failure as the
//!   section gives it.
//! - **Key**: `maxMergedAliases` (0x061A), which rows 6 to 9 do not
//!   register (an [L] key), at 8 (`ENTRY`, `entry_params`).
//! - **Prices** by rule version 6's method at the rule set's read prices
//!   (`start_op_work` and the rest), estimates until cost_bench measures
//!   them. Rule set L runs no merge, so no [L] figure of the section is
//!   built here.
//! - `minTxRuleVersion` stays: rule version 10 only admits what earlier
//!   rule versions refused.

use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_MERGE_SOURCE};
use crate::ids;
use crate::ops::code;
use crate::params::{key_type, Param, KEYS_MERGES};
use crate::rules::Rules;
use crate::schema::Value;
use crate::shared::{self, Policy};
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField};
use crate::work::{v6_op_work, Prices, V6Signer, MAX_WALLETS_CEILING};

/// The two operations, in the order `open` adds them.
pub const OPS: [u16; 2] = [code::IDENTITY_MERGE, code::IDENTITY_MERGE_STEP];

/// The most units a transaction asks for: `maxUnits` 0 to 48 on
/// IDENTITY_MERGE, 1 to 48 on IDENTITY_MERGE_STEP ("The bound of 48").
pub const MAX_UNITS: u16 = 48;

/// maxMergedAliases (0x061A, uint8, [L]): the most principals p's
/// `mergedFrom` holds after a merge (handler check 4). 3.2 holds it to 1 to
/// 8.
pub const MAX_MERGED_ALIASES: u16 = 0x061A;

/// The entry values a row that opens the merges carries for the key it
/// registers (`KEYS_MERGES`): maxMergedAliases 8.
pub const ENTRY: [(u16, u128); 1] = [(MAX_MERGED_ALIASES, 8)];

/// The dearest unit's work, 25,000 RU (stage 4's rating moved, with
/// headroom): what `unitFee` prices at the start's base fee, and a unit's
/// work in the room a transaction keeps for it.
pub const DEAREST_UNIT: u64 = 25_000;

/// The most new state a unit writes, 800 bytes (stage 4's first rating of
/// a matter is 755 by 5.4's size rule), in the room a transaction keeps
/// for it, the P65 unit's included.
pub const UNIT_STATE_BYTES: u64 = 800;

/// A return's record, `Balance[ADDRESS reservePayer]` written again: 151
/// bytes, which IDENTITY_MERGE_STEP keeps room for.
pub const RETURN_RECORD_BYTES: u64 = 151;

/// U's fixed units (P61, "The reserve"): stage 2, the `mergedFrom` unit,
/// the handle unit and stage 8; three of stage 5's first units of a matter
/// in which p gives no rating (REP, NIC and the REP of waves); the
/// clearing of the merge's place in the queue; and the 64 statement slots.
pub const FIXED_UNITS: u64 = 72;

/// Stage 7's statement slots: the statements section's 64.
pub const STATEMENT_SLOTS: u64 = crate::statements::SLOTS as u64;

/// The client's start state at its most, which no bound counts (P61, "The
/// start's state"), by 5.4's size rule with 4.1's 4-byte value header: for
/// each of 15 wallets moved a PrincipalAddress (122), a BoundAt entry (123)
/// and its BOUND_ADDRESS number's two records in p's scope (302); MergeWork
/// (296: a key of 34, a value of 198, and 64); the reserve's Balance; a
/// Receivable for each entry after entry 0; the 32 bytes of `mergedInto`;
/// and up to 15 of the handle swap.
pub const START_BYTES_PER_WALLET: u64 = 547;
pub const START_BYTES_MERGE_RECORD: u64 = 296;
pub const START_BYTES_RESERVE: u64 = 151;
pub const START_BYTES_PER_ENTRY: u64 = 90;
pub const START_BYTES_MERGED_INTO: u64 = 32;
pub const START_BYTES_HANDLES: u64 = 15;
/// With P65's row, p's PtdhHolder (225 bytes), new state when a move creates
/// it, which a client adds with the start's (P61, "With P65's row").
pub const START_BYTES_P65_HOLDER: u64 = 225;

/// The P65 unit's list entry, `PtdhGrantAt[(q, c - 1)]` read: 3,000 RU, as
/// stage 3 prices a GRANT number read (P61, 5.7's item 7).
pub const P65_ENTRY: u64 = 3_000;

/// The narrow keys a P65 unit is priced at before it runs: P65's ceiling
/// of a scope's items, 8.
pub const P65_KEYS: u64 = crate::work::ptdh::SCOPE_ITEMS_CEILING;

/// Puts the merges' operations into `d`, over the definition before it:
/// both at opVersion 1 and wallet-only, IDENTITY_MERGE_STEP's principal
/// zero or not; and holder kind 5, which holds a merge's reserve
/// (`held_money::open`). Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    crate::held_money::open(d);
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
    }
    add(&mut d.principal_zero_ops, code::IDENTITY_MERGE_STEP);
}

/// The entry params a row that opens the merges carries for them,
/// maxMergedAliases at 8, at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_MERGES));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

/// Whether `rules` runs the merges: IDENTITY_MERGE at opVersion 1 in its
/// definition. Every rule the merges add outside their own handlers (step
/// 5's role 5, step 8's order, the keyed MergeWork read of RATING_SET)
/// acts only under such a rule set.
pub fn runs(rules: &Rules) -> bool {
    rules.runs(code::IDENTITY_MERGE, 1)
}

body! {
    /// IDENTITY_MERGE's body: `IdentityMergeBody(bytes32 from,uint8
    /// keepHandle,uint16 maxUnits)`.
    #[derive(Copy)]
    IdentityMerge {
        /// q, the identity merged; non-zero and not the header's principal.
        from: B32 = "from",
        /// 0: p keeps its handle; 1: p takes q's handle and q takes p's.
        keep_handle: u8 = "keepHandle",
        /// 0 to 48: the most units this transaction runs after the start.
        max_units: u16 = "maxUnits",
    }
}

body! {
    /// IDENTITY_MERGE_STEP's body: `IdentityMergeStepBody(bytes32
    /// into,uint16 maxUnits)`.
    #[derive(Copy)]
    IdentityMergeStep {
        /// The identity merged into, MergeWork's key; non-zero.
        into: B32 = "into",
        /// 1 to 48.
        max_units: u16 = "maxUnits",
    }
}

/// IDENTITY_MERGE's step 6, in field order: `from` non-zero and not the
/// header's principal (0x010D, field 1); `keepHandle` 0 or 1 (0x010A,
/// field 2); `maxUnits` at most 48 (0x0109, field 3).
pub fn check_merge(o: &IdentityMerge, h: &TxHeader) -> Result<(), Reject> {
    if o.from == ZERO32 || o.from == h.principal {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.keep_handle > 1 {
        return Err(Reject::field(codes::BAD_ENUM, 2, 0));
    }
    if o.max_units > MAX_UNITS {
        return Err(Reject::field(codes::FIELD_BOUND, 3, 0));
    }
    Ok(())
}

/// IDENTITY_MERGE_STEP's step 6, in field order: `into` non-zero (0x010D,
/// field 1); `maxUnits` 1 to 48 (0x0109, field 2).
pub fn check_step(o: &IdentityMergeStep) -> Result<(), Reject> {
    if o.into == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if !(1..=MAX_UNITS).contains(&o.max_units) {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    Ok(())
}

/// A merge's id, the name of its reserve: `ObjectId(txId, 0, 0x0113)` of
/// its IDENTITY_MERGE.
pub fn merge_id(tx_id: &B32) -> B32 {
    ids::object_id(tx_id, 0, ids::kind::MERGE)
}

fn list(item: usize) -> Reject {
    Reject::signatures(codes::SIGNATURE_LIST, item as u32)
}

/// IDENTITY_MERGE's step 5 after entry 0's own rules (1.3's, which
/// `envelope::check_signature_list` runs first): each later entry has role
/// 2 or role 5 and a wallet's key type, 1, or 5 or 6 where the rule set
/// lists them (`envelope::wallet_key_type`), with that key type's form
/// (`envelope::check_entry`: a 65-byte `sig` and an empty proof for key
/// type 1, a 64-byte `sig` and the proof step 8 checks for 5 and 6); every
/// role-2 entry comes before every role-5 entry, and at least one entry is
/// role 5. Any other role, NEW_SIGNER's 6 among them, breaks the rule. A
/// list of one entry fails 0x010F naming the list (item 0); otherwise the
/// first entry that breaks a rule fails 0x010F naming it, entry e as item
/// e + 1; a list whose entries keep every rule but hold no role-5 entry
/// names its last entry. The decoder holds the list to 16 entries. From
/// rule version 18 (proposed) a role-2 entry of key type 3 fails 0x010F
/// naming it, IDENTITY_MERGE being none of the operations a contract
/// wallet co-signs with any `principal`, the header's
/// (`envelope::cosigner_key_type`); a role-5 entry never is one.
pub fn check_list(sigs: &[SigEntry], principal: &B32, rules: &Rules) -> Result<(), Reject> {
    if sigs.len() < 2 {
        return Err(list(0));
    }
    let mut sources = false;
    for (e, s) in sigs.iter().enumerate().skip(1) {
        // A co-signer takes a co-signer's key types for IDENTITY_MERGE,
        // which leave a contract wallet's 3 out (rule version 18, proposed,
        // `envelope::cosigner_key_type`); a merge source a wallet's alone.
        // From rule version 19 both take keyType 3 and 24 as they take
        // keyType 1 (`wallet_delegates::wallet_signer`).
        let role_ok = match s.role {
            ROLE_COSIGNER => {
                !sources && crate::envelope::cosigner_key_type(s.key_type, code::IDENTITY_MERGE, principal, rules)
            }
            ROLE_MERGE_SOURCE => {
                sources = true;
                crate::envelope::wallet_key_type(s.key_type, rules)
                    || crate::wallet_delegates::wallet_signer(s.key_type, code::IDENTITY_MERGE, rules)
            }
            _ => false,
        };
        crate::envelope::check_entry(s, e + 1, role_ok)?;
    }
    if !sources {
        return Err(list(sigs.len()));
    }
    Ok(())
}

/// IDENTITY_MERGE's step 8, its second pass, once every signature has
/// recovered (the first pass, `envelope::verify_signature`): the recovered
/// addresses' order, in list order. `later` holds each entry after entry 0
/// as (role, address). The role-2 entries' addresses are strictly
/// ascending and none is entry 0's; the role-5 entries' addresses are
/// strictly ascending and none is entry 0's or a role-2 entry's. The first
/// entry out of order fails 0x010F naming it, entry e as item e + 1. So no
/// relay can reorder the list or add an entry's signature again.
pub fn check_order(entry0: &[u8; 20], later: &[(u8, [u8; 20])]) -> Result<(), Reject> {
    check_order_in(entry0, None, later)
}

/// `check_order` with entry 0's own key `key0` beside entry 0's wallet:
/// from rule version 11 (`Rules::merge_key_once`, `merge_key_once`) no
/// later entry, role 2 or role 5, is the key step 8 proved for entry 0,
/// else 0x010F naming it in the same pass, the first failing entry first.
/// With `None` it is `check_order`, rule version 10's.
pub fn check_order_in(entry0: &[u8; 20], key0: Option<&[u8; 20]>, later: &[(u8, [u8; 20])]) -> Result<(), Reject> {
    let mut p_side = vec![*entry0];
    p_side.extend(key0.copied());
    let (mut last_cosigner, mut last_source): (Option<[u8; 20]>, Option<[u8; 20]>) = (None, None);
    for (i, (role, a)) in later.iter().enumerate() {
        let ok = if *role == ROLE_COSIGNER {
            a != entry0 && Some(a) != key0 && last_cosigner.is_none_or(|l| *a > l)
        } else {
            !p_side.contains(a) && last_source.is_none_or(|l| *a > l)
        };
        if !ok {
            return Err(list(i + 2));
        }
        if *role == ROLE_COSIGNER {
            last_cosigner = Some(*a);
            p_side.push(*a);
        } else {
            last_source = Some(*a);
        }
    }
    Ok(())
}

/// One side's entries: (entry index, address), in list order.
pub type Side = Vec<(usize, [u8; 20])>;

/// The two sides of a list step 8 recovered: p's entries (entry 0's
/// address, then the role-2 entries') and q's (the role-5 entries'), each
/// in list order with its entry index. `later` are the addresses of the
/// entries after entry 0, in list order, as step 8 hands them on.
pub fn sides(sigs: &[SigEntry], entry0: &[u8; 20], later: &[[u8; 20]]) -> (Side, Side) {
    let mut p = vec![(0, *entry0)];
    let mut q = Vec::new();
    for (i, (s, a)) in sigs.iter().skip(1).zip(later).enumerate() {
        if s.role == ROLE_MERGE_SOURCE {
            q.push((i + 1, *a));
        } else {
            p.push((i + 1, *a));
        }
    }
    (p, q)
}

/// Step 9's test of one side with no identity policy in force (the lead's
/// ruling): every wallet bound to it signed. Signer resolution has bound
/// each entry to the side, and step 8 has held every address to one
/// entry, so the side's entries number at most its `wallets`, and all
/// signed exactly when they number as many.
pub fn all_signed(entries: usize, wallets: u8) -> bool {
    entries >= usize::from(wallets)
}

/// Step 9's test of one side's signers, after each entry's binding to the
/// side (P61, "Who signs a merge"; the reference's `side_test`): `entries`
/// the side's entries as (entry index, address), in list order; `wallets`
/// its bound wallets; `policy` its identity policy in force, if any.
/// - No policy: every wallet bound to it signed (`all_signed`), else 0x2115
///   MERGE_NOT_ALL_SIGNED naming the list.
/// - A policy, in a rule version with identity policies (1.9, direct
///   mode): each entry a member of it, else 0x0205 naming the entry; then
///   its POLICY rule true with the entries and false without any one of
///   them (1.9's minimal-set rule), else 0x0212 SIGNER_THRESHOLD naming the
///   list. A pending change already due is the policy in force (the
///   caller's).
pub fn side_signed(entries: &[(usize, [u8; 20])], wallets: u8, policy: Option<&Policy>) -> Result<(), Reject> {
    if let Some(policy) = policy {
        members(entries, policy)?;
    }
    side_test(entries, wallets, policy)
}

/// Step 9's membership test of one side under its policy (1.9): each
/// entry, in list order, a member of it, else 0x0205 naming the entry.
pub fn members(entries: &[(usize, [u8; 20])], policy: &Policy) -> Result<(), Reject> {
    match entries.iter().find(|(_, a)| policy.member_index(a).is_none_or(|k| k >= 16)) {
        Some((e, _)) => Err(Reject::signatures(codes::KEY_NOT_BOUND, *e as u32 + 1)),
        None => Ok(()),
    }
}

/// Step 9's test of one side once every entry's membership has passed:
/// with no policy every wallet bound to it signed (0x2115); with one its
/// POLICY rule met by the side's entries under the minimal-set rule
/// (0x0212). Both name the signature list.
pub fn side_test(entries: &[(usize, [u8; 20])], wallets: u8, policy: Option<&Policy>) -> Result<(), Reject> {
    let Some(policy) = policy else {
        return if all_signed(entries.len(), wallets) { Ok(()) } else { Err(not_all_signed()) };
    };
    let set =
        entries.iter().filter_map(|(_, a)| policy.member_index(a)).filter(|k| *k < 16).fold(0u16, |m, k| m | (1 << k));
    let rule = policy.rule(shared::class::POLICY).ok_or(Reject::signatures(codes::SIGNER_THRESHOLD, 0))?;
    if !shared::minimal_set_ok(rule.nodes, set) {
        return Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    }
    Ok(())
}

/// Step 9's part 2 for both sides of a merge (P61, "Who signs a merge"),
/// after each entry's binding: every entry of a side with a policy a
/// member of it, in list order (0x0205 naming the first that is not),
/// then p's side test, then q's (`side_test`: 0x2115 or 0x0212). `p_side`
/// and `q_side` as `sides` gives them; `wallets` each side's bound
/// wallets.
pub fn sides_signed(
    p_side: &[(usize, [u8; 20])],
    q_side: &[(usize, [u8; 20])],
    wallets: (u8, u8),
    policies: (Option<&Policy>, Option<&Policy>),
) -> Result<(), Reject> {
    let mut all: Vec<(usize, [u8; 20], Option<&Policy>)> = p_side
        .iter()
        .map(|(e, a)| (*e, *a, policies.0))
        .chain(q_side.iter().map(|(e, a)| (*e, *a, policies.1)))
        .collect();
    all.sort_by_key(|(e, _, _)| *e);
    for (e, a, policy) in all {
        if let Some(policy) = policy {
            members(&[(e, a)], policy)?;
        }
    }
    side_test(p_side, wallets.0, policies.0)?;
    side_test(q_side, wallets.1, policies.1)
}

/// The refusal of a side whose wallets did not all sign: 0x2115
/// MERGE_NOT_ALL_SIGNED naming the signature list (`0x200 << 16`), since no
/// one entry fails it. Step 9's, inadmissible and free.
pub const fn not_all_signed() -> Reject {
    Reject::signatures(codes::MERGE_NOT_ALL_SIGNED, 0)
}

/// U, the most units a merge can have (P61, "The reserve"): `n_p` and `n_q`
/// the `count` fields of p's and q's RaterBudget records of matters 1, 2
/// and 3; `grants` q's GRANT counter's `next`, 1 when absent;
/// `FIXED_UNITS` the rest. q's ratings count twice, for stage 4 and for p's
/// walk at stage 5. In a rule version with P65's row U also counts each of
/// q's `grantsOut` as `weight` units (`p65_weight`), 0 without it.
pub fn units_most(n_p: u64, n_q: u64, grants: u64, grants_out: u64, weight: u64) -> u64 {
    n_p.saturating_add(n_q.saturating_mul(2))
        .saturating_add(grants)
        .saturating_add(FIXED_UNITS)
        .saturating_add(grants_out.saturating_mul(weight))
}

/// A P65 unit's price (P61, 5.7's item 7), fixed before it runs at
/// `P65_KEYS` narrow keys: P65's end of a grant (`work::ptdh::end(8,
/// true)`) and its release (`release(8)`) at the cold read price, and the
/// list entry. 158,000 + 158,000 + 3,000 = 319,000 RU at the pTDH row's
/// prices; never a constant, so a row that reprices P65 reprices it.
pub fn p65_unit(p: &Prices) -> u64 {
    use crate::work::ptdh::{end, release};
    end(P65_KEYS, true).price(p) + release(P65_KEYS).price(p) + P65_ENTRY
}

/// How many units the reserve counts a P65 unit as: its price over the
/// dearest unit's, rounded up; 13 at the pTDH row's prices. U adds this
/// many for each of q's `grantsOut`, and a return for a P65 unit, or the
/// MERGE_WORK step's payment for one, is this many `unitFee` and lowers
/// `unitsPaid` by as many (never below 0). No MergeWork field holds it: the
/// rule set in force gives it, and the caps keep a later row's change safe.
pub fn p65_weight(p: &Prices) -> u64 {
    p65_unit(p).div_ceil(DEAREST_UNIT)
}

/// The room a transaction keeps for a P65 unit: its price and 800 bytes of
/// new state at `stateRuPerByte`, 359,000 RU at 50. The 65,000 admission
/// counts a unit does not cover it: a transaction that reaches one with
/// less room ends there.
pub fn p65_room(rules: &Rules) -> u64 {
    p65_unit(rules.prices()) + UNIT_STATE_BYTES * u64::from(rules.state_ru_per_byte)
}

/// IDENTITY_MERGE_STEP's room for a P65 unit: `p65_room` and its return's
/// record, 366,550 RU at 50.
pub fn p65_step_room(rules: &Rules) -> u64 {
    p65_room(rules) + RETURN_RECORD_BYTES * u64::from(rules.state_ru_per_byte)
}

/// With P65's row, check 7's read of q's PtdhHolder for U's `grantsOut`,
/// and check 8's of p's for its `used` (0x2118 MERGE_TDH_LENT): each 3,700
/// at rule version 6's prices.
pub fn ptdh_holder_read(p: &Prices) -> u64 {
    p.read()
}

/// With P65's row, what each wallet of q adds as effect 3 moves it: p's
/// receiving mask kept as IDENTITY_JOIN keeps it, the wallet's PtdhHolder
/// and p's read and the mask's write (`work::ptdh::BINDING_READS`,
/// `MASK_WRITE_COMPUTE`), 8,300 at its most. The handler charges the reads
/// as made.
pub fn ptdh_per_moved_wallet(p: &Prices) -> u64 {
    crate::work::ptdh::BINDING_READS * p.read() + crate::work::ptdh::MASK_WRITE_COMPUTE
}

/// `unitFee`: the dearest unit's work at the block's base fee for RU (6.2),
/// or `None` past 2^128.
pub fn unit_fee(ru_base_fee: u128) -> Option<u128> {
    ru_base_fee.checked_mul(u128::from(DEAREST_UNIT))
}

/// The reserve, `U x unitFee`, compared exactly (check 7): `None` when the
/// product passes 2^128 - 1, which no balance covers.
pub fn reserve_of(units: u64, unit_fee: u128) -> Option<u128> {
    u128::from(units).checked_mul(unit_fee)
}

/// IDENTITY_MERGE's opWork when its handler starts (P61, "Work and fee"),
/// by rule version 6's method at `p`'s read prices: the envelope's worst
/// reads for a wallet of p; thirteen present reads of its own (q's
/// Principal, MembershipLog, p's BOUND_ADDRESS counter, the two Handle
/// records, the six RaterBudget records of p and q, q's GRANT counter and
/// `Balance[ADDRESS r]`); four absent (the two MergeWork records,
/// RatingReduce and the reserve's Balance); and 15,300 of compute, the
/// catalogue's. 95,000 at 3,700 and 2,400 a read.
pub fn start_op_work(p: &Prices) -> u64 {
    v6_op_work(p.read(), p.absent(), &[V6Signer::Wallet], (13, 4), 15_300)
}

/// What each entry after entry 0 adds when the handler starts: its
/// AddressBinding present and its Receivable absent, 6,100.
pub fn per_entry(p: &Prices) -> u64 {
    p.read() + p.absent()
}

/// `per_entry` in rule set `rules`: under wallet rules
/// (`Rules::wallet_policies`, rule version 9) each entry after entry 0 also
/// reads its wallet's AccountPolicy, present or absent, for that wallet's
/// own rule at step 9 (B5), a read more: 9,800 at 3,700 and 2,400 a read.
/// Entry 0's is the envelope's, as for any wallet signer.
pub fn per_entry_in(rules: &Rules) -> u64 {
    let p = rules.prices();
    per_entry(p) + if rules.wallet_policies() { p.read() } else { 0 }
}

/// What each wallet of p and of q adds at check 5, the caps' reads: a read.
pub fn per_cap_wallet(p: &Prices) -> u64 {
    p.read()
}

/// What each wallet of q adds at effect 3 as it moves: its AddressBinding
/// and q's BoundAt entry present, its number in p's scope absent, and
/// 4,000 of compute, 5.7's price for a wallet a merge moves; 13,800.
pub fn per_moved_wallet(p: &Prices) -> u64 {
    2 * p.read() + p.absent() + 4_000
}

/// IDENTITY_MERGE_STEP's opWork: its envelope's (a wallet of p's, or with
/// principal zero the address's), MergeWork, the reserve and
/// `Balance[ADDRESS reservePayer]` present, and 10,300 of compute: 43,400,
/// or 33,600 with principal zero. Its operation's base opWork is
/// principal zero's (`work::base_op_work_at`), and the handler adds the
/// difference with a principal (`step_principal_extra`).
pub fn step_op_work(p: &Prices, principal_zero: bool) -> u64 {
    let signer = if principal_zero { V6Signer::Zero } else { V6Signer::Wallet };
    v6_op_work(p.read(), p.absent(), &[signer], (3, 0), 10_300)
}

/// IDENTITY_MERGE_STEP's two reads that may find no record: the reserve,
/// gone after the switch's burn, and `Balance[ADDRESS reservePayer]`, gone
/// while that address holds 0. `step_op_work` and admission count both
/// present; a transaction starts with them taken off (chain-exec's `tx`)
/// and its handler adds each at what it finds, 3,700 or 2,400.
pub fn step_reserve_reads(p: &Prices) -> u64 {
    2 * p.read()
}

/// What IDENTITY_MERGE_STEP's handler adds when the transaction has a
/// principal: a wallet of p's envelope over the address's, 9,800.
pub fn step_principal_extra(p: &Prices) -> u64 {
    step_op_work(p, false) - step_op_work(p, true)
}

/// The room a transaction keeps for each unit: the dearest unit's work
/// and its most new state at `stateRuPerByte`, 65,000 RU at 50. A unit
/// starts only while this much of `maxWork` remains.
pub fn unit_room(rules: &Rules) -> u64 {
    DEAREST_UNIT + UNIT_STATE_BYTES * u64::from(rules.state_ru_per_byte)
}

/// IDENTITY_MERGE_STEP's room for a unit: `unit_room` and the record its
/// return may write, 151 bytes; 72,550 RU at 50.
pub fn step_unit_room(rules: &Rules) -> u64 {
    unit_room(rules) + RETURN_RECORD_BYTES * u64::from(rules.state_ru_per_byte)
}

/// IDENTITY_MERGE's admission opWork with no entry after entry 0 (P61,
/// "Admission"): at most 16 wallets of p and q reach check 5, since check
/// 3 holds them to `maxWalletsPerIdentity`; q moves at most 15, since p
/// holds at least one; and each unit asked its room. 361,200 + 65,000 x
/// `maxUnits` at rule version 6's prices; step 9's bound adds each entry
/// after entry 0 (`per_entry`) from the list (`work::admission_bound_stored`).
/// With P65's row, q's PtdhHolder at check 7, p's at check 8 and each moved
/// wallet's mask reads: 2 x 3,700 + 15 x 8,300 = 131,900 more. Where the row
/// that counts it runs, each moved wallet's read of q's seat: 15 x 3,700 =
/// 55,500 more (`seat_admission::merge_extra`, rule version 14).
pub fn admission_op_work(o: &IdentityMerge, rules: &Rules) -> u64 {
    let p = rules.prices();
    let ptdh = match rules.ptdh() {
        true => 2 * ptdh_holder_read(p) + (MAX_WALLETS_CEILING - 1) * ptdh_per_moved_wallet(p),
        false => 0,
    };
    start_op_work(p)
        + MAX_WALLETS_CEILING * per_cap_wallet(p)
        + (MAX_WALLETS_CEILING - 1) * per_moved_wallet(p)
        + ptdh
        + crate::seat_admission::merge_extra(rules)
        + u64::from(o.max_units) * unit_room(rules)
}

/// IDENTITY_MERGE_STEP's admission opWork, at its most, a principal's
/// envelope: 43,400 + 7,550 + 65,000 x `maxUnits` at rule version 6's
/// prices and 50 RU a byte. Step 9 takes principal zero's 9,800 off for a
/// transaction with principal zero (`work::admission_bound_for`).
pub fn step_admission_op_work(o: &IdentityMergeStep, rules: &Rules) -> u64 {
    step_op_work(rules.prices(), false)
        + RETURN_RECORD_BYTES * u64::from(rules.state_ru_per_byte)
        + u64::from(o.max_units) * unit_room(rules)
}

/// Step 9's wallet rules for one entry of an IDENTITY_MERGE whose wallet
/// has a policy `pol` (P61, rule version 10, under wallet rules: 1.29's
/// "Step 9 for a wallet with a policy", in its order; the spec's
/// `walletRules` vectors). `entry` is the entry's index; `key` the key that
/// signed it, entry 0's K (step 8's `WalletPolicy::Present`) or a later
/// entry's own key, its wallet's address; `locked` whether the wallet's
/// lock is live.
/// 1. the key a member of `pol` and no HELPER, since a merge is none of
///    the four operations a HELPER signs, else 0x0205 naming the entry
///    (`wallet_rules::signer_set`);
/// 2. for entry 0, on lanes 8 to 15, the key meets POLICY, RECOVERY or STOP
///    (`wallet_rules::lane_rule`), else 0x0212 naming header field 6;
/// 3. the participation test, in place of 1.29's class rule: the merge is
///    class POLICY for the wallet, and the key meets its POLICY rule as it
///    stands (`WalletPolicy::rule_met`, B5's one function), else 0x2212
///    POLICY_ON_MEMBER naming the entry;
/// 4. for entry 0, a tip needs the key to meet MONEY
///    (`wallet_rules::tip_rule`), else 0x0213 naming header field 15.
pub fn entry_wallet_test(
    pol: &crate::wallet_rules::WalletPolicy,
    locked: bool,
    a: &crate::envelope::Admitted,
    entry: usize,
    key: &[u8; 20],
) -> Result<(), Reject> {
    let item = entry as u32 + 1;
    let set = crate::wallet_rules::signer_set(pol, a.tx.op_type, &[*key], item)?;
    if entry == 0 {
        crate::wallet_rules::lane_rule(pol, a, set)?;
    }
    if !pol.rule_met(shared::class::POLICY, &[*key], locked) {
        return Err(Reject::signatures(codes::POLICY_ON_MEMBER, item));
    }
    if entry == 0 {
        crate::wallet_rules::tip_rule(pol, &a.tx.header, set)?;
    }
    Ok(())
}

/// The most units, to `MAX_UNITS`, an IDENTITY_MERGE of body `o` signed by
/// `sigs` can ask under `rules` (P61, "The bound of 48"): the largest
/// `maxUnits` whose step 9 bound (`work::admission_bound_for`, with
/// `has_policy` and `stored` as step 9 reads them) plus `extra`, what a
/// client adds to it (the start's state, q's policy read and its new state
/// under p, a wallet's policy read, under the validator seat, rule version
/// 12, the start's reads of q's seat, one for each wallet it moves, until
/// the row whose bound counts them itself, rule version 14,
/// `seat_admission::merge_extra`, and from rule version 17 the Receivable
/// check of entry 0's key when it is not W's own, 3,700, which needs W's
/// record), stays within `maxTxWork`. With P65's row and wallet rules,
/// sixteen entries of keyType 5 or 6 fit 41, 37 with identity policies
/// too, and 36 where the seat runs as well (55,500 RU of reads for fifteen
/// wallets, in `extra` before rule version 14 and in the bound from it);
/// `None` when not even `maxUnits` 0 fits.
pub fn units_that_fit(
    o: &IdentityMerge,
    sigs: &[SigEntry],
    rules: &Rules,
    has_policy: bool,
    stored: &crate::work::Stored,
    extra: u64,
) -> Option<u16> {
    let fits = |max_units: u16| {
        let op = crate::ops::Op::IdentityMerge(IdentityMerge { max_units, ..*o });
        crate::work::admission_bound_for(&op, false, sigs, rules, has_policy, stored)
            .is_some_and(|b| b.saturating_add(extra) <= rules.max_tx_work)
    };
    (0..=MAX_UNITS).rev().find(|u| fits(*u))
}

/// The start's state at its most (P61, "The start's state"), which no
/// bound counts and a client adds to `maxWork`: `moved` wallets of q and
/// `entries` entries after entry 0 that may write a Receivable. 10,049
/// bytes with 15 wallets and 15 entries.
pub fn start_state_bytes(moved: u64, entries: u64) -> u64 {
    START_BYTES_PER_WALLET * moved
        + START_BYTES_MERGE_RECORD
        + START_BYTES_RESERVE
        + START_BYTES_PER_ENTRY * entries
        + START_BYTES_MERGED_INTO
        + START_BYTES_HANDLES
}

/// Whether `rules` run the MERGE_WORK step (P61, "Merges the chain
/// finishes"): the merges (`runs`) under native membership, as chain-exec's
/// `merges::queue::runs` reads it. Rule set L runs none.
pub fn runs_step(rules: &Rules) -> bool {
    runs(rules) && rules.native_membership()
}

/// MERGE_WORK's part of 3.2's commit rule (P61 1.32, "Merges the chain
/// finishes" and "System work under rule version 10"; the reference's
/// `merges.py`): the most records one block's
/// MERGE_WORK step writes, each record a block writes or deletes counted
/// once (5.4). The step first reads MergeDueQueue; its first unit always
/// runs; after it a unit starts only while the step has used less than
/// half the block's system budget, and its last unit can pass that half.
/// It runs the merge at the queue's head until that merge ends, then the
/// clearing unit for its place, then the next merge. The units' work is
/// chain-exec's (`bindings::merge::work`, `merges::queue::STEP_PER_UNIT`).
pub mod commit {
    /// The step's own work for each merge unit it runs, beside the unit's
    /// price (chain-exec's `merges::queue::STEP_PER_UNIT`).
    pub const STEP_PER_UNIT: u64 = 5_000;
    /// A clearing unit, its reads and writes included (chain-exec's
    /// `work::CLEARING`).
    pub const CLEARING: u64 = 5_000;
    /// Stage 4's unit at matters 1 and 2 (`work::RATING`), and at matter 3
    /// its Wave record read more (`work::WAVE_READ`).
    pub const RATING: u64 = 22_000;
    pub const MATTER_3_WAVE: u64 = 500;
    /// Stage 2 moving q's balance to a new number (`work::LEFTOVER` and
    /// `work::LEFTOVER_NUMBER`).
    pub const LEFTOVER: u64 = 5_500 + 1_000;
    /// Stage 3's routes unit (`work::ROUTES`).
    pub const ROUTES: u64 = 5_000;
    /// Step 3's read of a grant of q, and the revocation that follows it
    /// when q's grant is ACTIVE (`work::GRANT_READ`, `work::GRANT_REVOKE`).
    pub const GRANT_READ: u64 = 3_000;
    pub const GRANT_REVOKE: u64 = 15_700;
    /// Stage 8's close, and each alias it rewrites (`work::CLOSE`,
    /// `cost::RECORD`).
    pub const CLOSE: u64 = 5_000;
    pub const ALIAS: u64 = 2_500;
    /// The aliases a close rewrites at most: handler check 4 holds p's
    /// aliases, q and q's aliases to maxMergedAliases, at most 8 (3.2), so
    /// q has at most 7 of its own.
    pub const CLOSE_ALIASES: u64 = 7;

    /// A stage-4 unit in a run: q's Rating, RatingByTarget and last
    /// RatingAt deleted and the target's two RatingTotal records; and when
    /// p holds the opposite rating of the same target, p's Rating and
    /// RatingByTarget deleted and p's last list entry moved into its place.
    pub const RATING_RUN: u64 = 5 + 5;
    /// q leaving a matter's rater list: a RaterAt entry moved into its
    /// place, the last deleted, the moved rater's RaterBudget; and at REP's
    /// end RatingScan's count.
    pub const LIST_LEAVE: u64 = 3;
    pub const REP_END: u64 = LIST_LEAVE + 1;
    /// NIC's one unit, q's only NIC rating meeting p's only one.
    pub const NIC_UNIT: u64 = (3 + 1 + 1 + LIST_LEAVE) + (3 + 1 + LIST_LEAVE);
    /// Matter 3's one unit: the same with two RatingTotal records and
    /// RaterCount[3].
    pub const MATTER_3_UNIT: u64 = (3 + 2 + 1 + LIST_LEAVE + 1) + (3 + 1 + LIST_LEAVE);
    /// The block's last merge's own records: MergeWork, the reserve's
    /// record, and q's and p's REP RaterBudget records.
    pub const MERGE_OWN: u64 = 4;
    /// A close with the step's end: each alias's Principal, q's Principal,
    /// MergeWork deleted, the reserve's record and r's Balance.
    pub const CLOSE_RECORDS: u64 = CLOSE_ALIASES + 4;
    /// A clearing unit deletes its MergeDueAt place.
    pub const CLEARING_RECORDS: u64 = 1;
    /// Stage 2 with its number (q's Balance, the anchor's Balance,
    /// NumberToId, IdToNumber, the ADDRESS NumberCounter), then the routes
    /// unit (q's payout route, AccountPolicy and FeeSpend).
    pub const STAGE_2_RECORDS: u64 = 5;
    pub const ROUTES_RECORDS: u64 = 3;
    /// Stage 5's first unit after matter 3's: two RatingTotal records, the
    /// Rating, RatingByTarget and RatingAt.
    pub const STAGE_5_FIRST: u64 = 2 + 3;
    /// Written once a block: MergeDueQueue, FEE_POOL and FeeShares.
    pub const SHARED: u64 = 3;
    /// The most budget `shapes` searches unit by unit (100,000,000 RU, 50
    /// times rule version 10's); past it, `shapes` counts every shape at
    /// the densest rate a unit's use buys, more records, never fewer.
    pub const SEARCHED_BUDGET_MAX: u64 = 100_000_000;

    /// A close's use with the step's own work: 27,500 RU.
    pub const fn close_use() -> u64 {
        CLOSE + ALIAS * CLOSE_ALIASES + STEP_PER_UNIT
    }

    /// A stage-4 unit's use at matters 1 and 2 with the step's own work:
    /// 27,000 RU (27,500 at matter 3).
    pub const fn rating_use() -> u64 {
        RATING + STEP_PER_UNIT
    }

    /// The most records each block shape writes, the shared ones aside.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Shapes {
        /// Closes with their clearings, then one more close.
        pub closes: u64,
        /// Then one merge's stage-4 run: REP units, the last ending q's REP
        /// list, NIC's one unit, and matter 3's one unit last.
        pub stage_4: u64,
        /// The same merge from stage 2, with its routes unit.
        pub from_stage_2: u64,
        /// The stage-4 run with matter 3's unit before the last, and stage
        /// 5's first unit last.
        pub stage_5_last: u64,
    }

    /// `Shapes` at a system budget of `budget` RU, the step's first read
    /// (MergeDueQueue present) at `queue_read` (the reference's
    /// `merges.shapes`). Every unit but the last starts while the step's
    /// use is below half the budget, so those units fit in half less the
    /// read less 1 RU, and the last unit's own use does not count against
    /// it. The densest work, about 2,700 RU a record, is a run of stage-4
    /// units and merges that transactions ran to stage 8 before the scan
    /// met them: each such close and its clearing write 12 records for
    /// 32,500 RU. A block is k closes with their clearings and c clearings
    /// of merges that ended earlier, then one of the four shapes; grant
    /// units, stage 5's later units, the slots, the handle and a P65 unit
    /// are sparser. The worst over k, c and the run's REP units, by shape.
    /// No room (half the budget at most the read) gives none.
    pub fn shapes(queue_read: u64, budget: u64) -> Shapes {
        let Some(room) = (budget / 2).checked_sub(queue_read.saturating_add(1)) else {
            return Shapes::default();
        };
        if budget > SEARCHED_BUDGET_MAX {
            // Every unit's use buys at most 16 records a stage-4 unit's
            // use (a pair's 12 for 32,500, a unit's 10 for 27,000, stage
            // 2's 8 for 21,500, NIC's 15 for 27,000, a stage-5 tail's 32
            // for 54,500, a clearing's 1 for 5,000), beside the run's ends
            // and its last unit, 25 at most, or a close's 11.
            let most = room / (rating_use() / 16) + REP_END + MERGE_OWN + MATTER_3_UNIT;
            return Shapes { closes: most, stage_4: most, from_stage_2: most, stage_5_last: most };
        }
        let (pair_use, pair) = (close_use() + CLEARING, CLOSE_RECORDS + CLEARING_RECORDS);
        let unit = rating_use();
        let head_use = LEFTOVER + STEP_PER_UNIT + ROUTES + STEP_PER_UNIT;
        let head = STAGE_2_RECORDS + ROUTES_RECORDS;
        // Each run: the use and records before its REP units, its tail's
        // use and records, and its last unit's records.
        let runs = [
            (0, 0, unit, NIC_UNIT, MATTER_3_UNIT),
            (head_use, head, unit, NIC_UNIT, MATTER_3_UNIT),
            (0, 0, unit + unit + MATTER_3_WAVE, NIC_UNIT + MATTER_3_UNIT, STAGE_5_FIRST),
        ];
        let mut best = [0u64; 4];
        for k in 0..=room / pair_use {
            let left = room - k * pair_use;
            best[0] = best[0].max(k * pair + left / CLEARING + CLOSE_RECORDS);
            for (i, &(pre_use, pre, tail_use, tail, last)) in runs.iter().enumerate() {
                let ends = REP_END + tail + MERGE_OWN + last;
                for u in 1..=left / unit {
                    let Some(rest) = left.checked_sub(pre_use + u * unit + tail_use) else {
                        break;
                    };
                    let records = k * pair + rest / CLEARING + pre + u * RATING_RUN + ends;
                    best[i + 1] = best[i + 1].max(records);
                }
            }
        }
        Shapes { closes: best[0], stage_4: best[1], from_stage_2: best[2], stage_5_last: best[3] }
    }

    /// The most records one block's MERGE_WORK step writes (the reference's
    /// `merges.commit_part`): the worst shape and the 3 a block shares, 401
    /// at rule version 10's system budget, 2,000,000 RU, and a 3,700 read.
    pub fn part(queue_read: u64, budget: u64) -> u64 {
        let s = shapes(queue_read, budget);
        s.closes.max(s.stage_4).max(s.from_stage_2).max(s.stage_5_last) + SHARED
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hex, keccak256};
    use crate::header::ROLE_SIGNER;
    use crate::ops::Op;
    use crate::schema::registry;

    fn base() -> Definition {
        crate::versions::definition(7).expect("the table's row 7").clone()
    }

    fn opened() -> Definition {
        let mut d = base();
        open(&mut d);
        d
    }

    /// `r` with the merges opened over its definition, maxMergedAliases 8.
    fn rules_opened(r: &Rules) -> Rules {
        let mut d = Definition::of(r);
        open(&mut d);
        let mut out = r.clone();
        out.define(&d);
        out.max_merged_aliases = 8;
        out
    }

    #[test]
    fn open_adds_the_two_operations_wallet_only() {
        let (before, d) = (base(), opened());
        for c in OPS {
            assert!(d.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c) && !before.wallet_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}: no session key signs it");
            assert!(!d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}");
            // Class POLICY comes from the admitted operation
            // (`Admitted::policy_class`), not the code's table.
            assert_eq!(crate::shared::class_of(c), None, "0x{c:04X}");
        }
        // Header row 2: IDENTITY_MERGE_STEP zero or not, IDENTITY_MERGE never.
        assert!(d.principal_zero_ops.contains(&code::IDENTITY_MERGE_STEP));
        assert!(!d.principal_zero_ops.contains(&code::IDENTITY_MERGE));
        assert_eq!(d.ops.len(), before.ops.len() + 2);
        assert_eq!(d.wallet_only_ops.len(), before.wallet_only_ops.len() + 2);
        assert_eq!(d.principal_zero_ops.len(), before.principal_zero_ops.len() + 1);
        assert!(d.held_money && !before.held_money, "holder kind 5 holds the reserve");
        let back = Definition {
            ops: before.ops.clone(),
            wallet_only_ops: before.wallet_only_ops.clone(),
            principal_zero_ops: before.principal_zero_ops.clone(),
            held_money: false,
            ..d.clone()
        };
        assert_eq!(back, before, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
    }

    #[test]
    fn the_key_and_its_entry() {
        assert_eq!(KEYS_MERGES, [0x061A]);
        assert_eq!(entry_params(), vec![(0x061A, vec![8])]);
        // Rows 6 to 9 register no maxMergedAliases: it is an [L] key.
        for v in 6..=9 {
            assert!(!crate::params::registered_keys(v).contains(&0x061A), "rule version {v}");
        }
        assert!(crate::params::is_later_key(0x061A));
        let r = rules_opened(&Rules::row7_preview([1; 32]));
        assert!(runs(&r) && !runs(&Rules::row7_preview([1; 32])));
        assert_eq!(r.max_merged_aliases, 8);
    }

    fn merge(from: B32, keep_handle: u8, max_units: u16) -> IdentityMerge {
        IdentityMerge { from, keep_handle, max_units }
    }

    fn wallet() -> TxHeader {
        TxHeader { principal: [0xa1; 32], key_type: 1, key_id: [0x11; 32], ..TxHeader::default() }
    }

    #[test]
    fn merge_step_6_in_field_order() {
        let (h, q) = (wallet(), [0xb2; 32]);
        let field = |c, f| Err(Reject::field(c, f, 0));
        assert_eq!(check_merge(&merge(q, 0, 0), &h), Ok(()));
        assert_eq!(check_merge(&merge(q, 1, 48), &h), Ok(()));
        // Field 1: non-zero and not the principal.
        assert_eq!(check_merge(&merge(ZERO32, 0, 0), &h), field(codes::FIELD_RULE, 1));
        assert_eq!(check_merge(&merge(h.principal, 0, 0), &h), field(codes::FIELD_RULE, 1));
        // Field 2: 0 or 1.
        for k in [2, 255] {
            assert_eq!(check_merge(&merge(q, k, 0), &h), field(codes::BAD_ENUM, 2), "keepHandle {k}");
        }
        // Field 3: at most 48.
        for m in [49, u16::MAX] {
            assert_eq!(check_merge(&merge(q, 0, m), &h), field(codes::FIELD_BOUND, 3), "maxUnits {m}");
        }
        // In field order.
        assert_eq!(check_merge(&merge(ZERO32, 2, 49), &h), field(codes::FIELD_RULE, 1));
        assert_eq!(check_merge(&merge(q, 2, 49), &h), field(codes::BAD_ENUM, 2));
    }

    #[test]
    fn step_step_6_in_field_order() {
        let s = |into, max_units| check_step(&IdentityMergeStep { into, max_units });
        let p = [0xa1; 32];
        assert_eq!(s(p, 1), Ok(()));
        assert_eq!(s(p, 48), Ok(()));
        assert_eq!(s(ZERO32, 1), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        for m in [0, 49] {
            assert_eq!(s(p, m), Err(Reject::field(codes::FIELD_BOUND, 2, 0)), "maxUnits {m}");
        }
        assert_eq!(s(ZERO32, 0), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
    }

    #[test]
    fn op_check_runs_them() {
        let r = rules_opened(&Rules::row7_preview([1; 32]));
        let h = wallet();
        assert_eq!(Op::IdentityMerge(merge([0xb2; 32], 1, 8)).check(&h, &r), Ok(()));
        assert_eq!(
            Op::IdentityMerge(merge(h.principal, 1, 8)).check(&h, &r),
            Err(Reject::field(codes::FIELD_RULE, 1, 0))
        );
        let st = Op::IdentityMergeStep(IdentityMergeStep { into: [0xa1; 32], max_units: 0 });
        assert_eq!(st.check(&h, &r), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    }

    fn entry(role: u8) -> SigEntry {
        SigEntry { role, key_type: 1, sig: vec![1; 65], proof: vec![] }
    }

    fn roles(rs: &[u8]) -> Vec<SigEntry> {
        rs.iter().map(|r| entry(*r)).collect()
    }

    #[test]
    fn step_5_the_lists_form() {
        let r = rules_opened(&Rules::row7_preview([1; 32]));
        let check_list = |l: &[SigEntry]| check_list(l, &[7; 32], &r);
        let at = |item: u32| Err(Reject::signatures(codes::SIGNATURE_LIST, item));
        assert_eq!(check_list(&roles(&[0, 5])), Ok(()));
        assert_eq!(check_list(&roles(&[0, 2, 2, 5, 5, 5])), Ok(()));
        // Entry 0 alone: the list, item 0.
        assert_eq!(check_list(&roles(&[0])), at(0));
        // No role-5 entry: the last entry.
        assert_eq!(check_list(&roles(&[0, 2])), at(2));
        assert_eq!(check_list(&roles(&[0, 2, 2])), at(3));
        // A role-2 entry after a role-5 one; another role.
        assert_eq!(check_list(&roles(&[0, 5, 2])), at(3));
        for r in [0, 1, 3, 4, 6] {
            assert_eq!(check_list(&roles(&[0, r, 5])), at(2), "role {r}");
        }
        // keyType 1 only, a 65-byte sig, an empty proof.
        let mut l = roles(&[0, 2, 5]);
        l[2].sig = vec![1; 64];
        assert_eq!(check_list(&l), at(3));
        let mut l = roles(&[0, 2, 5]);
        l[1].key_type = 3;
        assert_eq!(check_list(&l), at(2));
        let mut l = roles(&[0, 2, 5]);
        l[2].proof = vec![1];
        assert_eq!(check_list(&l), at(3));
        // The first fault in list order.
        assert_eq!(check_list(&roles(&[0, 3, 5, 2])), at(2));
        assert_eq!((ROLE_SIGNER, ROLE_COSIGNER, ROLE_MERGE_SOURCE), (0, 2, 5));
        // A passkey's entry (key types 5 and 6): a 64-byte sig and its
        // proof, where the rule set lists the key type; else the entry.
        let passkey = |key_type: u8| SigEntry { role: 5, key_type, sig: vec![1; 64], proof: vec![1; 40] };
        for k in crate::passkeys::KEY_TYPES {
            let l = vec![entry(0), entry(2), passkey(k)];
            assert_eq!(check_list(&l), at(3), "key type {k} not listed");
            let mut with = r.clone();
            with.key_types.push(k);
            assert_eq!(super::check_list(&l, &[7; 32], &with), Ok(()), "key type {k} listed");
            let mut short = l.clone();
            short[2].sig.truncate(63);
            assert_eq!(super::check_list(&short, &[7; 32], &with), at(3), "key type {k}, 63 bytes");
        }
    }

    #[test]
    fn step_8_the_order() {
        let (e0, a, b, c) = ([0x50; 20], [0x10; 20], [0x20; 20], [0x30; 20]);
        let at = |item: u32| Err(Reject::signatures(codes::SIGNATURE_LIST, item));
        assert_eq!(check_order(&e0, &[(2, a), (2, b), (5, c), (5, [0x60; 20])]), Ok(()));
        assert_eq!(check_order(&e0, &[(5, a)]), Ok(()));
        // Role 2: ascending, none entry 0's.
        assert_eq!(check_order(&e0, &[(2, b), (2, a), (5, c)]), at(3));
        assert_eq!(check_order(&e0, &[(2, a), (2, a), (5, c)]), at(3));
        assert_eq!(check_order(&e0, &[(2, e0), (5, c)]), at(2));
        // Role 5: ascending, none entry 0's or a role-2 entry's.
        assert_eq!(check_order(&e0, &[(2, a), (5, c), (5, b)]), at(4));
        assert_eq!(check_order(&e0, &[(2, a), (5, c), (5, c)]), at(4));
        assert_eq!(check_order(&e0, &[(2, a), (5, e0)]), at(3));
        assert_eq!(check_order(&e0, &[(2, c), (5, c)]), at(3));
        // Each side ascends on its own: a role-5 address below a role-2 one.
        assert_eq!(check_order(&e0, &[(2, c), (5, a)]), Ok(()));
        // From rule version 11 (`merge_key_once`), entry 0's own key K
        // stands beside W: a role-2 or role-5 entry that is K fails at its
        // item, in the same pass; with no key it is rule version 10's.
        let k = [0x40; 20];
        assert_eq!(check_order(&e0, &[(2, k), (5, c)]), Ok(()), "rule version 10");
        assert_eq!(check_order_in(&e0, Some(&k), &[(2, k), (5, c)]), at(2));
        assert_eq!(check_order_in(&e0, Some(&k), &[(2, a), (5, k)]), at(3));
        assert_eq!(check_order_in(&e0, Some(&k), &[(5, k)]), at(2));
        assert_eq!(check_order_in(&e0, Some(&k), &[(2, b), (2, a), (5, k)]), at(3), "the first failing entry first");
        assert_eq!(check_order_in(&e0, Some(&k), &[(2, a), (2, b), (5, c)]), Ok(()), "distinct keys");
        assert_eq!(check_order_in(&e0, None, &[(2, k), (5, k)]), check_order(&e0, &[(2, k), (5, k)]));
    }

    #[test]
    fn the_sides_and_the_all_signed_rule() {
        let l = roles(&[0, 2, 5, 5]);
        let (e0, later) = ([9; 20], [[1; 20], [2; 20], [3; 20]]);
        assert_eq!(sides(&l, &e0, &later), (vec![(0, e0), (1, [1; 20])], vec![(2, [2; 20]), (3, [3; 20])]));
        // Every wallet of a side: 1 of 1, 2 of 2, 3 of 3; never fewer.
        assert!(all_signed(1, 1) && all_signed(2, 2) && all_signed(16, 16));
        assert!(!all_signed(1, 2) && !all_signed(2, 3) && !all_signed(15, 16));
        assert_eq!(not_all_signed(), Reject { code: 0x2115, detail: 0x200 << 16 });
    }

    /// The reserve at rule version 5's RU floor, 1.6e10 a RU: unitFee 4e14,
    /// and a merge of 10 ratings each side and no grant U = 103, 0.0412.
    #[test]
    fn the_reserve() {
        let fee = unit_fee(16_000_000_000).unwrap();
        assert_eq!(fee, 400_000_000_000_000);
        assert_eq!(units_most(10, 10, 1, 0, 13), 103);
        // With P65's row each grant q gave counts 13 units.
        assert_eq!(units_most(10, 10, 1, 2, 13), 129);
        assert_eq!(units_most(u64::MAX, 1, 1, 1, 13), u64::MAX, "saturates");
        assert_eq!(reserve_of(103, fee), Some(41_200_000_000_000_000));
        // Compared exactly: a product past 2^128 has no reserve.
        assert_eq!(reserve_of(u64::MAX, u128::MAX / 2), None);
        assert_eq!(unit_fee(u128::MAX), None);
        assert_eq!(FIXED_UNITS, 4 + 3 + 1 + 64);
    }

    /// "Work and fee": the opWork, the extras and admission by rule
    /// version 6's method at rule version 6's prices.
    #[test]
    fn the_prices() {
        let r = rules_opened(&Rules::row7_preview([1; 32]));
        let p = r.prices();
        assert_eq!(r.state_ru_per_byte, 50);
        assert_eq!(
            (start_op_work(p), per_entry(p), per_cap_wallet(p), per_moved_wallet(p)),
            (95_000, 6_100, 3_700, 13_800)
        );
        assert_eq!((step_op_work(p, false), step_op_work(p, true), step_principal_extra(p)), (43_400, 33_600, 9_800));
        assert_eq!(step_reserve_reads(p), 7_400);
        assert_eq!((unit_room(&r), step_unit_room(&r)), (65_000, 72_550));
        assert_eq!(admission_op_work(&merge([2; 32], 0, 0), &r), 361_200);
        assert_eq!(admission_op_work(&merge([2; 32], 0, 48), &r), 361_200 + 48 * 65_000);
        let st = |m| step_admission_op_work(&IdentityMergeStep { into: [2; 32], max_units: m }, &r);
        assert_eq!((st(1), st(48)), (43_400 + 7_550 + 65_000, 43_400 + 7_550 + 48 * 65_000));
        assert_eq!(start_state_bytes(15, 15), 10_049);
        assert_eq!(START_BYTES_MERGE_RECORD, 2 + 32 + (4 + 32 + 32 + 4 + 1 + 1 + 8 + 8 + 32 + 16 + 8 + 20 + 32) + 64);
        assert!(!r.ptdh());
    }

    /// The P65 unit (5.7's item 7) at the pTDH row's prices: 319,000 RU,
    /// 13 units in the reserve, rooms of 359,000 and 366,550; admission
    /// 131,900 more with the row: 128,200 for q's PtdhHolder at check 7 and
    /// the 15 moved wallets' mask reads, and 3,700 for p's at check 8.
    #[test]
    fn the_p65_unit() {
        let r = rules_opened(&Rules::ptdh_preview([1; 32]));
        let p = r.prices();
        assert!(r.ptdh() && runs(&r));
        assert_eq!((p.read(), p.absent(), r.state_ru_per_byte), (3_700, 2_400, 50));
        use crate::work::ptdh::{end, release};
        assert_eq!((end(8, true).price(p), release(8).price(p)), (158_000, 158_000));
        assert_eq!((p65_unit(p), p65_weight(p)), (319_000, 13));
        assert_eq!((p65_room(&r), p65_step_room(&r)), (359_000, 366_550));
        assert_eq!((ptdh_holder_read(p), ptdh_per_moved_wallet(p)), (3_700, 8_300));
        assert_eq!(admission_op_work(&merge([2; 32], 0, 0), &r), 361_200 + 128_200 + 3_700);
        assert_eq!(admission_op_work(&merge([2; 32], 0, 48), &r), 361_200 + 131_900 + 48 * 65_000);
    }

    #[test]
    fn decode_round_trips_and_bounds() {
        let m = Op::IdentityMerge(merge([0xb2; 32], 1, 8));
        assert_eq!(m.code(), code::IDENTITY_MERGE);
        assert_eq!(Op::from_value(code::IDENTITY_MERGE, &m.to_value()), Some(m.clone()));
        let s = Op::IdentityMergeStep(IdentityMergeStep { into: [0xa1; 32], max_units: 4 });
        assert_eq!(s.code(), code::IDENTITY_MERGE_STEP);
        assert_eq!(Op::from_value(code::IDENTITY_MERGE_STEP, &s.to_value()), Some(s.clone()));
        let v = |k: u128, n: u128| Value::Struct(vec![Value::Bytes(vec![2; 32]), Value::Uint(k), Value::Uint(n)]);
        assert!(Op::from_value(code::IDENTITY_MERGE, &v(1, 48)).is_some());
        assert_eq!(Op::from_value(code::IDENTITY_MERGE, &v(256, 1)), None);
        assert_eq!(Op::from_value(code::IDENTITY_MERGE, &v(1, 1 << 16)), None);
        // CE: 32 + 1 + 2 = 35 bytes and 32 + 2 = 34.
        let r = registry();
        let ty = |name: &str| crate::schema::Ty::Struct(r.struct_names().find(|n| *n == name).unwrap());
        assert_eq!(r.encode_vec(&ty("IdentityMergeBody"), &m.to_value()).unwrap().len(), 35);
        assert_eq!(r.encode_vec(&ty("IdentityMergeStepBody"), &s.to_value()).unwrap().len(), 34);
    }

    /// The EIP-712 types and their type hashes, the section's.
    #[test]
    fn the_eip712_types_and_type_hashes() {
        let r = registry();
        let want = [
            (
                code::IDENTITY_MERGE,
                "IDENTITY_MERGE",
                "IdentityMerge",
                "IdentityMergeBody(bytes32 from,uint8 keepHandle,uint16 maxUnits)",
                "0x40ffd300716485c7eb5c6dd8d279da70b3a5565bc0d5acf1e7054632c464eea6",
                "0x29204b527b9087f84a559da8eafee3e6e9f9eb89a965d61e58d2ccd5695c315c",
            ),
            (
                code::IDENTITY_MERGE_STEP,
                "IDENTITY_MERGE_STEP",
                "IdentityMergeStep",
                "IdentityMergeStepBody(bytes32 into,uint16 maxUnits)",
                "0x661c429bf02d91ca311e1f80047a132a86fd55bcf38e5f6579d22f5d222cd8d6",
                "0xa263c8b5e17c979ffb3ca73b5f1ffeea451a1e492d3812ce36b7364796c6f083",
            ),
        ];
        for (c, name, primary, body, body_hash, type_hash) in want {
            let o = r.op(c).expect("a registry row");
            assert_eq!((o.name, o.form), (name, crate::schema::Form::Envelope), "0x{c:04X}");
            assert_eq!(r.primary_type(c, 1), Some(primary), "0x{c:04X}");
            let body_name = format!("{primary}Body");
            assert_eq!(r.encode_type(&body_name), body, "0x{c:04X}");
            assert_eq!(r.type_hash(&body_name), keccak256(body.as_bytes()), "0x{c:04X}");
            assert_eq!(hex(&r.type_hash(&body_name)), body_hash, "0x{c:04X}");
            let full = r.encode_type(primary);
            assert!(full.starts_with(&format!("{primary}(TxHeader header,{primary}Body body){body}TxHeader(")));
            assert_eq!(hex(&r.type_hash(primary)), type_hash, "0x{c:04X}");
        }
    }

    #[test]
    fn a_merges_id() {
        let tx = [0x77; 32];
        assert_eq!(merge_id(&tx), ids::object_id(&tx, 0, 0x0113));
        assert_ne!(merge_id(&tx), merge_id(&[0x78; 32]));
    }
}
