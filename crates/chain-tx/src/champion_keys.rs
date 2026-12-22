//! Champion key creation on the chain (P61 "Champion key creation on the
//! chain: rule version 18", proposed): what the rule version that brings
//! it puts in a definition (`open`), its gate (`Rules::champion_keys`),
//! its two operations' bodies and step 6's rules, and a list's digest
//! (`list_digest`). A champion's key is made off the chain by its draw's
//! members; from rule version 18 the chain holds the records that fix
//! when each attempt runs and which key each term has. Unlike the champions
//! and co-signing, which rule version 17's row opens, it names no row of
//! the table: the rule version that opens it is composed outside this
//! crate, from `open` over the definition before it, which runs the
//! champions (`opened` composes it for a test).
//!
//! - **Operations**: CHAMPION_RELEASE (0x1137) at opVersion 1, in the
//!   champions' module 0x11. The founder's bound wallet signs it with the
//!   founder as principal, as CHAMPION_UPDATE: wallet-only, never at
//!   principal zero (header row 2 refuses it, 0x020C), in no grant's list.
//!   Its handler (chain-exec's `handlers::champions::release`) writes
//!   `ChampionRelease[c]`, the block's slot and time, once for each
//!   champion.
//!   CHAMPION_LIST (0x1136), in the same module at opVersion 1, is sent
//!   by a roster account in its turn. Role 0 signs it as any wallet at
//!   principal zero, as the identity's bound wallet, or as a key-type-2
//!   session key whose grant lists it: header row 2 takes it at zero or
//!   not, a grant may list it, and it is not wallet-only. It is outside
//!   the address accounts' operations, so step 9 refuses no bound wallet
//!   at zero (no 0x2101). Its handler (chain-exec's
//!   `handlers::champions::list`) runs checks 1 to 5 and writes
//!   `ChampionListLast[c]`. The rules here that read no state: the terms a
//!   list can name (`in_reach`), its window (`list_window`) and the roster
//!   keys that sent one (`list_sent`, `list_sent_after`).
//! - **The term key's grant**: from rule version 18 a CAPABILITY_GRANT at
//!   a champion, its principal, with `granteeKeyType` 2 grants the key of
//!   the term holding its start, counted by the term clock (`term_of`,
//!   `switch_opens`) from the champion's release. Chain-exec's
//!   `handlers::champions::term_key` checks it (0x3157 NOT_RELEASED,
//!   0x3158 TERM_CLOSED) and writes `ChampionTermKey[(c, term)]`; its price
//!   is `work::champions::term_key_grant`.
//! - **Step 9**: from rule version 18 a key-type-2 key signs at a champion
//!   only as the key of the block's term, or of the term before while the
//!   block's term has none (chain-exec's `champions::one_key`, 0x3157 and
//!   0x3158 naming header field 4), its reads in step 9's bound alone
//!   (`work::champions::one_key`); and a key-type-2 CAPABILITY_GRANT at a
//!   champion whose header names a rule version below 18 is refused
//!   (`champions::signed_before_keys`, 0x315B SIGNED_BEFORE_KEYS).
//! - **Gate**: the definition's flag (`Definition::champion_keys`), read
//!   with the champions' own (`Rules::champion_keys`), and the operations
//!   `open` puts in. No row of the table opens it and rule set L runs none
//!   of it, so rule versions 1 to 17, and the first chain's switch after
//!   them, run as before, and below rule version 18 no record of it can
//!   land: step 1 refuses both operations there as a version it doesn't run
//!   (0x0107).
//! - **Keys**: none. The section names no schedule key.
//! - **Price** (`work::champions`): CHAMPION_RELEASE's opWork is 33,100 RU,
//!   the envelope's, the Champion present, `ChampionRelease` absent and
//!   CHAMPION_UPDATE's compute; its new state is the one record, 118
//!   bytes. CHAMPION_LIST's is 61,900 RU, and its new state 118 bytes and
//!   `ceil(keys / 8)` at the maxRosterKeys in force, which step 9's bound
//!   counts once (`work::champions::admission_state`). An operation joins
//!   `OPS`, and so `open`, only with its price, so no rule set runs one
//!   step 9 has no bound for.

use crate::codes::{self, Reject};
use crate::hash::{keccak256, Abi, B32, ZERO32};
use crate::ops::code;
#[cfg(any(test, feature = "test-clock"))]
use crate::rules::Rules;
use crate::schema::Value;
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField};

/// The rule version that brings champion key creation onto the chain, as
/// its section's title names it; it moves with the section if key creation
/// waits for a later rule version. One rule reads it: step 9's gate
/// on a key grant at a champion signed below it (chain-exec's
/// `champions::signed_before_keys`, 0x315B), the section's own number,
/// which takes no schedule key (the draft rules lines 29490 and 30480-30484
/// at draft A). The tests hold the table to it too.
pub const RULE_VERSION: u32 = 18;

/// Number of seats drawn for a new joint-rule committee. Repeated holders
/// count every seat. Prior signed records keep the size they committed to.
pub const JOINT_SEATS: usize = 32;
/// Strictly more than two thirds of seats, as in the key service.
pub const JOINT_QUORUM: usize = JOINT_SEATS * 2 / 3 + 1;

/// The operations the section adds and `open` puts in a definition, each
/// with its price (opWork, worst new state and policy class):
/// CHAMPION_LIST and CHAMPION_RELEASE.
pub const OPS: [u16; 2] = [code::CHAMPION_LIST, code::CHAMPION_RELEASE];

/// Puts champion key creation into `d`, over the definition before it,
/// which runs the champions: the operations `OPS` names, each at opVersion
/// 1, and the definition's flag. Each operation goes in as its signers
/// sign it:
/// - CHAMPION_RELEASE is wallet-only, never at principal zero (which
///   `principal_zero_ops` would have to name), in no grant's list (which
///   `grant_ops` would).
/// - CHAMPION_LIST is not wallet-only. It goes in `principal_zero_ops`, so
///   header row 2 takes it at principal zero or not, but not in
///   `principal_zero_only_ops`. It goes in `grant_ops`, so a grant may list
///   it and a session key may sign it.
///
/// It only adds, and opening it twice changes nothing.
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
    }
    add(&mut d.wallet_only_ops, code::CHAMPION_RELEASE);
    add(&mut d.principal_zero_ops, code::CHAMPION_LIST);
    add(&mut d.grant_ops, code::CHAMPION_LIST);
    d.champion_keys = true;
}

/// The keys the row that opens it registers: none.
pub const KEYS: [u16; 0] = [];

/// `r` with `open` put in force over its definition, whose price table it
/// keeps; its rule version and values stay as they were. A test composes
/// rule version 18 with it over rule version 17's rule set. Test-only, as
/// `cosign::opened` is.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules) -> Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r
}

body! {
    /// CHAMPION_RELEASE (0x1137): the founder, the header's principal,
    /// releases its champion `champion`. Its record keeps the block's slot
    /// and time, which the champion's first draw, key creation and terms
    /// will count from; no code runs those yet.
    ChampionRelease {
        /// The champion to release.
        champion: B32 = "champion",
    }
}

/// A champion's term, 30 days: rule version 18's constant, which takes no
/// number. Term k of a champion runs from its `ChampionRelease` time plus
/// k terms, never from a first install.
pub const CHAMPION_TERM_MS: u64 = 2_592_000_000;

/// A term's switch window, its last 3 days: rule version 18's constant,
/// which takes no number. From its opening the next term's key may be
/// granted.
pub const CHAMPION_SWITCH_MS: u64 = 259_200_000;

/// The term holding time `t_ms` for a champion released at `release_ms`:
/// `(t_ms - release_ms) / CHAMPION_TERM_MS`. `None` before the release,
/// and for a term past `u32`, which a term key's record can't name.
pub fn term_of(release_ms: u64, t_ms: u64) -> Option<u32> {
    if t_ms < release_ms {
        return None;
    }
    u32::try_from((t_ms - release_ms) / CHAMPION_TERM_MS).ok()
}

/// When term `k` starts: `release_ms + k x CHAMPION_TERM_MS`. `None` past
/// `u64`.
pub fn term_start(release_ms: u64, k: u32) -> Option<u64> {
    u64::from(k).checked_mul(CHAMPION_TERM_MS)?.checked_add(release_ms)
}

/// When term `k`'s switch window opens: `CHAMPION_SWITCH_MS` before term
/// k + 1 starts. A block at or past it may store term k + 1's key. `None`
/// past `u64`.
pub fn switch_opens(release_ms: u64, k: u32) -> Option<u64> {
    term_start(release_ms, k.checked_add(1)?)?.checked_sub(CHAMPION_SWITCH_MS)
}

/// Whether a list at time `t_ms` can name term `term` of a champion
/// released at `release_ms`: the term holding `t_ms`, or the next once
/// that term's switch window has opened, from its opening on.
/// `false` where the clock can't place `t_ms`, before the release or past
/// its range. It reads no record: whether the term has its key stored is
/// the caller's read (CHAMPION_LIST's handler check 2).
pub fn in_reach(release_ms: u64, t_ms: u64, term: u32) -> bool {
    let Some(now) = term_of(release_ms, t_ms) else {
        return false;
    };
    let window_open = switch_opens(release_ms, now).is_some_and(|open| t_ms >= open);
    term == now || (now.checked_add(1) == Some(term) && window_open)
}

/// A list's window in slots: a turn's 30, whatever `slotMs` is. A roster
/// key sends at most one list of a champion a window and roster day
/// (handler check 5).
pub const LIST_WINDOW_SLOTS: u64 = 30;

/// The window holding slot `slot`: `floor(slot / 30)`.
pub fn list_window(slot: u64) -> u64 {
    slot / LIST_WINDOW_SLOTS
}

/// Whether `held`, a champion's `ChampionListLast` value `(window, day,
/// sent)`, has roster index `index` set for window `w` and day `d`: a
/// list check 5 refuses (0x315A LIST_SENT). A value of another window or
/// day has none, and so does no value.
pub fn list_sent(held: Option<(u64, u32, &[u8])>, w: u64, d: u32, index: u32) -> bool {
    match held {
        Some((hw, hd, sent)) if hw == w && hd == d => {
            sent.get((index / 8) as usize).is_some_and(|b| b & (1u8 << (index % 8)) != 0)
        }
        _ => false,
    }
}

/// The `sent` bitmap after a list by roster index `index` in window `w`
/// and day `d`, over a roster of `keys` keys: `ceil(keys / 8)` bytes,
/// least significant bit first. Where `held` is of window `w` and day `d`
/// the bit joins its bitmap; otherwise the bitmap holds that bit alone.
/// `None` for an index at or past `keys`, which check 4 refuses first,
/// and for a held bitmap of the same window and day whose length isn't
/// `ceil(keys / 8)`, which no list writes: the caller stops the block on
/// it.
pub fn list_sent_after(held: Option<(u64, u32, &[u8])>, w: u64, d: u32, index: u32, keys: u32) -> Option<Vec<u8>> {
    if index >= keys {
        return None;
    }
    let len = keys.div_ceil(8) as usize;
    let mut sent = match held {
        Some((hw, hd, sent)) if hw == w && hd == d => (sent.len() == len).then(|| sent.to_vec())?,
        _ => vec![0; len],
    };
    let byte = sent.get_mut((index / 8) as usize)?;
    *byte |= 1u8 << (index % 8);
    Some(sent)
}

/// CHAMPION_RELEASE's step 6: `champion` not zero (0x010D, field 1).
pub fn check_release(o: &ChampionRelease) -> Result<(), Reject> {
    if o.champion == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    Ok(())
}

/// The most bytes of each of a list's bitmaps, `seats`, `out` and
/// `endorsers`: 79, a bit for each of the 626 seats a list carries at
/// most (ceil(626 / 8)). It is the schema's maximum, so decode refuses a
/// longer one 0x0109.
pub const BITMAP_MAX: u32 = 79;

/// The bytes of a list's `signature`, one BLS aggregate: 96. It is the
/// schema's maximum, and step 6 refuses any other length.
pub const SIGNATURE_BYTES: u32 = 96;

/// The tag of a list's digest (`list_digest`).
pub const LIST_TAG: &str = "6529.ChampionList.v1";

body! {
    /// CHAMPION_LIST (0x1136): one list of a champion's key creation, as
    /// its endorsers signed it, sent by a roster account in its turn. The
    /// first list (step 1) names the dealers and every holder out for the
    /// term; the second (step 2) the dealers that stay. Each bitmap runs
    /// least significant bit first: `seats` over the draw's seat table,
    /// `out` and `endorsers` over the committee's holders, the distinct
    /// roster entries in the seat table, by keyId.
    ChampionList {
        /// The champion whose key it is.
        champion: B32 = "champion",
        /// The term the key is for.
        term: u32 = "term",
        /// The hash of the draw's seat table.
        seat_table: B32 = "seatTable",
        /// The attempt, counted through the term.
        attempt: u32 = "attempt",
        /// 1 for the first list, 2 for the second.
        step: u8 = "step",
        /// The list's turn.
        turn: u32 = "turn",
        /// The list's seats digest, which round 2 and the transcript name.
        digest: B32 = "digest",
        /// 1 for a short second list, else 0.
        mark: u8 = "mark",
        /// The block's day, whose roster names the sender.
        sender_day: u32 = "senderDay",
        /// The sender's index in that day's roster.
        sender_index: u32 = "senderIndex",
        /// Step 1: the dealers. Step 2: the dealers that stay.
        seats: Vec<u8> = "seats",
        /// Step 1: every holder out for the term. Step 2: empty.
        out: Vec<u8> = "out",
        /// The holders that endorse it.
        endorsers: Vec<u8> = "endorsers",
        /// The endorsers' aggregate BLS signature over `list_digest`.
        signature: Vec<u8> = "signature",
    }
}

/// CHAMPION_LIST's step 6, in field order, each 0x010D: `champion` not
/// zero, field 1; `seatTable` not zero, field 3; `step` 1 or 2, field 5;
/// `mark` 0 or 1, and 0 at step 1, field 8; `seats` not empty, field 11;
/// `out` not empty at step 1 and empty at step 2, field 12; `endorsers`
/// not empty, field 13; `signature` 96 bytes, field 14. The section's "1
/// to 79 bytes" is two rules here: decode refuses a length over 79 with
/// 0x0109, the schema's maximum, before step 6, and step 6 keeps only the
/// non-empty rule. No rule reads `term`, `attempt`, `turn`, `digest`,
/// `senderDay` or `senderIndex`.
pub fn check_list(o: &ChampionList) -> Result<(), Reject> {
    if o.champion == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.seat_table == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    if !matches!(o.step, 1 | 2) {
        return Err(Reject::field(codes::FIELD_RULE, 5, 0));
    }
    if o.mark > 1 || (o.step == 1 && o.mark != 0) {
        return Err(Reject::field(codes::FIELD_RULE, 8, 0));
    }
    if o.seats.is_empty() {
        return Err(Reject::field(codes::FIELD_RULE, 11, 0));
    }
    if o.out.is_empty() == (o.step == 1) {
        return Err(Reject::field(codes::FIELD_RULE, 12, 0));
    }
    if o.endorsers.is_empty() {
        return Err(Reject::field(codes::FIELD_RULE, 13, 0));
    }
    if o.signature.len() != SIGNATURE_BYTES as usize {
        return Err(Reject::field(codes::FIELD_RULE, 14, 0));
    }
    Ok(())
}

/// A list's digest, which its endorsers sign and a node checks; the chain
/// never checks the signature. It is P28's `H` over twelve static words:
/// `H("6529.ChampionList.v1", bytes32 NETWORK_ID, bytes32 champion, uint32
/// term, bytes32 seatTable, uint32 attempt, uint8 step, uint32 turn,
/// bytes32 digest, uint8 mark, bytes32 keccak256(seats), bytes32
/// keccak256(out))`, each bitmap hashed as its raw bytes, without a
/// length. The network's ID is in the digest and not the body;
/// `senderDay`, `senderIndex`, `endorsers` and `signature` are in the body
/// and not the digest.
pub fn list_digest(network_id: &B32, o: &ChampionList) -> B32 {
    Abi::tagged(LIST_TAG)
        .bytes32(network_id)
        .bytes32(&o.champion)
        .uint(o.term.into())
        .bytes32(&o.seat_table)
        .uint(o.attempt.into())
        .uint(o.step.into())
        .uint(o.turn.into())
        .bytes32(&o.digest)
        .uint(o.mark.into())
        .bytes32(&keccak256(&o.seats))
        .bytes32(&keccak256(&o.out))
        .hash()
}

#[cfg(test)]
mod tests;
