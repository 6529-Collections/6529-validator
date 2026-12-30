//! The flags in `Definition::digest`: `held_money` (holder kind 5, which
//! the identity merges' row, rule version 10, opens first), `escrow_prize`
//! and `held_transfers` (rule version 11's; P61 "Escrow: rule version 11",
//! "Held transfers from addresses"); with them rule version 11's
//! `fail_closed`, `control_rule` and `merge_key_once`, and rule version
//! 12's `ptdh_classes`, `wallet_record_strict` (`wallet_record`),
//! `mode2_no_rules` (P61 1.34), `vote_take_back` and
//! `delay_cap`, which row 12 sets; rule version 13's `settle_start_bounded`
//! (P61 7.5), `handle_fixes` ("Handle corrections: rule version 13"),
//! `helpers_never_count` and `shared_cancels_wait` (P61 1.29, 1.36), one
//! bit each from 2048 to 16384; and rule version 14's
//! `seat_unbind_admission` (`seat_admission::open`) at 65536 and `heirs`
//! (the heir rule, P61 1.23, which `market::open` sets) at 32768; rule
//! version 15's `proposal_actions` (`proposal_actions::open`) at 131072;
//! rule version 17's delayed large payments' `payment_holds`
//! (`holds::open`) at 262144, founder-run champions' `champions`
//! (`champions::open`) at 524288 and co-signing's `wallet_cosign`
//! (`cosign::open`) at 2097152, which row 17 sets; and champion key
//! creation's `champion_keys` (rule version 18, proposed,
//! `champion_keys::open`) at 1048576, the strict Escrow read's
//! `escrow_read_strict` (rule version 18, proposed, `escrow_record::open`)
//! at 4194304 and contract wallets' approvals' `eth_approvals` (rule
//! version 18, proposed, `approvals::open`) at 8388608 (`LATER_BITS`):
//! every set of the shipped rows' eleven bits, and each later bit alone and
//! with any one other. A definition with none set hashes to the bytes the
//! digest wrote before the flags existed, so every shipped row's pin in
//! tests/rule_versions.rs holds as it was; one with any set hashes
//! otherwise. The tests hold on a table that carries those rows too. Fee
//! sponsorship's modes are no flag: they are `fee_modes` and
//! `pre_identity_fee_modes` items, which the digest always wrote.

use std::collections::BTreeSet;

use chain_tx::hash::{keccak256, B32};
use chain_tx::rules::{PriceTable, FIRST_CHAIN_SWITCH_RULE_VERSION};
use chain_tx::versions::{self, Definition};

/// The digest of `d` as `Definition::digest` wrote it before the flags
/// existed, written out again field by field from its doc: each list as a
/// 4-byte count and its items big-endian, each bool as a byte,
/// `max_cosigners` as a uint32 and the price table as a byte, and nothing
/// after the price table.
fn before_flags(d: &Definition) -> B32 {
    keccak256(&before_flags_bytes(d))
}

/// The bytes `before_flags` hashes.
fn before_flags_bytes(d: &Definition) -> Vec<u8> {
    fn count(b: &mut Vec<u8>, n: usize) {
        b.extend_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
    }
    fn bytes(b: &mut Vec<u8>, x: &[u8]) {
        count(b, x.len());
        b.extend_from_slice(x);
    }
    fn codes(b: &mut Vec<u8>, x: &[u16]) {
        count(b, x.len());
        for c in x {
            b.extend_from_slice(&c.to_be_bytes());
        }
    }
    let mut b = Vec::new();
    count(&mut b, d.ops.len());
    for (t, v) in &d.ops {
        b.extend_from_slice(&t.to_be_bytes());
        b.extend_from_slice(&v.to_be_bytes());
    }
    bytes(&mut b, &d.key_types);
    codes(&mut b, &d.wallet_only_ops);
    b.extend_from_slice(&u32::try_from(d.max_cosigners).unwrap().to_be_bytes());
    for x in [&d.fee_modes, &d.pre_identity_fee_modes, &d.grantee_kinds, &d.grantee_key_types, &d.accept_modes] {
        bytes(&mut b, x);
    }
    b.extend_from_slice(&d.grant_flags.to_be_bytes());
    b.push(u8::from(d.grant_scopes));
    codes(&mut b, &d.grant_ops);
    bytes(&mut b, &d.budget_kinds);
    for x in [d.grant_fee_budget_required, d.grant_rating_budget_required, d.allowance_units, d.legacy_adoption] {
        b.push(u8::from(x));
    }
    b.extend_from_slice(&d.max_amount.to_be_bytes());
    codes(&mut b, &d.principal_zero_ops);
    codes(&mut b, &d.principal_zero_only_ops);
    bytes(&mut b, &d.transfer_recipient_kinds);
    b.push(u8::from(d.transfer_memo));
    b.push(u8::from(d.pending_credits));
    b.push(match d.prices {
        PriceTable::V1 => 1,
        PriceTable::L => 2,
        PriceTable::W1 => 3,
    });
    if d.identity_extras {
        b.push(1);
    }
    b
}

fn hex(b: B32) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The shipped rows' flags, bits 1 to 1024: every set of them is checked.
const SHIPPED_BITS: u32 = 2_047;

/// The later rows' flags, each one bit above the shipped ones, by name in
/// the order the digest writes them (`Definition::digest`): each alone and
/// each pair is checked. A row that adds a flag gives it the next free bit
/// in `with_flags` and adds it here, at its place in the digest's order.
/// 32768 is the heirs flag, 65536 the seat count's, 131072 proposal
/// actions', 262144 delayed large payments', 524288 the champions',
/// 2097152 co-signing's (rule version 17), 1048576 champion key
/// creation's, 4194304 the strict Escrow read's and 8388608 contract
/// wallets' approvals' (rule version 18), in the digest's order.
/// 16777216 is contract wallets' delegates' (rule version 19) and 33554432
/// Amsterdam's 23-item headers', which no row sets yet.
const LATER_BITS: [(u32, &str); 15] = [
    (8_192, "helpers_never_count"),
    (16_384, "shared_cancels_wait"),
    (2_048, "settle_start_bounded"),
    (4_096, "handle_fixes"),
    (65_536, "seat_unbind_admission"),
    (32_768, "heirs"),
    (131_072, "proposal_actions"),
    (262_144, "payment_holds"),
    (524_288, "champions"),
    (2_097_152, "wallet_cosign"),
    (1_048_576, "champion_keys"),
    (4_194_304, "escrow_read_strict"),
    (8_388_608, "eth_approvals"),
    (16_777_216, "wallet_delegates"),
    (33_554_432, "amsterdam_headers"),
];

fn with_flags(d: &Definition, bits: u32) -> Definition {
    Definition {
        held_money: bits & 1 != 0,
        escrow_prize: bits & 2 != 0,
        held_transfers: bits & 4 != 0,
        fail_closed: bits & 8 != 0,
        control_rule: bits & 16 != 0,
        merge_key_once: bits & 32 != 0,
        ptdh_classes: bits & 64 != 0,
        wallet_record_strict: bits & 128 != 0,
        mode2_no_rules: bits & 256 != 0,
        vote_take_back: bits & 512 != 0,
        delay_cap: bits & 1024 != 0,
        settle_start_bounded: bits & 2048 != 0,
        handle_fixes: bits & 4096 != 0,
        helpers_never_count: bits & 8192 != 0,
        shared_cancels_wait: bits & 16384 != 0,
        seat_unbind_admission: bits & 65536 != 0,
        heirs: bits & 32768 != 0,
        proposal_actions: bits & 131072 != 0,
        payment_holds: bits & 262144 != 0,
        champions: bits & 524_288 != 0,
        wallet_cosign: bits & 2_097_152 != 0,
        champion_keys: bits & 1_048_576 != 0,
        escrow_read_strict: bits & 4_194_304 != 0,
        eth_approvals: bits & 8_388_608 != 0,
        wallet_delegates: bits & 16_777_216 != 0,
        amsterdam_headers: bits & 33_554_432 != 0,
        ..d.clone()
    }
}

fn sets_a_flag(d: &Definition) -> bool {
    d.held_money
        || d.escrow_prize
        || d.held_transfers
        || d.fail_closed
        || d.control_rule
        || d.merge_key_once
        || d.ptdh_classes
        || d.wallet_record_strict
        || d.mode2_no_rules
        || d.vote_take_back
        || d.delay_cap
        || d.settle_start_bounded
        || d.handle_fixes
        || d.helpers_never_count
        || d.shared_cancels_wait
        || d.seat_unbind_admission
        || d.heirs
        || d.proposal_actions
        || d.payment_holds
        || d.champions
        || d.wallet_cosign
        || d.champion_keys
        || d.escrow_read_strict
        || d.eth_approvals
        || d.wallet_delegates
        || d.amsterdam_headers
        || !d.wallet_signer_ops.is_empty()
}

/// The first rule version that may set `held_money`: the identity merges'
/// row. `escrow_prize` and `held_transfers` come with rule version 11,
/// `wallet_record_strict`, `mode2_no_rules`, `vote_take_back` and
/// `delay_cap` with 12.
const FIRST_HELD_MONEY: u32 = 10;
const FIRST_OTHER_FLAGS: u32 = 11;
const FIRST_WALLET_RECORD: u32 = 12;
const FIRST_MODE2_NO_RULES: u32 = 12;
const FIRST_TAKE_BACK_AND_CAP: u32 = 12;
/// `seat_unbind_admission` comes with rule version 14 (`seat_admission`).
const FIRST_SEAT_UNBIND_ADMISSION: u32 = chain_tx::seat_admission::RULE_VERSION;
/// The heir rule's: rule version 14's `market::open` sets `heirs`.
const FIRST_HEIRS: u32 = 14;
/// Delayed large payments' flag: row 17's `holds::open` sets it.
const FIRST_PAYMENT_HOLDS: u32 = 17;
/// The champions': row 17's `champions::open` sets `champions`, at
/// champions::RULE_VERSION.
const FIRST_CHAMPIONS: u32 = chain_tx::champions::RULE_VERSION;
/// Co-signing's: row 17's `cosign::open` sets `wallet_cosign`, at
/// cosign::FROM_RULE_VERSION.
const FIRST_WALLET_COSIGN: u32 = chain_tx::cosign::FROM_RULE_VERSION;
/// Champion key creation's: `champion_keys::open` sets `champion_keys`,
/// which row 18 doesn't call, the section's 18 a placeholder.
const FIRST_CHAMPION_KEYS: u32 = chain_tx::champion_keys::RULE_VERSION;
/// The strict Escrow read's: row 18's `escrow_record::open` sets
/// `escrow_read_strict`.
const FIRST_ESCROW_READ_STRICT: u32 = chain_tx::escrow_record::FIRST_OPENING_ROW;
/// Contract wallets' approvals': row 18's `approvals::open` sets
/// `eth_approvals`, at approvals::RULE_VERSION.
const FIRST_ETH_APPROVALS: u32 = chain_tx::approvals::RULE_VERSION;
/// Contract wallets' delegates': `wallet_delegates::open` sets
/// `wallet_delegates`, at wallet_delegates::RULE_VERSION.
const FIRST_WALLET_DELEGATES: u32 = chain_tx::wallet_delegates::RULE_VERSION;

/// Every row of the first chain's table, and rule set L: no flag below
/// rule version 10 nor in rule set L, no flag but `held_money` below 11,
/// no `wallet_record_strict` below 12; each row's digest is the bytes before the flags, computed a second way,
/// exactly when it sets no flag, and its fields alone, flags cleared, hash
/// as those bytes. Rule version 1's and row 7's shipped pins
/// (tests/rule_versions.rs, copied, not moved) come out of that second way
/// too.
#[test]
fn a_definition_with_no_flag_hashes_as_before_the_flags() {
    for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = versions::definition(v).unwrap();
        let name = format!("rule version {v}");
        assert!(v >= FIRST_HELD_MONEY || !sets_a_flag(d), "{name} sets a flag");
        assert!(v >= FIRST_OTHER_FLAGS || !(d.escrow_prize || d.held_transfers), "{name} sets 11's flags");
        assert!(v >= FIRST_WALLET_RECORD || !d.wallet_record_strict, "{name} sets 12's flag");
        assert!(v >= FIRST_MODE2_NO_RULES || !d.mode2_no_rules, "{name} sets 12's flag");
        assert!(v >= FIRST_TAKE_BACK_AND_CAP || !(d.vote_take_back || d.delay_cap), "{name} sets 12's flags");
        assert!(v >= chain_tx::settle_start::RULE_VERSION || !d.settle_start_bounded, "{name} sets 13's flag");
        assert!(v >= chain_tx::handle_fix::RULE_VERSION || !d.handle_fixes, "{name} sets 13's flag");
        assert!(v >= chain_tx::member_helpers::RULE_VERSION || !d.helpers_never_count, "{name} sets 13's flag");
        assert!(v >= chain_tx::shared_cancels::RULE_VERSION || !d.shared_cancels_wait, "{name} sets 13's flag");
        assert!(v >= FIRST_SEAT_UNBIND_ADMISSION || !d.seat_unbind_admission, "{name} sets 14's flag");
        assert!(v >= FIRST_HEIRS || !d.heirs, "{name} sets 14's flag");
        assert!(v >= chain_tx::proposal_actions::RULE_VERSION || !d.proposal_actions, "{name} sets 15's flag");
        assert!(v >= FIRST_PAYMENT_HOLDS || !d.payment_holds, "{name} sets 17's flag");
        assert!(v >= FIRST_CHAMPIONS || !d.champions, "{name} sets 17's flag");
        assert!(v >= FIRST_WALLET_COSIGN || !d.wallet_cosign, "{name} sets 17's flag");
        assert!(v >= FIRST_CHAMPION_KEYS || !d.champion_keys, "{name} sets 18's flag");
        assert!(v >= FIRST_ESCROW_READ_STRICT || !d.escrow_read_strict, "{name} sets 18's flag");
        assert!(v >= FIRST_ETH_APPROVALS || !d.eth_approvals, "{name} sets 18's flag");
        assert!(v >= FIRST_WALLET_DELEGATES || !d.wallet_delegates, "{name} sets 19's flag");
        assert!(!d.amsterdam_headers, "{name} sets the Amsterdam headers' flag, which no row sets yet");
        assert_eq!(d.digest() == before_flags(d), !sets_a_flag(d), "{name}");
        // `wallet_signer_ops`, which the digest writes only where filled
        // (row 12's AI wallet signers), clears with the flags.
        let cleared = Definition { wallet_signer_ops: Vec::new(), ..with_flags(d, 0) };
        assert_eq!(cleared.digest(), before_flags(d), "{name}, its flags cleared");
    }
    let l = Definition::later();
    assert!(!sets_a_flag(l), "rule set L sets a flag");
    assert_eq!(l.digest(), before_flags(l), "rule set L");
    let v1 = "07b88c07b810beb482f229845ae76da24d28a3d242ae986001cb6e1674b96317";
    let row7 = "288b1761f6d03a6c2bd42670cc5caa06c58364f7bb6dd324335c46f4675de96b";
    assert_eq!(hex(before_flags(versions::definition(1).unwrap())), v1);
    assert_eq!(hex(before_flags(versions::definition(7).unwrap())), row7);
}

/// Each flag set alone, each set of the shipped rows' flags, and each later
/// flag alone and with any one other moves the digest, and no two such sets
/// give the same one; cleared, the digest is the one before the flags
/// again. The same holds for a definition rule version 11's own open
/// functions made, escrow with prizes, both sponsor modes and held
/// transfers, with the strict wallet record opened too. The sets are 2^11
/// and the later flags' pairs, not every set of every flag.
#[test]
fn each_flag_set_moves_the_digest() {
    let row7 = versions::definition(7).unwrap();
    let mut opened = row7.clone();
    chain_tx::escrow::open_prize(&mut opened);
    chain_tx::sponsor::open_mode2(&mut opened);
    chain_tx::held_transfers::open(&mut opened);
    chain_tx::wallet_record::open(&mut opened);
    assert!(opened.held_money && opened.escrow_prize && opened.held_transfers && opened.wallet_record_strict);
    let later: Vec<u32> = LATER_BITS.iter().map(|&(b, _)| b).collect();
    let all_bits: Vec<u32> = (0..11).map(|i| 1u32 << i).chain(later.iter().copied()).collect();
    let mut sets: Vec<u32> = (0..=SHIPPED_BITS).collect();
    for &b in &later {
        sets.push(b);
        sets.extend(all_bits.iter().filter(|&&o| o != b && (o < b || !later.contains(&o))).map(|&o| b | o));
    }
    let distinct = later.iter().fold(0u32, |a, b| a | b).count_ones() as usize == later.len();
    assert!(later.iter().all(|b| b & SHIPPED_BITS == 0) && distinct, "one bit a later flag, above the shipped ones");
    for base in [row7, &opened] {
        let mut seen = BTreeSet::new();
        for &bits in &sets {
            let d = with_flags(base, bits);
            let x = d.digest();
            assert!(seen.insert(x), "flags {bits:023b} repeat a digest");
            assert_eq!(x == before_flags(&d), bits == 0, "flags {bits:023b}");
        }
    }
    assert_eq!(with_flags(row7, 0).digest(), row7.digest(), "row 7 sets none");
    assert_ne!(with_flags(&opened, 0).digest(), row7.digest(), "the rows' other fields move it too");
    // held_money alone on row 7, as held_money.rs's own test pins it: the
    // same bytes in both places.
    let held = "ff1b5dffdbce032be97823781780e1ce0d2470da084de8a73d68e18c6ee3426b";
    assert_eq!(hex(with_flags(row7, 1).digest()), held);
}

/// The later rows' flags enter the digest by their names, in the order
/// `LATER_BITS` lists, after the shipped ones: row 7 with all of them set
/// hashes as the bytes before the flags, then each name's length and name
/// in that order, so the digest of a set never depends on how it was made.
#[test]
fn the_later_flags_enter_the_digest_in_name_order() {
    let row7 = versions::definition(7).unwrap();
    let all = LATER_BITS.iter().fold(0, |a, &(b, _)| a | b);
    let d = with_flags(row7, all);
    let mut b = before_flags_bytes(row7);
    for (_, name) in LATER_BITS {
        b.push(u8::try_from(name.len()).unwrap());
        b.extend_from_slice(name.as_bytes());
    }
    assert_eq!(d.digest(), keccak256(&b));
    for (bit, name) in LATER_BITS {
        let mut one = before_flags_bytes(row7);
        one.push(u8::try_from(name.len()).unwrap());
        one.extend_from_slice(name.as_bytes());
        assert_eq!(with_flags(row7, bit).digest(), keccak256(&one), "{name} alone");
    }
}

/// The handle corrections' flag (P61 "Handle corrections: rule version
/// 13", `handle_fix::open`) enters the digest by its name, after the
/// flags before it, only where it is set: row 7 with it alone hashes as
/// the bytes before the flags and the name's length and the name.
#[test]
fn the_handle_fixes_flag_enters_the_digest_by_its_name() {
    let row7 = versions::definition(7).unwrap();
    let mut d = row7.clone();
    chain_tx::handle_fix::open(&mut d);
    assert_eq!(with_flags(&d, 4096), d);
    assert_ne!(d.digest(), row7.digest());
    assert_eq!(with_flags(&d, 0).digest(), row7.digest(), "cleared, row 7's again");
    let name = b"handle_fixes";
    let mut b = before_flags_bytes(row7);
    b.push(name.len() as u8);
    b.extend_from_slice(name);
    assert_eq!(d.digest(), keccak256(&b));
}
