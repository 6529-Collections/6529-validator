//! Held transfers (P61 1.35, rule version 11) and created assets (1.18,
//! rule version 12) at step 9.
//!
//! - Rule version 11 as the first chain ships it: a transfer costs what
//!   that row's release charges, at the held transfers tests' figures
//!   (`held_transfers`: 79,900 opWork, a least maxWork of 224,600 from an
//!   address and 185,300 never held, 858 bytes), whatever asset its body
//!   names, since created assets aren't open; step 6 refuses any asset but
//!   the currency, as it does in that release.
//! - Rule version 12 composed over row 11: a created asset's credit is
//!   never held, so its transfer takes 1.18's figures (the network
//!   draft A), 66,400 opWork, 564 bytes and a least maxWork of 196,400,
//!   from any header; a transfer of the currency on the same row keeps
//!   1.35's 79,900 and 858.

use chain_tx::assets;
use chain_tx::codes;
use chain_tx::hash::{address_word, ZERO32};
use chain_tx::header::ROLE_SIGNER;
use chain_tx::ids::NETWORK_ID_VALIDATOR_2 as NET;
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{rule_entry, Entry, Schedule};
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::work::{self, Stored};
use chain_tx::{admit, SigEntry, SignedTx, TxHeader};

const N0: u64 = 20_769;
/// An asset other than the currency.
const OTHER: [u8; 32] = [0x42; 32];
/// An identity, as a header's principal.
const IDENTITY: [u8; 32] = [0x71; 32];
/// What step 9 adds for a principal that holds an AccountPolicy record
/// (`work::admission_bound`'s `policy`).
const POLICY: u64 = 48_264;

/// The first chain's rules at rule version `last`: entry 0 and each row's
/// entry after it, a day apart, as tests/rule_versions.rs builds them.
fn row(last: u32) -> (Rules, u64) {
    let mut es = vec![Entry::new(1, Rules::v1(NET).params(), 0, N0 * DAY_MS)];
    for v in 2..=last {
        let day = u32::try_from(N0).unwrap() + v - 1;
        es.push(rule_entry(&Schedule::new(es.clone(), NET), v, Some(day)).unwrap());
    }
    let (at, last) = (es.last().unwrap().activation_time_ms, es.len() - 1);
    (Schedule::new(es, NET).rules(last).unwrap().clone(), at)
}

/// Rule version 12's created assets composed over row 11: row 11's rules
/// with `assets::open` over its definition.
fn row12_over_row11() -> Rules {
    let (r11, _) = row(11);
    let mut r = Rules { version: 12, ..r11 };
    let mut d = Definition::of(&r);
    assets::open(&mut d);
    r.define(&d);
    r
}

fn transfer(asset_id: [u8; 32]) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id,
        amount: 10u128.pow(18),
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[7; 20]),
        memo: ZERO32,
    })
}

fn sigs() -> [SigEntry; 1] {
    [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![], proof: vec![] }]
}

/// Step 9's least maxWork for `op` signed by `principal` at rule version
/// `rv`, its principal holding an AccountPolicy record or not.
fn bound(op: &Op, r: &Rules, principal: [u8; 32], rv: u32, has_policy: bool) -> Option<u64> {
    let h = TxHeader { principal, rule_version: rv, ..TxHeader::default() };
    work::admission_bound_by(op, &sigs(), r, has_policy, &Stored::default(), Some(&h))
}

/// An address account's signed transaction of `op` at rule version `rv`.
fn signed(op: &Op, rv: u32, not_before: u64) -> Vec<u8> {
    let w = Wallet::from_seed(b"held assets address account");
    let header = TxHeader {
        rule_version: rv,
        principal: ZERO32,
        key_type: 1,
        key_id: w.key_id(),
        not_before,
        expires_at: not_before + 3_600_000,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

#[test]
fn row_11_prices_a_held_transfer_as_its_release_does_whatever_the_asset() {
    let (r, at) = row(11);
    assert_eq!(r.version, 11);
    assert!(r.held_transfers && r.pending_credits && !r.assets(), "row 11 holds transfers; no created assets");
    assert_eq!(r.held_from_rule_version, 11);
    for asset in [r.currency_asset, OTHER] {
        let t = transfer(asset);
        // No created asset's extra and no other path: rule version 12's
        // code adds nothing before rule version 12.
        assert!(!work::asset::created_transfer(&t, &r));
        assert_eq!(work::asset::transfer_extra(&t, &r), 0);
        // The held transfers tests' figures (held_transfers.rs): 55,300 and
        // 24,600's held credit; 858 bytes; an address's least maxWork
        // 224,600, one never held 185,300.
        assert_eq!(work::admission_op_work(&t, &r), Some(79_900));
        assert_eq!(work::handler_bound_bytes_under(&t, &r), 858);
        assert_eq!(bound(&t, &r, ZERO32, 11, false), Some(224_600));
        assert_eq!(work::admission_bound_stored(&t, &sigs(), &r, false, &Stored::default()), Some(224_600));
        // A wallet with a policy: the record's read on top.
        assert_eq!(bound(&t, &r, ZERO32, 11, true), Some(224_600 + POLICY));
        // Never held: an identity's, and an address's signed below
        // heldFromRuleVersion.
        assert_eq!(bound(&t, &r, IDENTITY, 11, false), Some(185_300));
        assert_eq!(bound(&t, &r, ZERO32, 10, false), Some(185_300));
        assert_eq!(bound(&t, &r, ZERO32, 10, true), Some(185_300 + POLICY));
    }
    // Step 6: the currency passes; any other asset is refused, field 1, as
    // in the release that ships row 11.
    admit(&signed(&transfer(r.currency_asset), 11, at), &r).unwrap();
    let refused = admit(&signed(&transfer(OTHER), 11, at), &r).unwrap_err();
    assert_eq!(refused, codes::Reject::field(codes::FIELD_RULE, 1, 0));
}

#[test]
fn row_12_over_row_11_prices_a_created_assets_transfer_by_1_18() {
    let r = row12_over_row11();
    assert!(r.assets() && r.held_transfers, "created assets over held transfers");
    let (cur, other) = (transfer(r.currency_asset), transfer(OTHER));
    assert!(work::asset::created_transfer(&other, &r) && !work::asset::created_transfer(&cur, &r));
    assert_eq!((work::asset::transfer_extra(&cur, &r), work::asset::transfer_extra(&other, &r)), (0, 11_100));
    // A created asset's transfer: never held, so 55,300 and its three reads,
    // 66,400; a fresh recipient's 564 bytes; least maxWork 196,400, from
    // any header (step 6 admits it at principal zero alone).
    assert_eq!(work::admission_op_work(&other, &r), Some(66_400));
    assert_eq!(work::handler_bound_bytes_under(&other, &r), 564);
    for rv in [12, 11, 10] {
        assert_eq!(bound(&other, &r, ZERO32, rv, false), Some(196_400), "signed at rule version {rv}");
        assert_eq!(bound(&other, &r, ZERO32, rv, true), Some(196_400 + POLICY), "signed at rule version {rv}");
    }
    assert_eq!(work::admission_bound_stored(&other, &sigs(), &r, false, &Stored::default()), Some(196_400));
    // The currency on the same row keeps 1.35's held figures.
    assert_eq!(work::admission_op_work(&cur, &r), Some(79_900));
    assert_eq!(work::handler_bound_bytes_under(&cur, &r), 858);
    assert_eq!(bound(&cur, &r, ZERO32, 12, false), Some(224_600));
    assert_eq!(bound(&cur, &r, IDENTITY, 12, false), Some(185_300));
    // Row 11 itself is unchanged by the composition.
    let (r11, _) = row(11);
    assert_eq!(bound(&cur, &r11, ZERO32, 11, false), bound(&cur, &r, ZERO32, 12, false));
}
