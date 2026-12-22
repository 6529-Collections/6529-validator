//! node-api's approval helper (`node_api::chain::approval_prove`), which an
//! app runs with no chain-tx, against chain-tx's `approvals`, which the
//! chain runs: signersHash over every role, the ids and the slot, the word
//! and the code facts, the body through `/v1/draft`'s JSON rule, and
//! `counts` against the handler's checks 2 and 4 to 7.

use chain_tx::approvals::{self as ap, ApprovalProve, Facts};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::B32;
use chain_tx::schema::Ty;
use node_api::chain::approval_prove as np;
use node_api::chain::EthProveAccount;
use node_api::hex::{h, h32};

use crate::api_mode::json::from_json;

/// Bytes that differ with `seed` and along the array.
fn bytes<const N: usize>(seed: u8) -> [u8; N] {
    std::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add((i as u8).wrapping_mul(7)))
}

#[test]
fn the_helpers_constants_are_the_chains() {
    assert_eq!(np::APPROVAL_PROVE, ap::APPROVAL_PROVE);
    assert_eq!(np::KEY_TYPE_CONTRACT, ap::KEY_TYPE_CONTRACT);
    assert_eq!(np::KIND_TRANSACTION, ap::kind::TRANSACTION);
    assert_eq!(np::ROLE_WALLET_COSIGNER, chain_tx::header::ROLE_WALLET_COSIGNER);
    assert_eq!(np::EMPTY_CODE_HASH, ap::EMPTY_CODE_HASH);
    assert_eq!(np::DELEGATION_FACTS, ap::DELEGATION_FACTS);
}

/// Lists of every role and key type, role 8 with its wallet: one hash.
#[test]
fn signers_hash_over_every_role() {
    let rows: [(u8, u8, bool); 9] = [
        (0, 3, false),
        (1, 1, false),
        (2, 3, false),
        (2, 1, false),
        (2, 5, false),
        (5, 1, false),
        (6, 6, false),
        (8, 1, true),
        (8, 5, true),
    ];
    for n in 1..=rows.len() {
        let theirs: Vec<np::ListEntry> = rows[..n]
            .iter()
            .enumerate()
            .map(|(i, &(role, key_type, r8))| np::ListEntry {
                role,
                key_type,
                address: bytes(i as u8),
                wallet: r8.then(|| bytes(0x80 | i as u8)),
            })
            .collect();
        let ours: Vec<ap::ListEntry> = theirs
            .iter()
            .map(|e| ap::ListEntry { wallet: e.wallet, ..ap::ListEntry::new(e.role, e.key_type, e.address) })
            .collect();
        assert_eq!(np::signers_hash(&theirs), ap::signers_hash(&ours), "{n} entries");
    }
}

#[test]
fn the_ids_and_the_slot() {
    for seed in 0..16u8 {
        let (tx_id, hash, wallet, net): (B32, B32, [u8; 20], B32) =
            (bytes(seed), bytes(seed ^ 0x55), bytes(seed ^ 0xaa), bytes(seed ^ 0x0f));
        let id = np::approval_id(&tx_id, &hash);
        assert_eq!(id, ap::approval_id(&tx_id, &hash));
        for kind in [ap::kind::TRANSACTION, ap::kind::VALIDATOR_KEYS, ap::kind::PROPOSAL] {
            assert_eq!(np::change_id(kind, &id), ap::change_id(kind, &id), "kind {kind}");
        }
        let change = ap::change_id(1, &id);
        assert_eq!(np::slot(&wallet, &net, &change), ap::prove_slot(&wallet, &net, &change));
        assert_eq!(np::slot(&wallet, &net, &change), ap::slot(&wallet, &net, &change, ap::ROOT_WITH_CODE));
    }
}

/// Every word and facts shape: read alike, and a contract's alike.
#[test]
fn words_and_code_facts() {
    let facts = [
        0,
        1 << 24,
        (1 << 24) | 0x60_0000,
        (1 << 24) | 0x60_0100,
        (1 << 24) | 0x00_0001,
        (2 << 24) | 0x60_8000,
        (2 << 24) | 0x60_8001,
        (3 << 24) | 0x60_8060,
        (3 << 24) | 0xef_0000,
        0x00ff_ffff,
        ap::DELEGATION_FACTS,
        ap::DELEGATION_FACTS + 1,
        (0x6000 << 24) | 0x36_3d3d,
        (1 << 56) - 1,
        1 << 56,
        u64::MAX,
    ];
    for f in facts {
        assert_eq!(np::contract_facts(f), ap::classify_facts(f) == Facts::Contract, "{f:#x}");
        for block in [0, 1, 12_310_550, u64::MAX] {
            let w = ap::word(block, f);
            let ours = ap::decode_word(&w).map(|a| a.map(|a| np::Approval { block: a.block, facts: a.facts }));
            assert_eq!(np::read_word(&w), ours.map_err(|_| np::NotCounted::BadWord), "{f:#x} at {block}");
        }
    }
    let mut high = ap::word(1, 0);
    high[0] = 1;
    assert_eq!(np::read_word(&high), Err(np::NotCounted::BadWord));
    assert!(ap::decode_word(&high).is_err());
}

/// The body as the helper gives it is, through `/v1/draft`'s JSON rule,
/// the APPROVAL_PROVE body the chain decodes, and passes step 6.
#[test]
fn the_body_through_the_drafts_json() {
    let list = [np::ListEntry { role: 0, key_type: 3, address: [0x2a; 20], wallet: None }];
    let plan = np::ApprovalPlan::new(&[3; 32], &ap::APPROVALS_CONTRACT, &[0x2a; 20], &[0x7d; 32], &list).unwrap();
    let j = plan.body(12_310_560, 12_310_549);
    let v = from_json(ap::body_registry(), &Ty::Struct(ap::BODY_STRUCT), &j).unwrap();
    let bytes = ap::body_registry().encode_vec(&Ty::Struct(ap::BODY_STRUCT), &v).unwrap();
    let o = ap::decode_body(&bytes).unwrap();
    assert_eq!(o, ApprovalProve { wallet: [0x2a; 20], kind: 1, id: plan.id, number: 12_310_560, code_at: 12_310_549 });
    assert_eq!(ap::check_prove(&o), Ok(()));
    let listed = [ap::ListEntry::new(0, ap::KEY_TYPE_CONTRACT, [0x2a; 20])];
    assert_eq!(plan.id, ap::approval_id(&[0x7d; 32], &ap::signers_hash(&listed)));
    assert_eq!(plan.change_id, ap::change_id(1, &plan.id));
}

/// The handler's checks 2 and 4 to 7, as chain-tx runs them.
fn chain(word: &B32, h: u64, ts: u64, until: u64, g: u64, exists: u8, code_hash: &B32) -> Result<ap::Approval, Reject> {
    ap::check_facts_until(ts, until)?;
    let a = ap::check_word(word, h)?;
    ap::check_code_at(g, a.block)?;
    ap::check_code(exists, code_hash)?;
    Ok(a)
}

/// The detail word each of the helper's reasons stands for.
fn reject(n: np::NotCounted) -> Reject {
    match n {
        np::NotCounted::PastTheBound => Reject::field(ap::APPROVER_NOT_COUNTED, 4, 0),
        np::NotCounted::NoApproval => Reject::field(codes::NOT_FOUND, 3, 0),
        np::NotCounted::BadWord => Reject::field(codes::INVALID_PROOF, 4, 0),
        np::NotCounted::NotAContract => Reject::field(ap::APPROVER_NOT_COUNTED, 1, 0),
        np::NotCounted::CodeTooLate | np::NotCounted::NoCodeAtG => Reject::field(ap::APPROVER_NOT_COUNTED, 5, 0),
    }
}

/// `counts` finds what the handler finds, first fault first, over every
/// mix of the bound, the word, G and the wallet's account at G.
#[test]
fn counts_is_the_handlers_order() {
    let (number, b, until) = (12_310_560, 12_310_550, 1_799_971_200);
    let safe = 2_875_228_256;
    let mut high = ap::word(b, safe);
    high[3] = 1;
    let words = [
        [0; 32],
        ap::word(b, safe),
        ap::word(number, safe),
        ap::word(number + 1, safe),
        ap::word(b, 0),
        ap::word(b, ap::DELEGATION_FACTS),
        ap::word(0, safe),
        high,
    ];
    let code = [0xab; 32];
    let accounts = [(1, code), (0, code), (1, ap::EMPTY_CODE_HASH), (0, [0; 32])];
    let mut seen = Vec::new();
    for w in &words {
        for ts in [until - 1, until] {
            for g in [b - 1, b, b + 1] {
                for (exists, code_hash) in &accounts {
                    let at_g = EthProveAccount {
                        address: h(&[0; 20]),
                        exists: *exists == 1,
                        nonce: 1,
                        balance: "0".into(),
                        code_hash: h32(code_hash),
                        code: None,
                    };
                    let theirs = np::counts(w, number, ts, until, g, &at_g);
                    let ours = chain(w, number, ts, until, g, *exists, code_hash);
                    let theirs_as_ours = theirs.map(|a| (a.block, a.facts)).map_err(reject);
                    assert_eq!(theirs_as_ours, ours.map(|a| (a.block, a.facts)), "{} {ts} {g} {exists}", h32(w));
                    if !seen.contains(&theirs.err()) {
                        seen.push(theirs.err());
                    }
                }
            }
        }
    }
    // Every reason and a pass were met.
    assert_eq!(seen.len(), 7, "{seen:?}");
}
