//! APPROVAL_PROVE's checks in order, each beside the passing case, and its
//! effects; APPROVAL_PROVEN_END's one case; step 8's second pass and step
//! 9's principal rule over a list with a keyType-3 entry, and the verifier
//! that answers step 8's questions once; the records a transaction uses,
//! once, by the list admission hands on; the refusals on the facts
//! APPROVAL_PROVE reads; and a keyType-3 signer's Receivable, with
//! APPROVAL_SIGNER.

use std::cell::Cell;

use chain_state::queue::{self, Head};
use chain_state::{Overlay, State};
use chain_tx::approvals::{self as ap, ListEntry, APPROVALS_CONTRACT};
use chain_tx::hash::{address_word, keccak256, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::ops::Op;
use chain_tx::testing::{P256Wallet, Wallet};

use super::*;
use crate::handlers::testkit::{admitted, cx, BLOCK};
use crate::params::Params;
use crate::signer::Signer;
use crate::typed::put;

const NET: B32 = [0x53; 32];
/// The contract wallet, H, B and G.
const WALLET: [u8; 20] = [0x2a; 20];
const H: u64 = 12_310_560;
const B: u64 = 12_310_550;
const G: u64 = 12_310_549;
/// A contract's code facts: four bytes of code, 0x60806040.
const FACTS: u64 = (4 << 24) | 0x0060_8060;

fn rules() -> Rules {
    ap::opened(Rules::with_later_ops(NET), APPROVALS_CONTRACT)
}

fn params() -> Params {
    Params::new(rules())
}

fn body() -> ApprovalProve {
    ApprovalProve { wallet: WALLET, kind: 1, id: [0x11; 32], number: H, code_at: G }
}

fn change() -> B32 {
    ap::change_id(1, &[0x11; 32])
}

fn slot_key() -> Vec<u8> {
    keys::eth_slot(H, &APPROVALS_CONTRACT, &ap::prove_slot(&WALLET, &NET, &change()))
}

/// H's header before approvalFactsUntil, the contract's word at H, and the
/// wallet's account at G with code: every fact APPROVAL_PROVE reads.
fn state() -> State {
    let mut s = State::new();
    put(&mut s, &keys::eth_header(H), &EthHeader { timestamp: ap::APPROVAL_FACTS_UNTIL - 1, ..EthHeader::default() })
        .unwrap();
    put(&mut s, &slot_key(), &EthSlot { proven: 1, word: ap::word(B, FACTS), expires_ms: u64::MAX }).unwrap();
    let account = EthAccount { exists: 1, code_hash: [0x77; 32], expires_ms: u64::MAX, ..EthAccount::default() };
    put(&mut s, &keys::eth_account(G, &WALLET), &account).unwrap();
    s
}

/// APPROVAL_PROVE of `o` under `p`, sent by a key wallet for its own
/// account, through the handlers' dispatch. A proof that fails, at any of
/// checks 1 to 8, leaves the wallet's Receivable as it found it: no mark.
fn run_on(s: &mut dyn StateWrite, o: &ApprovalProve, p: &Params) -> Result<(), Fail> {
    let h = TxHeader { key_type: 1, key_id: address_word(&[0x99; 20]), ..TxHeader::default() };
    let w = Signer::Wallet { address: [0x99; 20] };
    let op = Op::ApprovalProve(o.clone());
    assert!(crate::handlers::supports(&op));
    let before = s.get(&keys::receivable(&o.wallet)).unwrap();
    let out = crate::handlers::run(s, &cx(&h, &w, p), &op);
    if out.is_err() {
        assert_eq!(s.get(&keys::receivable(&o.wallet)).unwrap(), before, "a failed proof marks nothing: {out:?}");
    }
    out
}

fn run(s: &mut dyn StateWrite, o: &ApprovalProve) -> Result<(), Fail> {
    run_on(s, o, &params())
}

fn refused(code: u16, field: u32) -> Result<(), Fail> {
    Err(Fail::Rule(Reject { code, detail: field << 16 }))
}

#[test]
fn a_proof_writes_the_record_and_queues_its_end() {
    let s = state();
    let mut o = Overlay::new(&s);
    run(&mut o, &body()).unwrap();
    let rec = typed::get::<EthApprovalProven, _>(&o, &keys::eth_approval_proven(&WALLET, &change())).unwrap();
    let end = BLOCK.time_ms + ap::ETH_APPROVAL_LIFETIME_MS;
    let want = EthApprovalProven { expires_ms: end, number: H, eth_block: B, code_at: G, facts: FACTS };
    assert_eq!(rec, want);
    // The wallet's mark, where it had none: an approval signer from now on.
    assert!(is_approval_signer(&o, &WALLET).unwrap());
    assert_eq!(expires(&o, &WALLET, &change()).unwrap(), Some(end));
    assert_eq!(queue::head(&o, queue::EXPIRY).unwrap().pending, 1);
    let it = proven_end_item(&WALLET, &change(), end);
    assert_eq!((it.kind, it.due_time, it.object_ref), (0x0F44, end, address_word(&WALLET)));
    assert_eq!(it.data, change().to_vec());
}

/// A live record makes a proof a repeat: it succeeds and writes nothing.
/// Past its end, a proof writes the record again, over the expired one.
#[test]
fn a_repeat_writes_nothing_and_an_expired_record_is_written_over() {
    let mut s = state();
    run(&mut s, &body()).unwrap();
    let head: Head = queue::head(&s, queue::EXPIRY).unwrap();
    let mut o = Overlay::new(&s);
    run(&mut o, &body()).unwrap();
    assert!(o.into_diff().is_empty(), "a repeat");
    let k = keys::eth_approval_proven(&WALLET, &change());
    let old = EthApprovalProven { expires_ms: BLOCK.time_ms, number: 1, eth_block: 1, code_at: 0, facts: FACTS };
    put(&mut s, &k, &old).unwrap();
    run(&mut s, &body()).unwrap();
    let again = typed::get::<EthApprovalProven, _>(&s, &k).unwrap();
    assert_eq!(again.expires_ms, BLOCK.time_ms + ap::ETH_APPROVAL_LIFETIME_MS);
    assert_eq!(queue::head(&s, queue::EXPIRY).unwrap().pending, head.pending + 1);
}

/// The mark comes before the repeat test: a proof marks the wallet where
/// it has no Receivable, a repeat too. Over a live record and no mark, the
/// proof writes the mark and leaves the record as it was.
#[test]
fn a_repeat_marks_a_wallet_that_has_no_mark() {
    let mut s = state();
    let k = keys::eth_approval_proven(&WALLET, &change());
    let live = EthApprovalProven { expires_ms: BLOCK.time_ms + 1, number: H, eth_block: B, code_at: G, facts: FACTS };
    put(&mut s, &k, &live).unwrap();
    assert!(!is_approval_signer(&s, &WALLET).unwrap());
    run(&mut s, &body()).unwrap();
    assert!(is_approval_signer(&s, &WALLET).unwrap(), "a repeat marks too");
    assert_eq!(typed::get::<EthApprovalProven, _>(&s, &k).unwrap(), live, "and writes no record");
}

/// Checks 1 to 8 in order: each fails alone, with its detail word, beside
/// the passing case above.
#[test]
fn the_checks_in_order() {
    let s = state();
    // 1. Frozen: 0x1105, detail 0.
    let mut frozen = params();
    frozen.rules.eth_input_frozen = 1;
    assert_eq!(run_on(&mut Overlay::new(&s), &body(), &frozen), Err(Fail::Rule(Reject::new(codes::INPUT_FROZEN))));
    // 2. H not held; H at or after approvalFactsUntil.
    let other_h = ApprovalProve { number: H + 1, ..body() };
    assert_eq!(run(&mut Overlay::new(&s), &other_h), refused(codes::STALE_REFERENCE, 4));
    let mut late = state();
    let at_end = EthHeader { timestamp: ap::APPROVAL_FACTS_UNTIL, ..EthHeader::default() };
    put(&mut late, &keys::eth_header(H), &at_end).unwrap();
    assert_eq!(run(&mut late, &body()), refused(ap::APPROVER_NOT_COUNTED, 4));
    // 3. No slot at H: another id, so another changeId and slot.
    let other_id = ApprovalProve { id: [0x12; 32], ..body() };
    assert_eq!(run(&mut Overlay::new(&s), &other_id), refused(codes::NOT_FOUND, 4));
    // 4 to 6. The word: zero; malformed; a delegation's facts.
    let with_word = |w: B32| {
        let mut t = state();
        put(&mut t, &slot_key(), &EthSlot { proven: 1, word: w, expires_ms: u64::MAX }).unwrap();
        t
    };
    assert_eq!(run(&mut with_word(ZERO32), &body()), refused(codes::NOT_FOUND, 3));
    assert_eq!(run(&mut with_word(ap::word(H + 1, FACTS)), &body()), refused(codes::INVALID_PROOF, 4));
    let mut high = ap::word(B, FACTS);
    high[0] = 1;
    assert_eq!(run(&mut with_word(high), &body()), refused(codes::INVALID_PROOF, 4));
    assert_eq!(run(&mut with_word(ap::word(B, ap::DELEGATION_FACTS)), &body()), refused(ap::APPROVER_NOT_COUNTED, 1));
    assert_eq!(run(&mut with_word(ap::word(B, 0)), &body()), refused(ap::APPROVER_NOT_COUNTED, 1));
    // 7. G not below B; no account at G; an account with no code.
    let at_b = ApprovalProve { code_at: B, ..body() };
    assert_eq!(run(&mut Overlay::new(&s), &at_b), refused(ap::APPROVER_NOT_COUNTED, 5));
    let other_g = ApprovalProve { code_at: G - 1, ..body() };
    assert_eq!(run(&mut Overlay::new(&s), &other_g), refused(codes::NOT_FOUND, 5));
    for (exists, code_hash) in [(0, [0x77; 32]), (1, ap::EMPTY_CODE_HASH)] {
        let mut t = state();
        let account = EthAccount { exists, code_hash, expires_ms: u64::MAX, ..EthAccount::default() };
        put(&mut t, &keys::eth_account(G, &WALLET), &account).unwrap();
        assert_eq!(run(&mut t, &body()), refused(ap::APPROVER_NOT_COUNTED, 5), "exists {exists}");
    }
    assert_eq!(ap::EMPTY_CODE_HASH, keccak256(&[]));
    // 8. A key signer's wallet, by a version 1 Receivable or a champion's
    // wallet's, bit 0 alone: 0x2128, field 1, its value unchanged.
    let mut v1 = state();
    records::write(&mut v1, &keys::receivable(&WALLET), vec![]).unwrap();
    let mut champion = state();
    crate::champions::mark_wallet(&mut champion, &WALLET).unwrap();
    for (what, mut t) in [("version 1", v1), ("a champion's wallet", champion)] {
        let was = t.get(&keys::receivable(&WALLET)).unwrap();
        assert_eq!(run(&mut t, &body()), refused(codes::APPROVER_SIGNS_BY_KEY, 1), "{what}");
        assert_eq!(t.get(&keys::receivable(&WALLET)).unwrap(), was, "{what}");
        assert!(!records::exists(&t, &keys::eth_approval_proven(&WALLET, &change())).unwrap(), "{what}");
    }
    assert_eq!(codes::APPROVER_SIGNS_BY_KEY, 0x2128);
    // Every fact in place: it passes, and again for an approval signer.
    assert_eq!(run(&mut Overlay::new(&s), &body()), Ok(()));
    let mut marked = state();
    prove_signer(&mut marked, &WALLET).unwrap();
    assert_eq!(run(&mut marked, &body()), Ok(()));
}

/// APPROVAL_PROVEN_END deletes the record it names only when the record's
/// `expiresMs` is its due time, through the queue's dispatch at its due
/// time; any other item does nothing.
#[test]
fn the_end_deletes_only_its_own_record() {
    let mut s = state();
    run(&mut s, &body()).unwrap();
    let k = keys::eth_approval_proven(&WALLET, &change());
    let end = BLOCK.time_ms + ap::ETH_APPROVAL_LIFETIME_MS;
    let cur = [0; 32];
    // An earlier item, for a record since written again: nothing.
    crate::items::run_item(&mut s, &proven_end_item(&WALLET, &change(), end - 1), end, &cur).unwrap();
    assert!(records::exists(&s, &k).unwrap());
    // Another wallet's: nothing.
    crate::items::run_item(&mut s, &proven_end_item(&[0x2b; 20], &change(), end), end, &cur).unwrap();
    assert!(records::exists(&s, &k).unwrap());
    // Not yet due: nothing.
    crate::items::run_item(&mut s, &proven_end_item(&WALLET, &change(), end), end - 1, &cur).unwrap();
    assert!(records::exists(&s, &k).unwrap());
    crate::items::run_item(&mut s, &proven_end_item(&WALLET, &change(), end), end, &cur).unwrap();
    assert!(!records::exists(&s, &k).unwrap());
    // Its record gone, again: nothing.
    crate::items::run_item(&mut s, &proven_end_item(&WALLET, &change(), end), end, &cur).unwrap();
    let it = proven_end_item(&WALLET, &change(), end);
    assert_eq!(crate::items::item_cost(&it), ap::PROVEN_END_RU);
    let bad = Item { data: vec![1; 31], ..it };
    assert!(proven_end(&mut s, &bad).is_err(), "data that is no changeId");
}

/// A contract wallet's transaction for `principal`, entry 0 of keyType 3
/// alone; its operation is a stand-in, as step 8 and step 9 read the list
/// and the header.
fn contract_tx(principal: B32) -> Admitted {
    let h = TxHeader { principal, key_type: KEY_TYPE_CONTRACT, key_id: address_word(&WALLET), ..TxHeader::default() };
    let op = Op::IdentityKeep;
    let mut a = admitted(&h, &op);
    a.tx_id = [0x7d; 32];
    a
}

/// The changeId step 8 reads for `a`, whose one entry is WALLET's entry 0.
fn used_change(a: &Admitted) -> B32 {
    let entries = [ListEntry::new(0, KEY_TYPE_CONTRACT, WALLET)];
    ap::change_id(1, &ap::approval_id(&a.tx_id, &ap::signers_hash(&entries)))
}

/// Step 8's second pass: the approval of this transaction with this list
/// on record and live, else 0x020F naming the entry; frozen, nothing
/// counts. A list with no keyType-3 entry reads nothing.
#[test]
fn step_8_reads_the_approval_of_this_list() {
    let a = contract_tx(ZERO32);
    let r = rules();
    let t = BLOCK.time_ms;
    let k = keys::eth_approval_proven(&WALLET, &used_change(&a));
    let missing = Err(Fail::Rule(Reject::signatures(codes::CONTRACT_PROOF_INVALID, 1)));
    let mut s = State::new();
    assert_eq!(step8(&s, &r, &a, WalletPolicy::Absent, t, &Native), missing);
    let rec = EthApprovalProven { expires_ms: t + 1, number: H, eth_block: B, code_at: G, facts: FACTS };
    put(&mut s, &k, &rec).unwrap();
    let listed = vec![ListEntry::new(0, KEY_TYPE_CONTRACT, WALLET)];
    assert_eq!(step8(&s, &r, &a, WalletPolicy::Absent, t, &Native), Ok(listed), "the first pass's list");
    assert_eq!(step8(&s, &r, &a, WalletPolicy::Absent, t + 1, &Native), missing, "at its end");
    let frozen = Rules { eth_input_frozen: 1, ..rules() };
    assert_eq!(step8(&s, &frozen, &a, WalletPolicy::Absent, t, &Native), missing, "frozen");
    // Another transaction's approval does not count for this one.
    let other = Admitted { tx_id: [0x7e; 32], ..a.clone() };
    assert_eq!(step8(&s, &r, &other, WalletPolicy::Absent, t, &Native), missing);
    // A key wallet's list reads nothing.
    let key = admitted(&TxHeader { key_type: 1, key_id: address_word(&WALLET), ..TxHeader::default() }, &a.op);
    assert_eq!(step8(&State::new(), &r, &key, WalletPolicy::Absent, t, &Native), Ok(Vec::new()));
}

/// A verifier that counts the questions it is asked, each answered as
/// `Native` answers it.
#[derive(Default)]
struct Counting {
    secp: Cell<usize>,
    p256: Cell<usize>,
}

impl Verifier for Counting {
    fn recover_secp256k1(&self, digest: &B32, sig: &[u8; 65]) -> Result<[u8; 20], SigError> {
        self.secp.set(self.secp.get() + 1);
        Native.recover_secp256k1(digest, sig)
    }

    fn verify_ed25519(&self, public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), SigError> {
        Native.verify_ed25519(public_key, msg, sig)
    }

    fn verify_p256(&self, key: &P256Key, e: &B32, sig: &[u8; 64]) -> Result<(), SigError> {
        self.p256.set(self.p256.get() + 1);
        Native.verify_p256(key, e, sig)
    }
}

/// `AnsweredOnce`: a question asked again, the same signature over the
/// same digest by the same key, gets the first answer, a fault as well
/// as an address, and its verifier is not asked again; any other question
/// goes to its verifier.
#[test]
fn a_question_is_answered_once() {
    let inner = Counting::default();
    let once = AnsweredOnce::new(&inner);
    let w = Wallet::from_seed(b"answered once");
    let (d1, d2) = ([1; 32], [2; 32]);
    let sig = w.sign(&d1);
    assert_eq!(once.recover_secp256k1(&d1, &sig), Ok(w.address()));
    assert_eq!(once.recover_secp256k1(&d1, &sig), Ok(w.address()));
    assert_eq!(inner.secp.get(), 1, "the same question again");
    let other = once.recover_secp256k1(&d2, &sig);
    assert_ne!(other, Ok(w.address()), "another digest");
    assert_eq!(once.recover_secp256k1(&d2, &sig), other);
    assert_eq!(inner.secp.get(), 2);
    let p = P256Wallet::from_seed(b"answered once");
    let key = P256Key::decode(&p.key_desc()).expect("a key");
    let good = p.sign_prehash(&d1);
    assert_eq!(once.verify_p256(&key, &d1, &good), Ok(()));
    assert_eq!(once.verify_p256(&key, &d1, &good), Ok(()));
    assert_eq!(inner.p256.get(), 1, "the same question again");
    let bad = once.verify_p256(&key, &d2, &good);
    assert!(bad.is_err(), "another digest");
    assert_eq!(once.verify_p256(&key, &d2, &good), bad, "a fault, answered again");
    assert_eq!(inner.p256.get(), 2);
}

/// Step 9: a keyType-3 entry with principal zero or a shared account's,
/// never an identity's, 0x0205 naming the first.
#[test]
fn step_9_refuses_an_identitys_principal() {
    let a = contract_tx([7; 32]);
    assert_eq!(step9(&a, None), Ok(()));
    assert_eq!(step9(&a, Some(Principal::SHARED)), Ok(()));
    assert_eq!(step9(&a, Some(Principal::PERSON)), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    assert_eq!(step9(&a, Some(0)), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    let key = admitted(&TxHeader { key_type: 1, key_id: address_word(&WALLET), ..TxHeader::default() }, &a.op);
    assert_eq!(step9(&key, Some(Principal::PERSON)), Ok(()));
}

/// The envelope uses each keyType-3 entry's record, whether it is live or
/// not, by the list admission handed on or, with none handed on, the list
/// found again; a list with none uses nothing.
#[test]
fn a_transaction_uses_its_records() {
    let a = contract_tx(ZERO32);
    let listed = [ListEntry::new(0, KEY_TYPE_CONTRACT, WALLET)];
    let k = keys::eth_approval_proven(&WALLET, &used_change(&a));
    let other = keys::eth_approval_proven(&WALLET, &[0x33; 32]);
    let rec = EthApprovalProven { expires_ms: 5, number: H, eth_block: B, code_at: G, facts: FACTS };
    let handed: [&[ListEntry]; 2] = [&listed, &[]];
    for list in handed {
        let mut s = State::new();
        put(&mut s, &k, &rec).unwrap();
        put(&mut s, &other, &rec).unwrap();
        use_records(&mut s, &a, list).unwrap();
        assert!(!records::exists(&s, &k).unwrap(), "{list:?}");
        assert!(records::exists(&s, &other).unwrap(), "another approval stays");
        use_records(&mut s, &a, list).unwrap();
    }
    let key = admitted(&TxHeader { key_type: 1, key_id: address_word(&WALLET), ..TxHeader::default() }, &a.op);
    let mut s = State::new();
    put(&mut s, &other, &rec).unwrap();
    use_records(&mut s, &key, &[]).unwrap();
    assert!(records::exists(&s, &other).unwrap());
}

/// A debug build checks the list handed on against the list proven again:
/// one naming another wallet stops.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "the addresses admission handed on")]
fn a_debug_build_checks_the_list_handed_on() {
    let a = contract_tx(ZERO32);
    let wrong = [ListEntry::new(0, KEY_TYPE_CONTRACT, [0x2b; 20])];
    let _ = use_records(&mut State::new(), &a, &wrong);
}

/// A release build reads the list handed on: handed one naming another
/// wallet, it uses that wallet's record and leaves the record of the list
/// found again. A debug build's check stops first (above), so this runs
/// only under `cargo test --release`, with the command in docs/TESTING.md.
#[test]
#[cfg(not(debug_assertions))]
fn a_release_build_uses_the_list_handed_on() {
    let a = contract_tx(ZERO32);
    let other = [0x2b; 20];
    let handed = [ListEntry::new(0, KEY_TYPE_CONTRACT, other)];
    let change = ap::change_id(1, &ap::approval_id(&a.tx_id, &ap::signers_hash(&handed)));
    let theirs = keys::eth_approval_proven(&other, &change);
    let own = keys::eth_approval_proven(&WALLET, &used_change(&a));
    let rec = EthApprovalProven { expires_ms: 5, number: H, eth_block: B, code_at: G, facts: FACTS };
    let mut s = State::new();
    put(&mut s, &theirs, &rec).unwrap();
    put(&mut s, &own, &rec).unwrap();
    use_records(&mut s, &a, &handed).unwrap();
    assert!(!records::exists(&s, &theirs).unwrap(), "the handed list's record is used");
    assert!(records::exists(&s, &own).unwrap(), "the list found again is not read");
}

/// v1's approvals contract (salt "the network.approvals.v1"), which no rule
/// set reads now.
const V1_CONTRACT: [u8; 20] = [
    0x9b, 0x34, 0x48, 0x7e, 0xfd, 0xc7, 0x79, 0x69, 0x98, 0xab, 0x13, 0x63, 0x5b, 0x83, 0x2d, 0xd8, 0x3b, 0x2b, 0x6b,
    0x5e,
];

/// The refusals on the facts APPROVAL_PROVE reads, each alone on the
/// passing state: a word in the other places a proof could hold it (root
/// 1, the launch network's id, another kind's changeId, v1's contract),
/// each leaving the slot APPROVAL_PROVE reads unheld; and the words and
/// code facts the contract cannot have written for a contract's call.
#[test]
fn the_must_fails_on_the_facts() {
    let not_held = refused(codes::NOT_FOUND, 4);
    let word = ap::word(B, FACTS);
    let fact = EthSlot { proven: 1, word, expires_ms: u64::MAX };
    let elsewhere = [
        keys::eth_slot(H, &APPROVALS_CONTRACT, &ap::slot(&WALLET, &NET, &change(), ap::ROOT_WITHOUT_CODE)),
        keys::eth_slot(H, &APPROVALS_CONTRACT, &ap::prove_slot(&WALLET, &chain_tx::ids::NETWORK_ID_CHAIN_1, &change())),
        keys::eth_slot(H, &APPROVALS_CONTRACT, &ap::prove_slot(&WALLET, &NET, &ap::change_id(2, &[0x11; 32]))),
        keys::eth_slot(H, &V1_CONTRACT, &ap::prove_slot(&WALLET, &NET, &change())),
    ];
    for (i, k) in elsewhere.iter().enumerate() {
        let mut s = state();
        records::remove(&mut s, &slot_key()).unwrap();
        put(&mut s, k, &fact).unwrap();
        assert_eq!(run(&mut s, &body()), not_held, "{i}");
    }
    let with_word = |w: B32| {
        let mut t = state();
        put(&mut t, &slot_key(), &EthSlot { proven: 1, word: w, expires_ms: u64::MAX }).unwrap();
        t
    };
    // B = 0, and a bit at 120 or above: no word the contract writes.
    let mut high = word;
    high[16] = 1;
    for w in [ap::word(0, FACTS), high] {
        assert_eq!(run(&mut with_word(w), &body()), refused(codes::INVALID_PROOF, 4));
    }
    // Facts no contract's call records: three ef01 shapes, a length of 0
    // with a prefix, and the two shapes with bytes past the code's length.
    let cannot = [
        (3 << 24) | 0xef_0100,
        (24 << 24) | 0xef_0100,
        (23 << 24) | 0xef_0101,
        0x0060_8060,
        (1 << 24) | 0x60_0100,
        (1 << 24) | 0x60_0001,
        (2 << 24) | 0x60_8001,
    ];
    for f in cannot {
        assert_eq!(run(&mut with_word(ap::word(B, f)), &body()), refused(ap::APPROVER_NOT_COUNTED, 1), "{f:#x}");
    }
    // A Safe proxy's one and two bytes of code count, as any contract's.
    for f in [(1 << 24) | 0x60_0000, (2 << 24) | 0x60_8000] {
        assert_eq!(run(&mut with_word(ap::word(B, f)), &body()), Ok(()), "{f:#x}");
    }
    // G above B as well as at it.
    let above = ApprovalProve { code_at: B + 1, ..body() };
    assert_eq!(run(&mut state(), &above), refused(ap::APPROVER_NOT_COUNTED, 5));
}

/// A record used once: a record used by one transaction is not there for
/// the next with the same list, used or failed alike.
#[test]
fn a_record_is_used_once() {
    let a = contract_tx(ZERO32);
    let r = rules();
    let t = BLOCK.time_ms;
    let mut s = State::new();
    let rec = EthApprovalProven { expires_ms: t + 1, number: H, eth_block: B, code_at: G, facts: FACTS };
    put(&mut s, &keys::eth_approval_proven(&WALLET, &used_change(&a)), &rec).unwrap();
    let listed = step8(&s, &r, &a, WalletPolicy::Absent, t, &Native).expect("its approval on record");
    use_records(&mut s, &a, &listed).unwrap();
    let missing = Err(Fail::Rule(Reject::signatures(codes::CONTRACT_PROOF_INVALID, 1)));
    assert_eq!(step8(&s, &r, &a, WalletPolicy::Absent, t, &Native), missing);
}

/// A keyType-3 signer's Receivable (rule version 18): `09 04 00 02 02`,
/// APPROVAL_SIGNER, written only where none is, so an approval signer's
/// stays byte for byte. Bit 1 alone makes an approval signer, and the
/// champion's wallet check reads bit 0 alone. A key signer's value, version
/// 1 or a champion's wallet's, bit 0 alone, is no approval signer's to
/// prove (the one way to sign): the guard stops the block and the value
/// stays.
#[test]
fn a_contract_signers_receivable_has_approval_signer() {
    let k = keys::receivable(&WALLET);
    let mut s = State::new();
    assert!(!is_approval_signer(&s, &WALLET).unwrap());
    assert_eq!(side_of(&s, &WALLET).unwrap(), None);
    prove_signer(&mut s, &WALLET).unwrap();
    assert_eq!(s.get(&k).unwrap(), Some(vec![0x09, 0x04, 0x00, 0x02, 0x02]));
    assert!(is_approval_signer(&s, &WALLET).unwrap());
    assert_eq!(side_of(&s, &WALLET).unwrap(), Some(Side::Approval));
    assert!(!crate::champions::is_champion_wallet(&s, &WALLET).unwrap());
    prove_signer(&mut s, &WALLET).unwrap();
    assert_eq!(s.get(&k).unwrap(), Some(vec![0x09, 0x04, 0x00, 0x02, 0x02]), "a second proof");
    // A version 1 value: a key signer's.
    let mut v1 = State::new();
    records::write(&mut v1, &k, vec![]).unwrap();
    let was = v1.get(&k).unwrap();
    assert_eq!(side_of(&v1, &WALLET).unwrap(), Some(Side::Key));
    assert!(matches!(prove_signer(&mut v1, &WALLET), Err(ExecError::Invariant(_))));
    assert_eq!(v1.get(&k).unwrap(), was);
    assert!(!is_approval_signer(&v1, &WALLET).unwrap());
    // A champion's wallet's, bit 0 alone: a key signer's too.
    let mut champion = State::new();
    crate::champions::mark_wallet(&mut champion, &WALLET).unwrap();
    assert_eq!(side_of(&champion, &WALLET).unwrap(), Some(Side::Key));
    assert!(matches!(prove_signer(&mut champion, &WALLET), Err(ExecError::Invariant(_))));
    assert_eq!(champion.get(&k).unwrap(), Some(vec![0x09, 0x04, 0x00, 0x02, 0x01]));
    assert!(!is_approval_signer(&champion, &WALLET).unwrap());
    // An approval signer marked a champion's wallet keeps its bit, so it
    // still signs by approval.
    crate::champions::mark_wallet(&mut s, &WALLET).unwrap();
    assert!(is_approval_signer(&s, &WALLET).unwrap() && crate::champions::is_champion_wallet(&s, &WALLET).unwrap());
}

/// The envelope writes it for a keyType-3 entry 0 and each keyType-3
/// co-signer, and the version 1 proof for any other wallet signer.
#[test]
fn the_envelope_marks_its_contract_signers() {
    let (co, key) = ([0x2b; 20], [0x2c; 20]);
    let h = TxHeader { key_type: KEY_TYPE_CONTRACT, key_id: address_word(&WALLET), ..TxHeader::default() };
    let sigs = [
        SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] },
        SigEntry { role: ROLE_COSIGNER, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: co.to_vec() },
        SigEntry { role: ROLE_COSIGNER, key_type: 1, sig: vec![0x01; 65], proof: vec![] },
    ];
    let mut s = State::new();
    crate::tx::envelope_writes(&mut s, &h, &sigs, &h.key_id, &[co, key]).unwrap();
    assert!(is_approval_signer(&s, &WALLET).unwrap());
    assert!(is_approval_signer(&s, &co).unwrap());
    assert!(records::exists(&s, &keys::receivable(&key)).unwrap());
    assert!(!is_approval_signer(&s, &key).unwrap());
    // A keyType-1 entry 0 writes version 1, whatever the list carries.
    let h1 = TxHeader { key_type: 1, ..h };
    let mut s1 = State::new();
    crate::tx::envelope_writes(&mut s1, &h1, &sigs[2..], &h1.key_id, &[]).unwrap();
    assert!(records::exists(&s1, &keys::receivable(&WALLET)).unwrap());
    assert!(!is_approval_signer(&s1, &WALLET).unwrap());
    // The one way to sign's guards: a key signature for an approval
    // signer's address, and a keyType-3 entry for a key signer's, which
    // step 8's one-way pass refuses first, stop the block here.
    let (h_next, h1_next) = (TxHeader { nonce: 1, ..h }, TxHeader { nonce: 1, ..h1 });
    let key_for_approval = crate::tx::envelope_writes(&mut Overlay::new(&s), &h1_next, &sigs[2..], &h1.key_id, &[]);
    assert!(matches!(key_for_approval, Err(ExecError::Invariant(_))));
    let approval_for_key = crate::tx::envelope_writes(&mut s1, &h_next, &sigs[..1], &h.key_id, &[]);
    assert!(matches!(approval_for_key, Err(ExecError::Invariant(_))));
}
