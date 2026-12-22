//! P61 "Co-signing through a wallet's own rules: rule version 17", steps 5
//! and 8 over signed transactions (`chain_tx::cosign`): the WALLET_COSIGNER
//! entry (role 8) of each key type over its message, its place in the
//! list, a key signing once whatever its role, the role-8 order, and the
//! rule versions before the row refusing role 8. Under rule version 10's
//! rule set from the first chain's schedule, with the row's definition
//! opened over it (`cosign::opened`), as rule version 17's row opens it
//! over row 16's.

use chain_tx::codes::{self, Reject};
use chain_tx::cosign;
use chain_tx::envelope::{admit, verify_signature_under, verify_signature_with, Recovered, SignedTx, WalletPolicy};
use chain_tx::hash::{address_word, keccak256, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, LATER_ROLES, ROLE_SPONSOR, ROLE_WALLET_COSIGNER};
use chain_tx::ids;
use chain_tx::ops::{code, BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{rule_entry, Entry, Schedule};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, Wallet};
use chain_tx::work::{sig_work, signatures_work};

const NET: B32 = [0x6a; 32];
const P: B32 = [0x53; 32];
const ONE: u128 = 1_000_000_000_000_000_000;

/// The first chain's rule set at rule version `last`, through its schedule.
fn table(last: u32) -> Rules {
    let n0: u32 = 20_770;
    let start = u64::from(n0) * DAY_MS;
    let mut es = vec![Entry::new(1, Rules::v1(NET).params(), 0, start)];
    for v in 2..=last {
        es.push(rule_entry(&Schedule::new(es.clone(), NET), v, Some(n0 + v - 1)).unwrap());
    }
    let i = es.len() - 1;
    Schedule::new(es, NET).rules(i).unwrap().clone()
}

/// Rule version 10's rule set with co-signing opened over it.
fn rules() -> Rules {
    cosign::opened(table(10), 10)
}

fn transfer() -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: ids::asset_fake6529(),
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0xa7; 20]),
        memo: ZERO32,
    })
}

/// A transfer for `principal`, entry 0 of `key_type` naming `key_id`,
/// signed by `entries(txId)`.
fn tx(principal: B32, key_type: u8, key_id: B32, entries: impl Fn(&B32) -> Vec<SigEntry>) -> SignedTx {
    let op = transfer();
    let header = TxHeader {
        rule_version: 10,
        principal,
        key_type,
        key_id,
        not_before: 0,
        expires_at: 3_600_000,
        fee_mode: 3,
        max_fee: ONE,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut t = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    t.signatures = entries(&t.tx_id().unwrap());
    t
}

/// Steps 1 to 8 under `r`: admission, then the signatures under the rule
/// set.
fn check_in(t: &SignedTx, r: &Rules) -> Result<Recovered, Reject> {
    let a = admit(&t.encode().unwrap(), r)?;
    verify_signature_under(&a, None, WalletPolicy::Absent, r, &Native)
}

fn check(t: &SignedTx) -> Result<Recovered, Reject> {
    check_in(t, &rules())
}

fn e0() -> Wallet {
    Wallet::from_seed(b"rv17 cosign entry 0")
}

/// A role-8 entry with no valid signature: step 5 reads lengths alone.
fn bare8(key_type: u8, sig: usize, proof: usize) -> SigEntry {
    SigEntry { role: ROLE_WALLET_COSIGNER, key_type, sig: vec![0; sig], proof: vec![3; proof] }
}

fn list_at(entry: u32) -> Result<Recovered, Reject> {
    Err(Reject::signatures(codes::SIGNATURE_LIST, entry))
}

#[test]
fn each_key_type_signs_its_wallet_s_message() {
    let w = e0();
    let (a, b) = ([0xa1; 20], [0xb2; 20]);
    let k1 = Wallet::from_seed(b"rv17 cosign keyType 1");
    let k5 = P256Wallet::from_seed(b"rv17 cosign keyType 5");
    let k6 = Passkey::new(b"rv17 cosign keyType 6", "example.com");
    let co = Wallet::from_seed(b"rv17 cosign co-signer");
    let mut want = vec![(a, k1.address()), (a, k5.address()), (b, k6.address())];
    want.sort();
    let t = tx(P, 1, w.key_id(), |id| {
        let mut out = vec![w.entry(id), co.cosigner_entry(id)];
        for (wallet, key) in &want {
            out.push(if *key == k1.address() {
                k1.wallet_cosigner_entry(id, wallet, &NET)
            } else if *key == k5.address() {
                k5.wallet_cosigner_entry(id, wallet, &NET)
            } else {
                k6.wallet_cosigner_entry(id, wallet, &NET)
            });
        }
        out
    });
    let got = check(&t).expect("admitted and verified");
    assert_eq!(got.cosigners(), [co.address()]);
    assert_eq!(got.wallet_cosigners(), want.as_slice());
    // The sizes: 20 bytes past the same key's role-2 entry.
    let size = |s: &SigEntry| 1 + 1 + 4 + s.sig.len() + 4 + s.proof.len();
    let id = t.tx_id().unwrap();
    assert_eq!(size(&k1.wallet_cosigner_entry(&id, &a, &NET)), 95);
    assert_eq!(size(&k5.wallet_cosigner_entry(&id, &a, &NET)), 127);
    assert_eq!(size(&k6.wallet_cosigner_entry(&id, &a, &NET)), 161);
    // Each role-8 entry's sigWork is its key type's.
    let all = &t.signatures;
    let plain: u64 = all.iter().map(|s| sig_work(s.key_type).unwrap()).sum();
    assert_eq!(signatures_work(all), Some(plain));
    assert_eq!(sig_work(KEY_TYPE_P256), sig_work(KEY_TYPE_WEBAUTHN));
}

#[test]
fn step_5_places_role_8_after_the_co_signers() {
    let w = e0();
    let co = Wallet::from_seed(b"rv17 cosign co-signer");
    let k = P256Wallet::from_seed(b"rv17 cosign keyType 5");
    let good8 = |id: &B32| k.wallet_cosigner_entry(id, &[0xa1; 20], &NET);
    // A co-signer after a role-8 entry names the co-signer.
    let t = tx(P, 1, w.key_id(), |id| vec![w.entry(id), good8(id), co.cosigner_entry(id)]);
    assert_eq!(check(&t), list_at(3));
    // The bytes: a proof of 19, keyType 1 with 21, keyType 2, a keyType 5
    // `sig` of 65; each names the entry.
    for bad in [bare8(5, 64, 19), bare8(1, 65, 21), bare8(1, 65, 0), bare8(2, 64, 20), bare8(5, 65, 53)] {
        let t = tx(P, 1, w.key_id(), |id| vec![w.entry(id), bad.clone()]);
        assert_eq!(check(&t), list_at(2), "{bad:?}");
    }
    // Principal zero: no role 8.
    let t = tx(ZERO32, 1, w.key_id(), |id| vec![w.entry(id), good8(id)]);
    assert_eq!(check(&t), list_at(2));
    // Before the row: the same list as rule version 10 runs it.
    let t = tx(P, 1, w.key_id(), |id| vec![w.entry(id), good8(id)]);
    assert!(check(&t).is_ok());
    assert_eq!(check_in(&t, &table(10)), list_at(2));
    // Role-8 entries count toward 1.1's 16 entries, not against the
    // co-signers' limit: 15 of them behind entry 0 pass step 5.
    let many: Vec<SigEntry> = (0..15).map(|_| bare8(5, 64, 53)).collect();
    let t = tx(P, 1, w.key_id(), |id| std::iter::once(w.entry(id)).chain(many.clone()).collect());
    let a = admit(&t.encode().unwrap(), &rules());
    assert!(a.is_ok(), "{a:?}");
    assert!(t.signatures.iter().all(|s| s.role != chain_tx::header::ROLE_COSIGNER));
}

#[test]
fn no_row_before_17_admits_role_8() {
    // header.rs's LATER_ROLES no longer names role 8, which rule version
    // 17's pin assigns: its row is the first of the first chain's table
    // that opens co-signing, and the switch after it keeps it (3.6).
    assert_eq!(LATER_ROLES, [0u8; 0]);
    for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let open = chain_tx::versions::definition(v).unwrap().wallet_cosign;
        assert_eq!(open, v >= cosign::FROM_RULE_VERSION, "rule version {v}");
    }
}

#[test]
fn role_8_is_open_only_behind_a_wallet_for_a_principal() {
    let r = rules();
    let h = TxHeader { principal: P, key_type: 1, key_id: e0().key_id(), ..TxHeader::default() };
    assert!(cosign::role8_open(code::BALANCE_TRANSFER, &h, &r));
    for kt in [KEY_TYPE_P256, KEY_TYPE_WEBAUTHN] {
        assert!(cosign::role8_open(code::BALANCE_TRANSFER, &TxHeader { key_type: kt, ..h.clone() }, &r));
    }
    assert!(!cosign::role8_open(code::BALANCE_TRANSFER, &TxHeader { principal: ZERO32, ..h.clone() }, &r));
    assert!(!cosign::role8_open(code::BALANCE_TRANSFER, &TxHeader { auth_ref: [9; 32], ..h.clone() }, &r));
    assert!(!cosign::role8_open(code::BALANCE_TRANSFER, &TxHeader { key_type: 2, ..h.clone() }, &r));
    for op in [code::IDENTITY_KEEP, code::IDENTITY_LEAVE, code::IDENTITY_MERGE] {
        assert!(!cosign::role8_open(op, &h, &r), "{op:#06x}");
    }
    assert!(!cosign::role8_open(code::BALANCE_TRANSFER, &h, &table(10)), "rule version 10");
    // IDENTITY_MERGE keeps 1.32's list, roles 0, 2 and 5: role 8 fails at
    // its entry.
    let list = [e0().entry(&[1; 32]), bare8(5, 64, 53)];
    assert_eq!(chain_tx::merges::check_list(&list, &P, &r), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
}

#[test]
fn step_8_holds_each_key_to_its_wallet_s_message_and_one_key_once() {
    let w = e0();
    let (a, b) = ([0xa1; 20], [0xb2; 20]);
    let k5 = P256Wallet::from_seed(b"rv17 cosign keyType 5");
    let pk = Passkey::new(b"rv17 cosign keyType 6", "example.com");
    // A passkey with a batch: checks 1 to 3, then 0x0210 naming it.
    let other = keccak256(b"another transaction");
    let t = tx(P, 1, w.key_id(), |id| {
        let mut batch = vec![*id, other];
        batch.sort();
        vec![w.entry(id), pk.wallet_cosigner_entry_in(id, &a, &NET, &batch)]
    });
    assert_eq!(check(&t), Err(Reject::signatures(codes::WEBAUTHN_CLIENT_DATA, 2)));
    // keyType 5 over the txId, not m: 0x0201.
    let t = tx(P, 1, w.key_id(), |id| {
        let e = k5.entry(id);
        vec![w.entry(id), SigEntry { role: ROLE_WALLET_COSIGNER, proof: cosign::proof(&a, &e.proof), ..e }]
    });
    assert_eq!(check(&t), Err(Reject::signatures(codes::BAD_SIGNATURE, 2)));
    // Moved to another wallet: keyType 5 fails, keyType 1 recovers another
    // address, which step 9 then finds in no wallet.
    let t = tx(P, 1, w.key_id(), |id| {
        let mut e = k5.wallet_cosigner_entry(id, &a, &NET);
        e.proof[..20].copy_from_slice(&b);
        vec![w.entry(id), e]
    });
    assert_eq!(check(&t), Err(Reject::signatures(codes::BAD_SIGNATURE, 2)));
    let k1 = Wallet::from_seed(b"rv17 cosign keyType 1");
    let t = tx(P, 1, w.key_id(), |id| {
        let mut e = k1.wallet_cosigner_entry(id, &a, &NET);
        e.proof.copy_from_slice(&b);
        vec![w.entry(id), e]
    });
    let got = check(&t).expect("a recovery, of another key");
    assert_eq!(got.wallet_cosigners()[0].0, b);
    assert_ne!(got.wallet_cosigners()[0].1, k1.address());
    // Out of order: (wallet, key address) strictly ascending.
    let k1b = Wallet::from_seed(b"rv17 cosign keyType 1, the second");
    let t = tx(P, 1, w.key_id(), |id| {
        let mut es = vec![(b, k1.wallet_cosigner_entry(id, &b, &NET)), (a, k1b.wallet_cosigner_entry(id, &a, &NET))];
        es.sort_by_key(|(x, _)| std::cmp::Reverse(*x));
        std::iter::once(w.entry(id)).chain(es.into_iter().map(|(_, e)| e)).collect()
    });
    assert_eq!(check(&t), list_at(3));
    // A key that signed already, as entry 0 or as a co-signer, by key
    // address: the later entry.
    let t = tx(P, 1, w.key_id(), |id| vec![w.entry(id), w.wallet_cosigner_entry(id, &a, &NET)]);
    assert_eq!(check(&t), list_at(2));
    let t = tx(P, 1, w.key_id(), |id| vec![w.entry(id), k1.cosigner_entry(id), k1.wallet_cosigner_entry(id, &a, &NET)]);
    assert_eq!(check(&t), list_at(3));
    // One Q as keyType 5 and as a passkey: 1.29's rule, the later entry.
    let q6 = Passkey { key: k5.clone(), ..Passkey::new(b"unused", "example.com") };
    let t = tx(P, 1, w.key_id(), |id| {
        let mut es = vec![k5.wallet_cosigner_entry(id, &a, &NET), q6.wallet_cosigner_entry(id, &a, &NET)];
        let key = |e: &SigEntry| {
            if e.key_type == KEY_TYPE_P256 {
                k5.address()
            } else {
                q6.address()
            }
        };
        es.sort_by_key(key);
        std::iter::once(w.entry(id)).chain(es).collect()
    });
    assert_eq!(check(&t), list_at(3));
}

#[test]
fn a_mode_2_sponsor_s_key_signs_once_whatever_its_role() {
    // Step 8's "a key signs once in a transaction, whatever its role"
    // holds fee mode 2's sponsor too: its key again as a role-8 key is
    // refused at that entry, 0x010F, as after a co-signer.
    let r = cosign::opened(chain_tx::sponsor::opened(table(10), true), 10);
    let (w, a) = (e0(), [0xa1; 20]);
    let sponsor = Wallet::from_seed(b"rv17 cosign fee sponsor");
    let sponsored = |later: &dyn Fn(&B32) -> Vec<SigEntry>| {
        let mut t = tx(P, 1, w.key_id(), |_| vec![]);
        t.header.fee_mode = 2;
        t.header.sponsor_ref = address_word(&sponsor.address());
        let id = t.tx_id().unwrap();
        let approval = chain_tx::sponsor::approval_digest(&NET, &id, t.header.max_fee);
        let s = SigEntry { role: ROLE_SPONSOR, key_type: 1, sig: sponsor.sign(&approval).to_vec(), proof: vec![] };
        t.signatures = [vec![w.entry(&id), s], later(&id)].concat();
        t
    };
    let k = Wallet::from_seed(b"rv17 cosign keyType 1");
    let other = sponsored(&|id| vec![k.wallet_cosigner_entry(id, &a, &NET)]);
    assert!(check_in(&other, &r).is_ok(), "another key: {:?}", check_in(&other, &r));
    let again = sponsored(&|id| vec![sponsor.wallet_cosigner_entry(id, &a, &NET)]);
    assert_eq!(check_in(&again, &r), list_at(3));
}

#[test]
fn a_mode_2_sponsor_that_signed_entry_0_signs_once() {
    // A wallet with rules signs entry 0 through its key K (its policy
    // present): K again as fee mode 2's sponsor is refused at item 2,
    // 0x010F, by "a key signs once". K as the keyId itself stays step 5's
    // refusal, 0x010E naming header field 12.
    let r = cosign::opened(chain_tx::sponsor::opened(table(10), true), 10);
    let k = Wallet::from_seed(b"rv17 cosign a wallet's key");
    let sponsored = |key_id: B32| {
        let mut t = tx(P, 1, key_id, |_| vec![]);
        t.header.fee_mode = 2;
        t.header.sponsor_ref = address_word(&k.address());
        let id = t.tx_id().unwrap();
        let approval = chain_tx::sponsor::approval_digest(&NET, &id, t.header.max_fee);
        let s = SigEntry { role: ROLE_SPONSOR, key_type: 1, sig: k.sign(&approval).to_vec(), proof: vec![] };
        t.signatures = vec![k.entry(&id), s];
        t
    };
    let t = sponsored(address_word(&[0xc3; 20]));
    let a = admit(&t.encode().unwrap(), &r).unwrap();
    assert_eq!(verify_signature_under(&a, None, WalletPolicy::Present, &r, &Native), list_at(2));
    let t = sponsored(k.key_id());
    assert_eq!(admit(&t.encode().unwrap(), &r).map(|_| ()), Err(Reject::header(codes::HEADER_RULE, 12)));
}

#[test]
fn a_list_with_no_role_8_verifies_as_before() {
    // Under rule version 10, and under the row, a list with no role-8
    // entry verifies as `verify_signature_with` verifies it.
    let w = e0();
    let co = Wallet::from_seed(b"rv17 cosign co-signer");
    let t = tx(P, 1, w.key_id(), |id| vec![w.entry(id), co.cosigner_entry(id)]);
    let r10 = table(10);
    let a = admit(&t.encode().unwrap(), &r10).unwrap();
    let before = verify_signature_with(&a, None, WalletPolicy::Absent, &Native).unwrap();
    assert_eq!(verify_signature_under(&a, None, WalletPolicy::Absent, &r10, &Native).unwrap(), before);
    assert_eq!(check(&t).unwrap(), before);
    assert_eq!(before.cosigners(), [co.address()]);
    assert!(before.wallet_cosigners().is_empty());
}
