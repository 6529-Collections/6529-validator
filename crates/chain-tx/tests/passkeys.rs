//! Key types 5 (raw P-256) and 6 (passkeys) as wallet signers, rule version
//! 9 (proposed; `chain_tx::passkeys::open`), at admission and step 8, over
//! `Rules::multisig_preview` with the row's key types:
//! - header rows 3 to 5 and the signature list (step 5): entry 0, the
//!   joiner and co-signers, each a 64-byte signature with its proof;
//! - step 8's checks in their order, with their codes: KEY_DESC,
//!   AUTH_FLAGS, CLIENT_DATA, then 0x0201 and 0x0202;
//! - the browsers' forms (Safari's, Chrome's with and without its extra
//!   member), localhost with and without a port, an https rpId, a batch;
//! - vectors signed by Node's crypto (OpenSSL) over client data written by
//!   hand, so the chain's rebuild is checked against a second writer;
//! - the rule sets before the row refuse both key types.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{
    admit, resolve, verify_signature, verify_signature_with, Account, Admitted, Recovered, SignedTx, WalletPolicy,
};
use chain_tx::hash::{address_word, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_JOINER};
use chain_tx::ids;
use chain_tx::ops::{BalanceTransfer, IdentityJoin, Op, RECIPIENT_ADDRESS};
use chain_tx::passkeys::{self, AUTH_FLAGS, CLIENT_DATA, KEY_DESC, KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, Policy, PolicyMember, PolicyNode};
use chain_tx::sig::{self, auth_flag, Native, SigError, WebAuthnProof};
use chain_tx::testing::{P256Wallet, Passkey, Wallet};
use chain_tx::versions::Definition;
use chain_tx::work::{sig_work, signatures_work, ED25519_SIG_WORK, P256_SIG_WORK, WEBAUTHN_SIG_WORK};

const NET: [u8; 32] = [0x6a; 32];
const P: [u8; 32] = [0x53; 32];
const ONE: u128 = 1_000_000_000_000_000_000;

/// P-256's group order, big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa,
    0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// The shared accounts row's rule set with the passkeys row's key types.
fn rules() -> Rules {
    let mut r = Rules::multisig_preview(NET);
    let mut d = Definition::of(&r);
    passkeys::open(&mut d);
    r.define(&d);
    r
}

/// The same rule set without them: the row before.
fn before() -> Rules {
    Rules::multisig_preview(NET)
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

/// `op` for `principal`, entry 0 of `key_type` naming `key_id`, at `nonce`,
/// unsigned.
fn unsigned(principal: B32, key_type: u8, key_id: B32, op: &Op, nonce: u64) -> SignedTx {
    let header = TxHeader {
        rule_version: 1,
        principal,
        key_type,
        key_id,
        nonce,
        not_before: 0,
        expires_at: 3_600_000,
        fee_mode: 3,
        max_fee: ONE,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    SignedTx { network_id: NET, header, op_type: op.code(), op_version: 1, body: op.to_value(), signatures: vec![] }
}

/// A transfer for P signed by `entries(txId)`, entry 0 of `key_type` and
/// `key_id`.
fn for_p(key_type: u8, key_id: B32, entries: impl Fn(&B32) -> Vec<SigEntry>) -> SignedTx {
    let mut tx = unsigned(P, key_type, key_id, &transfer(), 0);
    tx.signatures = entries(&tx.tx_id().unwrap());
    tx
}

/// Steps 1 to 8 under `r`: admission, then the signatures.
fn check(tx: &SignedTx, r: &Rules) -> Result<Recovered, Reject> {
    let a = admit(&tx.encode().unwrap(), r)?;
    verify_signature(&a, None, &Native)
}

fn passes(tx: &SignedTx) -> Vec<[u8; 20]> {
    check(tx, &rules()).expect("admitted and verified").cosigners().to_vec()
}

fn refused_at(tx: &SignedTx, code: u16, entry: u32) {
    assert_eq!(check(tx, &rules()), Err(Reject::signatures(code, entry)));
}

/// A raw P-256 wallet's transfer, signed by it.
fn by_p256(k: &P256Wallet) -> SignedTx {
    for_p(KEY_TYPE_P256, k.key_id(), |id| vec![k.entry(id)])
}

/// A passkey's transfer, signed by it over the txId alone.
fn by_passkey(k: &Passkey) -> SignedTx {
    for_p(KEY_TYPE_WEBAUTHN, k.key_id(), |id| vec![k.entry(id)])
}

/// A passkey's transfer whose entry 0 is `entry(passkey, txId)`.
fn by_passkey_with(k: &Passkey, entry: impl Fn(&Passkey, &B32) -> SigEntry) -> SignedTx {
    for_p(KEY_TYPE_WEBAUTHN, k.key_id(), |id| vec![entry(k, id)])
}

/// `r || (n - s)`: the other encoding of a valid signature.
fn flip_s(sig: &[u8]) -> Vec<u8> {
    let mut out = sig.to_vec();
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let v = N[i] as i16 - sig[32 + i] as i16 - borrow;
        out[32 + i] = v.rem_euclid(256) as u8;
        borrow = i16::from(v < 0);
    }
    out
}

fn key() -> P256Wallet {
    P256Wallet::from_seed(b"rv9 passkeys raw key")
}

fn chrome() -> Passkey {
    Passkey::new(b"rv9 passkeys phone", "6529.io")
}

/// Chrome's occasional extra member, as it writes it.
const CHROME_EXTRA: &str = concat!(
    r#","other_keys_can_be_added_here":"#,
    r#""do not compare clientDataJSON against a template. See https://goo.gl/yabPex"}"#
);

#[test]
fn a_raw_p256_wallet_signs() {
    let k = key();
    let tx = by_p256(&k);
    assert_eq!(passes(&tx), Vec::<[u8; 20]>::new());
    let a = admit(&tx.encode().unwrap(), &rules()).unwrap();
    assert_eq!(a.signer_address(), Some(k.address()));
    assert_eq!(a.wallet_address(), Some(k.address()));
    assert_eq!(k.address(), ids::key_address(5, &k.key_desc()));
    assert_eq!(signatures_work(&a.tx.signatures), Some(P256_SIG_WORK));
    // Key type 3 (rule version 18, `approvals`) is priced whatever the rule
    // set: step 5 refuses it below rule version 18
    // (`approvals::tests::the_rows_that_list_key_type_3`).
    let contract = Some(chain_tx::approvals::SIG_WORK);
    assert_eq!((sig_work(5), sig_work(6), sig_work(3)), (Some(135_000), Some(135_000), contract));
    // Key type 4, a group's epoch key (P61 "Private groups"), is Ed25519's
    // 20,000 (the draft rules lines 237 and 42595-42596 at
    // the reference). The spec assigns key types 1 to 6 alone, keeps 7
    // reserved, and refuses any key type but those its rule set opens at
    // header row 3, 0x0204 (the draft rules lines 55631-55633 and 549 at
    // the reference), so key type 7 has no price.
    assert_eq!(sig_work(4), Some(ED25519_SIG_WORK));
    assert_eq!(sig_work(7), None);
    // Principal zero: an address account signs its own transfer.
    let mut zero = unsigned(ZERO32, KEY_TYPE_P256, k.key_id(), &transfer(), 0);
    zero.signatures = vec![k.entry(&zero.tx_id().unwrap())];
    assert!(check(&zero, &rules()).is_ok());
}

#[test]
fn a_p256_signature_is_never_judged_by_ed25519s_rule() {
    // About 15 in 16 P-256 signatures have an `s` whose last byte, read as
    // Ed25519's little-endian S, puts it above L: step 8 once judged every
    // 64-byte signature by that rule. Take the first such one.
    let k = key();
    let tx = (0..64)
        .map(|nonce| {
            let mut tx = unsigned(P, KEY_TYPE_P256, k.key_id(), &transfer(), nonce);
            tx.signatures = vec![k.entry(&tx.tx_id().unwrap())];
            tx
        })
        .find(|tx| !sig::is_canonical_ed25519(tx.signatures[0].sig.as_slice().try_into().unwrap()))
        .expect("one in 64 tries");
    assert!(check(&tx, &rules()).is_ok());
}

#[test]
fn a_passkey_signs_on_its_rp_ids_own_page() {
    // Chrome on https://6529.io: form 1, the tail "}".
    let k = chrome();
    let tx = by_passkey(&k);
    assert_eq!(passes(&tx), Vec::<[u8; 20]>::new());
    let a = admit(&tx.encode().unwrap(), &rules()).unwrap();
    assert_eq!(a.signer_address(), Some(k.address()));
    assert_eq!(signatures_work(&a.tx.signatures), Some(WEBAUTHN_SIG_WORK));
    // Chrome's extra member in the tail.
    let extra = Passkey { tail: CHROME_EXTRA.as_bytes().to_vec(), ..chrome() };
    passes(&by_passkey(&extra));
    // Safari: form 0, with and without a tail of its own.
    let safari = Passkey { form: 0, ..chrome() };
    passes(&by_passkey(&safari));
    passes(&by_passkey(&Passkey { tail: CHROME_EXTRA.as_bytes().to_vec(), ..safari.clone() }));
    // The validator app on localhost, with port 3101 and with none; BE and
    // BS set, a counter, no UV required.
    for port in [3101, 0] {
        let mut app = Passkey::new(b"rv9 passkeys laptop", "localhost");
        app.port = port;
        app.uv_required = false;
        app.flags = auth_flag::UP | auth_flag::BE | auth_flag::BS;
        app.sign_count = 41;
        passes(&by_passkey(&app));
    }
    // The rpId is in the key address: one key, two places, two wallets.
    let laptop = Passkey { rp_id: b"localhost".to_vec(), ..chrome() };
    assert_ne!(laptop.address(), chrome().address());
    // A form other than 0 or 1: CLIENT_DATA.
    refused_at(&by_passkey(&Passkey { form: 2, ..chrome() }), CLIENT_DATA, 1);
}

#[test]
fn one_approval_signs_a_batch() {
    let k = chrome();
    let others = [keccak256(b"rv9 batch a"), keccak256(b"rv9 batch b")];
    // Three ids, ascending, this transaction's among them.
    let with_this = |id: &B32| {
        let mut b = vec![*id, others[0], others[1]];
        b.sort();
        b
    };
    passes(&by_passkey_with(&k, |k, id| k.entry_in(id, &with_this(id))));
    // Without this one: CLIENT_DATA, whatever the signature.
    let mut without = others.to_vec();
    without.sort();
    refused_at(&by_passkey_with(&k, |k, id| k.entry_in(id, &without)), CLIENT_DATA, 1);
    // Out of order, or this one alone: CLIENT_DATA.
    let descending = |id: &B32| {
        let mut b = with_this(id);
        b.reverse();
        b
    };
    refused_at(&by_passkey_with(&k, |k, id| k.entry_in(id, &descending(id))), CLIENT_DATA, 1);
    refused_at(&by_passkey_with(&k, |k, id| k.entry_in(id, &[*id])), CLIENT_DATA, 1);
    // Nine: one past the most.
    let nine = |id: &B32| {
        let mut b: Vec<B32> = (0..8u8).map(|i| keccak256(&[i])).collect();
        b.push(*id);
        b.sort();
        b
    };
    refused_at(&by_passkey_with(&k, |k, id| k.entry_in(id, &nine(id))), CLIENT_DATA, 1);
    // A batch signature does not pass as one over the txId alone.
    let swapped = by_passkey_with(&k, |k, id| {
        let mut e = k.entry_in(id, &with_this(id));
        e.proof = k.proof(&[]).encode();
        e
    });
    refused_at(&swapped, codes::BAD_SIGNATURE, 1);
}

#[test]
fn s_and_r_rules_for_both_key_types() {
    let k = key();
    let pk = chrome();
    let high = |mut e: SigEntry| {
        e.sig = flip_s(&e.sig);
        e
    };
    // High s: the second encoding, 0x0202. The low one passes, so the flip
    // is the only change.
    refused_at(&for_p(KEY_TYPE_P256, k.key_id(), |id| vec![high(k.entry(id))]), codes::NONCANONICAL_SIGNATURE, 1);
    refused_at(&for_p(KEY_TYPE_WEBAUTHN, pk.key_id(), |id| vec![high(pk.entry(id))]), codes::NONCANONICAL_SIGNATURE, 1);
    // r = 0, r = n: invalid, 0x0201.
    for r in [[0u8; 32], N] {
        let bad_r = |mut e: SigEntry| {
            e.sig[..32].copy_from_slice(&r);
            e
        };
        refused_at(&for_p(KEY_TYPE_P256, k.key_id(), |id| vec![bad_r(k.entry(id))]), codes::BAD_SIGNATURE, 1);
        refused_at(&for_p(KEY_TYPE_WEBAUTHN, pk.key_id(), |id| vec![bad_r(pk.entry(id))]), codes::BAD_SIGNATURE, 1);
    }
    // r = 0 with a high s: r's range first.
    let both = |mut e: SigEntry| {
        e.sig = flip_s(&e.sig);
        e.sig[..32].fill(0);
        e
    };
    refused_at(&for_p(KEY_TYPE_P256, k.key_id(), |id| vec![both(k.entry(id))]), codes::BAD_SIGNATURE, 1);
    // Another txId's signature: 0x0201.
    let other = for_p(KEY_TYPE_P256, k.key_id(), |_| vec![k.entry(&[9; 32])]);
    refused_at(&other, codes::BAD_SIGNATURE, 1);
    // Another key's signature with this key's proof: 0x0201.
    let stranger = P256Wallet::from_seed(b"rv9 passkeys stranger");
    let forged =
        for_p(KEY_TYPE_P256, k.key_id(), |id| vec![SigEntry { sig: stranger.sign(id).to_vec(), ..k.entry(id) }]);
    refused_at(&forged, codes::BAD_SIGNATURE, 1);
}

#[test]
fn a_key_description_that_does_not_decode() {
    let k = key();
    let with_proof =
        |proof: Vec<u8>| for_p(KEY_TYPE_P256, k.key_id(), |id| vec![SigEntry { proof: proof.clone(), ..k.entry(id) }]);
    let desc = k.key_desc();
    // A prefix other than 2 or 3.
    for prefix in [0u8, 1, 4, 5] {
        let mut q = desc;
        q[0] = prefix;
        refused_at(&with_proof(q.to_vec()), KEY_DESC, 1);
    }
    // x off the curve (x = 1), and x = p.
    let mut q = [0u8; 33];
    q[0] = 2;
    q[32] = 1;
    refused_at(&with_proof(q.to_vec()), KEY_DESC, 1);
    let p = unhex("02ffffffff00000001000000000000000000000000ffffffffffffffffffffffff").unwrap();
    refused_at(&with_proof(p), KEY_DESC, 1);
    // Not 33 bytes: none, 32, 34.
    for proof in [vec![], desc[..32].to_vec(), [&desc[..], &[0]].concat()] {
        refused_at(&with_proof(proof), KEY_DESC, 1);
    }
    // The other point with this x (the other prefix): a key, but not this
    // one, so its key address is another and the signature fails.
    let mut flipped = desc;
    flipped[0] ^= 1;
    refused_at(&with_proof(flipped.to_vec()), codes::BAD_SIGNATURE, 1);
    // A proof longer than any: step 5 takes it, step 8 refuses it.
    refused_at(&with_proof(vec![2; sig::WEBAUTHN_PROOF_MAX + 1]), KEY_DESC, 1);
    // A passkey's: a proof that frames no WebAuthnProof, a keyDesc6 off the
    // curve, a `req` of 2, an rpId outside its grammar or of the wrong
    // length.
    let pk = chrome();
    let with = |change: &dyn Fn(&mut WebAuthnProof)| {
        by_passkey_with(&pk, |k, id| {
            let mut e = k.entry(id);
            let mut p = WebAuthnProof::decode(&e.proof).unwrap();
            change(&mut p);
            e.proof = p.encode();
            e
        })
    };
    let garbage = by_passkey_with(&pk, |k, id| SigEntry { proof: vec![0; 40], ..k.entry(id) });
    refused_at(&garbage, KEY_DESC, 1);
    let off_curve = |p: &mut WebAuthnProof| {
        p.key_desc[..33].copy_from_slice(&q);
    };
    refused_at(&with(&off_curve), KEY_DESC, 1);
    refused_at(&with(&|p| p.key_desc[33] = 2), KEY_DESC, 1);
    refused_at(&with(&|p| p.key_desc[34] += 1), KEY_DESC, 1);
    refused_at(&with(&|p| p.key_desc[35] = b'A'), KEY_DESC, 1);
    let rp = |rp_id: String| {
        move |p: &mut WebAuthnProof| {
            p.key_desc.truncate(34);
            p.key_desc.push(rp_id.len() as u8);
            p.key_desc.extend_from_slice(rp_id.as_bytes());
        }
    };
    refused_at(&with(&rp("-example.com".into())), KEY_DESC, 1);
    refused_at(&with(&rp("a".repeat(65))), KEY_DESC, 1);
    // A valid rpId of another site: the key address changes, 0x0201.
    refused_at(&with(&rp("example.com".into())), codes::BAD_SIGNATURE, 1);
}

#[test]
fn a_passkeys_flags() {
    use auth_flag::{AT, BE, ED, UP, UV};
    // UV required but missing; UP missing; AT set; ED set.
    for flags in [UP, UV, UP | UV | AT, UP | UV | ED] {
        refused_at(&by_passkey(&Passkey { flags, ..chrome() }), AUTH_FLAGS, 1);
    }
    // Without the requirement, UP alone passes; BE does not matter.
    passes(&by_passkey(&Passkey { flags: UP | BE, uv_required: false, ..chrome() }));
    // The flags are in the key address's commitment only through `req`: a
    // key that requires UV and one that does not are two keys.
    assert_ne!(Passkey { uv_required: false, ..chrome() }.address(), chrome().address());
}

#[test]
fn a_passkeys_client_data() {
    // A tail repeating a checked member, plainly or behind a JSON escape
    // (no backslash); over 160 bytes; a byte outside 0x20 to 0x7E; not
    // closed.
    let tails: [&[u8]; 7] = [
        br#","origin":"https://evil.example"}"#,
        br#","\u006frigin":"https://evil.example"}"#,
        br#","type":"webauthn.create"}"#,
        &[&b","[..], &[b'x'; 159], b"}"].concat(),
        ",\"a\":\"\u{e9}\"}".as_bytes(),
        b",\"a\":\"\x7f\"}",
        br#","a":1"#,
    ];
    for tail in tails {
        refused_at(&by_passkey(&Passkey { tail: tail.to_vec(), ..chrome() }), CLIENT_DATA, 1);
    }
    // 160 bytes is the most.
    passes(&by_passkey(&Passkey { tail: [&b","[..], &[b'x'; 158], b"}"].concat(), ..chrome() }));
    // A port on an https rpId; port 80 on localhost, whose origin port 0
    // writes.
    refused_at(&by_passkey(&Passkey { port: 443, ..chrome() }), CLIENT_DATA, 1);
    let mut eighty = Passkey::new(b"rv9 passkeys laptop", "localhost");
    eighty.port = 80;
    refused_at(&by_passkey(&eighty), CLIENT_DATA, 1);
    // A page on a subdomain using the parent's rpId: the browser writes
    // its own origin, which no proof carries, so the rebuilt client data
    // differs and the signature fails.
    let k = chrome();
    let sub = by_passkey_with(&k, |k, id| {
        let proof = k.proof(&[]);
        let sig = k.sign_at(id, &proof, Some(&b"https://www.6529.io"[..])).to_vec();
        SigEntry { role: 0, key_type: KEY_TYPE_WEBAUTHN, sig, proof: proof.encode() }
    });
    refused_at(&sub, codes::BAD_SIGNATURE, 1);
    // So is a localhost page on another port than the proof's.
    let mut app = Passkey::new(b"rv9 passkeys laptop", "localhost");
    app.port = 3101;
    let moved = by_passkey_with(&app, |k, id| {
        let proof = k.proof(&[]);
        let sig = k.sign_at(id, &proof, Some(&b"http://localhost:3102"[..])).to_vec();
        SigEntry { role: 0, key_type: KEY_TYPE_WEBAUTHN, sig, proof: proof.encode() }
    });
    refused_at(&moved, codes::BAD_SIGNATURE, 1);
    // A counter other than the one signed: authenticatorData differs.
    let counted = by_passkey_with(&k, |k, id| {
        let mut e = k.entry(id);
        let mut p = WebAuthnProof::decode(&e.proof).unwrap();
        p.sign_count = 1;
        e.proof = p.encode();
        e
    });
    refused_at(&counted, codes::BAD_SIGNATURE, 1);
}

#[test]
fn the_checks_run_in_their_order() {
    // Bad flags and a bad tail: AUTH_FLAGS (check 2) before CLIENT_DATA
    // (check 5); a bad key description before both; client data before a
    // high s.
    let k = Passkey { flags: auth_flag::UP, tail: br#","origin":"x"}"#.to_vec(), ..chrome() };
    refused_at(&by_passkey(&k), AUTH_FLAGS, 1);
    let worse = by_passkey_with(&k, |k, id| {
        let mut e = k.entry(id);
        let mut p = WebAuthnProof::decode(&e.proof).unwrap();
        p.key_desc[33] = 7;
        e.proof = p.encode();
        e
    });
    refused_at(&worse, KEY_DESC, 1);
    let tail_and_s = by_passkey_with(&Passkey { tail: br#","origin":"x"}"#.to_vec(), ..chrome() }, |k, id| {
        let e = k.entry(id);
        SigEntry { sig: flip_s(&e.sig), ..e }
    });
    refused_at(&tail_and_s, CLIENT_DATA, 1);
    // keyType 5: the key before r.
    let k5 = key();
    let tx = for_p(KEY_TYPE_P256, k5.key_id(), |id| {
        let mut e = k5.entry(id);
        e.sig[..32].fill(0);
        e.proof[0] = 4;
        vec![e]
    });
    refused_at(&tx, KEY_DESC, 1);
}

#[test]
fn entry_0_proves_the_wallet_its_key_id_names() {
    let (k, pk) = (key(), chrome());
    // Another key's signature for this wallet: its key address differs.
    let other = P256Wallet::from_seed(b"rv9 passkeys other");
    refused_at(&for_p(KEY_TYPE_P256, k.key_id(), |id| vec![other.entry(id)]), codes::BAD_SIGNATURE, 1);
    // A passkey's own entry under keyType 5, and a raw key's under 6.
    refused_at(&for_p(KEY_TYPE_WEBAUTHN, k.key_id(), |id| vec![SigEntry { key_type: 6, ..k.entry(id) }]), KEY_DESC, 1);
    let as5 = for_p(KEY_TYPE_P256, pk.key_id(), |id| vec![SigEntry { key_type: 5, ..pk.entry(id) }]);
    refused_at(&as5, KEY_DESC, 1);
}

#[test]
fn header_rows_3_to_5() {
    let k = key();
    let mut tx = by_p256(&k);
    // Row 4: an address word.
    tx.header.key_id = [0xff; 32];
    assert_eq!(admit(&tx.encode().unwrap(), &rules()).map(|_| ()), Err(Reject::header(codes::HEADER_RULE, 4)));
    // Row 5: no authRef, for principal P and for principal zero.
    for principal in [P, ZERO32] {
        let mut tx = unsigned(principal, KEY_TYPE_WEBAUTHN, chrome().key_id(), &transfer(), 0);
        tx.header.auth_ref = [0x11; 32];
        tx.signatures = vec![chrome().entry(&tx.tx_id().unwrap())];
        assert_eq!(admit(&tx.encode().unwrap(), &rules()).map(|_| ()), Err(Reject::header(codes::HEADER_RULE, 5)));
    }
    // Entry 0 of another key type than the header's.
    let tx = for_p(KEY_TYPE_P256, k.key_id(), |id| vec![SigEntry { key_type: 1, ..k.entry(id) }]);
    assert_eq!(check(&tx, &rules()), Err(Reject::signatures(codes::SIGNATURE_LIST, 1)));
    // A signature of 65 bytes.
    let tx = for_p(KEY_TYPE_P256, k.key_id(), |id| {
        let mut e = k.entry(id);
        e.sig.push(27);
        vec![e]
    });
    assert_eq!(check(&tx, &rules()), Err(Reject::signatures(codes::SIGNATURE_LIST, 1)));
}

#[test]
fn the_row_before_refuses_both_key_types() {
    let (k, pk, w) = (key(), chrome(), Wallet::from_seed(b"rv9 passkeys wallet"));
    for tx in [by_p256(&k), by_passkey(&pk)] {
        assert_eq!(check(&tx, &before()), Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)));
        assert!(check(&tx, &rules()).is_ok());
    }
    // As a co-signer behind a keyType-1 wallet: 0x010F naming the entry.
    let tx = for_p(1, w.key_id(), |id| vec![w.entry(id), k.cosigner_entry(id)]);
    assert_eq!(check(&tx, &before()), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    assert_eq!(passes(&tx), vec![k.address()]);
    // As a joiner.
    let join = Op::IdentityJoin(IdentityJoin { wallet: pk.address() });
    let mut tx = unsigned(P, 1, w.key_id(), &join, 0);
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id), SigEntry { role: ROLE_JOINER, ..pk.entry(&id) }];
    assert_eq!(check(&tx, &before()), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    assert_eq!(passes(&tx), Vec::<[u8; 20]>::new());
    // A joiner whose key address is not the body's wallet: 0x0201 at
    // entry 2.
    let mut wrong = unsigned(P, 1, w.key_id(), &Op::IdentityJoin(IdentityJoin { wallet: k.address() }), 0);
    let id = wrong.tx_id().unwrap();
    wrong.signatures = vec![w.entry(&id), SigEntry { role: ROLE_JOINER, ..pk.entry(&id) }];
    refused_at(&wrong, codes::BAD_SIGNATURE, 2);
}

#[test]
fn co_signers_of_every_wallet_key_type_ascend_by_key_address() {
    let w = Wallet::from_seed(b"rv9 passkeys wallet");
    let k = key();
    let pk = chrome();
    // Entry 0 a passkey; co-signers a raw key and a keyType-1 wallet, in
    // key address order.
    let ordered = |id: &B32| {
        let mut cos = vec![(k.address(), k.cosigner_entry(id)), (w.address(), w.cosigner_entry(id))];
        cos.sort_by_key(|(a, _)| *a);
        cos.into_iter().map(|(_, e)| e).collect::<Vec<_>>()
    };
    let tx = for_p(KEY_TYPE_WEBAUTHN, pk.key_id(), |id| [vec![pk.entry(id)], ordered(id)].concat());
    let mut want = vec![k.address(), w.address()];
    want.sort();
    assert_eq!(passes(&tx), want);
    let a = admit(&tx.encode().unwrap(), &rules()).unwrap();
    assert_eq!(signatures_work(&a.tx.signatures), Some(WEBAUTHN_SIG_WORK + P256_SIG_WORK + sig_work(1).unwrap()));
    // Out of order: 0x010F naming the second co-signer, entry 3.
    let mut swapped = tx.clone();
    swapped.signatures.swap(1, 2);
    refused_at(&swapped, codes::SIGNATURE_LIST, 3);
    // Entry 0's own key as a co-signer: 0x010F at its entry.
    let again = for_p(KEY_TYPE_WEBAUTHN, pk.key_id(), |id| vec![pk.entry(id), pk.cosigner_entry(id)]);
    refused_at(&again, codes::SIGNATURE_LIST, 2);
    // A co-signer's own refusal names its entry.
    let bad = for_p(KEY_TYPE_WEBAUTHN, pk.key_id(), |id| {
        let c = Passkey { flags: auth_flag::UP, ..Passkey::new(b"rv9 passkeys backup", "6529.io") }.cosigner_entry(id);
        vec![pk.entry(id), c]
    });
    refused_at(&bad, AUTH_FLAGS, 2);
}

/// Step 9 reads key addresses as it reads keyType 1's: a policy whose
/// members are a passkey, a recovery code and a keyType-1 wallet, 2 of 3
/// for MONEY.
#[test]
fn step_9_takes_key_addresses_as_members() {
    let (pk, code, w) = (chrome(), key(), Wallet::from_seed(b"rv9 passkeys wallet"));
    let members: Vec<PolicyMember> =
        [pk.key_id(), code.key_id(), w.key_id()].into_iter().map(|id| PolicyMember { kind: 1, id }).collect();
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..3).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, vec![0, 1, 2], vec![2]));
        nodes
    };
    let policy = Policy::from_rules(members, vec![(class::MONEY, rule()), (class::POLICY, rule())]);
    let ours = [pk.address(), code.address(), w.address()];
    let bound = |x: &[u8; 20]| ours.contains(x);
    let account = Account::Identity { policy: Some(&policy), bound: &bound };
    let tx = for_p(KEY_TYPE_WEBAUTHN, pk.key_id(), |id| vec![pk.entry(id), code.cosigner_entry(id)]);
    let a: Admitted = admit(&tx.encode().unwrap(), &rules()).unwrap();
    let rec = verify_signature(&a, None, &Native).unwrap();
    assert_eq!(rec.cosigners(), [code.address()]);
    assert!(resolve(&a, rec.cosigners(), account).is_ok());
    // The passkey alone: the minimal-set rule refuses it.
    let alone = admit(&by_passkey(&pk).encode().unwrap(), &rules()).unwrap();
    assert_eq!(resolve(&alone, &[], account).map(|_| ()), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
}

/// Signed by Node's crypto (OpenSSL, a random nonce, `s` made low) over
/// bytes written by hand in JavaScript: the client data as a string,
/// authenticatorData from Node's SHA-256. The script, run once with Node
/// 24:
///
/// ```text
/// d = sha256("6529 chain-tx p256 vector key"); txId = sha256("6529 chain-tx p256 vector txId")
/// keyType 5:  sign("sha256", txId)
/// Chrome:     cdj = '{"type":"webauthn.get","challenge":"' + b64url(txId)
///                   + '","origin":"https://6529.io","crossOrigin":false}'
///             ad  = sha256("6529.io") || 0x05 || 00000000
/// Safari:     cdj = '{"type":"webauthn.get","challenge":"' + b64url(txId)
///                   + '","origin":"http://localhost:3101"' + CHROME_EXTRA
///             ad  = sha256("localhost") || 0x1d || 00000007
///             sign("sha256", ad || sha256(cdj)), then s := n - s if s > n/2
/// ```
#[test]
fn independent_vectors() {
    let h = |s: &str| unhex(s).unwrap();
    let q: [u8; 33] = h("02643830aab051d829a964de21736cdeab21118c63ff960dfaa3ec7771b570673e").try_into().unwrap();
    let tx_id = unhex32("cb8ddb0793abeb9c40cf74e54c862832fc5a169af3385c3c30d2402b521dfa00").unwrap();
    let sig64 = |s: &str| -> [u8; 64] { h(s).try_into().unwrap() };
    let k5 = sig64(concat!(
        "985c2c211b3b5cc37042872b60b57fe3be86efb96a86cd479e2b5dd3489da5bc",
        "07380f7af56b6c496711f2fe90fa8c4996f5b0d8f81ea516019db2b0fc9f59ad"
    ));
    assert_eq!(sig::verify_p256_tx(&Native, &tx_id, &k5, &q), Ok(ids::key_address(5, &q)));
    assert_eq!(sig::verify_p256_tx(&Native, &[0; 32], &k5, &q), Err(SigError::Invalid));
    // Chrome, https://6529.io, UV required and set.
    let desc = |req: u8, rp: &str| [&q[..], &[req, rp.len() as u8], rp.as_bytes()].concat();
    let chrome = WebAuthnProof {
        key_desc: desc(1, "6529.io"),
        flags: 0x05,
        sign_count: 0,
        form: 1,
        port: 0,
        batch: vec![],
        tail: b"}".to_vec(),
    };
    let chrome_sig = sig64(concat!(
        "d3e7c6613d3bea9a3dcb5c62cf839e1eab0a2a3a45006e66171cb024bb71dc70",
        "3f778b8b1082c21e73232d5911ef76dd533b1cff2b07509387a501002b6c7f3d"
    ));
    let want = concat!(
        r#"{"type":"webauthn.get","challenge":"y43bB5Or65xAz3TlTIYoMvxaFprzOFw8MNJAK1Id-gA","#,
        r#""origin":"https://6529.io","crossOrigin":false}"#
    );
    let rebuilt = sig::client_data_json(&tx_id, b"https://6529.io", 1, b"}");
    assert_eq!(String::from_utf8(rebuilt).unwrap(), want);
    assert_eq!(
        sig::verify_webauthn_tx(&Native, &tx_id, &chrome_sig, &chrome.encode()),
        Ok(ids::key_address(6, &chrome.key_desc))
    );
    // Safari's form on the app's page, port 3101, BE and BS set, counter 7,
    // Chrome's extra member as the tail, UV not required.
    let safari = WebAuthnProof {
        key_desc: desc(0, "localhost"),
        flags: 0x1d,
        sign_count: 7,
        form: 0,
        port: 3101,
        batch: vec![],
        tail: CHROME_EXTRA.as_bytes().to_vec(),
    };
    let safari_sig = sig64(concat!(
        "2b87e7152ffb0f7f6aa55b7957b5a0f1df50e1c8ef7449e8adcbc8d685ed95cc",
        "7dbe98442d31dae9ec23f4ca8c78e98da03e2060d0e4cf8bc639dffef863ebc0"
    ));
    let ad = sig::authenticator_data(b"localhost", 0x1d, 7);
    assert_eq!(
        chain_tx::hash::hex(&ad),
        "0x49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97631d00000007"
    );
    assert_eq!(
        sig::verify_webauthn_tx(&Native, &tx_id, &safari_sig, &safari.encode()),
        Ok(ids::key_address(6, &safari.key_desc))
    );
    // The same assertion read as Chrome's form, or on port 3102, fails.
    for p in [WebAuthnProof { form: 1, ..safari.clone() }, WebAuthnProof { port: 3102, ..safari.clone() }] {
        assert_eq!(sig::verify_webauthn_tx(&Native, &tx_id, &safari_sig, &p.encode()), Err(SigError::Invalid));
    }
    // One key, three key addresses: raw, and a passkey on each rpId.
    let addrs = [ids::key_address(5, &q), ids::key_address(6, &chrome.key_desc), ids::key_address(6, &safari.key_desc)];
    assert!(addrs[0] != addrs[1] && addrs[1] != addrs[2] && addrs[0] != addrs[2]);
}

/// The lane box's timing run: the average of 10,000 verifications of each
/// wallet key type, signed beforehand, in release:
/// `cargo test --release -p chain-tx --test passkeys -- --ignored
/// --nocapture verify_timing`.
#[test]
#[ignore = "a timing run, for the lane box in release"]
fn verify_timing() {
    use std::time::Instant;
    const RUNS: usize = 10_000;
    let (w, k, pk) = (Wallet::from_seed(b"bench k1"), key(), chrome());
    let tx_ids: Vec<B32> = (0..RUNS as u64).map(|i| keccak256(&i.to_be_bytes())).collect();
    let k1: Vec<[u8; 65]> = tx_ids.iter().map(|id| w.sign(id)).collect();
    let k5: Vec<[u8; 64]> = tx_ids.iter().map(|id| k.sign(id)).collect();
    let k6: Vec<SigEntry> = tx_ids.iter().map(|id| pk.entry(id)).collect();
    let desc = k.key_desc();
    let time = |f: &dyn Fn(usize) -> bool| {
        let t = Instant::now();
        let ok = (0..RUNS).filter(|&i| f(i)).count();
        let us = t.elapsed().as_secs_f64() * 1e6 / RUNS as f64;
        assert_eq!(ok, RUNS);
        us
    };
    let t1 = time(&|i| sig::recover_secp256k1(&tx_ids[i], &k1[i]) == Ok(w.address()));
    let t5 = time(&|i| sig::verify_p256_tx(&Native, &tx_ids[i], &k5[i], &desc) == Ok(k.address()));
    let t6 = time(&|i| {
        let s: &[u8; 64] = k6[i].sig.as_slice().try_into().unwrap();
        sig::verify_webauthn_tx(&Native, &tx_ids[i], s, &k6[i].proof) == Ok(pk.address())
    });
    let at = |t: f64, base: f64| (90_000.0 * t / base).round();
    println!("verify_timing: {RUNS} each, microseconds per signature");
    println!("  keyType 1 (k256 recover): {t1:.1}");
    println!("  keyType 5 (p256):         {t5:.1}");
    println!("  keyType 6 (p256+rebuild): {t6:.1}");
    println!("  sigWork at 90,000 per 186 us: 5 -> {}, 6 -> {}", at(t5, 186.0), at(t6, 186.0));
    println!("  sigWork at 90,000 per this box's keyType 1: 5 -> {}, 6 -> {}", at(t5, t1), at(t6, t1));
}

/// 1.4's check 5 under rule version 9: with a policy on the wallet
/// (`WalletPolicy::Present`, state's `AccountPolicy[ADDRESS keyId]`),
/// entry 0's key address is proved, not held to the keyId; with none,
/// step 8 is `verify_signature`'s, byte for byte.
#[test]
fn a_wallet_with_a_policy_proves_entry_0s_own_key() {
    let (k, pk, w) = (key(), chrome(), Wallet::from_seed(b"rv9 passkeys wallet"));
    let other = Wallet::from_seed(b"rv9 passkeys member");
    let run = |tx: &SignedTx, policy| {
        let a = admit(&tx.encode().unwrap(), &rules()).unwrap();
        verify_signature_with(&a, None, policy, &Native)
    };
    // The passkey signs for the raw key's wallet, and a keyType-1 member
    // for W.
    let tx = for_p(KEY_TYPE_WEBAUTHN, k.key_id(), |id| vec![pk.entry(id)]);
    assert_eq!(run(&tx, WalletPolicy::Absent), Err(Reject::signatures(codes::BAD_SIGNATURE, 1)));
    assert_eq!(run(&tx, WalletPolicy::Present).map(|r| r.signer()), Ok(Some(pk.address())));
    let tx = for_p(1, w.key_id(), |id| vec![other.entry(id)]);
    assert_eq!(run(&tx, WalletPolicy::Absent), Err(Reject::signatures(codes::BAD_SIGNATURE, 1)));
    assert_eq!(run(&tx, WalletPolicy::Present).map(|r| r.signer()), Ok(Some(other.address())));
    // Its own checks still run: a high s, a key description.
    let mut high = tx.clone();
    high.signatures[0].sig = [&high.signatures[0].sig[..32], &[0xff; 32], &[27]].concat();
    assert_eq!(run(&high, WalletPolicy::Present), Err(Reject::signatures(codes::NONCANONICAL_SIGNATURE, 1)));
    let bad = for_p(KEY_TYPE_P256, w.key_id(), |id| vec![SigEntry { proof: vec![4; 33], ..k.entry(id) }]);
    assert_eq!(run(&bad, WalletPolicy::Present), Err(Reject::signatures(KEY_DESC, 1)));
    // A co-signer is never entry 0's proved key.
    let again = for_p(KEY_TYPE_WEBAUTHN, k.key_id(), |id| vec![pk.entry(id), pk.cosigner_entry(id)]);
    assert_eq!(run(&again, WalletPolicy::Present), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    // With no policy, the same as verify_signature, for every wallet type.
    for tx in [by_p256(&k), by_passkey(&pk), for_p(1, w.key_id(), |id| vec![w.entry(id)])] {
        let a = admit(&tx.encode().unwrap(), &rules()).unwrap();
        let plain = verify_signature(&a, None, &Native);
        assert_eq!(verify_signature_with(&a, None, WalletPolicy::Absent, &Native), plain);
        assert_eq!(plain.as_ref().map(|r| r.signer()), Ok(a.signer_address()));
    }
}

/// One P-256 key is one signer (step 8). An assertion signs neither
/// keyDesc6's `req` nor the choice of key type, and software makes
/// assertions for any rpId, so one key `Q` verifies under several key
/// addresses. A later entry carrying an earlier entry's `Q` is 0x010F at
/// its entry, whatever its `req`, rpId or key type; distinct keys pass.
#[test]
fn one_p256_key_is_one_signer() {
    let seed: &[u8] = b"rv9 passkeys one key";
    let phone = Passkey::new(seed, "6529.io");
    let laptop = Passkey { uv_required: false, ..phone.clone() };
    let other_site = Passkey::new(seed, "example.com");
    let raw = P256Wallet::from_seed(seed);
    // Four key addresses of one key.
    let addrs = [phone.address(), laptop.address(), other_site.address(), raw.address()];
    for (i, a) in addrs.iter().enumerate() {
        assert!(!addrs[i + 1..].contains(a), "{i}");
    }
    let pair = |k0: u8, id0: B32, e0: &dyn Fn(&B32) -> SigEntry, e1: &dyn Fn(&B32) -> SigEntry| {
        for_p(k0, id0, |id| vec![e0(id), e1(id)])
    };
    // The same Q under req 1 and req 0.
    let tx = pair(KEY_TYPE_WEBAUTHN, phone.key_id(), &|id| phone.entry(id), &|id| laptop.cosigner_entry(id));
    refused_at(&tx, codes::SIGNATURE_LIST, 2);
    // As keyType 5 and as keyType 6, either first.
    let tx = pair(KEY_TYPE_P256, raw.key_id(), &|id| raw.entry(id), &|id| phone.cosigner_entry(id));
    refused_at(&tx, codes::SIGNATURE_LIST, 2);
    let tx = pair(KEY_TYPE_WEBAUTHN, phone.key_id(), &|id| phone.entry(id), &|id| raw.cosigner_entry(id));
    refused_at(&tx, codes::SIGNATURE_LIST, 2);
    // Under two rpIds.
    let tx = pair(KEY_TYPE_WEBAUTHN, phone.key_id(), &|id| phone.entry(id), &|id| other_site.cosigner_entry(id));
    refused_at(&tx, codes::SIGNATURE_LIST, 2);
    // Two co-signers of one key, entry 0 a keyType-1 wallet: the second,
    // in key address order, at its entry.
    let w = Wallet::from_seed(b"rv9 passkeys wallet");
    let both = for_p(1, w.key_id(), |id| {
        let mut cos =
            vec![(laptop.address(), laptop.cosigner_entry(id)), (other_site.address(), other_site.cosigner_entry(id))];
        cos.sort_by_key(|(a, _)| *a);
        [vec![w.entry(id)], cos.into_iter().map(|(_, e)| e).collect()].concat()
    });
    refused_at(&both, codes::SIGNATURE_LIST, 3);
    // Distinct keys pass, of either key type.
    let backup = Passkey::new(b"rv9 passkeys backup key", "6529.io");
    let tx = pair(KEY_TYPE_WEBAUTHN, phone.key_id(), &|id| phone.entry(id), &|id| backup.cosigner_entry(id));
    assert_eq!(passes(&tx), [backup.address()]);
    let tx = pair(KEY_TYPE_P256, key().key_id(), &|id| key().entry(id), &|id| phone.cosigner_entry(id));
    assert_eq!(passes(&tx), [phone.address()]);
    // The key `Q` step 8 compares, for each key type.
    let q = |s: &SigEntry| sig::p256_key_bytes(s.key_type, &s.proof);
    let id = [7; 32];
    assert_eq!(q(&phone.entry(&id)), Some(raw.key_desc()));
    assert_eq!(q(&laptop.entry(&id)), Some(raw.key_desc()));
    assert_eq!(q(&raw.entry(&id)), Some(raw.key_desc()));
    assert_eq!(q(&w.entry(&id)), None);
}

/// What the rule stops: a shared wallet's 2-of-3 whose "phone" and
/// "laptop" members are one key under two `req` bytes. One key can't meet
/// it: step 8 refuses the second entry before step 9 counts it, and the key
/// alone is one of three. Two keys still meet it.
#[test]
fn one_key_cannot_meet_two_of_three() {
    let phone = Passkey::new(b"rv9 passkeys one key", "6529.io");
    let laptop = Passkey { uv_required: false, ..phone.clone() };
    let w = Wallet::from_seed(b"rv9 passkeys wallet");
    let members: Vec<PolicyMember> =
        [phone.key_id(), laptop.key_id(), w.key_id()].into_iter().map(|id| PolicyMember { kind: 1, id }).collect();
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..3).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, vec![0, 1, 2], vec![2]));
        nodes
    };
    let policy = Policy::from_rules(members, vec![(class::MONEY, rule()), (class::POLICY, rule())]);
    let ours = [phone.address(), laptop.address(), w.address()];
    let bound = |x: &[u8; 20]| ours.contains(x);
    let account = Account::Identity { policy: Some(&policy), bound: &bound };
    // One key as two members: refused at step 8.
    let one = for_p(KEY_TYPE_WEBAUTHN, phone.key_id(), |id| vec![phone.entry(id), laptop.cosigner_entry(id)]);
    let a = admit(&one.encode().unwrap(), &rules()).unwrap();
    assert_eq!(verify_signature(&a, None, &Native).err(), Some(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    // Step 9 alone would have counted two of three: the rule is step 8's.
    assert!(resolve(&a, &[laptop.address()], account).is_ok());
    // The key alone is one of three.
    let alone = admit(&by_passkey(&phone).encode().unwrap(), &rules()).unwrap();
    assert_eq!(resolve(&alone, &[], account).map(|_| ()), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
    // Two keys meet it.
    let two = for_p(KEY_TYPE_WEBAUTHN, phone.key_id(), |id| vec![phone.entry(id), w.cosigner_entry(id)]);
    let a2 = admit(&two.encode().unwrap(), &rules()).unwrap();
    let rec = verify_signature(&a2, None, &Native).unwrap();
    assert!(resolve(&a2, rec.cosigners(), account).is_ok());
}

/// IDENTITY_JOIN's joiner is an entry of the list for the rule too: a
/// joiner carrying entry 0's key is 0x010F at entry 2, and a co-signer
/// carrying the joiner's key is 0x010F at entry 3.
#[test]
fn a_joiner_is_one_key_too() {
    let seed: &[u8] = b"rv9 passkeys one key";
    let phone = Passkey::new(seed, "6529.io");
    let laptop = Passkey { uv_required: false, ..phone.clone() };
    let raw = P256Wallet::from_seed(seed);
    let w = Wallet::from_seed(b"rv9 passkeys wallet");
    let joining = |key_type: u8, key_id: B32, wallet: [u8; 20], entries: &dyn Fn(&B32) -> Vec<SigEntry>| {
        let mut tx = unsigned(P, key_type, key_id, &Op::IdentityJoin(IdentityJoin { wallet }), 0);
        tx.signatures = entries(&tx.tx_id().unwrap());
        tx
    };
    // Entry 0 the phone, the joiner its own key under req 0.
    let tx = joining(KEY_TYPE_WEBAUTHN, phone.key_id(), laptop.address(), &|id| {
        vec![phone.entry(id), SigEntry { role: ROLE_JOINER, ..laptop.entry(id) }]
    });
    refused_at(&tx, codes::SIGNATURE_LIST, 2);
    // Entry 0 a keyType-1 wallet, the joiner the phone, a co-signer the
    // phone's key as keyType 5.
    let tx = joining(1, w.key_id(), phone.address(), &|id| {
        vec![w.entry(id), SigEntry { role: ROLE_JOINER, ..phone.entry(id) }, raw.cosigner_entry(id)]
    });
    refused_at(&tx, codes::SIGNATURE_LIST, 3);
    // A joiner of its own key passes.
    let backup = Passkey::new(b"rv9 passkeys backup key", "6529.io");
    let tx = joining(KEY_TYPE_WEBAUTHN, phone.key_id(), backup.address(), &|id| {
        vec![phone.entry(id), SigEntry { role: ROLE_JOINER, ..backup.entry(id) }]
    });
    assert!(check(&tx, &rules()).is_ok());
}

/// The entries are checked in list order, each in full, its key included,
/// before the next: entry 0 the phone, a valid co-signer of the same key
/// under req 0, then a co-signer whose signature is bad. Step 8 refuses
/// the second at its key (0x010F, entry 2) before it reaches the third
/// (whose 0x0201 at entry 3 it never gives).
#[test]
fn the_key_rule_runs_in_list_order() {
    let seed: &[u8] = b"rv9 passkeys one key";
    let phone = Passkey::new(seed, "6529.io");
    let laptop = Passkey { uv_required: false, ..phone.clone() };
    let backup = Passkey::new(b"rv9 passkeys backup key", "6529.io");
    let bad = |id: &B32| {
        let mut e = backup.cosigner_entry(id);
        e.sig[5] ^= 1;
        e
    };
    let tx = for_p(KEY_TYPE_WEBAUTHN, phone.key_id(), |id| vec![phone.entry(id), laptop.cosigner_entry(id), bad(id)]);
    refused_at(&tx, codes::SIGNATURE_LIST, 2);
    // Without the repeated key, the bad signature is the refusal.
    let tx = for_p(KEY_TYPE_WEBAUTHN, phone.key_id(), |id| vec![phone.entry(id), bad(id)]);
    refused_at(&tx, codes::BAD_SIGNATURE, 2);
}

/// A wallet with a policy (`WalletPolicy::Present`): entry 0 proves its own
/// key address, and the rule holds there too: entry 0 the phone, a
/// co-signer the phone's key under req 0, or as keyType 5, is 0x010F at
/// entry 2; another key co-signs.
#[test]
fn a_policy_wallets_entry_0_is_one_key_too() {
    let seed: &[u8] = b"rv9 passkeys one key";
    let phone = Passkey::new(seed, "6529.io");
    let laptop = Passkey { uv_required: false, ..phone.clone() };
    let raw = P256Wallet::from_seed(seed);
    let backup = Passkey::new(b"rv9 passkeys backup key", "6529.io");
    // W, the wallet the policy is on: another key's address.
    let w = key();
    let run = |co: &dyn Fn(&B32) -> SigEntry| {
        let tx = for_p(KEY_TYPE_WEBAUTHN, w.key_id(), |id| vec![phone.entry(id), co(id)]);
        let a = admit(&tx.encode().unwrap(), &rules()).unwrap();
        verify_signature_with(&a, None, WalletPolicy::Present, &Native)
    };
    assert_eq!(run(&|id| laptop.cosigner_entry(id)).err(), Some(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    assert_eq!(run(&|id| raw.cosigner_entry(id)).err(), Some(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    let rec = run(&|id| backup.cosigner_entry(id)).unwrap();
    assert_eq!((rec.signer(), rec.cosigners().to_vec()), (Some(phone.address()), vec![backup.address()]));
}
