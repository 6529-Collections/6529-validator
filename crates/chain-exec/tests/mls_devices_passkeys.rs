//! Messaging devices (P61 "Messaging devices and records", rule version 18,
//! proposed; the draft rules) signed
//! by a passkey wallet, from signed bytes to state: admission (steps 1 to
//! 8, the WebAuthn assertion verified), step 9 and the handler. From rule
//! version 9 a wallet signs with keyType 1, 5 or 6 (P61 1.29,
//! `passkeys::open`), and the devices take the rule set's own wallet key
//! types: a keyType 6 wallet bound to the identity creates and removes a
//! device record as a keyType 1 wallet does, and a rule set without the
//! passkeys refuses keyType 6 (0x0204).
//!
//! The rule set is row 9's preview (`Rules::row9_preview`: the passkeys,
//! the shared accounts and the wallet rules) with `mls_devices::open` over
//! its definition.

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, BoundAt, Capability, IdentityImport, MlsDevice, Principal, SessionKey};
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::state::StateView;
use chain_state::{keys, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::B32;
use chain_tx::header::TxHeader;
use chain_tx::mls_devices::{self as md, MlsDeviceRemove, MlsDeviceSet};
use chain_tx::ops::{code, Op, ACCEPT_NONE, GRANTEE_KEY};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::{Passkey, SessionKey as TestKey};
use chain_tx::versions::Definition;

const NETWORK: B32 = [0x66; 32];
const P: B32 = [0xa1; 32];
const T0: u64 = 1_800_000_000_000;
const DAY_MS: u64 = 86_400_000;
/// The session key's grant.
const GRANT: B32 = [0x6a; 32];

/// The Ed25519 base point's encoding: a strict key of prime order.
const MLS_KEY: B32 = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// P's one wallet: a passkey, keyType 6.
fn passkey() -> Passkey {
    Passkey::new(b"chain-exec devices passkey wallet", "6529.io")
}

/// P's session key, enrolled under GRANT.
fn key() -> TestKey {
    TestKey::from_seed(b"chain-exec devices session key")
}

/// Row 9's rule set with the devices.
fn rules() -> Rules {
    with_devices(Rules::row9_preview(NETWORK))
}

fn with_devices(mut r: Rules) -> Rules {
    let mut d = Definition::of(&r);
    md::open(&mut d);
    r.define(&d);
    r
}

/// P, with the passkey wallet its one bound wallet and the session key
/// ACTIVE under a grant that lists MLS_DEVICE_SET and ends in 60 days; the
/// identity import completed.
fn genesis() -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let w = passkey().address();
    let p = Principal { kind: 1, status: 1, anchor: w, wallets: 1, session_keys: 1, grants: 1, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &p).unwrap();
    let b = AddressBinding { principal_id: P, via: 1, index: 0, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&w), &b).unwrap();
    typed::put(&mut s, &keys::bound_at(&P, 0), &BoundAt { address: w }).unwrap();
    let k = SessionKey {
        key_type: 2,
        public_key: key().public_key().to_vec(),
        grant_id: GRANT,
        status: SessionKey::ACTIVE,
        ..SessionKey::default()
    };
    typed::put(&mut s, &keys::session_key(&P, &key().key_id()), &k).unwrap();
    let g = Capability {
        version: 1,
        grantor: P,
        grantee_kind: GRANTEE_KEY,
        grantee: key().key_id(),
        ops: vec![code::MLS_DEVICE_SET],
        not_before: 0,
        expires_at: T0 + 60 * DAY_MS,
        accept_mode: ACCEPT_NONE,
        status: Capability::ACTIVE,
        ..Capability::default()
    };
    typed::put(&mut s, &keys::capability(&GRANT), &g).unwrap();
    s
}

fn header(r: &Rules, nonce: u64) -> TxHeader {
    TxHeader {
        rule_version: r.version,
        principal: P,
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: r.fee_modes[0],
        max_work: r.max_tx_work,
        ..TxHeader::default()
    }
}

/// `op` signed by the passkey wallet, keyType 6 with no authRef, at
/// `nonce`.
fn by_passkey(r: &Rules, op: &Op, nonce: u64) -> Vec<u8> {
    let h = TxHeader { key_type: 6, key_id: passkey().key_id(), ..header(r, nonce) };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![passkey().entry(&id)];
    tx.encode().unwrap()
}

/// Steps 1 to 10 under `r`; a refusal at admission is returned as such.
fn outcome(s: &State, r: &Rules, bytes: &[u8]) -> Result<TxOutcome, Reject> {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let a = match tx::admit_at(s, bytes, r, &block, &Native) {
        Ok(a) => a,
        Err(Fail::Rule(e)) => return Err(e),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    Ok(tx::execute(s, &env, &a).unwrap())
}

/// Steps 1 to 10 of a transaction that applies under the devices' rule
/// set: `s` takes its writes.
fn applies(s: &mut State, bytes: &[u8]) {
    match outcome(s, &rules(), bytes) {
        Ok(TxOutcome::Executed(e)) => {
            assert_eq!((e.code, e.detail), (0, 0), "the handler failed");
            s.apply(&e.diff).unwrap();
        }
        other => panic!("not executed: {other:?}"),
    }
}

fn device_set() -> Op {
    Op::MlsDeviceSet(MlsDeviceSet {
        key_id: key().key_id(),
        mls_sig_key: MLS_KEY,
        suites: vec![0x004E],
        last_resort_kp: vec![7; 2_772],
        inbox: vec![1; 32],
        expires_at: T0 + 30 * DAY_MS,
        expected_version: 0,
    })
}

fn device(s: &State) -> Option<Vec<u8>> {
    s.get(&keys::mls_device(&P, &key().key_id())).unwrap()
}

#[test]
fn a_passkey_wallet_sets_a_device() {
    let r = rules();
    assert!(r.devices() && r.key_types.contains(&6), "row 9's passkeys with the devices");
    let mut s = genesis();
    applies(&mut s, &by_passkey(&r, &device_set(), 0));
    let d = typed::get::<MlsDevice, _>(&s, &keys::mls_device(&P, &key().key_id())).unwrap();
    assert_eq!((d.version, d.mls_sig_key, d.suites, d.status), (1, MLS_KEY, vec![0x004E], md::ACTIVE));
}

#[test]
fn a_passkey_wallet_removes_a_device() {
    let r = rules();
    let mut s = genesis();
    applies(&mut s, &by_passkey(&r, &device_set(), 0));
    assert!(device(&s).is_some());
    let rm = Op::MlsDeviceRemove(MlsDeviceRemove { key_id: key().key_id(), expected_version: 1 });
    applies(&mut s, &by_passkey(&r, &rm, 1));
    assert_eq!(device(&s), None);
}

/// The devices take the rule set's own wallet key types: over the pTDH
/// row, which has no passkeys, keyType 6 is refused at step 5 (0x0204,
/// header field 3) before anything else.
#[test]
fn without_the_passkeys_keytype_6_is_refused() {
    let r = with_devices(Rules::ptdh_preview(NETWORK));
    assert!(r.devices() && !r.key_types.contains(&6));
    let s = genesis();
    let rm = Op::MlsDeviceRemove(MlsDeviceRemove { key_id: key().key_id(), expected_version: 1 });
    for op in [device_set(), rm] {
        let got = outcome(&s, &r, &by_passkey(&r, &op, 0));
        assert_eq!(got, Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)), "0x{:04X}", op.code());
    }
}
