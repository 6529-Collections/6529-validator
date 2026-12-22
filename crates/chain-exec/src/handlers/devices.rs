//! MLS_DEVICE_SET (0x0210) and MLS_DEVICE_REMOVE (0x0211), P61
//! "Messaging devices and records" (rule version 18, proposed;
//! the draft rules): a session key's
//! messaging device (`typed::MlsDevice`), and the record's deletion when
//! its key ends (lines 26308-26335).
//!
//! A bound wallet of p creates the record or replaces any field, for any
//! ACTIVE session key of p; the device's own session key, when its grant
//! lists 0x0210, replaces `lastResortKP`, `inbox` and `expiresAt` of its own
//! record. Step 6 has held a session key to its own record and kept it
//! from creating one (`chain_tx::mls_devices`); step 9 has checked its
//! grant lists MLS_DEVICE_SET, or, for MLS_DEVICE_REMOVE of its own record,
//! needs no listing.
//!
//! MLS_DEVICE_SET's checks, in order:
//!
//! | # | Check | On failure |
//! | ---: | --- | --- |
//! | 1 | `SessionKey[(p, keyId)]` ACTIVE, and its grant's Capability ACTIVE with `notBefore <=` the block's time `< expiresAt` | 0x2202 KEY_NOT_ACTIVE, field 1 |
//! | 2 | `expiresAt` above the block's time; at most the grant's `expiresAt`; at most the block's time plus 90 days | 0x100E, 0x2230 DEVICE_OUTLIVES_KEY, 0x2231 DEVICE_LIFETIME, field 6 |
//! | 3 | the record's `version`, 0 when absent, equal to `expectedVersion` | 0x1001, field 7 |
//! | 4 | a session key's set: `mlsSigKey`, then `suites`, the record's | 0x2232 DEVICE_WALLET_FIELD, field 2 or 3 |
//! | 5 | `expectedVersion` below 2^32 - 1 | 0x1008 ARITHMETIC, field 7 |
//!
//! Effect: `MlsDevice[(p, keyId)]` = (`expectedVersion` + 1, the body's
//! fields 2 to 6, ACTIVE). Check 5 (line 26267)
//! guards that addition: `expectedVersion` is a uint32, no version past
//! 2^32 - 1 exists, and the set that fails it writes nothing.
//!
//! MLS_DEVICE_REMOVE's checks, in order: `MlsDevice[(p, keyId)]` present
//! (0x1002, field 1); its `version` (0x1001, field 2). Effect: the record
//! is deleted; the session key and its grant stay.
//!
//! **The record ends with its key** (`end_with_key`): under a rule set with
//! devices, CAPABILITY_REVOKE when it revokes the grant's key
//! (`handlers::grant::revoke`) and GRANT_END when it deletes the grant's
//! SessionKey (`items`) also delete the key's record when present.
//! NAMESPACE_CLEANUP does not change: under its guard, the key still
//! REVOKED under its grant, CAPABILITY_REVOKE has already deleted the
//! record and no MLS_DEVICE_SET can write one; outside it, a record
//! belongs to a key enrolled again.
//!
//! Their opWork is fixed when they start (chain-tx's `work`, 54,400 and
//! 37,300), so these handlers add nothing to the meter.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::hash::B32;
use chain_tx::mls_devices::{self as md, MlsDeviceRemove, MlsDeviceSet};

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::typed::{self, Capability, MlsDevice, SessionKey};

/// MLS_DEVICE_SET's handler (lines 26252-26273).
pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &MlsDeviceSet) -> Result<(), Fail> {
    let p = &cx.header.principal;
    let tau = cx.block.time_ms;
    // 1: the key ACTIVE, and its grant live at the block's time.
    let key = typed::get::<SessionKey, _>(&*s, &keys::session_key(p, &o.key_id))?;
    if key.status != SessionKey::ACTIVE {
        return Err(Fail::field(codes::KEY_NOT_ACTIVE, 1));
    }
    let grant = typed::get::<Capability, _>(&*s, &keys::capability(&key.grant_id))?;
    if !grant.live_at(tau) {
        return Err(Fail::field(codes::KEY_NOT_ACTIVE, 1));
    }
    // 2: the record's expiry, within its key's grant and 90 days. A bound
    // past 2^64 - 1 admits every expiresAt, so it saturates.
    if o.expires_at <= tau {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 6));
    }
    if o.expires_at > grant.expires_at {
        return Err(Fail::field(codes::DEVICE_OUTLIVES_KEY, 6));
    }
    if o.expires_at > tau.saturating_add(md::LIFETIME_MS) {
        return Err(Fail::field(codes::DEVICE_LIFETIME, 6));
    }
    // 3: the version, 0 when absent. With step 6's rule 7 a session key's
    // set always names a record that exists.
    let k = keys::mls_device(p, &o.key_id);
    let old = typed::get::<MlsDevice, _>(&*s, &k)?;
    if old.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 7));
    }
    // 4: a session key keeps the fields only a wallet sets.
    if cx.header.is_session_key() {
        if o.mls_sig_key != old.mls_sig_key {
            return Err(Fail::field(codes::DEVICE_WALLET_FIELD, 2));
        }
        if o.suites != old.suites {
            return Err(Fail::field(codes::DEVICE_WALLET_FIELD, 3));
        }
    }
    // 5: `expectedVersion` below 2^32 - 1, the version the set writes.
    let version = o.expected_version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 7))?;
    let device = MlsDevice {
        version,
        mls_sig_key: o.mls_sig_key,
        suites: o.suites.clone(),
        last_resort_kp: o.last_resort_kp.clone(),
        inbox: o.inbox.clone(),
        expires_at: o.expires_at,
        status: md::ACTIVE,
    };
    typed::put(s, &k, &device)?;
    Ok(())
}

/// MLS_DEVICE_REMOVE's handler (lines 26302-26306).
pub fn remove(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &MlsDeviceRemove) -> Result<(), Fail> {
    let k = keys::mls_device(&cx.header.principal, &o.key_id);
    if !records::exists(&*s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let old = typed::get::<MlsDevice, _>(&*s, &k)?;
    if old.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    records::remove(s, &k)?;
    Ok(())
}

/// The record ends with its key (lines 26308-26335 in
/// draft A): deletes `MlsDevice[(p, keyId)]` when present. Called under a
/// rule set with devices only: by CAPABILITY_REVOKE when it revokes the
/// key, by GRANT_END when it deletes the key's SessionKey, and by
/// MERGE_WORK's step 3 (1.32) when it revokes a key of the merged identity.
pub(crate) fn end_with_key(s: &mut dyn StateWrite, p: &B32, key_id: &B32) -> Result<(), ExecError> {
    let k = keys::mls_device(p, key_id);
    if records::exists(&*s, &k)? {
        records::remove(s, &k)?;
    }
    Ok(())
}

#[cfg(test)]
mod vectors;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::{Params, DAY_MS};
    use chain_state::{Overlay, State};
    use chain_tx::header::TxHeader;
    use chain_tx::ops::code;
    use chain_tx::Rules;

    /// The Ed25519 base point's encoding: a strict key of prime order.
    const MLS_KEY: B32 = [
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    ];

    /// The handlers' tests' rule set with devices opened over it.
    fn params() -> Params {
        Params::new(md::opened(Rules::with_later_ops([0; 32])))
    }

    /// KEY's grant: it lists MLS_DEVICE_SET and ends in 60 days.
    fn grant() -> Capability {
        Capability {
            ops: vec![code::PROFILE_REPLACE, code::MLS_DEVICE_SET],
            expires_at: BLOCK.time_ms + 60 * DAY_MS,
            ..live_grant()
        }
    }

    /// testkit's state, with KEY's grant `grant()`.
    fn world() -> State {
        let mut s = state();
        typed::put(&mut s, &keys::capability(&GRANT), &grant()).unwrap();
        s
    }

    fn body(expected_version: u32) -> MlsDeviceSet {
        MlsDeviceSet {
            key_id: KEY,
            mls_sig_key: MLS_KEY,
            suites: vec![0x004E],
            last_resort_kp: vec![7; 2_772],
            inbox: vec![1; 32],
            expires_at: BLOCK.time_ms + 30 * DAY_MS,
            expected_version,
        }
    }

    fn device<V: chain_state::StateView>(v: &V) -> MlsDevice {
        typed::get::<MlsDevice, _>(v, &keys::mls_device(&P, &KEY)).unwrap()
    }

    fn run_set(s: &mut dyn StateWrite, h: &TxHeader, o: &MlsDeviceSet) -> Result<(), Fail> {
        let (w, k, p) = (wallet(), session(grant()), params());
        let signer = if h.is_session_key() { &k } else { &w };
        set(s, &cx(h, signer, &p), o)
    }

    #[test]
    fn a_wallet_creates_and_the_key_keeps_it_up() {
        let s = world();
        let mut o = Overlay::new(&s);
        run_set(&mut o, &wallet_header(), &body(0)).unwrap();
        let d = device(&o);
        assert_eq!((d.version, d.mls_sig_key, d.suites.clone(), d.status), (1, MLS_KEY, vec![0x004E], md::ACTIVE));
        // The key's upkeep: a new KeyPackage, inbox and expiry.
        let upkeep = MlsDeviceSet {
            last_resort_kp: vec![8; 100],
            inbox: vec![],
            expires_at: BLOCK.time_ms + 60 * DAY_MS,
            ..body(1)
        };
        run_set(&mut o, &session_header(), &upkeep).unwrap();
        let d = device(&o);
        assert_eq!((d.version, d.last_resort_kp.len(), d.inbox.len()), (2, 100, 0));
        // The key can't change what only a wallet sets, in that order.
        let other = chain_tx::hash::keccak256(b"another key");
        let r = run_set(&mut o, &session_header(), &MlsDeviceSet { mls_sig_key: other, suites: vec![1], ..body(2) });
        assert_eq!(r, Err(Fail::field(codes::DEVICE_WALLET_FIELD, 2)));
        let r = run_set(&mut o, &session_header(), &MlsDeviceSet { suites: vec![1, 0x004E], ..body(2) });
        assert_eq!(r, Err(Fail::field(codes::DEVICE_WALLET_FIELD, 3)));
        // The wallet can.
        run_set(&mut o, &wallet_header(), &MlsDeviceSet { suites: vec![1, 0x004E], ..body(2) }).unwrap();
        assert_eq!(device(&o).suites, vec![1, 0x004E]);
    }

    #[test]
    fn checks_in_order() {
        let s = world();
        let w = wallet_header();
        let fault = |o: MlsDeviceSet| {
            let mut ov = Overlay::new(&s);
            run_set(&mut ov, &w, &o)
        };
        // 1: a key with no SessionKey, then a key whose grant has ended.
        assert_eq!(fault(MlsDeviceSet { key_id: [9; 32], ..body(0) }), Err(Fail::field(codes::KEY_NOT_ACTIVE, 1)));
        let mut ended = world();
        let g = Capability { expires_at: BLOCK.time_ms, ..grant() };
        typed::put(&mut ended, &keys::capability(&GRANT), &g).unwrap();
        let mut ov = Overlay::new(&ended);
        assert_eq!(run_set(&mut ov, &w, &body(0)), Err(Fail::field(codes::KEY_NOT_ACTIVE, 1)));
        // 2: the expiry, at the block's time, past the grant, past 90 days.
        let grant_end = grant().expires_at;
        assert_eq!(
            fault(MlsDeviceSet { expires_at: BLOCK.time_ms, ..body(0) }),
            Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 6))
        );
        assert_eq!(
            fault(MlsDeviceSet { expires_at: grant_end + 1, ..body(0) }),
            Err(Fail::field(codes::DEVICE_OUTLIVES_KEY, 6))
        );
        assert_eq!(fault(MlsDeviceSet { expires_at: grant_end, ..body(0) }), Ok(()));
        let mut long = world();
        let g = Capability { expires_at: BLOCK.time_ms + 200 * DAY_MS, ..grant() };
        typed::put(&mut long, &keys::capability(&GRANT), &g).unwrap();
        let at = |t: u64| {
            let mut ov = Overlay::new(&long);
            run_set(&mut ov, &w, &MlsDeviceSet { expires_at: t, ..body(0) })
        };
        assert_eq!(at(BLOCK.time_ms + md::LIFETIME_MS), Ok(()));
        assert_eq!(at(BLOCK.time_ms + md::LIFETIME_MS + 1), Err(Fail::field(codes::DEVICE_LIFETIME, 6)));
        // 3: the version, 0 when absent.
        assert_eq!(fault(body(1)), Err(Fail::field(codes::STALE_VERSION, 7)));
        // The version's top: the set fails 0x1008, field 7, and writes
        // nothing; a session key's changed field is refused before it.
        let mut top = world();
        let d = MlsDevice { version: u32::MAX, mls_sig_key: MLS_KEY, suites: vec![1], ..MlsDevice::default() };
        typed::put(&mut top, &keys::mls_device(&P, &KEY), &d).unwrap();
        let mut ov = Overlay::new(&top);
        assert_eq!(run_set(&mut ov, &w, &body(u32::MAX)), Err(Fail::field(codes::ARITHMETIC, 7)));
        assert_eq!(device(&ov), d);
        let r = run_set(&mut ov, &session_header(), &body(u32::MAX));
        assert_eq!(r, Err(Fail::field(codes::DEVICE_WALLET_FIELD, 3)));
    }

    #[test]
    fn remove_by_version_and_the_end_with_the_key() {
        let s = world();
        let (w, p) = (wallet(), params());
        let h = wallet_header();
        let rm = |expected_version| MlsDeviceRemove { key_id: KEY, expected_version };
        let mut o = Overlay::new(&s);
        assert_eq!(remove(&mut o, &cx(&h, &w, &p), &rm(1)), Err(Fail::field(codes::NOT_FOUND, 1)));
        run_set(&mut o, &h, &body(0)).unwrap();
        assert_eq!(remove(&mut o, &cx(&h, &w, &p), &rm(2)), Err(Fail::field(codes::STALE_VERSION, 2)));
        let k = session(grant());
        remove(&mut o, &cx(&session_header(), &k, &p), &rm(1)).unwrap();
        assert!(!records::exists(&o, &keys::mls_device(&P, &KEY)).unwrap());
        // end_with_key deletes a record when there is one, and is a no-op
        // when there is none.
        assert_eq!(end_with_key(&mut o, &P, &KEY), Ok(()));
        run_set(&mut o, &h, &body(0)).unwrap();
        assert!(records::exists(&o, &keys::mls_device(&P, &KEY)).unwrap());
        assert_eq!(end_with_key(&mut o, &P, &KEY), Ok(()));
        assert!(!records::exists(&o, &keys::mls_device(&P, &KEY)).unwrap());
    }
}
