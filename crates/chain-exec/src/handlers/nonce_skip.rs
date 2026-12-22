//! NONCE_SKIP (0x0201, P40 §6.5; CHAIN-SPEC §5.5: P40's, and a skip to
//! 2^64 - 1 closes the namespace).
//!
//! Signed by a bound wallet of p for any namespace of p, or by a session
//! key for its own (step 6 refuses another's with 0x020E). A shared
//! account has one namespace a lane, (account, 0, lane), whoever signs:
//! its NONCE_SKIP names keyId zero, and the handler reads and writes
//! `next` there. P40's signer rule, a bound wallet of p, gives way for it
//! to step 9's POLICY rule (CHAIN-SPEC 1.7, the vectors'
//! `policyOps`).
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | For a shared account, keyId is zero; for an identity, `keyId` can sign for p now, an address bound to p or an ACTIVE `SessionKey[p, keyId]`, so never zero (CHAIN-SPEC 1.7) | 0x2202, field 1 |
//! | 2 | `next < newNext <= next + 2^20`, `next` the namespace's expected nonce | 0x2201, field 3 |
//!
//! Effect: the namespace's next is `newNext`, so every pending or
//! pre-signed transaction below it becomes inadmissible. When the target
//! is the signing namespace, the envelope has already set next to
//! nonce + 1, and check 2 reads that.

use chain_state::keys;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::hash::{word_address, ZERO32};
use chain_tx::ops::NonceSkip;

use super::Cx;
use crate::error::Fail;
use crate::nonce;
use crate::signer::Signer;
use crate::typed::{self, AddressBinding, SessionKey};

pub fn skip(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &NonceSkip) -> Result<(), Fail> {
    let p = &cx.header.principal;
    // CHAIN-SPEC 1.7: a shared account names keyId zero, its (account, 0,
    // lane), and nothing else; an identity never names keyId zero. A shared
    // account's signer resolves as a member (step 9), an identity's as a
    // wallet or a session key.
    let shared = matches!(cx.signer, Signer::Member { .. });
    if (o.key_id == ZERO32) != shared {
        return Err(Fail::field(codes::KEY_NOT_ACTIVE, 1));
    }
    let bound = o.key_id == ZERO32
        || match word_address(&o.key_id) {
            Some(a) => typed::get::<AddressBinding, _>(&*s, &keys::address_binding(&a))?.principal_id == *p,
            None => false,
        };
    if !bound && typed::get::<SessionKey, _>(&*s, &keys::session_key(p, &o.key_id))?.status != SessionKey::ACTIVE {
        return Err(Fail::field(codes::KEY_NOT_ACTIVE, 1));
    }
    let next = nonce::expected(&*s, p, &o.key_id, o.lane)?;
    if !nonce::skip_in_range(next, o.new_next) {
        return Err(Fail::field(codes::SKIP_RANGE, 3));
    }
    nonce::set_next(s, p, &o.key_id, o.lane, o.new_next)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use crate::typed::Nonce;
    use chain_state::Overlay;
    use chain_tx::hash::{address_word, B32};

    fn op(key_id: B32, lane: u32, new_next: u64) -> NonceSkip {
        NonceSkip { key_id, lane, new_next }
    }

    #[test]
    fn a_wallet_skips_its_own_and_a_session_keys_namespaces() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        let me = address_word(&ADDR);
        skip(&mut o, &cx(&h, &w, &p), &op(me, 2, 1 << 20)).unwrap();
        assert_eq!(nonce::expected(&o, &P, &me, 2), Ok(1 << 20));
        skip(&mut o, &cx(&h, &w, &p), &op(KEY, 9, 50)).unwrap();
        assert_eq!(nonce::expected(&o, &P, &KEY, 9), Ok(50));
        // The session key's record now names lane 9.
        let k = typed::get::<SessionKey, _>(&o, &keys::session_key(&P, &KEY)).unwrap();
        assert_eq!(k.lanes_used, 1 << 9);
    }

    #[test]
    fn check_1_a_key_that_can_sign_now() {
        let mut s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        // Unknown key, a wallet bound to someone else, a revoked key.
        let mut o = Overlay::new(&s);
        assert_eq!(skip(&mut o, &cx(&h, &w, &p), &op([0x5f; 32], 0, 5)), Err(Fail::field(codes::KEY_NOT_ACTIVE, 1)));
        let elsewhere = address_word(&[0xb1; 20]);
        typed::put(
            &mut o,
            &keys::address_binding(&[0xb1; 20]),
            &AddressBinding { principal_id: [0xb1; 32], via: 1, ..Default::default() },
        )
        .unwrap();
        assert_eq!(skip(&mut o, &cx(&h, &w, &p), &op(elsewhere, 0, 5)), Err(Fail::field(codes::KEY_NOT_ACTIVE, 1)));
        typed::put(&mut s, &keys::session_key(&P, &KEY), &SessionKey { status: SessionKey::REVOKED, ..session_key() })
            .unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(skip(&mut o, &cx(&h, &w, &p), &op(KEY, 0, 5)), Err(Fail::field(codes::KEY_NOT_ACTIVE, 1)));
    }

    #[test]
    fn check_2_the_range_reads_the_floor_and_the_envelopes_write() {
        let mut s = state();
        typed::put(&mut s, &keys::principal(&P), &crate::typed::Principal { nonce_floor: 7, ..principal() }).unwrap();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let c = cx(&h, &w, &p);
        let mut o = Overlay::new(&s);
        // No record: next is the floor, 7.
        assert_eq!(skip(&mut o, &c, &op(KEY, 9, 7)), Err(Fail::field(codes::SKIP_RANGE, 3)));
        assert_eq!(skip(&mut o, &c, &op(KEY, 9, 8)), Ok(()));
        // The signing namespace, after the envelope set next to nonce + 1.
        let me = address_word(&ADDR);
        typed::put(&mut o, &keys::nonce(&P, &me, 0), &Nonce { next: 21 }).unwrap();
        assert_eq!(skip(&mut o, &c, &op(me, 0, 21)), Err(Fail::field(codes::SKIP_RANGE, 3)));
        assert_eq!(skip(&mut o, &c, &op(me, 0, 21 + (1 << 20) + 1)), Err(Fail::field(codes::SKIP_RANGE, 3)));
        assert_eq!(skip(&mut o, &c, &op(me, 0, 21 + (1 << 20))), Ok(()));
        // A namespace closed at 2^64 - 1 takes no skip.
        typed::put(&mut o, &keys::nonce(&P, &me, 1), &Nonce { next: u64::MAX }).unwrap();
        assert_eq!(skip(&mut o, &c, &op(me, 1, u64::MAX)), Err(Fail::field(codes::SKIP_RANGE, 3)));
    }

    #[test]
    fn key_id_zero_names_only_a_shared_accounts_namespace() {
        // CHAIN-SPEC 1.7: keyId zero is a shared account's namespace; the
        // handler refuses it for an identity (0x2202).
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        assert_eq!(skip(&mut o, &cx(&h, &w, &p), &op([0; 32], 0, 5)), Err(Fail::field(codes::KEY_NOT_ACTIVE, 1)));
        // A shared account's members skip its (account, 0, lane).
        let m = Signer::Member { address: ADDR };
        skip(&mut o, &cx(&h, &m, &p), &op([0; 32], 3, 5)).unwrap();
        assert_eq!(nonce::expected(&o, &P, &[0; 32], 3), Ok(5));
        // A shared account names no other keyId, its own wallet's or a
        // session key's (Ruling (spec lane, 2026-11-09)).
        let r = skip(&mut o, &cx(&h, &m, &p), &op(address_word(&[0xee; 20]), 0, 5));
        assert_eq!(r, Err(Fail::field(codes::KEY_NOT_ACTIVE, 1)));
        let r = skip(&mut o, &cx(&h, &m, &p), &op(address_word(&ADDR), 0, 5));
        assert_eq!(r, Err(Fail::field(codes::KEY_NOT_ACTIVE, 1)));
        let r = skip(&mut o, &cx(&h, &m, &p), &op(KEY, 0, 5));
        assert_eq!(r, Err(Fail::field(codes::KEY_NOT_ACTIVE, 1)));
    }

    #[test]
    fn a_session_key_skips_its_own_other_lane() {
        let s = state();
        let (h, p) = (session_header(), Params::with_later_ops());
        let k = session(live_grant());
        let mut o = Overlay::new(&s);
        skip(&mut o, &cx(&h, &k, &p), &op(KEY, 4, 30)).unwrap();
        assert_eq!(nonce::expected(&o, &P, &KEY, 4), Ok(30));
    }
}
