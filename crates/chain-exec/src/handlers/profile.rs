//! PROFILE_REPLACE (0x0102, P40 §6.2; CHAIN-SPEC §5.5: P40's).
//!
//! Signed by a bound wallet, or by a session key whose grant lists it.
//! Its scope key is (PRINCIPAL, p).
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | `Profile[p].version`, 0 if absent, equals `expectedVersion` | 0x1001, field 1 |
//! | 2 | `docCid` differs from the stored one | 0x100C, field 2 |
//!
//! Effect: `Profile[p] = (version + 1, docCid, updatedHeight h)`. An
//! erased profile (empty `docCid`) keeps its record and version, so its
//! history stays ordered.

use chain_state::keys;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::ids::kind;
use chain_tx::ops::{ProfileReplace, Scope};

use super::{check_scope, Cx};
use crate::error::Fail;
use crate::typed::{self, Profile};

pub fn replace(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProfileReplace) -> Result<(), Fail> {
    let p = &cx.header.principal;
    check_scope(cx, &[Scope { object_kind: kind::PRINCIPAL, object_id: *p }])?;
    let k = keys::profile(p);
    let old = typed::get::<Profile, _>(&*s, &k)?;
    if old.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 1));
    }
    if old.doc_cid == o.doc_cid {
        return Err(Fail::field(codes::NO_CHANGE, 2));
    }
    // Checked arithmetic (P31 §6.1): a profile replaced 2^32 - 1 times.
    let version = old.version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 1))?;
    typed::put(s, &k, &Profile { version, doc_cid: o.doc_cid.clone(), updated_height: cx.block.height })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use crate::typed::Capability;
    use chain_state::Overlay;

    fn cid(b: u8) -> Vec<u8> {
        let mut c = vec![0x01, 0x55, 0x12, 0x20];
        c.extend_from_slice(&[b; 32]);
        c
    }

    fn op(expected_version: u32, doc_cid: Vec<u8>) -> ProfileReplace {
        ProfileReplace { expected_version, doc_cid }
    }

    #[test]
    fn first_replace_and_erase() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        replace(&mut o, &cx(&h, &w, &p), &op(0, cid(1))).unwrap();
        let got = typed::get::<Profile, _>(&o, &keys::profile(&P)).unwrap();
        assert_eq!(got, Profile { version: 1, doc_cid: cid(1), updated_height: BLOCK.height });
        // Erasing keeps the record and moves the version on.
        replace(&mut o, &cx(&h, &w, &p), &op(1, vec![])).unwrap();
        let got = typed::get::<Profile, _>(&o, &keys::profile(&P)).unwrap();
        assert_eq!(got, Profile { version: 2, doc_cid: vec![], updated_height: BLOCK.height });
    }

    #[test]
    fn checks_in_order() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        replace(&mut o, &cx(&h, &w, &p), &op(0, cid(1))).unwrap();
        // 1: a stale version, even with an unchanged document.
        let r = replace(&mut o, &cx(&h, &w, &p), &op(0, cid(1)));
        assert_eq!(r, Err(Fail::field(codes::STALE_VERSION, 1)));
        // 2: the same document.
        let r = replace(&mut o, &cx(&h, &w, &p), &op(1, cid(1)));
        assert_eq!(r, Err(Fail::field(codes::NO_CHANGE, 2)));
        // The version's top.
        let mut o = Overlay::new(&s);
        let top = Profile { version: u32::MAX, doc_cid: cid(1), updated_height: 1 };
        typed::put(&mut o, &keys::profile(&P), &top).unwrap();
        let r = replace(&mut o, &cx(&h, &w, &p), &op(u32::MAX, cid(2)));
        assert_eq!(r, Err(Fail::field(codes::ARITHMETIC, 1)));
    }

    #[test]
    fn a_session_key_within_its_scope() {
        let s = state();
        let (h, p) = (session_header(), Params::with_later_ops());
        let k = session(live_grant());
        let mut o = Overlay::new(&s);
        assert_eq!(replace(&mut o, &cx(&h, &k, &p), &op(0, cid(1))), Ok(()));
        let elsewhere = Scope { object_kind: kind::PRINCIPAL, object_id: [2; 32] };
        let k = session(Capability { scopes: vec![elsewhere], ..live_grant() });
        let mut o = Overlay::new(&s);
        assert_eq!(replace(&mut o, &cx(&h, &k, &p), &op(0, cid(1))), Err(Fail::field(codes::OUT_OF_SCOPE, 0)));
    }
}
