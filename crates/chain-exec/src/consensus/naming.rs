//! Which account's authorization names a validator key (CHAIN-SPEC 7.2,
//! 8.1, "Which authorization names a key"): the account of its KeyAuth,
//! when that is NAMED, read through a binding, while the roster of the
//! day carries the key under an account read the same. It replaces the
//! settle's stand-in (`settle::Names`) on a chain; the spec's section 7
//! logs keep their stated map.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::hash::{word_address, B32};

use super::RosterLists;
use crate::error::ExecError;
use crate::settle::Names;
use crate::typed::{self, KeyAuth};

/// The naming of keys at a block of day `day`, read from `view`, the state
/// at the read's place, and the day's roster list.
pub struct Named<'a, V: StateView + ?Sized> {
    pub view: &'a V,
    pub rosters: &'a dyn RosterLists,
    pub day: u32,
    /// Whether an address account reads through its wallet's binding: the
    /// block's rule set's `Rules::reads_through_bindings`, false under
    /// native membership (1.14), where a NAMED key's account is its own.
    pub through_bindings: bool,
}

/// An account read through its binding: an address account whose wallet
/// is bound reads as its principal; with `through_bindings` false (native
/// membership, 1.14) every account reads as itself.
pub fn through_binding<V: StateView + ?Sized>(
    view: &V,
    account: &B32,
    through_bindings: bool,
) -> Result<B32, ExecError> {
    if !through_bindings || records::exists(view, &keys::principal(account))? {
        return Ok(*account);
    }
    match word_address(account) {
        Some(w) => Ok(crate::money::bound_to(view, &w)?.unwrap_or(*account)),
        None => Ok(*account),
    }
}

impl<V: StateView + ?Sized> Names for Named<'_, V> {
    fn namer(&self, key_id: &B32) -> Result<Option<B32>, ExecError> {
        let k = keys::key_auth(key_id);
        if !records::exists(self.view, &k)? {
            return Ok(None);
        }
        let auth = typed::get::<KeyAuth, _>(self.view, &k)?;
        if auth.status != KeyAuth::NAMED {
            return Ok(None);
        }
        let account = through_binding(self.view, &auth.account, self.through_bindings)?;
        let Some(entry) = self.rosters.find(self.day, key_id)? else { return Ok(None) };
        Ok((through_binding(self.view, &entry.account, self.through_bindings)? == account).then_some(account))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::RosterEntry;
    use crate::typed::{AddressBinding, BlsKey, Principal};
    use chain_state::State;
    use chain_tx::hash::address_word;

    struct One(Vec<RosterEntry>);

    impl RosterLists for One {
        fn len(&self, _: u32) -> Result<u32, ExecError> {
            Ok(self.0.len() as u32)
        }
        fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
            Ok(self.0[i as usize])
        }
    }

    #[test]
    fn a_key_is_named_by_its_named_account_the_days_roster_carries() {
        // 8.1: K's KeyAuth names X, an address account whose wallet is
        // bound to P, and the roster carries K under X: P names K, read
        // through the binding. Not NAMED, not on the roster, or on it
        // under another account: none names it.
        let (k, p) = ([0x4b; 32], [0x51; 32]);
        let w = [0xa1; 20];
        let x = address_word(&w);
        let mut s = State::new();
        typed::put(
            &mut s,
            &keys::principal(&p),
            &Principal { kind: 1, status: Principal::ACTIVE, ..Principal::default() },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::address_binding(&w),
            &AddressBinding { principal_id: p, ..AddressBinding::default() },
        )
        .unwrap();
        let auth = |status| KeyAuth { account: x, pubkey: BlsKey([1; 48]), share: 1, status, changed_day: 1, index: 0 };
        typed::put(&mut s, &keys::key_auth(&k), &auth(KeyAuth::NAMED)).unwrap();
        let on = |account| {
            One(vec![RosterEntry { key_id: k, pubkey: [1; 48], account, weight: 5, first: false, active: true }])
        };
        let named = |s: &State, r: &One| Named { view: s, rosters: r, day: 20_769, through_bindings: true }.namer(&k);
        assert_eq!(named(&s, &on(x)), Ok(Some(p)));
        assert_eq!(named(&s, &on(p)), Ok(Some(p)), "the roster's account read through the binding too");
        assert_eq!(named(&s, &on([0x77; 32])), Ok(None), "carried under another account");
        assert_eq!(named(&s, &One(vec![])), Ok(None), "off the day's roster");
        typed::put(&mut s, &keys::key_auth(&k), &auth(KeyAuth::DROPPED)).unwrap();
        assert_eq!(named(&s, &on(x)), Ok(None), "DROPPED");
        assert_eq!(named(&State::new(), &on(x)), Ok(None), "no KeyAuth");
        // 1.14: under native membership the address account names its own
        // key, its wallet's binding unread; P names nothing.
        typed::put(&mut s, &keys::key_auth(&k), &auth(KeyAuth::NAMED)).unwrap();
        let native = |s: &State, r: &One| Named { view: s, rosters: r, day: 20_769, through_bindings: false }.namer(&k);
        assert_eq!(native(&s, &on(x)), Ok(Some(x)));
        assert_eq!(native(&s, &on(p)), Ok(None), "carried under the principal: another account");
    }
}
