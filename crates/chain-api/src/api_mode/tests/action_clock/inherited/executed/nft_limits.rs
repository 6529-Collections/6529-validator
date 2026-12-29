//! Wallet readback selects one complete alternate calendar. A signed
//! request can also be legal on the regular clock, so the test keeps
//! the pinned profile with each replay, independently of the request id.
use super::{calendar, Arc, Schedule};
use chain_tx::{actions::nft_limits::Profile, params::Param};
use std::sync::OnceLock;

struct Pinned {
    clock: Arc<Schedule>,
    changes: Vec<Param>,
}

fn pinned(profile: Profile) -> &'static Pinned {
    static LAUNCH: OnceLock<Pinned> = OnceLock::new();
    static RESTRICTED: OnceLock<Pinned> = OnceLock::new();
    match profile {
        Profile::Launch => &LAUNCH,
        Profile::Restricted => &RESTRICTED,
    }
    .get_or_init(|| {
        let clock = Arc::new(profile.calendar());
        let slot = clock.entries().last().unwrap().activation_slot;
        let base = calendar().rules_at(slot).unwrap();
        let active = clock.rules_at(slot).unwrap();
        assert_eq!(base.version, active.version);
        let changes =
            active.params().into_iter().filter(|(k, v)| base.param(*k).as_ref() != Some(v)).collect::<Vec<_>>();
        assert_eq!(changes.len(), 6);
        Pinned { clock, changes }
    })
}

pub(super) fn select(slot: u64, version: u32, changes: &[Param]) -> Option<Arc<Schedule>> {
    for profile in [Profile::Launch, Profile::Restricted] {
        let row = pinned(profile);
        let rules = row.clock.rules_at(slot)?;
        if rules.version == version && rules.nft_limits.is_some() && row.changes == changes {
            return Some(row.clock.clone());
        }
    }
    None
}

#[test]
fn the_wallet_requires_the_whole_first_row_under_its_own_version() {
    for profile in [Profile::Launch, Profile::Restricted] {
        let pin = pinned(profile);
        let row = pin.clock.entries().last().unwrap();
        let (slot, version) = (row.activation_slot, row.rule_version);
        let changes = &pin.changes;
        assert!(Arc::ptr_eq(&select(slot, version, changes).unwrap(), &pin.clock));
        assert!(select(slot - 1, version, changes).is_none());
        assert!(select(slot, version - 1, changes).is_none());
        assert!(select(slot, version, &[]).is_none());
        assert!(select(slot, version, &changes[1..]).is_none());
        for i in 0..changes.len() {
            let mut other = changes.clone();
            other[i].1[0] ^= 1;
            assert!(select(slot, version, &other).is_none());
        }
        let mut extra = changes.clone();
        extra.push((0x1090, vec![1]));
        assert!(select(slot, version, &extra).is_none());
        let mut order = changes.clone();
        order.swap(1, 2);
        assert!(select(slot, version, &order).is_none());
        let mut base = calendar().rules_at(slot).unwrap().clone();
        assert!(base.apply_params(changes).is_err());
    }
}
