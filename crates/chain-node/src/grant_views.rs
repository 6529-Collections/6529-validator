//! The final states a grant may name. A cycle reads only the parent
//! named by its MembershipDay. Gossip can also ask about the latest
//! final block. Neither uses the current head.

mod recovery;

use chain_state::state::{State, StateScan};
use chain_tx::rules::Rules;
use protocol::delegates::{ChainState, DelegateFacts, DelegateRecord, DelegateView};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use tdh_core::types::Address;

#[derive(Clone, Copy, Debug)]
struct Settings {
    version: u32,
    frozen: bool,
    open: bool,
}

impl Settings {
    fn of(rules: &Rules) -> Option<Self> {
        rules.wallet_delegates().then_some(Self {
            version: rules.version,
            frozen: rules.eth_input_frozen != 0,
            open: chain_tx::wallet_delegates::signs(rules),
        })
    }

    fn read(self, state: &State, wallet: &Address) -> Option<DelegateFacts> {
        let record = chain_exec::wallet_delegates::record(state, &wallet.0)
            .ok()?
            .map(|r| DelegateRecord { delegate: Address(r.delegate), seq: r.seq });
        let marked = match record {
            Some(r) if r.delegate.0 != [0; 20] => {
                chain_exec::approvals::is_approval_signer(state, &r.delegate.0).ok()?
            }
            _ => false,
        };
        Some(DelegateFacts {
            rule_version: self.version,
            eth_input_frozen: self.frozen,
            approvals_contract_set: self.open,
            record,
            delegate_signs_by_approval: marked,
        })
    }
}

#[derive(Debug, Default)]
struct History {
    binding: Option<recovery::Binding>,
    latest: Option<(Settings, State)>,
    cycles: BTreeMap<u32, Arc<BTreeMap<Address, DelegateFacts>>>,
}

/// A clone shares the same committed states. Until the node observes a
/// boundary, its missing cycle gives no delegate voting power.
#[derive(Clone, Debug, Default)]
pub struct GrantViews(Arc<RwLock<History>>);

pub(crate) struct Boundary {
    days: Vec<u32>,
    facts: BTreeMap<Address, DelegateFacts>,
}

impl GrantViews {
    /// Only the delegate records and the signer marks need to live past
    /// this block. A failed read loses the whole day, never just one vote.
    pub(crate) fn boundary(days: Vec<u32>, state: &State, rules: Option<&Rules>) -> Option<Boundary> {
        if days.is_empty() {
            return None;
        }
        let settings = Settings::of(rules?)?;
        Self::capture(days, state, settings)
    }

    fn capture(days: Vec<u32>, state: &State, settings: Settings) -> Option<Boundary> {
        let prefix = chain_state::keys::WALLET_DELEGATE_FAMILY.to_be_bytes();
        let mut after = None;
        let mut facts = BTreeMap::new();
        loop {
            let page = state.range(&prefix, after.as_deref(), 4096).ok()?;
            let Some((last, _)) = page.last() else { break };
            after = Some(last.clone());
            for (k, _) in page {
                let w = Address(k.get(2..)?.try_into().ok()?);
                facts.insert(w, settings.read(state, &w)?);
            }
        }
        Some(Boundary { days, facts })
    }

    /// Publish the parent only once the child that names it is final.
    pub(crate) fn publish(&self, boundary: Boundary, state: &State, parent_height: u64) {
        let entries = Arc::new(boundary.facts);
        for day in boundary.days {
            let Ok(Some(record)) = chain_exec::membership_day::record(state, day) else { continue };
            if record.height != parent_height {
                continue;
            }
            let Ok(mut data) = self.0.write() else { return };
            data.cycles.insert(day, entries.clone());
            data.cycles.retain(|d, _| *d >= day.saturating_sub(crate::membership::KEEP_DAYS));
        }
    }

    pub(crate) fn finalized(&self, state: &State, rules: Option<&Rules>) {
        let snapshot = rules.and_then(Settings::of).map(|s| (s, state.fork()));
        if let Ok(mut data) = self.0.write() {
            data.latest = snapshot;
        }
    }

    pub fn has_cycle(&self, day: u32) -> bool {
        self.0.read().is_ok_and(|data| data.cycles.contains_key(&day))
    }
}

impl DelegateView for GrantViews {
    fn facts(&self, at: ChainState, account: &Address) -> Option<DelegateFacts> {
        let data = self.0.read().ok()?;
        match at {
            ChainState::Cycle(day) => data.cycles.get(&day)?.get(account).copied(),
            ChainState::LatestFinal => {
                let (settings, state) = data.latest.as_ref()?;
                settings.read(state, account)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_exec::typed::{self, MembershipDay};
    use chain_exec::wallet_delegates::write_record;
    use protocol::delegates::{delegate_test, NotDelegate};

    const W: Address = Address([1; 20]);
    const D: Address = Address([2; 20]);
    const SETTINGS: Settings = Settings { version: 19, frozen: false, open: true };

    fn name_parent(state: &mut State, day: u32, height: u64) {
        let rec = MembershipDay { height, head: [4; 32], changes: 1, wallets: 1 };
        typed::put(state, &chain_state::keys::membership_day(day), &rec).unwrap();
    }

    #[test]
    fn a_cycle_checks_only_its_parent_and_gossip_can_also_read_the_new_term() {
        let views = GrantViews::default();
        let mut s = State::new();
        write_record(&mut s, &W.0, D.0, 5).unwrap();
        let boundary = GrantViews::capture(vec![9, 10, 11], &s, SETTINGS).unwrap();
        assert!(!views.has_cycle(9));
        name_parent(&mut s, 9, 100);
        name_parent(&mut s, 10, 99);
        let replacement = Address([3; 20]);
        write_record(&mut s, &W.0, replacement.0, 6).unwrap();
        views.publish(boundary, &s, 100);
        views.0.write().unwrap().latest = Some((SETTINGS, s.fork()));
        let parent = views.facts(ChainState::Cycle(9), &W);
        assert_eq!(delegate_test(parent, &D, 1), Ok(()));
        assert_eq!(delegate_test(parent, &replacement, 2), Err(NotDelegate::OtherSigner));
        assert_eq!(delegate_test(views.facts(ChainState::LatestFinal, &W), &replacement, 2), Ok(()));
        for day in [10, 11, 12] {
            assert!(!views.has_cycle(day));
            assert!(views.facts(ChainState::Cycle(day), &W).is_none());
        }
        views.finalized(&s, None);
        assert!(views.facts(ChainState::LatestFinal, &W).is_none());
        assert_eq!(views.facts(ChainState::Cycle(9), &W), parent);
    }

    #[test]
    fn the_same_address_in_a_later_term_cannot_reuse_an_earlier_grant() {
        let mut s = State::new();
        write_record(&mut s, &W.0, D.0, 5).unwrap();
        write_record(&mut s, &W.0, [0; 20], 6).unwrap();
        assert_eq!(delegate_test(SETTINGS.read(&s, &W), &D, 1), Err(NotDelegate::NoDelegate));
        write_record(&mut s, &W.0, D.0, 7).unwrap();
        assert_eq!(delegate_test(SETTINGS.read(&s, &W), &D, 1), Err(NotDelegate::OtherTerm(3)));
        assert_eq!(delegate_test(SETTINGS.read(&s, &W), &D, 3), Ok(()));
        chain_exec::approvals::prove_signer(&mut s, &D.0).unwrap();
        assert_eq!(delegate_test(SETTINGS.read(&s, &W), &D, 3), Err(NotDelegate::SignsByApproval));
    }
}
