//! Additional wallet histories. Both readers start with the same anchor.
//! The independent disk test imports these exact blocks with the previous
//! calendar, opens the new calendar at the boundary and reopens twice more.
use super::*;

#[derive(Clone, Copy)]
pub(crate) struct Case {
    pub(crate) name: &'static str,
    pub(crate) calendar: fn() -> Schedule,
    pub(crate) anchor: fn(&Schedule) -> chain_block::anchor::Anchor,
    pub(crate) votes: Option<fn() -> chain_exec::tdh::Lists>,
    pub(crate) volatile: &'static [u64],
    pub(crate) durable: &'static [u64],
    pub(crate) blocks: usize,
    requests: fn(&mut Story<'_>, u64),
}

impl std::fmt::Debug for Case {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

impl Case {
    pub(crate) fn run(&self, mut observe: impl FnMut(&Chain, &[u8])) {
        let s = (self.calendar)();
        assert!(s.check().is_empty());
        let copy = encode_schedule_file(s.entries()).unwrap();
        let other = Schedule::action_clock(decode_schedule_file(&copy).unwrap());
        let cut = s.entries().last().unwrap().activation_slot;
        assert_eq!(s.rules_at(cut - 1).unwrap().version, 19);
        assert!(actions::active(s.rules_at(cut).unwrap()));
        assert!(self.name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'));
        assert!(!self.volatile.is_empty() && !self.durable.is_empty());
        assert!(self.volatile.iter().all(|s| !self.durable.contains(s)));
        let mut life = Story {
            label: self.name,
            chain: Chain::anchored(s.clone(), (self.anchor)(&s)),
            other: Chain::anchored(other.clone(), (self.anchor)(&other)),
            observe: &mut observe,
            ok: BTreeSet::new(),
            refused: BTreeSet::new(),
            calls: 0,
        };
        assert_eq!(life.chain.root, life.other.root);
        (self.requests)(&mut life, cut);
        assert!(!life.ok.is_empty());
        let at = life.chain.slot.checked_sub(cut).unwrap();
        assert_eq!(self.durable.last(), Some(&at));
        println!(
            "SERIES|{}|{}|{at}|{}|{}|{}|{}|{}",
            self.name,
            life.chain.height,
            life.calls,
            life.ok.len(),
            life.refused.len(),
            self.votes.is_some(),
            chain_tx::hash::hex(&life.chain.root)
        );
        assert_eq!(life.chain.height as usize, self.blocks);
    }
}

/// Exercise the compact execution and the full block, with a real signature
/// over the exact next slot. Let the case check any change to balances.
pub(super) fn paid(life: &mut Story<'_>, order: Order) -> B32 {
    use chain_tx::codes;
    paid_retry(life, order, codes::Reject::header(codes::NONCE, 7))
}

fn paid_retry(life: &mut Story<'_>, order: Order, repeated: chain_tx::codes::Reject) -> B32 {
    let slot = life.next();
    let rules = life.chain.sched.rules_at(slot).unwrap();
    let tx = SignedTx::decode_admitted(&order.bytes, rules).unwrap();
    let id = order.id;
    assert_eq!(tx.tx_id().unwrap(), id);
    receipt::check_retry(life.label, &life.chain, slot, &order, tx.op_version, repeated);
    life.block(slot, Some(order));
    id
}

#[path = "series/lanes.rs"]
pub(crate) mod lanes;

#[path = "series/profile.rs"]
pub(crate) mod profile;

#[path = "series/access.rs"]
pub(crate) mod access;

#[path = "series/money.rs"]
pub(crate) mod payments;

#[path = "series/external.rs"]
pub(crate) mod external;

#[path = "series/public_wave.rs"]
pub(crate) mod public_wave;

#[path = "series/legacy.rs"]
pub(crate) mod legacy;

#[path = "series/escrow.rs"]
pub(crate) mod escrow;

#[path = "series/decisions.rs"]
pub(crate) mod decisions;

#[path = "series/standing.rs"]
pub(crate) mod standing;

#[path = "series/private_wave.rs"]
pub(crate) mod private_wave;

#[path = "series/audit.rs"]
pub(crate) mod audit;

#[path = "series/pools.rs"]
pub(crate) mod pools;

#[path = "series/inference.rs"]
pub(crate) mod inference;

#[path = "series/council.rs"]
pub(crate) mod council;

#[path = "series/policies.rs"]
pub(crate) mod policies;

#[path = "series/charters.rs"]
pub(crate) mod charters;

#[path = "series/offices.rs"]
pub(crate) mod offices;

#[path = "series/approvals.rs"]
pub(crate) mod approvals;

#[path = "series/volunteers.rs"]
pub(crate) mod volunteers;

#[path = "series/catalogue.rs"]
pub(crate) mod catalogue;

#[path = "series/composing.rs"]
pub(crate) mod composing;

#[path = "series/resale.rs"]
pub(crate) mod resale;

#[path = "series/bound_rights.rs"]
pub(crate) mod bound_rights;

#[path = "series/creation.rs"]
pub(crate) mod creation;

#[path = "series/custody.rs"]
pub(crate) mod custody;
