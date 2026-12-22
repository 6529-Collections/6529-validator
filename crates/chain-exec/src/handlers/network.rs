//! The network account and the Main Stage (rule version 19, "The network
//! account and the Main Stage"): NETWORK, the account whose proposals the
//! validators approve with their roster weight, and the roster lists its
//! proposals name.
//!
//! **The lists named.** A NETWORK proposal keeps its snapshot day's roster
//! by its `top` (`snapshotRoot`), which a Roster record names under its
//! `rosterRoot`, and an approval reads its entries by index against that
//! top (`consensus::RosterLists::entry_at`). A node keeps the list while
//! the proposal's record exists, past 8.1's retention of the record, to the
//! proposal's PROPOSAL_END (`lists_named`). Its snapshot is no TDH day's
//! wallet root, so `tdh::days_read` leaves it out.
//!
//! **Its records.** A NETWORK proposal is a schemaVersion 2 Proposal with
//! its NetworkVotes beside it, and one count, `count_key`, under the roster
//! account its creator named (`creator`). Its PROPOSAL_END deletes both
//! records and queues no purge (`end`).
//!
//! **Whose wallet.** A roster account's weight is cast by the wallets that
//! share its `owner` and pass all six tests in
//! `approvals::Signers::cast_test`. A counted index sets its bit in
//! NetworkVotes (`count`), so it counts once.

pub mod approvals;
mod operations;
pub use operations::{approve, create, execute, policy_hash, verdict, Verdict};

use std::collections::BTreeSet;

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateScan, StateView, StateWrite};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::shared::{self, class};

use crate::consensus::roster::Snapshot;
use crate::error::ExecError;
use crate::policy;
use crate::typed::{self, Principal, Proposal, Proposal2, ProposalCount, StoredProposal};

/// NETWORK's account word, `SystemAccount("NETWORK")`. No record, policy,
/// balance or nonce is ever written for it, and it never signs.
pub fn account() -> B32 {
    crate::fees::system_account("NETWORK")
}

/// Whether `p` is a NETWORK proposal: a schemaVersion 2 record whose
/// account is NETWORK.
pub fn is_network(p: &StoredProposal) -> bool {
    matches!(p, StoredProposal::V2(p) if p.account == account())
}

/// The snapshots of the NETWORK proposals `view` holds, at any status: each
/// names its day's roster list until its PROPOSAL_END deletes the record
/// (8.1). Reads full state, the Proposal family by prefix, as
/// `tdh::days_read` does.
pub fn lists_named<V: StateScan + ?Sized>(view: &V) -> Result<BTreeSet<Snapshot>, ExecError> {
    let network = account();
    let mut out = BTreeSet::new();
    for k in crate::tdh::family_keys(view, keys::family::PROPOSAL)? {
        let Some(StoredProposal::V2(p)) = super::proposal_actions::read_key(view, &k)? else { continue };
        if p.account == network {
            out.insert(Snapshot {
                day: p.snapshot_day,
                top: p.snapshot_root,
                keys: p.snapshot_keys,
                total: p.snapshot_total,
                active: p.snapshot_active,
            });
        }
    }
    Ok(out)
}

/// N3.10's `owner(x)`: y, the principal address x is bound to, or x itself
/// when it is bound to none or is no address; then y's `mergedInto` when y
/// is a MERGED principal (one step), else y.
pub fn owner<V: StateView + ?Sized>(view: &V, x: &B32) -> Result<B32, ExecError> {
    let bound = match word_address(x) {
        Some(a) => policy::bound_to(view, &a)?,
        None => None,
    };
    let y = bound.unwrap_or(*x);
    Ok(match principal(view, &y)? {
        Some(p) if p.status == Principal::MERGED => p.merged_into,
        _ => y,
    })
}

/// `Principal[id]`, if there is one: an address account has none.
fn principal<V: StateView + ?Sized>(view: &V, id: &B32) -> Result<Option<Principal>, ExecError> {
    let k = keys::principal(id);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    typed::get::<Principal, _>(view, &k).map(Some)
}

/// The five tests of "Whose wallet", in order, for `signers`, the wallets
/// an entry's proofs recovered, casting roster account `account`'s weight
/// at `now_ms`: the number of the first that fails, or `None` when they
/// cast it. A test that fails makes the entry add nothing, and is no error.
fn wallet_test<V: StateView + ?Sized>(
    view: &V,
    account: &B32,
    signers: &[[u8; 20]],
    now_ms: u64,
) -> Result<Option<u8>, ExecError> {
    let o = owner(view, account)?;
    // 1. Every signer's owner is the account's.
    for a in signers {
        if owner(view, &address_word(a))? != o {
            return Ok(Some(1));
        }
    }
    // 2. The owner is ACTIVE; an address account has no status and passes.
    if principal(view, &o)?.is_some_and(|p| p.status != Principal::ACTIVE) {
        return Ok(Some(2));
    }
    // 3. An owner with a policy: every signer a member of the policy in
    // force, the signers meeting its POLICY rule by 1.9's minimal-set rule.
    // 4. An owner with none, or an address account: exactly one proof.
    match policy::in_force_to_check(view, true, &o, now_ms)? {
        Some(pol) => {
            let mut set = 0u16;
            for a in signers {
                match policy::member_index(&pol.policy, a).filter(|i| *i < 16) {
                    Some(i) => set |= 1 << i,
                    None => return Ok(Some(3)),
                }
            }
            let rule = policy::rule(&pol.policy, class::POLICY);
            if !rule.is_some_and(|nodes| shared::minimal_set_ok(nodes, set)) {
                return Ok(Some(3));
            }
        }
        None if signers.len() != 1 => return Ok(Some(4)),
        None => {}
    }
    // 5. No signer holds rules of its own (1.29).
    for a in signers {
        if records::exists(view, &crate::wallet::key(a))? {
            return Ok(Some(5));
        }
    }
    Ok(None)
}

/// Whether roster index `i`'s bit is set in NetworkVotes `bits`: bit i % 8
/// of byte floor(i / 8).
pub fn counted(bits: &[u8], i: u32) -> bool {
    bits.get((i / 8) as usize).is_some_and(|b| (b >> (i % 8)) & 1 == 1)
}

/// Sets roster index `i`'s bit in NetworkVotes `bits`.
pub fn count(bits: &mut [u8], i: u32) -> Result<(), ExecError> {
    let b = bits.get_mut((i / 8) as usize).ok_or(ExecError::Invariant("a roster index past its NetworkVotes"))?;
    *b |= 1 << (i % 8);
    Ok(())
}

/// `ProposalCount[(NETWORK, 0, creator)]`'s key: the one count of the
/// roster account `creator`. The middle word is zero, not NETWORK's
/// `policyHash`, which changes with its values: a change must not free a
/// creator's slot.
pub fn count_key(creator: &B32) -> Vec<u8> {
    keys::proposal_count(&account(), &ZERO32, creator)
}

/// PROPOSAL_END of NETWORK proposal `p`, `id` (1.12's item, 27,200 RU): an
/// OPEN one ends and its creator's count falls to 0; then, whatever its
/// status, the Proposal and its NetworkVotes are deleted. No PROPOSAL_PURGE
/// follows, since it has no record a key, and the creator may propose
/// again.
pub fn end(s: &mut dyn StateWrite, id: &B32, p: &Proposal2) -> Result<(), ExecError> {
    if p.status == Proposal::OPEN {
        typed::put(s, &count_key(&p.creator), &ProposalCount { open: 0 })?;
    }
    records::remove(s, &keys::proposal(id))?;
    records::remove(s, &keys::network_votes(id))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::proposal::PROPOSAL_END;
    use crate::handlers::proposal_actions;
    use crate::typed::{AccountPolicy, AddressBinding, NetworkVotes, WeightSum};
    use chain_state::queue::Item;
    use chain_state::State;
    use chain_tx::shared::{Policy, PolicyMember, PolicyNode};

    fn proposal(account: B32, day: u32, top: u8, status: u8) -> Proposal2 {
        Proposal2 {
            account,
            snapshot_day: day,
            snapshot_root: [top; 32],
            snapshot_total: 1_000,
            snapshot_keys: 8,
            snapshot_active: 850,
            status,
            sums: vec![WeightSum::default()],
            ..Proposal2::default()
        }
    }

    #[test]
    fn network_proposals_name_roster_lists_and_no_tdh_day() {
        // A NETWORK proposal names its snapshot's roster list at any status
        // its record holds, and reads no TDH list. A shared account's OPEN
        // proposal holds its TDH day and names no roster list.
        let mut s = State::new();
        let cases = [
            (account(), 20_480, 0xA1, Proposal::OPEN),
            (account(), 20_480, 0xA1, Proposal::EXECUTED),
            (account(), 20_481, 0xA2, Proposal::ENDED),
            ([5; 32], 20_482, 0xB1, Proposal::OPEN),
        ];
        for (i, (a, day, top, status)) in cases.into_iter().enumerate() {
            proposal_actions::put(&mut s, &[i as u8 + 1; 32], &proposal(a, day, top, status)).unwrap();
        }
        let snap = |day, top: u8| Snapshot { day, top: [top; 32], keys: 8, total: 1_000, active: 850 };
        let named: Vec<Snapshot> = lists_named(&s).unwrap().into_iter().collect();
        assert_eq!(named, [snap(20_480, 0xA1), snap(20_481, 0xA2)]);
        let read: Vec<(u32, B32)> = crate::tdh::days_read(&s).unwrap().into_iter().collect();
        assert_eq!(read, [(20_482, [0xB1; 32])]);
        assert!(is_network(&StoredProposal::V2(proposal(account(), 1, 1, Proposal::OPEN))));
        assert!(!is_network(&StoredProposal::V2(proposal([5; 32], 1, 1, Proposal::OPEN))));
    }

    #[test]
    fn its_end_deletes_the_proposal_and_its_votes_and_queues_no_purge() {
        // An OPEN one with three approvals counted: its count falls to 0,
        // and nothing is left, no PROPOSAL_PURGE either. An EXECUTED one,
        // its count 0 already: the same.
        let (id, creator) = ([1; 32], [7; 32]);
        let it = Item { kind: PROPOSAL_END, due_time: 9, object_ref: id, data: vec![] };
        for status in [Proposal::OPEN, Proposal::EXECUTED] {
            let mut s = State::new();
            let p = Proposal2 { creator, approvals: 3, ..proposal(account(), 20_480, 0xA1, status) };
            proposal_actions::put(&mut s, &id, &p).unwrap();
            typed::put(&mut s, &keys::network_votes(&id), &NetworkVotes { bits: vec![0b1011, 0] }).unwrap();
            let open = u8::from(status == Proposal::OPEN);
            typed::put(&mut s, &count_key(&creator), &ProposalCount { open }).unwrap();
            crate::handlers::proposal::end(&mut s, &it, 9).unwrap();
            assert_eq!(s.len(), State::new().len(), "status {status}");
            // A second END finds nothing and does nothing.
            crate::handlers::proposal::end(&mut s, &it, 9).unwrap();
            assert_eq!(s.len(), State::new().len(), "status {status}, again");
        }
    }

    #[test]
    fn a_roster_index_is_bit_i_mod_8_of_byte_i_div_8() {
        let mut bits = vec![0u8; 2];
        for i in [0, 3, 8, 15] {
            count(&mut bits, i).unwrap();
        }
        assert_eq!(bits, [0b1001, 0b1000_0001]);
        assert!(counted(&bits, 3) && !counted(&bits, 4) && counted(&bits, 15));
        assert!(!counted(&bits, 16), "past the bytes");
        assert!(count(&mut bits, 16).is_err());
    }

    #[test]
    fn whose_wallet_runs_its_five_tests_in_order() {
        let (a, b, c) = ([1; 20], [2; 20], [3; 20]);
        let (id, other) = ([9; 32], [8; 32]);
        let mut s = State::new();
        for w in [a, b] {
            let bind = AddressBinding { principal_id: id, ..AddressBinding::default() };
            typed::put(&mut s, &keys::address_binding(&w), &bind).unwrap();
        }
        let person = |status| Principal { kind: Principal::PERSON, status, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&id), &person(Principal::ACTIVE)).unwrap();
        let t = |s: &State, account: &B32, signers: &[[u8; 20]]| wallet_test(s, account, signers, 0).unwrap();
        // An identity with no policy: one bound wallet casts its weight.
        assert_eq!(t(&s, &id, &[a]), None);
        assert_eq!(t(&s, &id, &[a, c]), Some(1), "c is bound to no one");
        assert_eq!(t(&s, &id, &[a, b]), Some(4), "two proofs and no policy");
        // An address account is its own owner and has no status.
        assert_eq!(t(&s, &address_word(&c), &[c]), None);
        assert_eq!(t(&s, &address_word(&c), &[a]), Some(1));
        // A MERGED identity's wallets cast it as its mergedInto's.
        let mut merged = s.fork();
        let into = Principal { merged_into: other, ..person(Principal::MERGED) };
        typed::put(&mut merged, &keys::principal(&id), &into).unwrap();
        typed::put(&mut merged, &keys::principal(&other), &person(Principal::ACTIVE)).unwrap();
        assert_eq!((owner(&merged, &id).unwrap(), t(&merged, &id, &[b])), (other, None));
        // A policy of one member, a: a meets its POLICY rule, b does not.
        let rule = |i: u8| PolicyNode::new(1, vec![], vec![i]);
        let members = vec![PolicyMember { kind: 1, id: address_word(&a) }];
        let pol = Policy::from_rules(members, vec![(class::MONEY, vec![rule(0)]), (class::POLICY, vec![rule(0)])]);
        let rec = AccountPolicy { policy: pol, pending: None, seq: 1 };
        policy::put(&mut s, &id, &rec).unwrap();
        assert_eq!(t(&s, &id, &[a]), None);
        assert_eq!(t(&s, &id, &[b]), Some(3));
        // A HELD identity: test 2, before its policy is looked at.
        let mut held = s.fork();
        typed::put(&mut held, &keys::principal(&id), &person(Principal::HELD)).unwrap();
        assert_eq!(t(&held, &id, &[b]), Some(2));
        // A signer with rules of its own fails test 5.
        policy::put(&mut s, &address_word(&a), &rec).unwrap();
        assert_eq!(t(&s, &id, &[a]), Some(5));
    }
}
