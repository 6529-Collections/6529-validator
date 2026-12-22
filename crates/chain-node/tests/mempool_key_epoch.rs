//! Private groups' key-epoch slots in the mempool machine (P61 6.5 and
//! "Private groups", rule version 18): a group's epoch key's commit and
//! proposals are exempt from the versions and the contested rule, the
//! first entry a slot holds keeps it, and a block takes a group's
//! proposals before its commit. The shell puts each in its slot
//! (`shell::port`); these cases drive the machine as the shell does.

mod mempool_util;

use chain_node::sm::mempool::{key_epoch, Budget, Effect, Event, Namespace, Rules, Source};
use chain_tx::codes::{Reject, REPLACEMENT_UNDERPRICED};
use chain_tx::hash::B32;
use mempool_util::*;

/// Room for everything.
const ALL: Budget = Budget { items: u32::MAX, bytes: u64::MAX, ru: u64::MAX };

/// No hold and no random wait: a held entry is ready at once.
fn at_once() -> Rules {
    Rules { hold_ms: 0, hold_random_wait_ms: 0, ..v1() }
}

const G: B32 = [0x47; 32];

#[test]
fn the_slots() {
    let (c, p) = (key_epoch::commits(&G), key_epoch::proposals(&G));
    assert!(key_epoch::is_slot(&c) && key_epoch::is_commits(&c) && !key_epoch::is_proposals(&c));
    assert!(key_epoch::is_slot(&p) && key_epoch::is_proposals(&p) && !key_epoch::is_commits(&p));
    assert!(!key_epoch::is_slot(&ns("A", 0)), "an address account's namespace");
    assert_eq!((key_epoch::proposal_slot(5, 0), key_epoch::proposal_slot(5, 7)), (40, 47));
    assert_eq!(key_epoch::proposal_slot(6, 0), 48);
}

/// The shell's mapping of an epoch key's entry to its slot and of a slot to
/// its next (`shell::port`, through `slot_of` and `next_of`): a commit of
/// epoch n at n in the commits slots, proposal i at 8n + i in the
/// proposals slots; the commits' next the epoch, the proposals' the slot
/// after the epoch's count; 0 with no group.
#[test]
fn an_entrys_slot_and_a_slots_next() {
    let (c, p) = (key_epoch::commits(&G), key_epoch::proposals(&G));
    assert_eq!(key_epoch::slot_of(&G, 5, None), (c, 5));
    assert_eq!(key_epoch::slot_of(&G, 5, Some(0)), (p, 40));
    assert_eq!(key_epoch::slot_of(&G, 5, Some(7)), (p, 47));
    assert_eq!(key_epoch::next_of(&c, Some((5, 3))), 5);
    assert_eq!(key_epoch::next_of(&p, Some((5, 3))), 43);
    assert_eq!(key_epoch::next_of(&p, Some((5, 0))), 40);
    assert_eq!((key_epoch::next_of(&c, None), key_epoch::next_of(&p, None)), (0, 0));
    // The epoch's next proposal is the one its slot's next names.
    let (ns, slot) = key_epoch::slot_of(&G, 5, Some(3));
    assert_eq!(key_epoch::next_of(&ns, Some((5, 3))), slot);
}

/// 6.5: a node holds one epoch key's commit per (g, n), the first it
/// sees, which nothing replaces: a second, whatever its `maxFee`, is
/// refused 0x0383 and not forwarded, so the slot is never contested and
/// its commit is proposed. In an address account's namespace the same two
/// contest their nonce.
#[test]
fn a_slot_keeps_its_first_entry() {
    let c = key_epoch::commits(&G);
    let first = tx(c, 5, FUNDED, 0, 1);
    let second = tx(c, 5, FUNDED * 2, 0, 2);
    let mut m = pool(at_once(), 0);
    assert_eq!(m.apply(offer(first, 5, Source::Chosen, 0)), vec![Effect::Forward(first.tx_id)]);
    let refused = Effect::Refuse { tx_id: second.tx_id, reject: Reject::new(REPLACEMENT_UNDERPRICED) };
    assert_eq!(m.apply(offer(second, 5, Source::Chosen, 0)), vec![refused]);
    assert!(m.get(&second.tx_id).is_none() && m.get(&first.tx_id).is_some());
    assert!(!m.versions(&c, 5).unwrap().contested());
    assert_eq!(m.select(1, 0, ALL), vec![first.tx_id]);
    // A copy of the held entry is no second entry.
    assert_eq!(m.apply(offer(first, 5, Source::Inbound, 1)), vec![]);
    m.check().unwrap();
    // The same pair in an ordinary namespace: both held, contested, none
    // proposed.
    let a = ns("A", 0);
    let (x, y) = (tx(a, 0, FUNDED, 0, 1), tx(a, 0, FUNDED * 2, 0, 2));
    let mut o = pool(at_once(), 0);
    o.apply(offer(x, 0, Source::Chosen, 0));
    o.apply(offer(y, 0, Source::Chosen, 0));
    assert!(o.versions(&a, 0).unwrap().contested());
    assert_eq!(o.select(1, 0, ALL), Vec::<B32>::new());
}

/// 6.5: a proposer includes the proposals of (g, n) in index order, then
/// the commit; another group's entries keep their places.
#[test]
fn proposals_go_before_their_groups_commit() {
    let (c, p) = (key_epoch::commits(&G), key_epoch::proposals(&G));
    let n = 3;
    let commit = tx(c, n, FUNDED, 0, 1);
    let p0 = tx(p, key_epoch::proposal_slot(n, 0), FUNDED, 0, 2);
    let p1 = tx(p, key_epoch::proposal_slot(n, 1), FUNDED, 0, 3);
    let other = key_epoch::commits(&[0x48; 32]);
    let theirs = tx(other, 9, FUNDED, 0, 4);
    let mut m = pool(at_once(), 0);
    // The commit is held first, so it is eligible first.
    m.apply(offer(commit, n, Source::Chosen, 0));
    m.apply(offer(p0, key_epoch::proposal_slot(n, 0), Source::Chosen, 10));
    m.apply(offer(p1, key_epoch::proposal_slot(n, 0), Source::Chosen, 20));
    m.apply(offer(theirs, 9, Source::Chosen, 5));
    m.check().unwrap();
    let picked = m.select(100, 0, ALL);
    let pos = |id: &B32| picked.iter().position(|x| x == id).unwrap();
    assert_eq!(picked.len(), 4);
    assert!(pos(&p0.tx_id) < pos(&p1.tx_id) && pos(&p1.tx_id) < pos(&commit.tx_id), "{picked:02x?}");
    // The other group's commit, first eligible after this commit, still
    // goes before this group's proposals.
    assert!(pos(&theirs.tx_id) < pos(&p0.tx_id));
    assert_eq!(m.apply(Event::Block { now_ms: 100, slot_ms: 0, budget: ALL }), vec![Effect::Block(picked)]);
}

/// 6.5's joiner form: a proposer holding a group's epoch key's commit and a
/// joiner's commit for that group includes the epoch key's first. A
/// joiner's commit picked before it moves to just after it, with the later
/// picks of its namespace, so their nonces keep their order; another
/// group's joiner and everything else keep their places.
#[test]
fn a_joiners_commit_goes_after_its_groups_epoch_key_commit() {
    let id = |n: u8| [n; 32];
    let (c, other) = (key_epoch::commits(&G), key_epoch::commits(&[0x48; 32]));
    let (p, q) = (ns("P", 0), ns("Q", 0));
    // (pick, namespace, the joiner's group)
    let picks: [(B32, Namespace, Option<B32>); 7] = [
        (id(1), p, Some(G)),
        (id(2), q, None),
        (id(3), p, None),
        (id(4), ns("R", 0), Some([0x48; 32])),
        (id(5), c, None),
        (id(6), other, None),
        (id(7), q, Some(G)),
    ];
    let out: Vec<B32> = picks.iter().map(|x| x.0).collect();
    let ns_of = |i: &B32| picks.iter().find(|x| x.0 == *i).map(|x| x.1);
    let joiner_of = |i: &B32| picks.iter().find(|x| x.0 == *i).and_then(|x| x.2);
    let got = key_epoch::joiners_after_commits(&out, ns_of, joiner_of);
    // P's joiner and P's next pick move behind G's commit; R's joiner is
    // for a group whose commit comes later, so it moves behind that one;
    // Q's joiner after G's commit stays.
    assert_eq!(got, [id(2), id(5), id(1), id(3), id(6), id(4), id(7)]);
    let mut sorted = got.clone();
    sorted.sort();
    assert_eq!(sorted, out, "the same set");
    // No epoch key's commit: nothing moves.
    let none: Vec<B32> = vec![id(1), id(3)];
    assert_eq!(key_epoch::joiners_after_commits(&none, ns_of, joiner_of), none);
}

/// 6.5: a held entry leaves when its slot's next passes it, as a nonce
/// does: the epoch moved by a commit, so the old epoch's proposals and
/// commit go.
#[test]
fn a_moved_epoch_drops_the_old_slots() {
    let (c, p) = (key_epoch::commits(&G), key_epoch::proposals(&G));
    let commit = tx(c, 3, FUNDED, 0, 1);
    let p0 = tx(p, key_epoch::proposal_slot(3, 0), FUNDED, 0, 2);
    let mut m = pool(at_once(), 0);
    m.apply(offer(commit, 3, Source::Chosen, 0));
    m.apply(offer(p0, key_epoch::proposal_slot(3, 0), Source::Chosen, 0));
    let mut h = head_keeping(&m, 0);
    for (ns, next) in &mut h.nexts {
        *next = if *ns == c { 4 } else { key_epoch::proposal_slot(4, 0) };
    }
    let fx = m.apply(Event::Head(h));
    assert_eq!(fx.len(), 2, "{fx:?}");
    assert!(m.is_empty());
    m.check().unwrap();
}
