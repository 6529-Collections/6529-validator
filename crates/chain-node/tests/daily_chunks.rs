//! `chain-tdh-lists` (P61 3.5): the chunk request,
//! the serving side's answer and the requester's check. P61 has no vector
//! for it yet; the cases are written from 3.5's text, and the walk is
//! cross-checked against the commit crate's own LT tree (P28 3.3).

use chain_exec::daily::TdhDailyApply;
use chain_exec::tdh::{self, Actor, Lists, TdhLeaf};
use chain_node::engine::daily::chunks::{
    answer, check, chunk_nodes, Answer, BadAnswer, BadRequest, Entries, List, Request, Served, NOT_HELD, REQUEST_LEN,
};
use chain_tx::hash::B32;
use chain_tx::testing::Wallet;

fn w(i: u32) -> [u8; 20] {
    Wallet::from_seed(format!("c1-chunks-{i}").as_bytes()).address()
}

/// A day with `wallets` leaves, `changes` changes, `pairs` pairs and
/// `actors` actors, each list ascending, the item's roots and counts its.
fn day(wallets: u32, changes: u32, pairs: u32, actors: u32, full_actors: bool) -> (TdhDailyApply, Lists) {
    let mut addrs: Vec<[u8; 20]> = (0..wallets.max(changes).max(actors).max(pairs + 1)).map(w).collect();
    addrs.sort_unstable();
    let leaves: Vec<TdhLeaf> = addrs[..wallets as usize]
        .iter()
        .enumerate()
        .map(|(i, a)| TdhLeaf {
            wallet: *a,
            cid: [i as u8; 32],
            identity_tdh: 1_000 + i as u64,
            wallet_tdh: 500 + i as u64,
            wallet_count: 1 + (i % 4) as u8,
        })
        .collect();
    let changes_l: Vec<[u8; 20]> = addrs[..changes as usize].to_vec();
    let pairs_l: Vec<([u8; 20], [u8; 20])> = (0..pairs as usize).map(|i| (addrs[i], addrs[i + 1])).collect();
    let actors_l: Vec<Actor> = addrs[..actors as usize]
        .iter()
        .map(|a| {
            let n = if full_actors { 20 } else { 2 };
            let to: Vec<[u8; 20]> = (0..n).map(|j| w(10_000 + j)).collect();
            let from: Vec<[u8; 20]> = (0..n).map(|j| w(20_000 + j)).collect();
            Actor::new(*a, &to, &from)
        })
        .collect();
    let item = TdhDailyApply {
        cycle_day: 20_771,
        wallet_root: tdh::wallet_root(&leaves),
        wallet_count: wallets,
        changes_root: tdh::changes_root(&changes_l),
        changes_count: changes,
        pairs_root: tdh::pairs_root(&pairs_l),
        pairs_count: pairs,
        actors_root: tdh::actors_root(&actors_l),
        actors_count: actors,
        ..TdhDailyApply::default()
    };
    (item, Lists { leaves, changes: changes_l, pairs: pairs_l, actors: actors_l })
}

fn req(item: &TdhDailyApply, list: List, chunk: u32) -> Request {
    Request { cycle_day: item.cycle_day, list, root: list.in_header(item).0, chunk }
}

const LISTS: [List; 4] = [List::Wallets, List::Changes, List::Pairs, List::Actors];

/// 3.5: a request is 41 bytes, `uint32 cycleDay || uint8 list || bytes32
/// root || uint32 chunk`; list 1 to 4.
/// A served list's answers, read from the tree kept once, are byte for
/// byte the answers computed from the list each time, for every chunk of
/// every list at the sizes where the tree's shape turns: empty, one entry,
/// a chunk, one past it, an odd number of chunks.
#[test]
fn a_served_lists_answers_are_the_lists_own() {
    for (wallets, actors) in [(0, 0), (1, 1), (256, 32), (257, 33), (513, 65), (1_025, 97), (2_000, 300)] {
        let (item, lists) = day(wallets, wallets / 3, wallets / 5, actors, true);
        for list in [List::Wallets, List::Changes, List::Pairs, List::Actors] {
            let served = Served::of(&lists, list);
            let (root, count) = list.in_header(&item);
            assert_eq!(served.root(), root, "{list:?} of {wallets}");
            for chunk in 0..=count.div_ceil(list.chunk_size()) {
                let r = Request { cycle_day: item.cycle_day, list, root, chunk };
                let want = answer(Some((&item, &lists)), None, &r);
                assert_eq!(served.answer(&lists, &r), Some(want.clone()), "{list:?} of {wallets}, chunk {chunk}");
                if want != [NOT_HELD] {
                    assert!(matches!(check(&r, count, &want), Ok(Answer::Chunk(_))));
                }
            }
            let other = Request { cycle_day: item.cycle_day, list, root: [7; 32], chunk: 0 };
            assert_eq!(served.answer(&lists, &other), None, "another root");
            // Lists that no longer hold its count: no answer (C1), even
            // for the root it was computed from.
            if count > 0 {
                let mut short = lists.clone();
                match list {
                    List::Wallets => _ = short.leaves.pop(),
                    List::Changes => _ = short.changes.pop(),
                    List::Pairs => _ = short.pairs.pop(),
                    List::Actors => _ = short.actors.pop(),
                }
                let first = Request { cycle_day: item.cycle_day, list, root, chunk: 0 };
                assert_eq!(served.answer(&short, &first), None, "{list:?} of {wallets}: one entry fewer");
            }
        }
    }
}

#[test]
fn p61_3_5_request_is_41_bytes() {
    let r = Request { cycle_day: 20_771, list: List::Actors, root: [9; 32], chunk: 7 };
    let b = r.encode();
    assert_eq!(b.len(), REQUEST_LEN);
    assert_eq!(&b[..4], &20_771u32.to_be_bytes());
    assert_eq!(b[4], 4);
    assert_eq!(&b[37..], &7u32.to_be_bytes());
    assert_eq!(Request::decode(&b), Ok(r));
    assert_eq!(Request::decode(&b[..40]), Err(BadRequest::Length(40)));
    let mut bad = b;
    bad[4] = 5;
    assert_eq!(Request::decode(&bad), Err(BadRequest::List(5)));
    bad[4] = 0;
    assert_eq!(Request::decode(&bad), Err(BadRequest::List(0)));
}

/// 3.5: chunks of 256 entries, or 32 actors; every chunk of every list of
/// a range of lengths checks against the header's root, and the chunks
/// together are the list. The lengths sit at and around the chunk edges.
#[test]
fn p61_3_5_every_chunk_checks_and_the_chunks_make_the_list() {
    for (wallets, actors) in [(1, 1), (255, 31), (256, 32), (257, 33), (513, 65), (1_000, 100)] {
        let (item, lists) = day(wallets, wallets / 2 + 1, wallets / 3 + 1, actors, false);
        for list in LISTS {
            let (_, count) = list.in_header(&item);
            let nodes = chunk_nodes(&lists, list);
            let mut hashes: Vec<B32> = Vec::new();
            let chunks = count.div_ceil(list.chunk_size());
            assert_eq!(nodes.len() as u32, chunks);
            for c in 0..chunks {
                let r = req(&item, list, c);
                let bytes = answer(Some((&item, &lists)), Some(&nodes), &r);
                assert_eq!(bytes, answer(Some((&item, &lists)), None, &r), "the nodes given or made agree");
                let Answer::Chunk(e) = check(&r, count, &bytes).unwrap_or_else(|e| panic!("{list:?} {c}: {e:?}"))
                else {
                    panic!("held")
                };
                let size = list.chunk_size().min(count - c * list.chunk_size()) as usize;
                assert_eq!(e.len(), size);
                hashes.extend(e.leaf_hashes());
            }
            assert_eq!(chain_tx::hash::list_root(list.root_class(), &hashes), list.in_header(&item).0, "{list:?}");
        }
    }
}

/// P28 3.3: the chunk's walk is the LT tree's own proof of the chunk node in
/// the level of chunk nodes, as the commit crate builds and verifies it.
#[test]
fn p28_3_3_the_walk_is_the_lt_proof_one_level_up() {
    let (item, lists) = day(1_000, 1, 1, 100, false);
    for list in [List::Wallets, List::Actors] {
        let nodes = chunk_nodes(&lists, list);
        let top = commit::tree::top(&nodes);
        let all: Vec<B32> = match list {
            List::Wallets => lists.leaves.iter().map(TdhLeaf::hash).collect(),
            _ => lists.actors.iter().map(Actor::hash).collect(),
        };
        assert_eq!(top, commit::tree::top(&all), "chunk nodes reduce to the list's top");
        for c in 0..nodes.len() {
            let proof = commit::tree::proof(&nodes, c);
            assert!(commit::tree::verify(&nodes[c], c as u64, nodes.len() as u64, &proof, &top));
            let bytes = answer(Some((&item, &lists)), Some(&nodes), &req(&item, list, c as u32));
            let m = usize::from(bytes[bytes.len() - 1 - 32 * proof.len()]);
            assert_eq!(m, proof.len(), "the answer carries the LT proof's siblings");
            let tail: Vec<B32> = bytes[bytes.len() - 32 * m..].chunks(32).map(|s| s.try_into().unwrap()).collect();
            assert_eq!(tail, proof);
        }
    }
}

/// 3.5: the largest answers, about 18.4 KB of wallet entries and 22.4 KB
/// of actors with full lists, with the most siblings a size allows (24, or
/// 27 for actors).
#[test]
fn p61_3_5_largest_answers() {
    assert_eq!((List::Wallets.max_siblings(), List::Actors.max_siblings()), (24, 27));
    let wallet_max = 2 + 256 * 69 + 1 + 24 * 32;
    let actor_max = 2 + 32 * (20 + 4 + (4 + 16 * 20) * 2) + 1 + 27 * 32;
    assert_eq!((wallet_max, actor_max), (18_435, 22_371));
    let (item, lists) = day(600, 1, 1, 70, true);
    for (list, max) in [(List::Wallets, wallet_max), (List::Actors, actor_max)] {
        let bytes = answer(Some((&item, &lists)), None, &req(&item, list, 0));
        let m = usize::from(bytes[bytes.len() - 1 - 32 * 2]);
        assert_eq!(m, 2, "three chunks: two siblings for chunk 0");
        assert_eq!(bytes.len(), max - 32 * (list.max_siblings() - 2), "{list:?}: a full chunk");
    }
}

/// 3.5: 0x00 when the peer holds no list of that day under that root, and
/// for a chunk past the end; the check reads 0x00 as no list, never as a
/// bad answer.
#[test]
fn p61_3_5_not_held() {
    let (item, lists) = day(300, 3, 3, 3, false);
    let r = req(&item, List::Wallets, 0);
    assert_eq!(answer(None, None, &r), vec![NOT_HELD]);
    assert_eq!(answer(Some((&item, &lists)), None, &Request { cycle_day: 20_770, ..r }), vec![NOT_HELD]);
    assert_eq!(answer(Some((&item, &lists)), None, &Request { root: [1; 32], ..r }), vec![NOT_HELD]);
    assert_eq!(answer(Some((&item, &lists)), None, &Request { chunk: 2, ..r }), vec![NOT_HELD]);
    assert_eq!(check(&r, 300, &[NOT_HELD]), Ok(Answer::NotHeld));
    assert_eq!(check(&Request { chunk: 2, ..r }, 300, &[1, 2, 3]), Err(BadAnswer::NoChunk));
    assert_eq!(check(&r, 0, &[1, 2, 3]), Err(BadAnswer::NoChunk), "an empty list is never fetched");
}

/// 3.5: a chunk that fails is a bad answer: a changed entry, a changed,
/// missing or extra sibling, a wrong count, too many siblings, a byte too
/// many or too few, an actor list past 16.
#[test]
fn p61_3_5_bad_answers() {
    let (item, lists) = day(700, 3, 3, 40, false);
    let r = req(&item, List::Wallets, 1);
    let good = answer(Some((&item, &lists)), None, &r);
    assert!(matches!(check(&r, 700, &good), Ok(Answer::Chunk(_))));
    let m = usize::from(good[2 + 256 * 69]);
    assert_eq!(m, 2);
    let mut entry = good.clone();
    entry[2 + 69 * 3 + 30] ^= 1;
    assert_eq!(check(&r, 700, &entry), Err(BadAnswer::Root));
    let mut sib = good.clone();
    let last = sib.len() - 1;
    sib[last] ^= 1;
    assert_eq!(check(&r, 700, &sib), Err(BadAnswer::Root));
    let mut fewer = good[..good.len() - 32].to_vec();
    fewer[2 + 256 * 69] = 1;
    assert_eq!(check(&r, 700, &fewer), Err(BadAnswer::Root));
    let mut more = good.clone();
    more[2 + 256 * 69] = 3;
    more.extend_from_slice(&[0; 32]);
    assert_eq!(check(&r, 700, &more), Err(BadAnswer::Root));
    let mut count = good.clone();
    count[..2].copy_from_slice(&255u16.to_be_bytes());
    assert!(matches!(check(&r, 700, &count), Err(BadAnswer::Entries { got: 255, want: 256 })));
    let mut many = good[..2 + 256 * 69].to_vec();
    many.push(25);
    many.extend(std::iter::repeat_n(0u8, 25 * 32));
    assert_eq!(check(&r, 700, &many), Err(BadAnswer::Siblings(25)));
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(check(&r, 700, &trailing), Err(BadAnswer::Length));
    assert_eq!(check(&r, 700, &good[..good.len() - 1]), Err(BadAnswer::Length));
    // The last chunk holds what is left: 700 - 512 = 188.
    let r2 = req(&item, List::Wallets, 2);
    let tail = answer(Some((&item, &lists)), None, &r2);
    assert_eq!(u16::from_be_bytes([tail[0], tail[1]]), 188);
    assert!(matches!(check(&r2, 700, &tail), Ok(Answer::Chunk(Entries::Wallets(v))) if v.len() == 188));
    // An actor whose list says 17 addresses.
    let ra = req(&item, List::Actors, 0);
    let mut actor = answer(Some((&item, &lists)), None, &ra);
    actor[2 + 20 + 4..2 + 20 + 4 + 4].copy_from_slice(&17u32.to_be_bytes());
    assert_eq!(check(&ra, 40, &actor), Err(BadAnswer::ActorList(17)));
}
