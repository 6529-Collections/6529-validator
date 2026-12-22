//! Grant validity (P53 §7.3), resolution per identity (P53 §5.3) and the
//! vote rules that depend on them (P53 §7.2).

mod common;

use common::{bls, grant, raw_sign, vote_sig, wallet};
use keys::digests::SourceClass;
use keys::{keccak256, B32};
use protocol::exclusion::{verify_evidence_with_grants, EvidenceError, ExclusionBook};
use protocol::grants::{resolve_cycle, resolve_identity, validate_grant, GrantBook, GrantError, NoGrant, WalletGrant};
use protocol::messages::{Evidence, Vote};
use protocol::votes::{validate_vote, GossipAction, VoteError};
use protocol::window::Window;
use std::collections::BTreeMap;

fn rd() -> B32 {
    keys::provisional::registry_domain()
}

#[test]
fn validity_rules() {
    let rd = rd();
    let k1 = bls("v1");
    let k2 = bls("v2");
    let (ws, me) = wallet("v");
    let (other, _) = wallet("other");
    let g = grant(&ws, 1, 100, &[(&k1, 1), (&k2, 10_000)], &rd);
    let v = validate_grant(&g, &rd, true).unwrap();
    assert_eq!(v.share_sum(), 10_001);
    assert_eq!(v.key_ids(), &[k1.public_key().key_id(), k2.public_key().key_id()][..]);
    assert_eq!(v.proven_key(&k2.public_key().key_id()), Some(k2.public_key()));
    assert_eq!(v.wallet(), me);

    // Signed by another wallet.
    let mut x = g.clone();
    x.wallet_signature = keys::eip712::sign(&other, &x.grant_hash(&rd)).unwrap();
    assert_eq!(validate_grant(&x, &rd, true), Err(GrantError::WrongSigner));
    // Any field change breaks the signature.
    let mut x = g.clone();
    x.auth_version = 2;
    assert_eq!(validate_grant(&x, &rd, true), Err(GrantError::WrongSigner));
    // A PoP made for another account does not verify for this one.
    let foreign = grant(&other, 1, 100, &[(&k1, 1)], &rd);
    let mut x = g.clone();
    x.keys[0].pop = foreign.keys[0].pop;
    x.wallet_signature = keys::eip712::sign(&ws, &x.grant_hash(&rd)).unwrap();
    assert_eq!(validate_grant(&x, &rd, true), Err(GrantError::BadPop(0)));
    // A vote signature is not a PoP (different DST).
    let mut x = g.clone();
    x.keys[1].pop = raw_sign(&k2, &keys::digests::pop_digest(&rd, &k2.public_key().key_id(), &me));
    x.wallet_signature = keys::eip712::sign(&ws, &x.grant_hash(&rd)).unwrap();
    assert_eq!(validate_grant(&x, &rd, true), Err(GrantError::BadPop(1)));
    // Shares.
    for s in [0u16, 10_001] {
        let x = grant(&ws, 1, 100, &[(&k1, s)], &rd);
        assert_eq!(validate_grant(&x, &rd, true), Err(GrantError::BadShare(0)));
    }
    // Duplicate keys.
    let x = grant(&ws, 1, 100, &[(&k1, 1), (&k1, 2)], &rd);
    assert_eq!(validate_grant(&x, &rd, true), Err(GrantError::DuplicateKey(1)));
    // The reference block, checked by the receiver's own source.
    assert_eq!(validate_grant(&g, &rd, false), Err(GrantError::RefBlockNotCanonical));
    // A grant bound to another registryDomain does not verify here.
    let other_rd = commit::network::registry_domain("6529-other");
    let x = grant(&ws, 1, 100, &[(&k1, 1)], &other_rd);
    assert!(validate_grant(&x, &rd, true).is_err());
    // An empty grant (revocation) is valid.
    assert!(validate_grant(&grant(&ws, 2, 100, &[], &rd), &rd, true).is_ok());
}

#[test]
fn per_wallet_latest_effective_and_voided() {
    let rd = rd();
    let (ws, w) = wallet("w");
    let k = bls("k");
    let mut book = GrantBook::new();
    let g1 = validate_grant(&grant(&ws, 1, 100, &[(&k, 1)], &rd), &rd, true).unwrap();
    let g2 = validate_grant(&grant(&ws, 2, 200, &[(&k, 2)], &rd), &rd, true).unwrap();
    assert!(book.insert(g1.clone()));
    assert!(!book.insert(g1.clone()));
    book.insert(g2.clone());
    // Before the second grant's block, the first is in effect.
    assert_eq!(book.grant_for_wallet(&w, 150), WalletGrant::Grant(&g1));
    assert_eq!(book.grant_for_wallet(&w, 200), WalletGrant::Grant(&g2));
    assert_eq!(book.grant_for_wallet(&w, 99), WalletGrant::None);
    assert_eq!(book.latest_auth_version(&w), Some(2));
    // A different grant with authVersion 2 voids that version.
    let g2b = validate_grant(&grant(&ws, 2, 210, &[(&k, 3)], &rd), &rd, true).unwrap();
    book.insert(g2b);
    assert_eq!(book.grant_for_wallet(&w, 300), WalletGrant::Voided(2));
    assert_eq!(book.grant_for_wallet(&w, 150), WalletGrant::Grant(&g1));
    // A greater version moves past the voided one.
    let g3 = validate_grant(&grant(&ws, 3, 220, &[(&k, 4)], &rd), &rd, true).unwrap();
    book.insert(g3.clone());
    assert_eq!(book.grant_for_wallet(&w, 300), WalletGrant::Grant(&g3));
}

#[test]
fn any_member_decides_latest_wins_ties_give_none() {
    let rd = rd();
    let (s1, w1) = wallet("m1");
    let (s2, w2) = wallet("m2");
    let k1 = bls("m k1");
    let k2 = bls("m k2");
    let mut book = GrantBook::new();
    let add = |book: &mut GrantBook, s, v, r, keys: &[(&keys::bls::SecretKey, u16)]| {
        let g = validate_grant(&grant(s, v, r, keys, &rd), &rd, true).unwrap();
        book.insert(g.clone());
        g
    };
    let a = add(&mut book, &s1, 5, 100, &[(&k1, 1)]);
    let b = add(&mut book, &s2, 1, 150, &[(&k2, 1)]);
    let mut wallets = vec![w1, w2];
    wallets.sort();
    // The later reference block wins, whatever the authVersion.
    assert_eq!(resolve_identity(&book, &wallets, 200).unwrap(), &b);
    assert_eq!(resolve_identity(&book, &wallets, 120).unwrap(), &a);
    // Same block: the greater authVersion.
    let c = add(&mut book, &s1, 6, 150, &[(&k1, 1)]);
    assert_eq!(resolve_identity(&book, &wallets, 200).unwrap(), &c);
    // Equal (refBlockNumber, authVersion) from two wallets: conflicting
    // intents, NONE.
    add(&mut book, &s2, 6, 150, &[(&k2, 1)]);
    assert_eq!(resolve_identity(&book, &wallets, 200), Err(NoGrant::Tie));
    // Either wallet revokes for the account.
    add(&mut book, &s2, 7, 160, &[]);
    assert_eq!(resolve_identity(&book, &wallets, 200), Err(NoGrant::Revoked));
    assert_eq!(resolve_identity(&book, &[], 200), Err(NoGrant::None));
}

#[test]
fn no_pools_and_consolidation_changes() {
    let rd = rd();
    let (s1, w1) = wallet("p1");
    let (s2, w2) = wallet("p2");
    let shared = bls("p shared");
    let own = bls("p own");
    let mut book = GrantBook::new();
    for g in [grant(&s1, 1, 10, &[(&shared, 1), (&own, 3)], &rd), grant(&s2, 1, 10, &[(&shared, 1)], &rd)] {
        book.insert(validate_grant(&g, &rd, true).unwrap());
    }
    let c1 = commit::tdh::cid(&[w1]).unwrap();
    let c2 = commit::tdh::cid(&[w2]).unwrap();
    let ids: BTreeMap<B32, Vec<keys::Address>> = [(c1, vec![w1]), (c2, vec![w2])].into_iter().collect();
    let r = resolve_cycle(&book, 7, &ids, 100);
    let sk = shared.public_key().key_id();
    assert!(r.pooled.contains(&sk));
    assert!(r.key(&sk).is_none());
    assert_eq!(r.accounts[&c1].keys.len(), 1);
    // The dropped key's share leaves the denominator: the remaining key
    // carries the account's whole weight (P53 §6.4).
    assert_eq!(r.accounts[&c1].share_sum, 3);
    assert!(r.accounts[&c2].keys.is_empty());

    // After a consolidation, the merged identity resolves its wallets' grants
    // again: the shared key is no longer pooled.
    let mut both = vec![w1, w2];
    both.sort();
    let merged = commit::tdh::cid(&both).unwrap();
    let ids: BTreeMap<B32, Vec<keys::Address>> = [(merged, both)].into_iter().collect();
    let r = resolve_cycle(&book, 8, &ids, 100);
    // Both wallets' grants tie on (10, 1): NONE until one wallet signs a newer
    // one.
    assert_eq!(r.unresolved.get(&merged), Some(&NoGrant::Tie));
    book.insert(validate_grant(&grant(&s1, 2, 20, &[(&shared, 1), (&own, 3)], &rd), &rd, true).unwrap());
    let r = resolve_cycle(&book, 8, &ids, 100);
    assert_eq!(r.accounts[&merged].keys.len(), 2);
    assert!(r.pooled.is_empty());
}

#[test]
fn vote_rules() {
    let rd = rd();
    let nid = keys::provisional::network_id();
    let (ws, w) = wallet("voter");
    let k = bls("voter key");
    let stranger = bls("stranger");
    let g1 = validate_grant(&grant(&ws, 1, 10, &[(&k, 1)], &rd), &rd, true).unwrap();
    let mut book = GrantBook::new();
    book.insert(g1.clone());
    let c = commit::tdh::cid(&[w]).unwrap();
    let ids: BTreeMap<B32, Vec<keys::Address>> = [(c, vec![w])].into_iter().collect();
    let day = 20_737;
    let r = resolve_cycle(&book, day, &ids, 100);
    let win = Window::normal(day);
    let ex = ExclusionBook::new();
    let root = keccak256(b"root");
    let mk = |sk: &keys::bls::SecretKey, gh: B32, net: &B32| Vote {
        cycle_day: day,
        cycle_root: root,
        source_class: SourceClass::OwnNode,
        key_id: sk.public_key().key_id(),
        grant_hash: gh,
        signature: vote_sig(sk, net, day, &root, SourceClass::OwnNode),
    };
    let t = win.opens + 60;
    let v = mk(&k, g1.grant_hash(), &nid);
    assert_eq!(validate_vote(&v, &nid, &win, &r, &ex, t).unwrap().cid(), c);
    assert_eq!(validate_vote(&v, &nid, &win, &r, &ex, win.opens - 1), Err(VoteError::OutsideWindow));
    assert_eq!(validate_vote(&v, &nid, &Window::normal(day + 1), &r, &ex, t), Err(VoteError::WrongCycle));
    // Signed for another network.
    let other_net = commit::network::network_id("6529-validator-2", &keccak256(b"g"));
    let x = mk(&k, g1.grant_hash(), &other_net);
    let e = validate_vote(&x, &nid, &win, &r, &ex, t).unwrap_err();
    assert_eq!((e.clone(), e.gossip_action()), (VoteError::BadSignature, GossipAction::Reject));
    // A key in no grant.
    let x = mk(&stranger, g1.grant_hash(), &nid);
    assert_eq!(validate_vote(&x, &nid, &win, &r, &ex, t), Err(VoteError::NotGranted));
    assert_eq!(VoteError::NotGranted.gossip_action(), GossipAction::Ignore);
    // After a rotation, a vote naming the old grant does not count.
    let g2 = validate_grant(&grant(&ws, 2, 50, &[(&k, 1)], &rd), &rd, true).unwrap();
    book.insert(g2.clone());
    let r2 = resolve_cycle(&book, day, &ids, 100);
    assert_eq!(validate_vote(&v, &nid, &win, &r2, &ex, t), Err(VoteError::WrongGrant));
    assert!(validate_vote(&mk(&k, g2.grant_hash(), &nid), &nid, &win, &r2, &ex, t).is_ok());
    // Excluded accounts and void votes.
    let mut ex2 = ExclusionBook::new();
    ex2.record(c, k.public_key().key_id(), day - 1, day - 1);
    assert_eq!(validate_vote(&v, &nid, &win, &r, &ex2, t), Err(VoteError::Excluded));
    let mut ex3 = ExclusionBook::new();
    ex3.record(c, k.public_key().key_id(), day, day);
    assert_eq!(validate_vote(&v, &nid, &win, &r, &ex3, t), Err(VoteError::Void));
}

/// Evidence names its key by keyId, and the key is looked up by keyId in
/// any held grant (P53 §7.6). The votes' grantHash fields are not signed: a
/// relayer may set them to anything, a junk value or another account's
/// real grant, and the evidence still verifies against the right key.
#[test]
fn evidence_key_found_by_key_id_not_grant_hash() {
    let rd = rd();
    let nid = keys::provisional::network_id();
    let (ws, _) = wallet("accused");
    let k = bls("accused key");
    let (ws2, _) = wallet("bystander");
    let k2 = bls("bystander key");
    let g = validate_grant(&grant(&ws, 1, 10, &[(&k, 1)], &rd), &rd, true).unwrap();
    let g2 = validate_grant(&grant(&ws2, 1, 10, &[(&k2, 1)], &rd), &rd, true).unwrap();
    let mut book = GrantBook::new();
    book.insert(g.clone());
    book.insert(g2.clone());
    let day = 20_737;
    let vote = |sk: &keys::bls::SecretKey, root: &[u8], gh: B32| {
        let r = keccak256(root);
        Vote {
            cycle_day: day,
            cycle_root: r,
            source_class: SourceClass::OwnNode,
            key_id: sk.public_key().key_id(),
            grant_hash: gh,
            signature: vote_sig(sk, &nid, day, &r, SourceClass::OwnNode),
        }
    };
    let (own, other, junk) = (g.grant_hash(), g2.grant_hash(), keccak256(b"junk"));
    for (ga, gb) in [(own, own), (junk, keccak256(b"more junk")), (other, other), (other, junk), (own, other)] {
        let e = Evidence::new(vote(&k, b"x", ga), vote(&k, b"y", gb)).unwrap();
        assert_eq!(verify_evidence_with_grants(&e, &book, &nid), Ok(k.public_key()), "grantHashes {:?}", (ga, gb));
    }
    // A key no held grant lists is unknown, even with a real grantHash.
    let stranger = bls("stranger key");
    let e = Evidence::new(vote(&stranger, b"x", own), vote(&stranger, b"y", own)).unwrap();
    assert_eq!(verify_evidence_with_grants(&e, &book, &nid), Err(EvidenceError::UnknownKey));
    // A signature by another key does not verify.
    let mut forged = vote(&k, b"y", own);
    forged.signature = vote_sig(&k2, &nid, day, &keccak256(b"y"), SourceClass::OwnNode);
    let e = Evidence::new(vote(&k, b"x", own), forged).unwrap();
    assert_eq!(verify_evidence_with_grants(&e, &book, &nid), Err(EvidenceError::BadSignature));
}
