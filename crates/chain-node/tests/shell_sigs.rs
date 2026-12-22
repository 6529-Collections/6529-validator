//! The PoP memo (shell::sigs): each answer computed once, a held item's
//! pinned while the pools hold it, and fresh answers bounded so refused
//! items never push a held item's out (H9's round 2, M-b).

use std::cell::Cell;
use std::collections::BTreeSet;

use chain_exec::consensus::{Bls, Counted};
use chain_node::shell::sigs::{pop_key, Kept, SigMemo, MEMO_ENTRIES};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;

/// A BLS that counts its PoP checks, and the keys it was told to keep;
/// every PoP verifies.
#[derive(Default)]
struct Counting(Cell<u64>, Cell<u64>);

impl Bls for Counting {
    fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
        true
    }
    fn decodes_signature(&self, _: &[u8; 96]) -> bool {
        true
    }
    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        self.0.set(self.0.get() + 1);
        true
    }
    fn verify_counted(&self, _: &B32, _: &[(&[u8; 48], u16)], _: &[u8; 96]) -> Counted {
        Counted::Fails
    }
    fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        None
    }
    fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> Counted {
        Counted::Fails
    }
    fn keep_roster(&self, keys: &[[u8; 48]]) {
        self.1.set(self.1.get() + keys.len() as u64);
    }
    fn keep_foreign(&self, keys: &[[u8; 48]]) {
        self.1.set(self.1.get() + keys.len() as u64);
    }
}

/// PoP `n`'s inputs: distinct for each n.
fn pop(n: u32) -> (B32, [u8; 48], [u8; 96]) {
    let mut d = [0u8; 32];
    d[..4].copy_from_slice(&n.to_be_bytes());
    (d, [7; 48], [9; 96])
}

#[test]
fn a_held_items_answers_outlive_any_number_of_fresh_ones() {
    // draft A's probe: a held item's 16 PoPs, then MEMO_ENTRIES fresh
    // ones (refused items), then the held item again: nothing of it is
    // checked again.
    let (bls, memo) = (Counting::default(), SigMemo::default());
    let kept = Kept { bls: &bls, memo: &memo };
    let held: Vec<(B32, [u8; 48], [u8; 96])> = (0..16).map(pop).collect();
    for (d, k, p) in &held {
        assert!(kept.verify_pop(d, k, p));
    }
    let item = [1; 32];
    memo.pin(item, held.iter().map(|(d, k, p)| pop_key(d, k, p)).collect());
    assert_eq!(memo.len(), (0, 16));
    for n in 0..MEMO_ENTRIES as u32 + 10 {
        let (d, k, p) = pop(1_000_000 + n);
        kept.verify_pop(&d, &k, &p);
    }
    assert!(memo.len().0 <= MEMO_ENTRIES, "fresh answers stay bounded");
    let before = bls.0.get();
    for (d, k, p) in &held {
        assert!(kept.verify_pop(d, k, p));
    }
    assert_eq!(bls.0.get(), before, "the held item's PoPs are looked up");
    // Once the item leaves, its answers go.
    memo.keep_only(&BTreeSet::new());
    assert_eq!(memo.len().1, 0);
}

#[test]
fn an_answer_two_held_items_share_stays_until_both_leave() {
    let (bls, memo) = (Counting::default(), SigMemo::default());
    let kept = Kept { bls: &bls, memo: &memo };
    let (d, k, p) = pop(1);
    kept.verify_pop(&d, &k, &p);
    let key = pop_key(&d, &k, &p);
    // Two authVersions of one account reuse the PoP.
    memo.pin([1; 32], vec![key]);
    memo.pin([2; 32], vec![key]);
    memo.keep_only(&[[2; 32]].into());
    assert_eq!(memo.len().1, 1);
    memo.keep_only(&BTreeSet::new());
    assert_eq!(memo.len().1, 0);
    // An answer never computed can't be pinned: the item's first judging
    // computes it.
    memo.pin([3; 32], vec![[9; 32]]);
    assert_eq!(memo.len().1, 0);
}

#[test]
fn a_held_auth_items_pops_are_pinned_by_its_bytes() {
    // What the port does when the pools take an AUTH item: its PoPs'
    // answers, as judging computed them, are pinned under its id.
    use chain_tx::consensus::{encode_auth_item, pop_digest, validator_key_id, AuthKey, Authorization};
    let nid = [0x6d; 32];
    let keys: Vec<AuthKey> = (1..=3).map(|i| AuthKey { pubkey: [i; 48], share: 1, pop: [i; 96] }).collect();
    let a = Authorization {
        wallet: [5; 20],
        principal: [0; 32],
        auth_version: 2,
        ref_block_number: 1,
        ref_block_hash: [0; 32],
        machine_group: [0; 32],
        keys: keys.clone(),
        limited_key: None,
        wallet_signature: [0; 65],
    };
    let (bls, memo) = (Counting::default(), SigMemo::default());
    let kept = Kept { bls: &bls, memo: &memo };
    for k in &keys {
        kept.verify_pop(&pop_digest(&nid, &validator_key_id(&k.pubkey), &a.wallet), &k.pubkey, &k.pop);
    }
    let rd = [0x6c; 32];
    memo.pin_item(&Rules::v1(nid), &rd, [1; 32], &encode_auth_item(&a).unwrap());
    assert_eq!(memo.len(), (0, 3));
    // Under another NETWORK_ID they are other PoPs: nothing to pin.
    memo.pin_item(&Rules::v1([0x6e; 32]), &rd, [2; 32], &encode_auth_item(&a).unwrap());
    assert_eq!(memo.len(), (0, 3));
    memo.pin_item(&Rules::v1(nid), &rd, [3; 32], b"not an item");
    memo.keep_only(&[[1; 32]].into());
    assert_eq!(memo.len(), (0, 3));
}

#[test]
fn the_cores_memo_reads_and_keeps_both_checks_answers() {
    // chain-exec's check_signatures_memo reads and keeps checks 4 and 5
    // through `answers()`; a held item's wallet answer is pinned with its
    // PoPs and outlives the fresh ones.
    use chain_exec::consensus::auth::SigMemo as Core;
    use chain_node::shell::sigs::wallet_key;
    let memo = SigMemo::default();
    let mut a = memo.answers();
    let (d, sig) = ([3; 32], [4; 65]);
    assert_eq!(a.wallet(&d, &sig), None);
    a.keep_wallet(&d, &sig, Ok([5; 20]));
    assert_eq!(a.wallet(&d, &sig), Some(Ok([5; 20])));
    let (pd, pk, pp) = pop(1);
    a.keep_pop(&pd, &pk, &pp, false);
    assert_eq!(a.pop(&pd, &pk, &pp), Some(false));
    // A PoP's answer never answers for a wallet, or the other way round.
    assert_eq!(a.wallet(&pd, &[0; 65]), None);
    memo.pin([1; 32], vec![wallet_key(&d, &sig)]);
    for n in 0..MEMO_ENTRIES as u32 + 1 {
        let (d2, k2, p2) = pop(2_000_000 + n);
        memo.answers().keep_pop(&d2, &k2, &p2, true);
    }
    assert_eq!(memo.answers().wallet(&d, &sig), Some(Ok([5; 20])), "pinned");
    assert_eq!(memo.answers().pop(&pd, &pk, &pp), None, "fresh, and flushed");
}

#[test]
fn the_pools_judging_queues_no_keys() {
    // keep_roster and keep_foreign are notices for the node's sync. A
    // pool's judging writes nothing that lasts, so Kept passes neither on.
    let (bls, memo) = (Counting::default(), SigMemo::default());
    let kept = Kept { bls: &bls, memo: &memo };
    kept.keep_roster(&[[1; 48], [2; 48]]);
    kept.keep_foreign(&[[3; 48]]);
    assert_eq!(bls.1.get(), 0);
}

#[test]
fn a_held_items_wallet_answer_is_pinned_with_its_pops() {
    // pin_item pins check 4's answer too: the wallet's signature over the
    // item's digest, as check_signatures_memo kept it.
    use chain_exec::consensus::auth::SigMemo as Core;
    use chain_tx::consensus::{encode_auth_item, Authorization};
    let nid = [0x6d; 32];
    let a = Authorization {
        wallet: [5; 20],
        principal: [0; 32],
        auth_version: 2,
        ref_block_number: 1,
        ref_block_hash: [0; 32],
        machine_group: [0; 32],
        keys: vec![],
        limited_key: None,
        wallet_signature: [7; 65],
    };
    let (memo, rd) = (SigMemo::default(), [0x6c; 32]);
    let digest = a.digest(&nid, &rd);
    memo.answers().keep_wallet(&digest, &a.wallet_signature, Ok([5; 20]));
    // Under another registry domain the wallet's digest is another: nothing
    // to pin. Under the start check's, its answer is pinned.
    memo.pin_item(&Rules::v1(nid), &[0x6b; 32], [2; 32], &encode_auth_item(&a).unwrap());
    assert_eq!(memo.len(), (1, 0));
    memo.pin_item(&Rules::v1(nid), &rd, [1; 32], &encode_auth_item(&a).unwrap());
    assert_eq!(memo.len(), (0, 1));
    for n in 0..MEMO_ENTRIES as u32 + 1 {
        let (d2, k2, p2) = pop(3_000_000 + n);
        memo.answers().keep_pop(&d2, &k2, &p2, true);
    }
    assert_eq!(memo.answers().wallet(&digest, &a.wallet_signature), Some(Ok([5; 20])));
}

#[test]
fn an_item_pinned_with_answers_missing_pins_them_when_judged_again() {
    // draft A's L-a: a fresh flush took an item's answers before the pools
    // took it, so its first pin found none. Judged again at the next head,
    // its answers are computed, and pinned again they stay.
    let (bls, memo) = (Counting::default(), SigMemo::default());
    let kept = Kept { bls: &bls, memo: &memo };
    let held: Vec<(B32, [u8; 48], [u8; 96])> = (0..4).map(pop).collect();
    let keys: Vec<B32> = held.iter().map(|(d, k, p)| pop_key(d, k, p)).collect();
    memo.pin([1; 32], keys.clone());
    assert_eq!(memo.len().1, 0, "nothing to pin yet");
    for (d, k, p) in &held {
        kept.verify_pop(d, k, p);
    }
    memo.pin([1; 32], keys.clone());
    assert_eq!(memo.len().1, 4);
    // Pinned again, nothing counts twice: one keep_only releases it.
    memo.pin([1; 32], keys);
    memo.keep_only(&BTreeSet::new());
    assert_eq!(memo.len().1, 0);
}

#[test]
fn an_answer_an_item_never_pinned_is_not_released_by_it() {
    // Item 2's pin found no answer for its key, so it pinned nothing, and
    // its leaving releases nothing of item 1's.
    let (bls, memo) = (Counting::default(), SigMemo::default());
    let kept = Kept { bls: &bls, memo: &memo };
    let (d, k, p) = pop(1);
    kept.verify_pop(&d, &k, &p);
    let key = pop_key(&d, &k, &p);
    memo.pin([1; 32], vec![key]);
    memo.pin([2; 32], vec![[9; 32]]);
    memo.keep_only(&[[1; 32]].into());
    assert_eq!(memo.len().1, 1, "item 1's answer stays");
}

#[test]
fn a_held_grant_joins_daily_pops_are_pinned_where_the_join_rules_run() {
    // A daily grant join (AUTH kind 2) proves its keys over the daily
    // popDigest, which binds the registry domain and no NETWORK_ID: the
    // whole item checks them through Kept, and pin_item pins those answers
    // while the pools hold it. Under rule version 1 a kind 2 is no item the
    // pool holds: nothing is pinned.
    use chain_tx::consensus::{daily_pop_digest, encode_grant_item, validator_key_id, AuthKey, GrantAuthorization};
    use chain_tx::rules::JOIN_RULE_VERSION;
    let (nid, rd) = ([0x6d; 32], [0x6c; 32]);
    let keys: Vec<AuthKey> = (1..=2).map(|i| AuthKey { pubkey: [i; 48], share: 1, pop: [i; 96] }).collect();
    let g = GrantAuthorization {
        wallet: [5; 20],
        auth_version: 2,
        ref_block_number: 1,
        ref_block_hash: [0; 32],
        keys: keys.clone(),
        wallet_signature: [0; 65],
    };
    let item = encode_grant_item(&g).unwrap();
    let (bls, memo) = (Counting::default(), SigMemo::default());
    let kept = Kept { bls: &bls, memo: &memo };
    for k in &keys {
        kept.verify_pop(&daily_pop_digest(&rd, &validator_key_id(&k.pubkey), &g.wallet), &k.pubkey, &k.pop);
    }
    let v1 = Rules::v1(nid);
    let open = Rules { version: JOIN_RULE_VERSION, ..v1.clone() };
    assert!(open.grant_join_open() && !v1.grant_join_open());
    memo.pin_item(&v1, &rd, [1; 32], &item);
    assert_eq!(memo.len(), (2, 0), "rule version 1 reads no kind 2");
    memo.pin_item(&open, &[0x6b; 32], [1; 32], &item);
    assert_eq!(memo.len(), (2, 0), "another registry domain's proofs are other answers");
    memo.pin_item(&open, &rd, [1; 32], &item);
    assert_eq!(memo.len(), (0, 2));
}

#[test]
fn a_delegates_kinds_5_and_6_are_pinned_and_keyed_as_kinds_1_and_2() {
    // Rule version 19's AUTH kinds 5 and 6, a kind 1 and a kind 2 that the
    // wallet's delegate signed. Their PoPs are their earlier kinds', a kind
    // 5's over popDigest and a kind 6's over the daily popDigest, so
    // pin_item pins those answers while the pools hold the item; and the
    // pools key each by its account and authVersion, as its earlier kind.
    // Under rule version 18 neither is an item: nothing is pinned, and the
    // key is 0x2C10 AUTH_KIND.
    use chain_node::shell::items::{auth_account, auth_key};
    use chain_node::sm::mempool::pools::Key;
    use chain_tx::codes::{Reject, AUTH_KIND};
    use chain_tx::consensus::{
        daily_pop_digest, encode_by_delegate_item, encode_grant_by_delegate_item, pop_digest, validator_key_id,
        AuthKey, Authorization, GrantAuthorization,
    };
    use chain_tx::hash::address_word;
    let (nid, rd) = ([0x6d; 32], [0x6c; 32]);
    // Rule version 1's keys with the delegates switched on. An AUTH item
    // reads the network's id, `wallet_delegates` and `grant_join_open`, and
    // no identity rule, so it needs nothing else of rule version 19.
    let r19 = Rules {
        version: chain_tx::wallet_delegates::RULE_VERSION,
        eth_approvals: true,
        wallet_delegates: true,
        ..Rules::v1(nid)
    };
    let r18 = Rules { version: chain_tx::approvals::RULE_VERSION, ..r19.clone() };
    assert!(r19.wallet_delegates() && r19.grant_join_open() && !r18.wallet_delegates());
    let keys: Vec<AuthKey> = (1..=3).map(|i| AuthKey { pubkey: [i; 48], share: 1, pop: [i; 96] }).collect();
    let a = Authorization {
        wallet: [5; 20],
        principal: [0; 32],
        auth_version: 7,
        ref_block_number: 1,
        ref_block_hash: [0; 32],
        machine_group: [0; 32],
        keys: keys.clone(),
        limited_key: None,
        wallet_signature: [0; 65],
    };
    let g = GrantAuthorization {
        wallet: [6; 20],
        auth_version: 8,
        ref_block_number: 1,
        ref_block_hash: [0; 32],
        keys: keys[..2].to_vec(),
        wallet_signature: [0; 65],
    };
    let (five, six) = (encode_by_delegate_item(&a, 1).unwrap(), encode_grant_by_delegate_item(&g, 1).unwrap());
    let (bls, memo) = (Counting::default(), SigMemo::default());
    let kept = Kept { bls: &bls, memo: &memo };
    for k in &a.keys {
        kept.verify_pop(&pop_digest(&nid, &validator_key_id(&k.pubkey), &a.wallet), &k.pubkey, &k.pop);
    }
    for k in &g.keys {
        kept.verify_pop(&daily_pop_digest(&rd, &validator_key_id(&k.pubkey), &g.wallet), &k.pubkey, &k.pop);
    }
    assert_eq!(memo.len(), (5, 0));
    memo.pin_item(&r18, &rd, [1; 32], &five);
    memo.pin_item(&r18, &rd, [2; 32], &six);
    assert_eq!(memo.len(), (5, 0), "rule version 18 reads neither kind");
    memo.pin_item(&r19, &rd, [1; 32], &five);
    assert_eq!(memo.len(), (2, 3), "a kind 5's three PoPs");
    memo.pin_item(&r19, &rd, [2; 32], &six);
    assert_eq!(memo.len(), (0, 5), "a kind 6's two daily PoPs");
    assert_eq!(auth_key(&five, &r18), Err(Reject::new(AUTH_KIND)));
    assert_eq!(auth_key(&six, &r18), Err(Reject::new(AUTH_KIND)));
    let account = auth_account(&a.principal, &a.wallet);
    assert_eq!(auth_key(&five, &r19), Ok(Key::Auth { account, auth_version: 7 }));
    assert_eq!(auth_key(&six, &r19), Ok(Key::Auth { account: address_word(&g.wallet), auth_version: 8 }));
}
