//! The initial roster has six independently authorized synthetic wallets.
//! Only the balances and identities supplied by the test enter at genesis.
use super::*;
use chain_block::{
    anchor::{self, Anchor, GenesisFiles},
    genesis::{entry0, roster, WalletList},
    roots::chain_activation_id,
};
use chain_exec::tdh::{lone_cid, Lists, TdhLeaf};
use chain_node::bls::KeysBls;
use chain_tx::consensus::{pop_digest, registry_domain, validator_key_id, AuthKey, Authorization};
use chain_tx::hash::ZERO32;

pub(super) fn lists() -> Lists {
    let mut leaves: Vec<_> = VALIDATORS
        .map(|i| {
            let a = wallet(i).address();
            TdhLeaf { wallet: a, cid: lone_cid(&a), identity_tdh: 10_000, wallet_tdh: 10_000, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    Lists { leaves, ..Default::default() }
}

pub(super) fn lists_for(s: &Schedule) -> Lists {
    let mut l = lists();
    if super::super::draft::imports::profile(s.rules_at(u64::MAX).unwrap()) {
        let a = wallet(44).address();
        l.leaves.push(TdhLeaf { wallet: a, cid: lone_cid(&a), identity_tdh: 37, wallet_tdh: 37, wallet_count: 1 });
        l.leaves.sort_by_key(|v| v.wallet);
    }
    l
}

fn authorize(i: u8) -> Authorization {
    let w = wallet(i);
    let pubkey = secret(i).sk_to_pk().compress();
    let proof = pop_digest(&NET, &validator_key_id(&pubkey), &w.address());
    let pop = secret(i).sign(&proof, ::keys::bls::POP_DST, &[]).compress();
    let mut auth = Authorization {
        wallet: w.address(),
        principal: ZERO32,
        auth_version: 1,
        ref_block_number: 0,
        ref_block_hash: ZERO32,
        machine_group: ZERO32,
        keys: vec![AuthKey { pubkey, share: 1, pop }],
        limited_key: None,
        wallet_signature: [0; 65],
    };
    auth.wallet_signature = w.sign(&auth.digest(&NET, &registry_domain()));
    auth
}

pub(super) fn anchor(s: &Schedule, fund: impl FnOnce(&mut State, &Schedule)) -> Anchor {
    let validators: Vec<_> = VALIDATORS.map(authorize).collect();
    let first = s.rules_at(0).unwrap();
    let t0 = s.slot_start_ms(0).unwrap();
    let schedule = entry0(first, t0).unwrap();
    let wallets = WalletList { day: (t0 / DAY) as u32 - 1, leaves: lists_for(s).leaves };
    let bls = KeysBls::new();
    let r = roster(&NET, &registry_domain(), &schedule, &validators, &wallets, &bls).unwrap();
    let files = GenesisFiles { reservations: None, roster: &r.bytes, schedule: &schedule };
    let mut a = anchor::build(&NET, &registry_domain(), &files, &bls).unwrap();
    if super::super::draft::imports::profile(s.rules_at(u64::MAX).unwrap()) {
        let imports = super::super::draft::imports::files();
        assert_eq!(s.entries(), imports.clock.entries());
        a.start.imports = chain_exec::import::verify_files(s, &imports.named()).unwrap();
        assert!(a.start.imports.unfiled().is_empty());
        assert_eq!(a.start.imports.plans().count(), 2);
    }
    fund(&mut a.state, s);
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = anchor::anchor_header(first, &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_activation_id(&NET, &a.root);
    a
}
