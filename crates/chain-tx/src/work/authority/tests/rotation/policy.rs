//! Relay wallet authentication is independent of the committee payload.
//! These tests cover the signed relay and its admission quote only.
use super::*;
use crate::{
    cosign::{self, Member, MemberRules, Principal, Signed, WClass},
    envelope::{admit, verify_signature_under, WalletPolicy as SignerPolicy},
    hash::address_word,
    shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
    sig::Native,
    testing::{P256Wallet, Passkey, Wallet},
    wallet_rules::{Bucket, EscrowRead, WalletPolicy},
};

fn every(n: u8) -> Vec<PolicyNode> {
    let mut nodes = (0..n).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect::<Vec<_>>();
    if n > 1 {
        nodes.push(PolicyNode::new(node::ALL, (0..n).collect(), vec![]));
    }
    nodes
}
fn member(a: [u8; 20]) -> PolicyMember {
    PolicyMember { kind: MEMBER_WALLET, id: address_word(&a) }
}

#[test]
fn every_relay_approval_is_verified_and_metered_before_the_committee() {
    let seeds = || (1..16u8).map(|i| [i; 32]);
    check_kind(
        seeds().map(|s| Wallet::from_seed(&s)).collect(),
        Wallet::address,
        Wallet::cosigner_entry,
        Wallet::wallet_cosigner_entry,
    );
    check_kind(
        seeds().map(|s| P256Wallet::from_seed(&s)).collect(),
        P256Wallet::address,
        P256Wallet::cosigner_entry,
        P256Wallet::wallet_cosigner_entry,
    );
    check_kind(
        seeds().map(|s| Passkey::new(&s, "6529.io")).collect(),
        Passkey::address,
        Passkey::cosigner_entry,
        Passkey::wallet_cosigner_entry,
    );
}
fn check_kind<K>(
    mut keys: Vec<K>,
    address: fn(&K) -> [u8; 20],
    cosign: fn(&K, &[u8; 32]) -> SigEntry,
    nest: fn(&K, &[u8; 32], &[u8; 20], &[u8; 32]) -> SigEntry,
) {
    keys.sort_by_key(address);
    let relay_key = Wallet::from_seed(b"test relay wallet");
    let principal = relay_key.address();
    for v in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let r = profile(v);
        assert_eq!(usize::from(r.max_wallets_per_identity), keys.len() + 1);
        for n in [1u8, 2, 3, 16] {
            let cosigners = &keys[..usize::from(n - 1)];
            let mut group = vec![principal];
            group.extend(cosigners.iter().map(address));
            group.sort_unstable();
            let identity = Policy::from_rules(
                group.iter().copied().map(member).collect(),
                vec![(class::MONEY, every(n)), (class::POLICY, every(n))],
            );
            identity.check(&r).unwrap();

            for (primary, nested) in [(false, false), (false, true), (true, false), (true, true)] {
                let mut h = relay(&r);
                h.key_id = address_word(&principal);
                let mut t = SignedTx {
                    network_id: r.network_id,
                    header: h,
                    op_type: FORM.0,
                    op_version: FORM.1,
                    body: body(),
                    signatures: vec![],
                };
                let id = t.tx_id().unwrap();
                t.signatures.push(relay_key.entry(&id));
                for k in cosigners {
                    t.signatures.push(if nested { nest(k, &id, &address(k), &r.network_id) } else { cosign(k, &id) });
                }
                let a = admit(&t.encode().unwrap(), &r).unwrap();
                let root = if primary { SignerPolicy::Present } else { SignerPolicy::Absent };
                let signed = verify_signature_under(&a, None, root, &r, &Native).unwrap();
                assert_eq!(signed.signer(), Some(principal));
                assert_eq!(signed.cosigners().len() + signed.wallet_cosigners().len() + 1, group.len());
                let wclass = cosign::w_class(&a.op, 1, &r, EscrowRead::NotRead);
                assert_eq!(wclass, Some(WClass::Policy));
                assert_eq!(a.policy_class(), Some(class::POLICY));
                let child = group
                    .iter()
                    .map(|key| {
                        let wallet = WalletPolicy::from_rules(
                            vec![member(*key)],
                            vec![(class::MONEY, every(1)), (class::POLICY, every(1))],
                            0,
                            7,
                        );
                        wallet.check(&r).unwrap();
                        wallet
                    })
                    .collect::<Vec<_>>();
                let members = child
                    .iter()
                    .enumerate()
                    .map(|(i, policy)| {
                        if (group[i] == principal && primary) || (group[i] != principal && nested) {
                            Member::Rules(MemberRules {
                                policy,
                                locked: false,
                                co_spend: Bucket::default(),
                                class: wclass,
                            })
                        } else {
                            Member::Plain
                        }
                    })
                    .collect::<Vec<_>>();
                let p = Principal { shared: false, policy: &identity, pending: None, members: &members };
                let verified = Signed {
                    key_id: principal,
                    entry0: signed.signer().unwrap(),
                    role2: signed.cosigners(),
                    role8: signed.wallet_cosigners(),
                    first: 1,
                    rule_version: v,
                    tip: false,
                };
                let check = |signatures: &Signed<'_>| {
                    cosign::check(&p, signatures, class::POLICY, wclass, r.wallet_cosign_from_rule_version, 1)
                };
                assert!(check(&verified).is_ok());
                if !primary && n == 1 && !nested {
                    t.header.nonce += 1;
                    let replay = admit(&t.encode().unwrap(), &r).unwrap();
                    assert_ne!(a.tx_id, replay.tx_id);
                    assert!(verify_signature_under(&replay, None, root, &r, &Native).is_err());
                    t.header.nonce -= 1;
                }
                if n > 1 {
                    let mut short = verified;
                    if nested {
                        short.role8 = &short.role8[1..];
                    } else {
                        short.role2 = &short.role2[1..];
                    }
                    assert!(check(&short).is_err());
                }
                let base = work::admission_bound_for_header(
                    &a.op,
                    &t.signatures,
                    &r,
                    true,
                    &work::Stored::default(),
                    &t.header,
                )
                .unwrap();
                let extra = cosign::bound_terms(
                    &p,
                    &verified,
                    wclass,
                    primary,
                    false,
                    r.prices(),
                    u64::from(r.state_ru_per_byte),
                );
                let unit = r.prices().read() + if nested { crate::wallet_rules::WALLET_POLICY_READ_MAX } else { 0 };
                assert_eq!(extra, unit * u64::from(n - 1));
                assert_eq!(work::wallet_flagged_change_bound(&a.op, &t.signatures, &r), 0);
                // Wallet record of the principal, separately accounted by the
                // executor. The POLICY class has no payment or escrow read.
                let root_read = u64::from(primary) * crate::wallet_rules::WALLET_POLICY_READ_MAX;
                let total = base + extra + root_read;
                assert_eq!(
                    work::check_bound(t.header.max_work, total).is_ok(),
                    n <= 2 || (n == 3 && !primary && !nested && t.signatures[1].key_type == 1)
                );
            }
        }
    }
}
