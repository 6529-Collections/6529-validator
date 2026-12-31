//! Exercise the wallet review without an exported log. Only the signatures
//! and their authority are at issue here. The signed executor tests also
//! settle actual subscriptions and compare their charged results.
use super::*;
use chain_tx::{
    ids,
    ops::Op,
    shared::{node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
    wallet_rules::WalletPolicy,
};

// The account has one member. That member requires both wallet keys.
fn create(v: &mut Views, limit: u64) -> B32 {
    let member = |i| PolicyMember { kind: MEMBER_WALLET, id: opening::addr(i) };
    let one = |i| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let classes = [class::MONEY, class::POLICY, class::RECOVERY];
    let rules = classes.iter().map(|c| (*c, vec![one(0)])).collect();
    let account = Op::SharedCreate(Policy::from_rules(vec![member(1)], rules));
    let open = fixture::sign(v, 2, opening::person(2), &account, limit);
    let id = ids::object_id(&fixture::apply(v, &open), 0, ids::kind::PRINCIPAL);
    let mut keys = vec![member(1), member(2)];
    keys.sort_by_key(|m| m.id);
    let rules = classes
        .into_iter()
        .chain([class::STOP])
        .map(|c| (c, vec![one(0), one(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])]))
        .collect();
    let set = Op::PolicySet2(WalletPolicy::from_rules(keys, rules, 10u128.pow(18), 7));
    let guard = fixture::sign(v, 1, ZERO32, &set, limit);
    fixture::apply(v, &guard);
    id
}

#[test]
fn one_shared_member_requires_two_keys_and_an_eligible_operation() {
    use chain_tx::schema::Value::{List, Struct, Uint};

    let slot = calendar().slot_at_ms(samples::NOW).unwrap();
    let r = calendar().rules_at(slot).unwrap();
    let mut v = fixture::view(slot);
    let account = create(&mut v, r.max_tx_work);
    let mut before = views_with(&v.head.state, None, calendar().clone());
    before.network_id = actions::NET;
    let boundary = calendar().entries().last().unwrap().activation_slot;
    fixture::set_slot(&mut before, boundary - 1);
    let previous = calendar().rules_at(boundary - 1).unwrap();
    assert_eq!((previous.version, r.version), (19, 20));
    let block = chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    let id = opening::b(opening::W);
    let one = Uint(1);
    let settle = Struct(vec![id.clone(), one.clone(), Uint(2)]);
    let run = Struct(vec![id.clone(), Uint(2), one.clone(), one.clone()]);
    // A shared account cannot claim a subscriber's units, even with
    // every key of its sole member present.
    let units = Struct(vec![id, one.clone(), one.clone(), one.clone(), one, List(vec![]), opening::z(), Uint(0)]);
    for (code, body) in [(0x1889, settle), (0x188C, run), (0x188A, units)] {
        let mut tx = fixture::signed(&v, 1, account, (code, 1), body, r.max_tx_work);
        let partial = fixture::describe(&v, &tx).unwrap();
        assert_eq!(partial["complete"], false);
        assert_eq!(partial["ready"], false);
        let mut cosigner = opening::wallet(2).entry(&tx.tx_id().unwrap());
        cosigner.role = ROLE_COSIGNER;
        tx.signatures.push(cosigner);
        let wire = tx.encode().unwrap();
        let input = split_input(&tx, &json!(h(&tx.unsigned_bytes().unwrap())));
        let read = |views| policy::describe(views, input.as_object().unwrap(), None);
        let earlier = read(&before).expect_err("the old calendar does not open these forms");
        assert_eq!((earlier.status, earlier.code), (422, "inadmissible"));
        assert!(envelope::admit(&wire, previous).is_err());
        let review = read(&v).unwrap();
        let admitted = chain_exec::tx::admit_signed_at(&v.head.state, &wire, r, &block, &Native);
        let eligible = code != 0x188A;
        assert_eq!(review["rule"]["verdict"]["ok"], true);
        assert_eq!(review["rule"]["principalAlone"]["ok"], eligible);
        assert_eq!(review["complete"], eligible);
        assert_eq!(review["ready"], eligible);
        if eligible {
            let (a, _) = admitted.unwrap();
            assert!(a.tx == tx);
            let reply = json!({"unsigned":input["unsigned"],"signatures":review["submit"]});
            assert!(draft::signed_bytes_at(reply.as_object().unwrap(), Some(r)).unwrap() == wire);
        } else {
            let Err(chain_exec::Fail::Rule(e)) = admitted else { panic!("shared unit claim must fail") };
            assert_eq!(e, chain_tx::Reject::header(chain_tx::codes::KEY_NOT_BOUND, 2));
            assert_eq!(review["rule"]["principalAlone"]["code"], "0x0205");
        }
    }
}
